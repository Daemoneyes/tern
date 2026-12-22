//! One connection's way through the service: accepted, authenticated
//! ([`authenticate`]), then updating the service ([`serve_update`]) or
//! attached to its user's session daemon and proxied ([`proxy`]) until
//! either side leaves.

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use noq::{Endpoint, RecvStream, SendStream};
use stencil_net::{
	Conn, PathKind,
	direct::Direct,
	gate::{self, Arriving, PeerAddr, PreAuthError},
};
use stencil_os::user::Account;

#[cfg(unix)]
use super::attach::{check_update_account, login_session};
use super::{
	Mode, Server,
	attach::{Attached, own_daemon},
	auth::{Attempt, Cause, Denial, authenticate},
	log,
	proxy::{Streams, proxy},
	update::serve_update,
};
use crate::daemon::{
	identity::Identity,
	remote::{
		access::Forward,
		proto::{self, Codec, ServerMsg},
	},
};

/// How long authentication may take (within the gate's
/// [`GateOpts::pre_auth`](gate::GateOpts::pre_auth)).
const HANDSHAKE: Duration = Duration::from_secs(10);

/// Hands each connection `endpoint` accepts, directly or through the
/// relay, to [`handle`], refusing rate-limited sources
/// ([`Gate::accept`](gate::Gate::accept)). With `direct` (the endpoint's
/// direct paths), a logged-in client's connection moves to a direct path
/// once one answers.
pub(super) async fn accept_loop(server: Arc<Server>, endpoint: Endpoint, direct: Option<Direct>) {
	server
		.connections
		.gate
		.accept(&endpoint, |arriving| session(&server, direct.as_ref(), arriving))
		.await;
}

/// Serves `arriving` ([`handle`]) on a task of its own, in its
/// `remote_session` span.
fn session(server: &Arc<Server>, direct: Option<&Direct>, arriving: Arriving) {
	let span = tracing::debug_span!("remote_session", peer = %arriving.peer());
	let handled = handle(Arc::clone(server), direct.cloned(), arriving);
	tokio::spawn(tracing::Instrument::instrument(handled, span));
}

/// Logs each move of a logged-in client's connection between paths, as its
/// [`Conn::path`] reports it: `now direct (ADDR, rtt N ms)` when a direct
/// path takes it, `back on the relay` when that path falls silent.
fn log_moves(peer: &PeerAddr, conn: &Conn) {
	let (peer, mut changes) = (*peer, conn.path_changes());
	tokio::spawn(async move {
		while changes.changed().await.is_ok() {
			let active = *changes.borrow_and_update();
			let message = match (active.kind, active.addr) {
				(PathKind::Direct, Some(addr)) => {
					let rtt = active
						.rtt
						.map_or_default(|rtt| format!(", rtt {} ms", rtt.as_millis()));
					format!("now direct ({addr}{rtt})")
				},
				(PathKind::Direct, None) => String::from("now direct"),
				(PathKind::Relayed, _) => String::from("back on the relay"),
			};
			log(&peer, &message);
		}
	});
}

/// Serves one connection from handshake to goodbye.
async fn handle(server: Arc<Server>, direct: Option<Direct>, arriving: Arriving) {
	let Ok(Admitted { conn, peer, mut send, recv, authed }) = preauth(&server, arriving).await
	else {
		return;
	};
	server.connections.gate.succeeded(&peer);
	log(&peer, &format!("{} logged in", authed.identity.acting()));
	// Logged in: the connection may move to a direct path, and this host
	// advertises its candidates to the client (never before).
	let conn = match &direct {
		Some(direct) => {
			let conn = direct.accepted(&conn);
			conn.advertise_direct();
			log_moves(&peer, &conn);
			conn
		},
		None => conn,
	};
	let _live = server.connections.gate.track(&conn);
	if authed.update {
		serve_update(&server, &conn, &peer, authed.identity, send, recv).await;
		return;
	}
	let attached = match &server.mode {
		Mode::User { .. } => own_daemon().await.map(Attached::own),
		#[cfg(unix)]
		Mode::System { .. } => login_session(&server, &authed, &peer).await,
	};
	let attached = match attached {
		Ok(attached) => attached,
		Err(error) => {
			log(
				&peer,
				&format!(
					"denied after authentication: the session for {} could not start: {error}",
					authed.account.name
				),
			);
			// The client authenticated: it hears why, and hears it before
			// the connection closes (closing drops what is unsent).
			let denied = ServerMsg::Denied {
				reason: String::from(proto::NO_SESSION),
				detail: error.to_string(),
			};
			let _ = proto::write_msg(&mut send, &denied).await;
			let _ = send.finish();
			let _ = tokio::time::timeout(Duration::from_secs(1), send.stopped()).await;
			conn.close(2, b"no session");
			return;
		},
	};
	let forward = server.forward(&authed);
	let accepted = ServerMsg::Accepted {
		identity: authed.identity.clone(),
		compress: authed.codec,
		service:  Some(server.service(forward != Forward::Off)),
	};
	if proto::write_msg(&mut send, &accepted).await.is_ok() {
		let streams =
			Streams { codec: authed.codec, forward, reverse_forward: authed.reverse_forward };
		let outcome =
			proxy(&conn, send, recv, attached.daemon, authed.identity, authed.greeting, streams).await;
		log(
			&peer,
			&format!(
				"left ({})",
				outcome
					.err()
					.map_or_else(|| String::from("closed"), |e| e.to_string())
			),
		);
	}
	conn.close(0, b"bye");
	#[cfg(unix)]
	if let Some(mut child) = attached.login {
		let pid = child.id();
		// Closing its input ends the login.
		drop(child.stdin.take());
		match child.wait().await {
			Ok(status) => {
				tracing::debug!(program = "tern", pid, status = %status, "login helper exited");
			},
			Err(error) => tracing::warn!(pid, error = %error, "cannot reap login helper"),
		}
	}
}

/// An authenticated connection, its control stream and who it is.
pub(super) struct Admitted {
	/// The connection.
	pub(super) conn:   Conn,
	/// Whom it is from.
	pub(super) peer:   PeerAddr,
	/// The control stream's sending half.
	pub(super) send:   SendStream,
	/// Its receiving half.
	pub(super) recv:   RecvStream,
	/// Who authenticated.
	pub(super) authed: Authed,
}

/// The pre-authentication part of [`handle`], which the
/// [`Gate`](gate::Gate) bounds as a whole
/// ([`Gate::preauth`](gate::Gate::preauth)): a handshake slot, the
/// handshake, the control stream, [`authenticate`], and on failure the
/// logged decision and the delayed denial ([`sign_in`]). `Err` with the
/// decision, or `None` when the connection closed or was dropped before
/// there was one.
pub(super) async fn preauth(
	server: &Arc<Server>,
	arriving: Arriving,
) -> Result<Admitted, Option<Box<Denial>>> {
	let span = tracing::debug_span!("remote_preauth");
	let admitted = tracing::Instrument::instrument(
		server
			.connections
			.gate
			.preauth(arriving, |conn, peer| sign_in(server, conn, peer)),
		span.clone(),
	)
	.await;
	match admitted {
		Ok(gate::Admitted { conn, peer, value: (send, recv, authed) }) => {
			Ok(Admitted { conn, peer, send, recv, authed })
		},
		Err(PreAuthError::Refused) => Err(None),
		Err(PreAuthError::Handshake { peer, error }) => {
			span.in_scope(|| log(&peer, &format!("handshake failed: {error}")));
			Err(None)
		},
		Err(PreAuthError::Auth(denial)) => Err(denial),
		Err(PreAuthError::TimedOut { peer }) => {
			log(&peer, "dropped: not authenticated in time");
			Err(None)
		},
	}
}

/// Authenticates `conn` from `peer` once the gate's handshake is done:
/// proves the client identity and checks the account for system updates.
/// Counts, logs and returns refusals after sending the delayed denial.
/// Returns `Err(None)` if the connection closed before a decision.
async fn sign_in(
	server: &Arc<Server>,
	conn: Conn,
	peer: PeerAddr,
) -> Result<(SendStream, RecvStream, Authed), Option<Box<Denial>>> {
	let Ok((mut send, mut recv)) = conn.accept_bi().await else {
		conn.close(0, b"no control stream");
		return Err(None);
	};
	let mut attempt = Attempt::default();
	let outcome = tokio::time::timeout(HANDSHAKE, async {
		let authed = authenticate(server, &conn, &peer, &mut send, &mut recv, &mut attempt).await?;
		#[cfg(unix)]
		if authed.update && matches!(server.mode, Mode::System { .. }) {
			check_update_account(server, &authed, &peer)
				.await
				.map_err(|error| Cause::UpdateAccount(error.to_string()))?;
		}
		Ok(authed)
	})
	.await
	.unwrap_or_else(|_| Err(Cause::Handshake(String::from("handshake timed out"))));
	match outcome {
		Ok(authed) => Ok((send, recv, authed)),
		Err(cause) => {
			server.connections.gate.failed(&peer);
			let denial = Denial { transport: peer.transport(), attempt, cause };
			log(&peer, &denial.to_string());
			// Whatever the cause, the peer hears the same words after the
			// same delay.
			tokio::time::sleep(server.connections.gate.deny_delay()).await;
			let denied =
				ServerMsg::Denied { reason: String::from(proto::DENIED), detail: String::new() };
			let _ = proto::write_msg(&mut send, &denied).await;
			let _ = send.finish();
			let _ = tokio::time::timeout(Duration::from_secs(1), send.stopped()).await;
			conn.close(1, b"denied");
			Err(Some(Box::new(denial)))
		},
	}
}

/// An authenticated client.
pub(super) struct Authed {
	/// Its chain, with the hop just verified.
	pub(super) identity:        Identity,
	/// The local user it acts as.
	pub(super) account:         Account,
	/// Whether the service may connect for it at all: not when its key's
	/// `authorized_keys` entry says `no-port-forwarding`
	/// ([`Server::forward`]).
	pub(super) port_forwarding: bool,
	/// Its hello asked to update the service, not for a session.
	pub(super) update:          bool,
	/// The daemon's hello its hello carried
	/// ([`ClientMsg::Hello`](proto::ClientMsg::Hello)'s `greeting`): the
	/// first frame the session gets.
	pub(super) greeting:        Option<Bytes>,
	/// What the session's replies go in: the codec picked among those its
	/// hello offered ([`Codec::None`] for an update).
	pub(super) codec:           Codec,
	/// Whether the client advertised `reverse_forward` in its hello.
	pub(super) reverse_forward: bool,
}
