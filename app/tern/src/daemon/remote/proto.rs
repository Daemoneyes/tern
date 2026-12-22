//! The authentication handshake on the control stream, in
//! [`stencil_net::frame`]s.
//!
//! Before authentication only [`ClientMsg`] and [`ServerMsg`] travel, each
//! a `tern.remote` protobuf (`proto/remote.proto`, the schema between
//! builds; `crate::pb::remote` is its generated code) in the daemon's frame
//! format (`u32` length, payload) capped at [`MAX_AUTH_FRAME`]:
//!
//! 1. client → [`ClientMsg::Hello`]: handshake version, the user to act as,
//!    whether to try Tailscale, the SSH public keys it can sign with, and the
//!    chain it already carries;
//! 2. server → [`ServerMsg::Challenge`] (sign with key `key`), or straight
//!    [`ServerMsg::Accepted`] (Tailscale) or [`ServerMsg::Denied`];
//! 3. client → [`ClientMsg::Proof`]: an SSHSIG over
//!    [`stencil_net::proof::ssh::transcript`] in [`super::profile::DOMAIN`];
//! 4. server → `Accepted` with the identity chain, or `Denied`.
//!
//! On a connection whose ALPN is [`super::profile::ALPN_BOUND`] the client
//! skips the challenge's round trip: its hello carries the proof (`proof`,
//! by the first of `keys`, over the bound transcript,
//! [`super::profile::BOUND`]) and the daemon's hello (`greeting`), and the
//! host answers step 4 at once. A host that would let another of the keys
//! in challenges that one as in step 2, holding the greeting for the
//! session meanwhile.
//!
//! The enums here are the API; each converts to and from its message, and a
//! peer of another [`VERSION`] is served the same way, skipping what it does
//! not know (the compatibility notes in `proto/remote.proto`). Tern 0.3.0
//! and older spoke handshake version 1, JSON, which no build since reads:
//! [`read_server`] tells their answers apart, so a client can say what runs
//! there rather than that a message broke.
//!
//! From then on the control stream carries [`wire`](crate::daemon::wire)
//! frames; each server-opened unidirectional stream starts with the `u64`
//! id of the pane or screen sharing session it carries
//! ([`read_stream_header`](stencil_net::frame::read_stream_header)); each
//! bidirectional stream the client opens beside control starts with an
//! [`Open`] frame, which the host answers with an [`Opened`] frame
//! ([`super::tunnel`]).
//!
//! What the host sends after `Accepted` is in the [`Codec`] that message
//! names, one the hello offered (none for a peer before version 6): the
//! control stream from the next frame on, and each server-opened stream
//! after its header. With [`Codec::Zstd`] each stream is one Zstandard
//! stream flushed at the end of every frame ([`Compressor`]), so a reader
//! ([`Reader`]) has each frame whole as soon as its bytes arrive.

use std::{
	fmt, io,
	pin::Pin,
	sync::{
		Arc,
		atomic::{AtomicU64, Ordering},
	},
	task::{Context, Poll, ready},
};

use bytes::Bytes;
use prost::Message as _;
use stencil_net::frame::{read_frame, write_frame};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zstd::stream::raw::{Decoder, InBuffer, Operation as _, OutBuffer};

use super::service::Service;
use crate::{
	daemon::{
		identity::{Hop, Identity},
		wire::DecodeError,
	},
	pb::{
		daemon as pbd, remote as pb,
		remote::{client_msg, server_msg},
	},
};

/// The handshake's version (1: JSON messages; 2: protobuf messages; 3:
/// the service says what it is, and updates over the link; 4: the hello
/// carries a pairing secret; 5: the hello carries a proof bound to the
/// connection and the daemon's hello; 6: the hello offers codecs and the
/// acceptance names the one the host sends in, [`Codec`]; 7: the service
/// says whether it forwards connections, and the client opens [`Open`]
/// streams; 8: the system service fetches the newest build itself,
/// [`ClientMsg::Fetch`], which carried an access token until the build
/// service answered anyone); 9: the host may open [`ReverseOpen`] streams
/// to request temporary client loopback forwarding).
///
/// Bumped when a message, a field or a value is added, never a gate: the
/// server serves a client of any version, skipping what it does not know.
pub(super) const VERSION: u32 = 9;
/// The largest frame accepted before authentication completes.
pub(super) const MAX_AUTH_FRAME: usize = 64 << 10;
/// What [`read_server`] says of an answer in JSON: the service there is
/// Tern 0.3.0 or older (handshake version 1), which answers a protobuf
/// hello with a JSON refusal.
const JSON_ERA: &str = "its Tern service is 0.3.0 or older, which can't talk to this Tern: \
                        replace that Tern there with a current one and restart the service";
/// [`ServerMsg::Denied`]'s reason for every refused authentication,
/// whatever the cause (the server's log says which): no key or identity
/// may log in, or the proof failed.
#[cfg(desktop)]
pub(super) const DENIED: &str = "permission denied";
/// [`ServerMsg::Denied`]'s reason when the client authenticated but its
/// session could not start (the login, PAM, the user's daemon).
pub(super) const NO_SESSION: &str = "the session could not start";

/// What a client says before it is authenticated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ClientMsg {
	/// The opening.
	Hello {
		/// [`VERSION`] as the client knows it.
		version:   u32,
		/// The local user to act as; the policy's default when `None`.
		user:      Option<String>,
		/// Try the peer's Tailscale identity first.
		tailscale: bool,
		/// SSH public keys (OpenSSH format) the client can sign with.
		keys:      Vec<String>,
		/// The chain the client already carries (claimed).
		prior:     Vec<Hop>,
		/// This connection updates the service ([`ClientMsg::Update`] or
		/// [`ClientMsg::Fetch`] follows the acceptance) rather than reaching
		/// a session.
		update:    bool,
		/// A one-time pairing secret (base64url) from the host's "Connect
		/// from mobile" code: the host authorizes the first of `keys` before
		/// challenging it (`super::pair`). `None` on every other connection.
		pair:      Option<String>,
		/// The proof sent ahead: an SSHSIG in PEM by the first of `keys`
		/// over [`super::profile::bound_transcript`], sent only on a
		/// connection whose ALPN is [`super::profile::ALPN_BOUND`]. `None`:
		/// the host challenges.
		proof:     Option<String>,
		/// The codecs ([`Codec::name`]) the client reads what the host sends
		/// after the acceptance in ([`Codec::offers`]); empty from a client
		/// before handshake 6, or one updating the service.
		compress:  Vec<String>,
		/// The daemon's hello frame, sent beside `proof` for the host to hand
		/// to the session first, whichever way the login goes.
		greeting:        Option<Bytes>,
		/// Whether the client accepts [`ReverseOpen`] streams on this link.
		reverse_forward: bool,
	},
	/// The signature the challenge asked for.
	Proof {
		/// An SSHSIG in PEM.
		signature: String,
	},
	/// Install this build and restart (on a connection whose hello said
	/// `update`, once accepted, to a service that said
	/// [`Service::updates`]).
	Update(Build),
	/// Install the newest build of the service's target, as the build
	/// service names it, and restart (on a connection whose hello said
	/// `update`, once accepted, to a service that said
	/// [`Service::fetches`]): the system service installs as root no build a
	/// client names. It carries nothing: an older client's access token is
	/// skipped unread.
	Fetch,
}

/// A build on the build service, as the client resolved it for the
/// service's target ([`Service::target`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Build {
	/// The build id (`YYYYMMDD-HHMMSS-<sha7>`).
	pub id:         String,
	/// The workspace version it carries.
	pub version:    String,
	/// The commit it was built from.
	pub commit:     String,
	/// When CI made it (RFC 3339).
	pub created_at: String,
	/// The archive's file name.
	pub name:       String,
	/// Its size in bytes.
	pub size:       u64,
	/// Its SHA-256, lowercase hex.
	pub sha256:     String,
	/// A short-lived link to it.
	pub download:   String,
}

/// What a bidirectional stream the client opens beside control carries
/// (its first frame).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Open {
	/// Connect to `host` on TCP `port` from the host, then carry that
	/// connection's bytes both ways.
	Dial {
		/// A name, or an IP address.
		host: String,
		/// The TCP port.
		port: u16,
	},
}

/// The host's answer to an [`Open`]: `Err` with why the stream did not
/// open; `Ok`, the connection's bytes follow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Opened(pub Result<(), String>);

/// What a bidirectional stream the host opens beside control carries
/// (its first frame).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ReverseOpen {
	/// Listen on the client's `127.0.0.1:port` briefly and forward
	/// connections back to the host's `127.0.0.1:port`.
	Listen {
		/// The loopback TCP port (`>= 1024`).
		port:      u16,
		/// Lifetime in milliseconds (`0` selects the client default).
		ttl_ms:    u32,
		/// Maximum accepted connections (`0` selects the client default).
		max_conns: u32,
	},
}

/// The client's answer to a [`ReverseOpen`]: `Err` with why it did not
/// listen; `Ok`, it is listening on loopback.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ReverseOpened(pub Result<(), String>);

/// What the server answers before the client is authenticated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ServerMsg {
	/// Sign [`stencil_net::proof::ssh::transcript`] with offered key `key`.
	Challenge {
		/// Fresh random bytes.
		nonce: [u8; 32],
		/// Index into the hello's `keys`.
		key:   u32,
		/// The user the proof is for (the default when the hello named
		/// none).
		user:  String,
	},
	/// Authenticated: the daemon protocol starts (or, on a connection
	/// whose hello said `update`, the update).
	Accepted {
		/// The chain, as the daemon records it.
		identity: Identity,
		/// The codec of everything the host sends after this message, one
		/// the hello offered ([`Codec::None`] from a host before handshake
		/// 6, and on a connection that updates the service).
		compress: Codec,
		/// What the service is; `None` from a build before updates over the
		/// link.
		service:  Option<Service>,
	},
	/// Not authenticated; the connection closes.
	Denied {
		/// A reason safe to tell an unauthenticated peer.
		reason: String,
		/// Why the session could not start, told only a peer that
		/// authenticated ([`NO_SESSION`]); empty otherwise.
		detail: String,
	},
	/// An update under way: bytes of the build downloaded so far.
	UpdateProgress {
		/// Downloaded.
		downloaded: u64,
		/// The build's size.
		size:       u64,
	},
	/// The update's end: `Ok(true)` installed (the service restarts as the
	/// new build once this went out), `Ok(false)` it runs that build
	/// already, `Err` why it installed nothing.
	Updated(Result<bool, String>),
}

/// A handshake message: either enum, as the bytes of its frame.
pub(super) trait Msg {
	/// The message's protobuf.
	fn encode(&self) -> Vec<u8>;
}

impl Msg for ClientMsg {
	fn encode(&self) -> Vec<u8> {
		pb::ClientMsg::from(self).encode_to_vec()
	}
}

impl Msg for ServerMsg {
	fn encode(&self) -> Vec<u8> {
		pb::ServerMsg::from(self).encode_to_vec()
	}
}

impl Msg for Open {
	fn encode(&self) -> Vec<u8> {
		let kind = match self {
			Self::Dial { host, port } => {
				pb::open::Kind::Dial(pb::open::Dial { host: host.clone(), port: u32::from(*port) })
			},
		};
		pb::Open { kind: Some(kind) }.encode_to_vec()
	}
}

impl TryFrom<pb::Open> for Open {
	type Error = DecodeError;

	/// A port past 65535 is malformed.
	fn try_from(msg: pb::Open) -> Result<Self, DecodeError> {
		Ok(match msg.kind.ok_or(DecodeError::Unknown)? {
			pb::open::Kind::Dial(m) => Self::Dial {
				host: m.host,
				port: u16::try_from(m.port).map_err(|_| DecodeError::Malformed)?,
			},
		})
	}
}

impl Msg for Opened {
	fn encode(&self) -> Vec<u8> {
		let error = self.0.as_ref().err().cloned().unwrap_or_default();
		pb::Opened { error }.encode_to_vec()
	}
}

impl Msg for ReverseOpen {
	fn encode(&self) -> Vec<u8> {
		let kind = match self {
			Self::Listen { port, ttl_ms, max_conns } => {
				pb::reverse_open::Kind::Listen(pb::reverse_open::Listen {
					port:      u32::from(*port),
					ttl_ms:    *ttl_ms,
					max_conns: *max_conns,
				})
			},
		};
		pb::ReverseOpen { kind: Some(kind) }.encode_to_vec()
	}
}

impl TryFrom<pb::ReverseOpen> for ReverseOpen {
	type Error = DecodeError;

	/// A port past 65535 is malformed.
	fn try_from(msg: pb::ReverseOpen) -> Result<Self, DecodeError> {
		Ok(match msg.kind.ok_or(DecodeError::Unknown)? {
			pb::reverse_open::Kind::Listen(m) => Self::Listen {
				port:      u16::try_from(m.port).map_err(|_| DecodeError::Malformed)?,
				ttl_ms:    m.ttl_ms,
				max_conns: m.max_conns,
			},
		})
	}
}

impl Msg for ReverseOpened {
	fn encode(&self) -> Vec<u8> {
		let error = self.0.as_ref().err().cloned().unwrap_or_default();
		pb::ReverseOpened { error }.encode_to_vec()
	}
}

impl From<pb::ReverseOpened> for ReverseOpened {
	fn from(msg: pb::ReverseOpened) -> Self {
		if msg.error.is_empty() { Self(Ok(())) } else { Self(Err(msg.error)) }
	}
}

impl From<pb::Opened> for Opened {
	fn from(msg: pb::Opened) -> Self {
		Self(if msg.error.is_empty() {
			Ok(())
		} else {
			Err(msg.error)
		})
	}
}

impl From<&ClientMsg> for pb::ClientMsg {
	fn from(msg: &ClientMsg) -> Self {
		let kind = match msg {
			ClientMsg::Hello {
				version,
				user,
				tailscale,
				keys,
				prior,
				update,
				pair,
				proof,
				compress,
				greeting,
				reverse_forward,
			} => client_msg::Kind::Hello(client_msg::Hello {
				version:         *version,
				user:            user.clone(),
				tailscale:       *tailscale,
				keys:            keys.clone(),
				prior:           prior.iter().map(pbd::Hop::from).collect(),
				update:          *update,
				pair:            pair.clone(),
				proof:           proof.clone(),
				compress:        compress.clone(),
				greeting:        greeting.clone(),
				reverse_forward: *reverse_forward,
			}),
			ClientMsg::Proof { signature } => {
				client_msg::Kind::Proof(client_msg::Proof { signature: signature.clone() })
			},
			ClientMsg::Update(build) => {
				client_msg::Kind::Update(client_msg::Update { build: Some(build.into()) })
			},
			ClientMsg::Fetch => client_msg::Kind::Fetch(client_msg::Fetch {}),
		};
		Self { kind: Some(kind) }
	}
}

impl TryFrom<pb::ClientMsg> for ClientMsg {
	type Error = DecodeError;

	fn try_from(msg: pb::ClientMsg) -> Result<Self, DecodeError> {
		Ok(match msg.kind.ok_or(DecodeError::Unknown)? {
			client_msg::Kind::Hello(m) => Self::Hello {
				version:   m.version,
				user:      m.user,
				tailscale: m.tailscale,
				keys:      m.keys,
				prior:     m
					.prior
					.into_iter()
					.map(Hop::try_from)
					.collect::<Result<_, _>>()?,
				update:    m.update,
				pair:      m.pair,
				proof:     m.proof,
				compress:        m.compress,
				greeting:        m.greeting,
				reverse_forward: m.reverse_forward,
			},
			client_msg::Kind::Proof(m) => Self::Proof { signature: m.signature },
			client_msg::Kind::Update(m) => Self::Update(m.build.ok_or(DecodeError::Malformed)?.into()),
			client_msg::Kind::Fetch(client_msg::Fetch {}) => Self::Fetch,
		})
	}
}

impl From<&ServerMsg> for pb::ServerMsg {
	fn from(msg: &ServerMsg) -> Self {
		let kind = match msg {
			ServerMsg::Challenge { nonce, key, user } => {
				server_msg::Kind::Challenge(server_msg::Challenge {
					nonce: nonce.to_vec().into(),
					key:   *key,
					user:  user.clone(),
				})
			},
			ServerMsg::Accepted { identity, compress, service } => {
				server_msg::Kind::Accepted(server_msg::Accepted {
					identity: Some(identity.into()),
					service:  service.as_ref().map(pb::Service::from),
					compress: compress.name().to_owned(),
				})
			},
			ServerMsg::Denied { reason, detail } => server_msg::Kind::Denied(server_msg::Denied {
				reason: reason.clone(),
				detail: detail.clone(),
			}),
			ServerMsg::UpdateProgress { downloaded, size } => {
				server_msg::Kind::UpdateProgress(server_msg::UpdateProgress {
					downloaded: *downloaded,
					size:       *size,
				})
			},
			ServerMsg::Updated(outcome) => server_msg::Kind::Updated(match outcome {
				Ok(installed) => server_msg::Updated { error: String::new(), current: !installed },
				Err(error) => server_msg::Updated { error: error.clone(), current: false },
			}),
		};
		Self { kind: Some(kind) }
	}
}

impl TryFrom<pb::ServerMsg> for ServerMsg {
	type Error = DecodeError;

	/// A nonce not of 32 bytes, a missing chain or a codec this build does
	/// not read (no hello offered it) is malformed.
	fn try_from(msg: pb::ServerMsg) -> Result<Self, DecodeError> {
		Ok(match msg.kind.ok_or(DecodeError::Unknown)? {
			server_msg::Kind::Challenge(m) => Self::Challenge {
				nonce: *m.nonce.as_array().ok_or(DecodeError::Malformed)?,
				key:   m.key,
				user:  m.user,
			},
			server_msg::Kind::Accepted(m) => Self::Accepted {
				identity: m.identity.ok_or(DecodeError::Malformed)?.try_into()?,
				compress: Codec::named(&m.compress)?,
				service:  m.service.map(Service::from),
			},
			server_msg::Kind::Denied(m) => Self::Denied { reason: m.reason, detail: m.detail },
			server_msg::Kind::UpdateProgress(m) => {
				Self::UpdateProgress { downloaded: m.downloaded, size: m.size }
			},
			server_msg::Kind::Updated(m) if m.error.is_empty() => Self::Updated(Ok(!m.current)),
			server_msg::Kind::Updated(m) => Self::Updated(Err(m.error)),
		})
	}
}

impl From<&Build> for pb::Build {
	fn from(b: &Build) -> Self {
		Self {
			id:         b.id.clone(),
			version:    b.version.clone(),
			commit:     b.commit.clone(),
			created_at: b.created_at.clone(),
			name:       b.name.clone(),
			size:       b.size,
			sha256:     b.sha256.clone(),
			download:   b.download.clone(),
		}
	}
}

impl From<pb::Build> for Build {
	fn from(b: pb::Build) -> Self {
		Self {
			id:         b.id,
			version:    b.version,
			commit:     b.commit,
			created_at: b.created_at,
			name:       b.name,
			size:       b.size,
			sha256:     b.sha256,
			download:   b.download,
		}
	}
}

impl From<&Service> for pb::Service {
	fn from(s: &Service) -> Self {
		Self {
			version: s.version.clone(),
			commit:  s.commit.clone(),
			target:  s.target.clone(),
			system:  s.system,
			updates: s.updates,
			fetches: s.fetches,
			forward: s.forward,
		}
	}
}

impl From<pb::Service> for Service {
	fn from(s: pb::Service) -> Self {
		Self {
			version: s.version,
			commit:  s.commit,
			target:  s.target,
			system:  s.system,
			updates: s.updates,
			fetches: s.fetches,
			forward: s.forward,
		}
	}
}

#[cfg(hosts)]
impl From<&crate::update::Offer> for Build {
	fn from(offer: &crate::update::Offer) -> Self {
		Self {
			id:         offer.release.id.clone(),
			version:    offer.release.version.clone(),
			commit:     offer.release.commit.clone(),
			created_at: offer.release.created_at.clone(),
			name:       offer.name.clone(),
			size:       offer.size,
			sha256:     offer.sha256.clone(),
			download:   offer.download.clone(),
		}
	}
}

#[cfg(hosts)]
impl From<Build> for crate::update::Offer {
	fn from(b: Build) -> Self {
		Self {
			release:       crate::update::Release {
				id:         b.id,
				version:    b.version,
				commit:     b.commit,
				created_at: b.created_at,
			},
			name:          b.name,
			size:          b.size,
			sha256:        b.sha256,
			download:      b.download,
			// A window resolves the build for the service's target, not from
			// the build the service runs: no patch.
			patch:         None,
			patch_pending: false,
			tree:          None,
		}
	}
}

/// Reads one client message.
///
/// # Errors
/// When the stream fails, or the frame is too large or not a message this
/// build handles.
#[cfg(any(desktop, test))]
pub(super) async fn read_client(r: &mut (impl AsyncRead + Unpin)) -> io::Result<ClientMsg> {
	let payload = read_frame(r, MAX_AUTH_FRAME).await?;
	decode::<pb::ClientMsg, _>(&payload)
}

/// Reads one server message.
///
/// # Errors
/// When the stream fails or ends, or with [`io::ErrorKind::InvalidData`]
/// when the host answered what this build doesn't read: a frame too large,
/// not a message this build handles, or a Tern 0.3.0 or older's JSON.
pub(super) async fn read_server(r: &mut (impl AsyncRead + Unpin)) -> io::Result<ServerMsg> {
	let payload = read_frame(r, MAX_AUTH_FRAME).await?;
	// A JSON object's `{` would be field 15 as a group: no `ServerMsg`
	// starts so.
	if payload.first() == Some(&b'{') {
		return Err(io::Error::new(io::ErrorKind::InvalidData, JSON_ERA));
	}
	decode::<pb::ServerMsg, _>(&payload)
}

/// A frame's payload as a handshake message: a message this build does not
/// know is as much an error as a broken one, since every step expects a
/// particular message.
fn decode<P: prost::Message + Default, M: TryFrom<P, Error = DecodeError>>(
	payload: &[u8],
) -> io::Result<M> {
	let invalid =
		|e: &dyn std::fmt::Display| io::Error::new(io::ErrorKind::InvalidData, e.to_string());
	let pb = P::decode(payload).map_err(|e| invalid(&e))?;
	M::try_from(pb).map_err(|e| invalid(&e))
}

/// The largest [`Open`] or [`Opened`] frame.
const MAX_OPEN_FRAME: usize = 4 << 10;

/// Reads the [`Open`] frame a stream starts with.
///
/// # Errors
/// When the stream fails, or the frame is too large or not a kind this
/// build opens.
#[cfg(any(desktop, test))]
pub(super) async fn read_open(r: &mut (impl AsyncRead + Unpin)) -> io::Result<Open> {
	let payload = read_frame(r, MAX_OPEN_FRAME).await?;
	decode::<pb::Open, _>(&payload)
}

/// Reads the host's [`Opened`] answer.
///
/// # Errors
/// When the stream fails or ends first, or the frame is too large or
/// broken.
pub(super) async fn read_opened(r: &mut (impl AsyncRead + Unpin)) -> io::Result<Opened> {
	let payload = read_frame(r, MAX_OPEN_FRAME).await?;
	let invalid = |e: prost::DecodeError| io::Error::new(io::ErrorKind::InvalidData, e.to_string());
	Ok(Opened::from(pb::Opened::decode(payload.as_slice()).map_err(invalid)?))
}

/// Reads the [`ReverseOpen`] frame a host-opened stream starts with.
///
/// # Errors
/// When the stream fails, or the frame is too large or not a kind this
/// build handles.
pub(super) async fn read_reverse_open(r: &mut (impl AsyncRead + Unpin)) -> io::Result<ReverseOpen> {
	let payload = read_frame(r, MAX_OPEN_FRAME).await?;
	decode::<pb::ReverseOpen, _>(&payload)
}

/// Reads the client's [`ReverseOpened`] answer.
///
/// # Errors
/// When the stream fails or ends first, or the frame is too large or
/// broken.
#[cfg(any(hosts, test))]
pub(super) async fn read_reverse_opened(
	r: &mut (impl AsyncRead + Unpin),
) -> io::Result<ReverseOpened> {
	let payload = read_frame(r, MAX_OPEN_FRAME).await?;
	let invalid = |e: prost::DecodeError| io::Error::new(io::ErrorKind::InvalidData, e.to_string());
	Ok(ReverseOpened::from(pb::ReverseOpened::decode(payload.as_slice()).map_err(invalid)?))
}

/// Writes one handshake message.
///
/// # Errors
/// When the stream fails.
pub(super) async fn write_msg(w: &mut (impl AsyncWrite + Unpin), msg: &impl Msg) -> io::Result<()> {
	write_frame(w, &msg.encode()).await
}

/// What the host compresses everything it sends after
/// [`ServerMsg::Accepted`] with (handshake 6): the client offers the codecs
/// it reads ([`ClientMsg::Hello`]'s `compress`), the host picks one and
/// names it in the acceptance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Codec {
	/// Raw frames: a peer before handshake 6, a connection that updates
	/// the service, or a client that offered nothing this build writes.
	#[default]
	None,
	/// One Zstandard stream per QUIC stream ([`ZSTD_LEVEL`]), flushed at
	/// the end of every frame.
	Zstd,
}

/// The Zstandard level the host compresses at: real screens and
/// scrollback shrink about six times at a few milliseconds a megabyte.
#[cfg(any(desktop, test))]
const ZSTD_LEVEL: i32 = 3;
/// The Zstandard window (log 2 of its bytes, 1 MiB) of each stream: as
/// large as a busy pane's screen, so one repeats much of the last, while
/// each stream's decoder holds about this much (a phone reads dozens).
#[cfg(any(desktop, test))]
const ZSTD_WINDOW_LOG: u32 = 20;
/// The compressed bytes a [`Reader`] takes from its stream at once.
const ZSTD_INPUT: usize = 32 << 10;

impl Codec {
	/// What a client offers in its hello, in the order it prefers them.
	pub(super) fn offers() -> Vec<String> {
		vec![String::from(Self::Zstd.name())]
	}

	/// The host's pick among the codecs a client `offered`: Zstandard when
	/// it is among them, else none.
	#[cfg(any(desktop, test))]
	pub(super) fn pick(offered: &[String]) -> Self {
		if offered.iter().any(|name| name == Self::Zstd.name()) {
			Self::Zstd
		} else {
			Self::None
		}
	}

	/// Its name on the wire: empty for none.
	pub(super) const fn name(self) -> &'static str {
		match self {
			Self::None => "",
			Self::Zstd => "zstd",
		}
	}

	/// The codec the acceptance names `name`.
	fn named(name: &str) -> Result<Self, DecodeError> {
		match name {
			"" => Ok(Self::None),
			"zstd" => Ok(Self::Zstd),
			_ => Err(DecodeError::Malformed),
		}
	}
}

/// Bytes one connection's streams carried: on the wire, and the frames
/// they are (with their length prefixes) before compression or after it.
#[derive(Debug, Default)]
pub(super) struct Tally {
	/// On the wire.
	wire:    AtomicU64,
	/// The frames.
	payload: AtomicU64,
}

impl Tally {
	/// Counts `wire` bytes on the wire and `payload` bytes of frames.
	pub(super) fn add(&self, wire: u64, payload: u64) {
		self.wire.fetch_add(wire, Ordering::Relaxed);
		self.payload.fetch_add(payload, Ordering::Relaxed);
	}
}

impl fmt::Display for Tally {
	/// `frames=… wire=… ratio=…`: the bytes, and how many times smaller
	/// the wire was.
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		let wire = self.wire.load(Ordering::Relaxed);
		let payload = self.payload.load(Ordering::Relaxed);
		let ratio = if wire == 0 {
			1.0
		} else {
			payload as f64 / wire as f64
		};
		write!(f, "frames={payload}B wire={wire}B ratio={ratio:.1}")
	}
}

/// What a frame is on the wire, as [`Compressor::frame`] made it.
#[cfg(any(desktop, test))]
pub(super) enum Wire {
	/// Its length prefix and its payload, uncopied.
	Raw([Bytes; 2]),
	/// The compressed bytes of both.
	Packed([Bytes; 1]),
}

#[cfg(any(desktop, test))]
impl Wire {
	/// The chunks to write, in order.
	pub(super) const fn chunks(&mut self) -> &mut [Bytes] {
		match self {
			Self::Raw(chunks) => chunks,
			Self::Packed(chunks) => chunks,
		}
	}

	/// How many bytes they are.
	pub(super) fn bytes(&self) -> usize {
		match self {
			Self::Raw(chunks) => chunks.iter().map(Bytes::len).sum(),
			Self::Packed([chunk]) => chunk.len(),
		}
	}
}

/// Frames as the host writes them to one stream in a [`Codec`]: the
/// length prefix and payload, compressed and flushed when the codec says.
#[cfg(any(desktop, test))]
pub(super) struct Compressor {
	/// The stream's encoder; `None`: raw.
	zstd: Option<zstd::stream::raw::Encoder<'static>>,
	/// The compressed frame, reused.
	out:  Vec<u8>,
}

#[cfg(any(desktop, test))]
impl Compressor {
	/// A stream's compressor.
	///
	/// # Errors
	/// When Zstandard cannot make its context.
	pub(super) fn new(codec: Codec) -> io::Result<Self> {
		let zstd = match codec {
			Codec::None => None,
			Codec::Zstd => {
				let mut zstd = zstd::stream::raw::Encoder::new(ZSTD_LEVEL)?;
				zstd.set_parameter(zstd::stream::raw::CParameter::WindowLog(ZSTD_WINDOW_LOG))?;
				Some(zstd)
			},
		};
		Ok(Self { zstd, out: Vec::new() })
	}

	/// `payload`'s frame as it goes on the stream. Compressed, it is
	/// flushed: a reader decodes all of it from these bytes alone.
	///
	/// # Errors
	/// When the payload does not fit a frame, or Zstandard fails.
	pub(super) fn frame(&mut self, payload: Bytes) -> io::Result<Wire> {
		let prefix = stencil_net::frame::prefix(payload.len())?;
		let Some(zstd) = &mut self.zstd else {
			return Ok(Wire::Raw([Bytes::copy_from_slice(&prefix), payload]));
		};
		self.out.clear();
		self
			.out
			.reserve(zstd::zstd_safe::compress_bound(payload.len() + prefix.len()));
		deflate(zstd, &mut self.out, &prefix)?;
		deflate(zstd, &mut self.out, &payload)?;
		loop {
			room(&mut self.out);
			let pos = self.out.len();
			if zstd.flush(&mut OutBuffer::around_pos(&mut self.out, pos))? == 0 {
				break;
			}
		}
		Ok(Wire::Packed([Bytes::copy_from_slice(&self.out)]))
	}
}

/// Feeds all of `input` to `zstd`, appending what it puts out to `out`.
#[cfg(any(desktop, test))]
fn deflate(
	zstd: &mut zstd::stream::raw::Encoder<'static>,
	out: &mut Vec<u8>,
	input: &[u8],
) -> io::Result<()> {
	let mut src = InBuffer::around(input);
	while src.pos() < input.len() {
		room(out);
		let pos = out.len();
		zstd.run(&mut src, &mut OutBuffer::around_pos(&mut *out, pos))?;
	}
	Ok(())
}

/// Makes room in `out` for the encoder to go on when it is full.
#[cfg(any(desktop, test))]
fn room(out: &mut Vec<u8>) {
	if out.len() == out.capacity() {
		out.reserve(out.len().max(4 << 10));
	}
}

/// A stream the host writes in a [`Codec`], read as the frames it wrote
/// ([`read_frame`] reads it), counting its bytes in a [`Tally`].
pub(super) struct Reader<R> {
	/// The stream.
	inner: R,
	/// Its decoder; `None`: raw.
	zstd:  Option<Box<Inflate>>,
	/// Where its bytes are counted.
	tally: Arc<Tally>,
}

/// A [`Reader`]'s Zstandard decoder and the compressed bytes it was given.
struct Inflate {
	/// The decoder.
	zstd:  Decoder<'static>,
	/// Compressed bytes read from the stream.
	input: Box<[u8]>,
	/// Where in `input` the decoder goes on.
	start: usize,
	/// The end of what `input` holds.
	end:   usize,
	/// The decoder filled the last buffer it was given: it may hold more.
	full:  bool,
}

impl<R> Reader<R> {
	/// `inner`, written in `codec` from here on, its bytes counted in
	/// `tally`.
	///
	/// # Errors
	/// When Zstandard cannot make its context.
	pub(super) fn new(inner: R, codec: Codec, tally: Arc<Tally>) -> io::Result<Self> {
		let zstd = match codec {
			Codec::None => None,
			Codec::Zstd => Some(Box::new(Inflate {
				zstd:  Decoder::new()?,
				input: vec![0; ZSTD_INPUT].into_boxed_slice(),
				start: 0,
				end:   0,
				full:  false,
			})),
		};
		Ok(Self { inner, zstd, tally })
	}
}

impl<R: AsyncRead + Unpin> AsyncRead for Reader<R> {
	/// Decodes what the stream brought into `buf`, reading the stream only
	/// once the decoder has nothing more to put out: every frame the host
	/// flushed is whole without waiting for more bytes.
	fn poll_read(
		self: Pin<&mut Self>,
		cx: &mut Context<'_>,
		buf: &mut ReadBuf<'_>,
	) -> Poll<io::Result<()>> {
		let this = self.get_mut();
		let Some(inflate) = this.zstd.as_deref_mut() else {
			let before = buf.filled().len();
			ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
			let read = (buf.filled().len() - before) as u64;
			this.tally.add(read, read);
			return Poll::Ready(Ok(()));
		};
		if buf.remaining() == 0 {
			return Poll::Ready(Ok(()));
		}
		loop {
			if inflate.start < inflate.end || inflate.full {
				let mut src = InBuffer::around(&inflate.input[inflate.start..inflate.end]);
				let dst = buf.initialize_unfilled();
				let space = dst.len();
				let mut out = OutBuffer::around(dst);
				inflate.zstd.run(&mut src, &mut out)?;
				let (taken, made) = (src.pos(), out.pos());
				inflate.start += taken;
				inflate.full = made == space;
				if made > 0 {
					buf.advance(made);
					this.tally.add(0, made as u64);
					return Poll::Ready(Ok(()));
				}
				if inflate.start < inflate.end {
					if taken == 0 {
						return Poll::Ready(Err(io::Error::new(
							io::ErrorKind::InvalidData,
							stencil_i18n::tr!("daemon.remote_proto.compressed_stream_does_decode",)
								.into_owned(),
						)));
					}
					continue;
				}
			}
			let mut input = ReadBuf::new(&mut inflate.input);
			ready!(Pin::new(&mut this.inner).poll_read(cx, &mut input))?;
			let read = input.filled().len();
			if read == 0 {
				return Poll::Ready(Ok(()));
			}
			(inflate.start, inflate.end) = (0, read);
			this.tally.add(read as u64, 0);
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::daemon::identity::Method;

	#[tokio::test(flavor = "current_thread")]
	async fn handshake_messages_round_trip_and_big_frames_are_refused() {
		let messages = [
			ClientMsg::Hello {
				version:   VERSION,
				user:      Some(String::from("root")),
				tailscale: true,
				keys:      vec![String::from("ssh-ed25519 AAAA me")],
				prior:     vec![Hop::new("me", Method::Local, "", "laptop", "me")],
				update:    true,
				pair:      Some(String::from("c2VjcmV0")),
				proof:     Some(String::from("-----BEGIN SSH SIGNATURE-----")),
				compress:        Codec::offers(),
				greeting:        Some(Bytes::from_static(b"\x01\x02")),
				reverse_forward: true,
			},
			ClientMsg::Proof { signature: String::from("-----BEGIN SSH SIGNATURE-----") },
			ClientMsg::Update(build()),
			ClientMsg::Fetch,
		];
		for message in messages {
			let mut buf = Vec::new();
			write_msg(&mut buf, &message).await.expect("write");
			let back = read_client(&mut buf.as_slice()).await.expect("read");
			assert_eq!(back, message);
		}
		let answers = [
			ServerMsg::Challenge { nonce: [7; 32], key: 1, user: String::from("me") },
			ServerMsg::Accepted { identity: Identity::local(), compress: Codec::None, service: None },
			ServerMsg::Accepted {
				identity: Identity::local(),
				compress: Codec::Zstd,
				service:  Some(service()),
			},
			ServerMsg::Accepted {
				identity: Identity::local(),
				compress: Codec::None,
				service:  Some(Service { system: true, updates: false, fetches: true, ..service() }),
			},
			ServerMsg::Denied { reason: String::from("no"), detail: String::new() },
			ServerMsg::Denied {
				reason: String::from(NO_SESSION),
				detail: String::from("/home/u/.config/tern: not private"),
			},
			ServerMsg::UpdateProgress { downloaded: 1 << 20, size: 40 << 20 },
			ServerMsg::Updated(Ok(true)),
			ServerMsg::Updated(Ok(false)),
			ServerMsg::Updated(Err(String::from("The downloaded update doesn't match its checksum."))),
		];
		for answer in answers {
			let mut buf = Vec::new();
			write_msg(&mut buf, &answer).await.expect("write");
			let back = read_server(&mut buf.as_slice()).await.expect("read");
			assert_eq!(back, answer);
		}
		let mut huge = Vec::new();
		write_frame(&mut huge, &vec![b' '; MAX_AUTH_FRAME + 1])
			.await
			.expect("write");
		assert!(read_server(&mut huge.as_slice()).await.is_err(), "pre-auth frames are capped");
	}

	/// A build as the client resolves it.
	fn build() -> Build {
		Build {
			id:         String::from("20261006-103200-abcdef0"),
			version:    String::from("0.5.2"),
			commit:     String::from("abcdef0123456789"),
			created_at: String::from("2026-10-06T10:32:00Z"),
			name:       String::from("Tern-0.5.2-linux-x86_64.tar.gz"),
			size:       40 << 20,
			sha256:     "a".repeat(64),
			download:   String::from("https://r2.example/tern.tar.gz?sig=x"),
		}
	}

	/// A user's own service on Linux that takes updates over the link.
	fn service() -> Service {
		Service {
			version: String::from("0.5.1"),
			commit:  String::from("0123456789abcdef"),
			target:  String::from("linux-x86_64"),
			system:  false,
			updates: true,
			fetches: false,
			forward: true,
		}
	}

	/// What builds from before updates over the link send reads as no
	/// update asked for and no service said; an update without its build is
	/// refused.
	#[tokio::test(flavor = "current_thread")]
	async fn older_peers_ask_for_no_update_and_say_no_service() {
		// An older client's hello: no `update` field.
		let old_hello = pb::ClientMsg {
			kind: Some(client_msg::Kind::Hello(client_msg::Hello {
				version: 2,
				..client_msg::Hello::default()
			})),
		};
		let mut buf = Vec::new();
		write_frame(&mut buf, &old_hello.encode_to_vec())
			.await
			.expect("write");
		let ClientMsg::Hello { update, pair, proof, greeting, compress, reverse_forward, .. } =
			read_client(&mut buf.as_slice()).await.expect("read")
		else {
			panic!("not a hello");
		};
		assert!(!update, "an older client never asks for an update");
		assert!(!reverse_forward, "an older client does not advertise reverse forwarding");
		assert_eq!(pair, None, "an older client never pairs");
		assert_eq!((proof, greeting), (None, None), "an older client sends no proof ahead");
		assert_eq!(Codec::pick(&compress), Codec::None, "an older client is sent raw frames");
		// An older service's acceptance: no service.
		let old_accepted = pb::ServerMsg {
			kind: Some(server_msg::Kind::Accepted(server_msg::Accepted {
				identity: Some((&Identity::local()).into()),
				..Default::default()
			})),
		};
		let mut buf = Vec::new();
		write_frame(&mut buf, &old_accepted.encode_to_vec())
			.await
			.expect("write");
		assert_eq!(read_server(&mut buf.as_slice()).await.expect("read"), ServerMsg::Accepted {
			identity: Identity::local(),
			compress: Codec::None,
			service:  None,
		});
		// An update without its build is malformed.
		let empty =
			pb::ClientMsg { kind: Some(client_msg::Kind::Update(client_msg::Update { build: None })) };
		let mut buf = Vec::new();
		write_frame(&mut buf, &empty.encode_to_vec())
			.await
			.expect("write");
		assert!(read_client(&mut buf.as_slice()).await.is_err());
	}

	/// `ClientMsg` as builds whose `Fetch` carried a token spell it (the
	/// oneof's `fetch`, alone).
	#[derive(Clone, PartialEq, Eq, prost::Message)]
	struct TokenClientMsg {
		#[prost(message, optional, tag = "4")]
		fetch: Option<TokenFetch>,
	}

	/// `Fetch` with the token it carried (field 1, reserved since).
	#[derive(Clone, PartialEq, Eq, prost::Message)]
	struct TokenFetch {
		#[prost(string, tag = "1")]
		token: String,
	}

	/// An older system service reads this client's `Fetch` as one with an
	/// empty token, which it asks the build service with (answered as
	/// signed out); an older client's token is skipped unread.
	#[tokio::test(flavor = "current_thread")]
	async fn a_fetch_without_a_token_reaches_older_peers() {
		let sent = pb::ClientMsg::from(&ClientMsg::Fetch).encode_to_vec();
		let read = TokenClientMsg::decode(sent.as_slice()).expect("an older service reads it");
		assert_eq!(read.fetch, Some(TokenFetch { token: String::new() }));
		let lent =
			TokenClientMsg { fetch: Some(TokenFetch { token: String::from("eyJhbGciOi.token") }) };
		let mut buf = Vec::new();
		write_frame(&mut buf, &lent.encode_to_vec())
			.await
			.expect("write");
		assert_eq!(read_client(&mut buf.as_slice()).await.expect("read"), ClientMsg::Fetch);
	}

	#[tokio::test(flavor = "current_thread")]
	async fn frames_that_are_not_messages_are_refused() {
		let framed = |payload: &[u8]| {
			let mut buf = Vec::new();
			buf.extend_from_slice(&u32::try_from(payload.len()).expect("short").to_le_bytes());
			buf.extend_from_slice(payload);
			buf
		};
		// A kind this build does not know, and not protobuf at all.
		let unknown = framed(&pb::ClientMsg { kind: None }.encode_to_vec());
		assert!(read_client(&mut unknown.as_slice()).await.is_err());
		assert!(read_server(&mut unknown.as_slice()).await.is_err());
		let garbage = framed(&[0xff, 0xff, 0xff, 0xff]);
		assert!(read_client(&mut garbage.as_slice()).await.is_err());
		assert!(read_server(&mut garbage.as_slice()).await.is_err());
		// A short nonce, and an acceptance without a chain.
		let short = framed(
			&pb::ServerMsg {
				kind: Some(server_msg::Kind::Challenge(server_msg::Challenge {
					nonce: vec![7; 31].into(),
					key:   0,
					user:  String::new(),
				})),
			}
			.encode_to_vec(),
		);
		assert!(read_server(&mut short.as_slice()).await.is_err());
		let nobody = framed(
			&pb::ServerMsg {
				kind: Some(server_msg::Kind::Accepted(server_msg::Accepted {
					identity: None,
					service:  None,
					compress: String::new(),
				})),
			}
			.encode_to_vec(),
		);
		assert!(read_server(&mut nobody.as_slice()).await.is_err());
		// A codec no hello offered: nothing after it could be read.
		let unoffered = framed(
			&pb::ServerMsg {
				kind: Some(server_msg::Kind::Accepted(server_msg::Accepted {
					identity: Some((&Identity::local()).into()),
					service:  None,
					compress: String::from("brotli"),
				})),
			}
			.encode_to_vec(),
		);
		assert!(read_server(&mut unoffered.as_slice()).await.is_err());
	}

	#[tokio::test(flavor = "current_thread")]
	async fn reverse_open_and_opened_round_trip() {
		let open = ReverseOpen::Listen { port: 54547, ttl_ms: 60_000, max_conns: 8 };
		let mut buf = Vec::new();
		write_msg(&mut buf, &open).await.expect("write");
		assert_eq!(read_reverse_open(&mut buf.as_slice()).await.expect("read"), open);

		let ok = ReverseOpened(Ok(()));
		let mut buf = Vec::new();
		write_msg(&mut buf, &ok).await.expect("write");
		assert_eq!(read_reverse_opened(&mut buf.as_slice()).await.expect("read"), ok);

		let err = ReverseOpened(Err(String::from("port in use")));
		let mut buf = Vec::new();
		write_msg(&mut buf, &err).await.expect("write");
		assert_eq!(read_reverse_opened(&mut buf.as_slice()).await.expect("read"), err);

		let bad_port = pb::ReverseOpen {
			kind: Some(pb::reverse_open::Kind::Listen(pb::reverse_open::Listen {
				port:      70_000,
				ttl_ms:    0,
				max_conns: 0,
			})),
		};
		let mut buf = Vec::new();
		write_frame(&mut buf, &bad_port.encode_to_vec())
			.await
			.expect("write");
		assert!(read_reverse_open(&mut buf.as_slice()).await.is_err());
	}

	/// The host compresses only for a client that offered Zstandard; a
	/// codec it does not know is never picked.
	#[test]
	fn the_host_picks_zstd_only_when_offered() {
		assert_eq!(Codec::pick(&Codec::offers()), Codec::Zstd);
		assert_eq!(Codec::pick(&[]), Codec::None, "a client before handshake 6");
		assert_eq!(Codec::pick(&[String::from("brotli")]), Codec::None);
		assert_eq!(Codec::pick(&[String::from("brotli"), String::from("zstd")]), Codec::Zstd);
	}

	/// Frames of every size, as a stream of the host's in `codec`.
	fn written(codec: Codec, frames: &[Bytes]) -> (Vec<Vec<u8>>, usize) {
		let mut compressor = Compressor::new(codec).expect("compressor");
		let mut total = 0;
		let wires: Vec<Vec<u8>> = frames
			.iter()
			.map(|frame| {
				let mut wire = compressor.frame(frame.clone()).expect("frame");
				total += wire.bytes();
				wire
					.chunks()
					.iter()
					.flat_map(|c| c.iter().copied())
					.collect()
			})
			.collect();
		(wires, total)
	}

	/// Screens and scrollback as a pane sends them: repetitive text, an
	/// empty frame, and one far larger than the decoder's input buffer.
	fn frames() -> Vec<Bytes> {
		let line = b"\x1b[32muser@host\x1b[0m:~/src/stencil$ cargo build --release\r\n";
		let screen: Vec<u8> = line.iter().copied().cycle().take(300 << 10).collect();
		let noise: Vec<u8> = (0u32..5000)
			.map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
			.collect();
		vec![
			Bytes::from_static(b"k"),
			Bytes::new(),
			Bytes::from(screen),
			Bytes::from(noise),
			Bytes::from_static(line),
		]
	}

	/// A stream that hands out its bytes in pieces of the sizes given, in
	/// turn.
	struct Pieces {
		bytes: Vec<u8>,
		at:    usize,
		sizes: std::iter::Cycle<std::vec::IntoIter<usize>>,
	}

	impl AsyncRead for Pieces {
		fn poll_read(
			mut self: Pin<&mut Self>,
			_: &mut Context<'_>,
			buf: &mut ReadBuf<'_>,
		) -> Poll<io::Result<()>> {
			let size = self.sizes.next().unwrap_or(1);
			let end = (self.at + size)
				.min(self.bytes.len())
				.min(self.at + buf.remaining());
			let at = self.at;
			buf.put_slice(&self.bytes[at..end]);
			self.at = end;
			Poll::Ready(Ok(()))
		}
	}

	/// Each codec's frames read back as written however the stream cuts
	/// them up, and Zstandard's are smaller on the wire.
	#[tokio::test(flavor = "current_thread")]
	async fn frames_read_back_through_either_codec_in_any_pieces() {
		let frames = frames();
		let payload: usize = frames.iter().map(|f| f.len() + 4).sum();
		for codec in [Codec::None, Codec::Zstd] {
			let (wires, total) = written(codec, &frames);
			let bytes = wires.concat();
			assert_eq!(bytes.len(), total);
			if codec == Codec::Zstd {
				assert!(total * 4 < payload, "{total} of {payload}");
			}
			for sizes in [vec![1], vec![3, 1, 7], vec![4096], vec![1 << 20]] {
				let tally = Arc::new(Tally::default());
				let pieces =
					Pieces { bytes: bytes.clone(), at: 0, sizes: sizes.into_iter().cycle() };
				let mut reader = Reader::new(pieces, codec, Arc::clone(&tally)).expect("reader");
				for frame in &frames {
					let back = read_frame(&mut reader, 1 << 20).await.expect("a frame");
					assert_eq!(back, frame[..], "{codec:?}");
				}
				let mut rest = [0; 1];
				let end = tokio::io::AsyncReadExt::read(&mut reader, &mut rest).await;
				assert_eq!(end.expect("the end"), 0, "{codec:?}: nothing after the frames");
				assert_eq!(tally.wire.load(Ordering::Relaxed), total as u64);
				assert_eq!(tally.payload.load(Ordering::Relaxed), payload as u64);
			}
		}
	}

	/// A compressed frame is whole as soon as its own bytes arrived: the
	/// reader never waits for the next frame's (or the stream's end) to
	/// finish it.
	#[tokio::test(flavor = "current_thread")]
	async fn each_compressed_frame_reads_once_its_own_bytes_arrived() {
		let frames = frames();
		let (wires, _) = written(Codec::Zstd, &frames);
		let (mut host, client) = tokio::io::duplex(1 << 20);
		let mut reader =
			Reader::new(client, Codec::Zstd, Arc::new(Tally::default())).expect("reader");
		for (frame, wire) in frames.iter().zip(&wires) {
			tokio::io::AsyncWriteExt::write_all(&mut host, wire)
				.await
				.expect("write");
			let back = tokio::time::timeout(
				std::time::Duration::from_secs(5),
				read_frame(&mut reader, 1 << 20),
			)
			.await
			.expect("the frame without more bytes")
			.expect("a frame");
			assert_eq!(back, frame[..]);
		}
	}
}
