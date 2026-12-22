//! A logged-in client's session: requests up to its daemon, replies down
//! the control stream and the reply streams beside it, each at its send
//! priority, and the tunnel streams it opens.

use std::{
	collections::{HashMap, HashSet},
	io,
	sync::Arc,
	time::Duration,
};

use bytes::Bytes;
use noq::{RecvStream, SendStream};
use parking_lot::Mutex;
use stencil_net::{
	Conn,
	frame::{read_frame, write_frame},
};
use tokio::{
	io::{AsyncRead, AsyncWrite},
	sync::{oneshot, watch},
	task::JoinSet,
};

use crate::daemon::{
	identity::Identity,
	outbox::{Budget, Inbox, Outbox, SendError},
	remote::{
		access::Forward,
		proto::{Codec, Compressor, Tally},
		tunnel,
	},
	transport::AsyncClientStream,
	wire::{self, Reply, Request, Route},
};

/// The highest send priority: screen sound packets go ahead of frames
/// so playback doesn't stall behind them.
pub(super) const AUDIO_PRIORITY: i32 = 3;

/// The send priority (noq sends higher first, the same round robin) of
/// control, screen sharing frames and the streams of the panes the client
/// shows ([`Request::Shown`]): what the user waits on.
pub(super) const FRONT_PRIORITY: i32 = 2;

/// The send priority of the other panes' streams: their screens and output
/// go out while what is shown has nothing to send.
pub(super) const PANE_PRIORITY: i32 = 1;

/// The send priority of a pane's scrollback stream ([`Route::History`]),
/// below every other stream's: scrollback goes out only when nothing else
/// has anything to send.
pub(super) const HISTORY_PRIORITY: i32 = 0;

/// A reply stream's writer: the frames for it, and its send priority.
pub(super) struct Lane {
	/// Frames to write, in order.
	pub(super) frames:   Outbox,
	/// Its priority, which changes as its pane comes on screen or leaves it
	/// ([`Lanes::show`]).
	pub(super) priority: watch::Sender<i32>,
	/// Resolves once this writer has finished and released its stream.
	pub(super) done:     oneshot::Receiver<()>,
}

/// The reply streams of one connection besides control.
#[derive(Default)]
pub(super) struct Lanes {
	/// Each stream's writer, by what it carries.
	pub(super) open: HashMap<Route, Lane>,
	/// Screen sharing sessions the client closed: what they still report is
	/// dropped rather than opening their streams again (a client never reuses
	/// a session id).
	closed:          HashSet<u64>,
	/// Panes the client killed ([`Request::Kill`]): their replies still in
	/// flight are dropped rather than opening their streams again, until the
	/// client starts or syncs that id again or the daemon announces it
	/// (`Snapshot` or `Synced { gone: false }`).
	closed_panes:    HashSet<u64>,
	/// Live tmux mirror shadow panes indexed by their host pane (`Reply::Tmux`),
	/// whose `Request::Kill` is ignored by the daemon (`server.rs`).
	tmux_mirrors:    HashMap<u64, HashSet<u64>>,
	/// Completion signals of retired route writers that are still draining
	/// so a reused pane id waits for its predecessor stream to finish first.
	draining:        HashMap<Route, oneshot::Receiver<()>>,
	/// Whether pages travel independently of the pane's stream. Older
	/// handshake snapshots and metered checkpoints order pages with the pane.
	history:         bool,
	/// The panes the client shows ([`Request::Shown`]): their streams go
	/// ahead of the other panes'. None until it says (a client before
	/// [`wire::PULL_LEVEL`] never does).
	shown:           HashSet<u64>,
}

impl Lanes {
	/// Notes the protocol level `version` of the client's hello.
	pub(super) fn greeted(&mut self, version: u32) {
		// In-place checkpoints replace a mirror's history. Use the same
		// ordered stream for their pages so an earlier page cannot overtake
		// its replacement checkpoint.
		self.history = (wire::LATE_SNAPSHOTS..wire::CREDIT_LEVEL).contains(&version);
	}

	/// The stream `route` takes to this client: an older client's
	/// scrollback rides its pane's stream, behind the pane's screens.
	pub(super) const fn lane(&self, route: Route) -> Route {
		match route {
			Route::History(pane) if !self.history => Route::Pane(pane),
			route => route,
		}
	}

	/// The send priority of the stream for `route` (as [`Self::lane`]
	/// maps it): screen sound first, then screen sharing frames and the
	/// shown panes' streams with control, the other panes below them, and
	/// scrollback last.
	pub(super) fn priority(&self, route: Route) -> i32 {
		match route {
			Route::Audio(_) => AUDIO_PRIORITY,
			Route::Screen(_) => FRONT_PRIORITY,
			Route::Pane(pane) if self.shown.contains(&pane) => FRONT_PRIORITY,
			Route::Pane(_) => PANE_PRIORITY,
			Route::History(_) => HISTORY_PRIORITY,
		}
	}

	/// Notes that the client shows `panes` now: the open streams of the
	/// panes that came on screen or left it change priority.
	pub(super) fn show(&mut self, panes: &[u64]) {
		let was = std::mem::replace(&mut self.shown, panes.iter().copied().collect());
		for (&route, lane) in &self.open {
			if let Route::Pane(pane) = route
				&& was.contains(&pane) != self.shown.contains(&pane)
			{
				lane.priority.send_replace(self.priority(route));
			}
		}
	}

	/// Whether `pane` is currently tracked as a tmux mirror shadow pane.
	fn is_shadow(&self, pane: u64) -> bool {
		self
			.tmux_mirrors
			.values()
			.any(|mirrors| mirrors.contains(&pane))
	}

	/// Updates the live tmux shadow mirrors hosted by `host_pane`.
	fn set_tmux_mirrors(&mut self, host_pane: u64, view: Option<&wire::TmuxView>) {
		match view {
			Some(view) if !view.mirrors.is_empty() => {
				self
					.tmux_mirrors
					.insert(host_pane, view.mirrors.iter().copied().collect());
			},
			_ => {
				self.tmux_mirrors.remove(&host_pane);
			},
		}
	}

	/// Retires `route` out of `open` and retains its completion signal until
	/// its writer finishes draining.
	fn retire_route(&mut self, route: Route) {
		self
			.draining
			.retain(|_, rx| matches!(rx.try_recv(), Err(oneshot::error::TryRecvError::Empty)));
		if let Some(mut lane) = self.open.remove(&route)
			&& matches!(lane.done.try_recv(), Err(oneshot::error::TryRecvError::Empty))
		{
			self.draining.insert(route, lane.done);
		}
	}

	/// Takes any still-draining writer signal for `route` so a new writer on
	/// a reused pane id waits for the old stream to drain first.
	fn take_draining(&mut self, route: Route) -> Option<oneshot::Receiver<()>> {
		self
			.draining
			.retain(|_, rx| matches!(rx.try_recv(), Err(oneshot::error::TryRecvError::Empty)));
		self.draining.remove(&route)
	}

	/// Drops open stream lanes for `pane` so its reply writers finish and
	/// release their compression state, leaving client-declared `shown`
	/// untouched.
	pub(super) fn close_pane(&mut self, pane: u64) {
		self.tmux_mirrors.remove(&pane);
		self.retire_route(Route::Pane(pane));
		self.retire_route(Route::History(pane));
	}

	/// Closes lanes and marks a tombstone for `pane` after `Request::Kill`,
	/// ignoring tmux mirror shadow panes whose kills the daemon ignores.
	pub(super) fn kill_pane(&mut self, pane: u64) {
		if self.is_shadow(pane) {
			return;
		}
		self.closed_panes.insert(pane);
		self.close_pane(pane);
	}

	/// The client starts, restarts or syncs `pane` again: its replies are
	/// wanted from here on. A pane the client spawns hears no snapshot first
	/// (the daemon skips the window that started it), so the tombstone
	/// cannot wait for one.
	pub(super) fn reopen_pane(&mut self, pane: u64) {
		self.closed_panes.remove(&pane);
	}

	/// Retains only stream lanes for `live` panes (plus screen and audio
	/// routes) and clears tombstones of panes reported live, without mutating
	/// client-declared `shown`.
	pub(super) fn retain_panes(&mut self, live: &[u64]) {
		let keep: HashSet<u64> = live.iter().copied().collect();
		self.closed_panes.retain(|pane| !keep.contains(pane));
		self.tmux_mirrors.retain(|pane, _| keep.contains(pane));
		let stale: Vec<Route> = self
			.open
			.keys()
			.copied()
			.filter(|route| match route {
				Route::Pane(pane) | Route::History(pane) => !keep.contains(pane),
				Route::Screen(_) | Route::Audio(_) => false,
			})
			.collect();
		for route in stale {
			self.retire_route(route);
		}
	}
}

/// How a session's streams beside control go, as its login was accepted.
#[derive(Clone, Copy, Debug)]
pub(super) struct Streams {
	/// The codec of the replies.
	pub(super) codec:           Codec,
	/// Where the tunnel streams the client opens may connect.
	pub(super) forward:         Forward,
	/// Whether the client advertised `reverse_forward` in its hello.
	pub(super) reverse_forward: bool,
}

/// Asks the client on `conn` to open a temporary loopback listener on `port`
/// if and only if the client advertised `reverse_forward` in its hello and
/// this host's policy allows forwarding.
///
/// # Errors
/// When forwarding is unavailable or the client refused/could not bind `port`.
#[cfg(hosts)]
pub(super) async fn request_reverse(
	conn: &Conn,
	streams: Streams,
	port: u16,
	ttl: std::time::Duration,
	max_conns: u32,
) -> io::Result<()> {
	if streams.forward == Forward::Off {
		return Err(io::Error::new(
			io::ErrorKind::PermissionDenied,
			"this host's access policy forwards no connections",
		));
	}
	if !streams.reverse_forward {
		return Err(io::Error::new(
			io::ErrorKind::Unsupported,
			"client does not accept reverse loopback forwarding on this link",
		));
	}
	tunnel::open_reverse(conn, port, ttl, max_conns).await
}

/// If `url` carries an OAuth-style `redirect_uri` pointing at `127.0.0.1` or
/// `localhost` on an unprivileged port, requests a temporary loopback listener
/// on the client via [`request_reverse`]. Never logs query secrets.
///
/// # Errors
/// When the client refused/could not bind the port or forwarding is unavailable.
#[cfg(hosts)]
pub(super) async fn open_reverse_for_url(
	conn: &Conn,
	streams: Streams,
	url: &str,
	ttl: std::time::Duration,
	max_conns: u32,
) -> io::Result<Option<u16>> {
	let Some(port) = tunnel::loopback_redirect_port(url) else {
		return Ok(None);
	};
	request_reverse(conn, streams, port, ttl, max_conns).await?;
	Ok(Some(port))
}

/// Relays between the client and its daemon until either leaves: requests
/// up the control stream (the hello stamped with the verified identity),
/// replies down in `streams.codec` — each pane's, each pane's scrollback
/// and each screen sharing session's on its own stream, with a separate
/// higher-priority sound stream, the rest on control — and serves the
/// tunnel streams the client opens as `streams.forward` allows ([`tunnel`]).
pub(super) async fn proxy(
	conn: &Conn,
	send: SendStream,
	recv: RecvStream,
	daemon: AsyncClientStream,
	identity: Identity,
	greeting: Option<Bytes>,
	streams: Streams,
) -> io::Result<()> {
	let Streams { codec, forward, .. } = streams;
	#[cfg(unix)]
	let (from_daemon, to_daemon) = daemon.into_split();
	#[cfg(windows)]
	let (from_daemon, to_daemon) = tokio::io::split(daemon);
	let lanes = Mutex::new(Lanes::default());
	let tally = Arc::new(Tally::default());
	let writers = Writers::new(Budget::default(), codec, Arc::clone(&tally));
	let outcome = tokio::select! {
		result = upstream(recv, greeting, to_daemon, identity, &lanes) => result,
		result = downstream(conn, send, from_daemon, &lanes, writers) => result,
		result = tunnel::accept(conn, forward) => result,
	};
	tracing::debug!(
		stats = %conn.link_stats(),
		sent = %tally,
		?codec,
		"remote session ended"
	);
	outcome
}

/// Client requests to the daemon, `greeting` (the hello the client's
/// login carried) first; a screen sharing session's close also finishes
/// its streams (once what is queued on them went out).
#[tracing::instrument(level = "trace", skip_all, name = "remote_upstream")]
pub(super) async fn upstream(
	mut recv: RecvStream,
	mut greeting: Option<Bytes>,
	mut to_daemon: impl AsyncWrite + Unpin,
	identity: Identity,
	lanes: &Mutex<Lanes>,
) -> io::Result<()> {
	let mut greeted = false;
	loop {
		let payload = match greeting.take() {
			Some(frame) => frame,
			None => Bytes::from(read_frame(&mut recv, wire::MAX_FRAME).await?),
		};
		// A newer protocol's request decodes to nothing here and passes
		// as it is: the daemon decides what it is.
		let request = Request::decode(payload.clone()).ok();
		let payload = stamp(payload, request.as_ref(), &identity, &mut greeted)?;
		// Before the hello reaches the daemon, so before any reply to it.
		match &request {
			Some(Request::Hello { version, .. }) => lanes.lock().greeted(*version),
			// It passes all the same: the daemon notes what its windows show.
			Some(Request::Shown { panes }) => lanes.lock().show(panes),
			Some(Request::Spawn(spawn) | Request::RestartPane { spawn, .. }) => {
				lanes.lock().reopen_pane(spawn.pane);
			},
			Some(Request::Sync { pane, .. }) => lanes.lock().reopen_pane(*pane),
			_ => {},
		}
		if let Some(id) = request.as_ref().and_then(Request::closes_screen) {
			let mut lanes = lanes.lock();
			lanes.closed.insert(id);
			// Each writer finishes its stream when its sender drops.
			lanes.open.remove(&Route::Screen(id));
			lanes.open.remove(&Route::Audio(id));
		}
		write_frame(&mut to_daemon, &payload).await?;
		if let Some(Request::Kill { pane }) = &request {
			lanes.lock().kill_pane(*pane);
		}
	}
}

/// A client request `payload` (decoded as `request`, `None` when this
/// build cannot read it) as the daemon hears it: the first must be a
/// hello, and every hello carries the identity verified here (the client
/// cannot claim one, nor skip the hello and act as the daemon's local
/// user).
///
/// # Errors
/// When a request comes before the hello.
pub(super) fn stamp(
	payload: Bytes,
	request: Option<&Request>,
	identity: &Identity,
	greeted: &mut bool,
) -> io::Result<Bytes> {
	match request {
		Some(Request::Hello { version, kind, window, fresh, every, .. }) => {
			*greeted = true;
			let hello = Request::Hello {
				version:  *version,
				identity: Some(identity.clone()),
				kind:     *kind,
				window:   window.clone(),
				fresh:    *fresh,
				every:    *every,
				native:   false,
			};
			Ok(Bytes::from(hello.encode()))
		},
		_ if !*greeted => Err(io::Error::new(
			io::ErrorKind::InvalidData,
			stencil_i18n::tr!("daemon.remote_serve_proxy.request_before_hello",).into_owned(),
		)),
		_ => Ok(payload),
	}
}

/// Daemon replies to the client's streams. A full lane ends the connection
/// rather than delivering a later frame after a missing one.
#[tracing::instrument(level = "trace", skip_all, name = "remote_downstream")]
pub(super) async fn downstream(
	conn: &Conn,
	send: SendStream,
	mut from_daemon: impl AsyncRead + Unpin,
	lanes: &Mutex<Lanes>,
	mut writers: Writers,
) -> io::Result<()> {
	let control = writers.spawn(async move { Ok(send) }, FRONT_PRIORITY, None);
	loop {
		let payload = match read_frame(&mut from_daemon, wire::MAX_FRAME).await {
			Ok(payload) => Bytes::from(payload),
			Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => break,
			Err(error) => return Err(error),
		};
		// A reply this build cannot read goes down control: the client
		// decides what it is.
		let reply = Reply::decode(payload.clone()).ok();
		let Some(route) = reply.as_ref().and_then(Reply::route) else {
			if let Some(Reply::Panes { panes, .. }) = &reply {
				lanes.lock().retain_panes(panes);
			}
			control.frames.send(payload).map_err(io::Error::other)?;
			continue;
		};
		let mut lanes = lanes.lock();
		let route = lanes.lane(route);
		if let Route::Screen(id) | Route::Audio(id) = route
			&& lanes.closed.contains(&id)
		{
			continue;
		}
		if let Route::Pane(pane) | Route::History(pane) = route
			&& lanes.closed_panes.contains(&pane)
		{
			if !matches!(reply, Some(Reply::Snapshot { .. } | Reply::Synced { gone: false, .. })) {
				continue;
			}
			lanes.closed_panes.remove(&pane);
		}
		if let Some(Reply::Tmux { pane, view }) = &reply {
			lanes.set_tmux_mirrors(*pane, view.as_ref());
		}
		let priority = lanes.priority(route);
		if !lanes.open.contains_key(&route) {
			let (Route::Pane(id) | Route::History(id) | Route::Screen(id) | Route::Audio(id)) = route;
			let conn = conn.clone();
			let prev = lanes.take_draining(route);
			let open = async move {
				let mut stream = conn.open_uni().await.map_err(io::Error::other)?;
				// The header is raw: the codec starts behind it.
				stream
					.write_all(&id.to_le_bytes())
					.await
					.map_err(io::Error::other)?;
				Ok(stream)
			};
			let spawned = writers.spawn(open, priority, prev);
			lanes.open.insert(route, spawned);
		}
		let lane = lanes.open.get(&route).expect("lane opened");
		match lane.frames.send(payload) {
			// A stream the client stopped only loses its own replies.
			Ok(()) | Err(SendError::Closed) => {},
			Err(full @ SendError::Full) => return Err(io::Error::other(full)),
		}
		// The daemon says nothing more of this pane: what it sends under the
		// id from here on is a new pane's (a window restarts a pane gone from
		// the daemon under its id), on a new stream that waits in `draining`
		// until this writer delivered the terminal reply.
		if let Some(
			Reply::Synced { pane, gone: true, .. } | Reply::Failed { pane, terminal: true, .. },
		) = reply
		{
			lanes.close_pane(pane);
		}
	}

	// The daemon can close immediately after a final reply. Finish the
	// streams before proxy closes QUIC, but don't keep a dead session open
	// indefinitely for a peer that stopped reading.
	drop(control);
	lanes.lock().open.clear();
	let _ = tokio::time::timeout(Duration::from_secs(1), async {
		while writers.jobs.join_next().await.is_some() {}
	})
	.await;
	Ok(())
}

/// All the reply writers of one viewer, including control. Dropping this
/// set aborts even writers still opening streams or draining closed lanes.
pub(super) struct Writers {
	/// Shared by every lane, including the frame each is writing.
	budget:          Budget,
	/// Writer tasks, scoped to this viewer.
	pub(super) jobs: JoinSet<()>,
	/// The negotiated codec, with a separate compressor for each stream.
	codec:           Codec,
	/// Bytes written by this connection.
	tally:           Arc<Tally>,
}

impl Writers {
	/// One attachment's writers; no other viewer spends this budget.
	pub(super) fn new(budget: Budget, codec: Codec, tally: Arc<Tally>) -> Self {
		Self { budget, jobs: JoinSet::new(), codec, tally }
	}

	/// Starts a writer at `priority` for the stream `open` yields, waiting for
	/// `prev` to finish draining when replacing a closed stream on the same
	/// route.
	pub(super) fn spawn(
		&mut self,
		open: impl Future<Output = io::Result<SendStream>> + Send + 'static,
		priority: i32,
		prev: Option<oneshot::Receiver<()>>,
	) -> Lane {
		// Don't retain finished tasks as screen sessions come and go.
		while self.jobs.try_join_next().is_some() {}
		let (frames, rx) = self.budget.channel();
		let (priority, mut asked) = watch::channel(priority);
		let (done_tx, done_rx) = oneshot::channel();
		let codec = self.codec;
		let tally = Arc::clone(&self.tally);
		self.jobs.spawn(tracing::Instrument::instrument(
			async move {
				let _done = done_tx;
				let written: io::Result<()> = async {
					if let Some(prev) = prev {
						let _ = prev.await;
					}
					let mut stream = open.await?;
					let mut compressor = Compressor::new(codec)?;
					write_lane(&mut stream, &rx, &mut asked, &mut compressor, &tally).await?;
					stream.finish().map_err(io::Error::other)?;
					// A QUIC connection close discards unacknowledged replies.
					let _ = stream.stopped().await;
					Ok(())
				}
				.await;
				if let Err(error) = written {
					tracing::debug!(kind = ?error.kind(), "remote reply writer ended");
				}
			},
			tracing::trace_span!("remote_writer"),
		));
		Lane { frames, priority, done: done_rx }
	}
}

/// Writes the frames `rx` brings to `stream` until its lane closes, giving
/// the stream the priority `asked` says whenever it changes (mid-frame
/// too).
async fn write_lane(
	stream: &mut SendStream,
	rx: &Inbox,
	asked: &mut watch::Receiver<i32>,
	compressor: &mut Compressor,
	tally: &Tally,
) -> io::Result<()> {
	let _ = stream.set_priority(*asked.borrow_and_update());
	loop {
		tokio::select! {
			biased;
			Ok(()) = asked.changed() => {
				let _ = stream.set_priority(*asked.borrow_and_update());
			},
			frame = rx.recv_async() => {
				let Ok(frame) = frame else {
					return Ok(());
				};
				let payload = frame.bytes.len() + 4;
				// Move the bytes, not the charge: it lives through the last chunk's write.
				let mut wire = compressor.frame(frame.bytes.into_bytes())?;
				tally.add(wire.bytes() as u64, payload as u64);
				let mut chunks = wire.chunks();
				while !chunks.is_empty() {
					tokio::select! {
						biased;
						Ok(()) = asked.changed() => {
							let _ = stream.set_priority(*asked.borrow_and_update());
						},
						written = stream.write_many_chunks(&mut chunks) => {
							written.map_err(io::Error::other)?;
						},
					}
				}
			},
		}
	}
}
