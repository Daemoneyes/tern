//! Connections the host makes for a logged-in client, carried over the
//! link: the client opens a bidirectional stream beside control and says
//! where with its first frame ([`Open::Dial`]); the host checks its access
//! policy's `forward` ([`Forward`]; off for a key whose `authorized_keys`
//! entry says `no-port-forwarding`) against every address the name
//! resolves to, connects to the first allowed one that answers and says
//! how that went ([`Opened`]); from then on the stream carries the TCP
//! connection's bytes both ways, each way until its side finishes.
//!
//! Only an authenticated connection reaches here: the host takes these
//! streams once it accepted the login (`super::serve`), never before, and
//! the client opens them only where the acceptance said the service
//! forwards ([`super::Service::forward`]). Browser blocks on a remote
//! host load their pages this way ([`super::pages`]).

use std::{
	io,
	net::Ipv4Addr,
	sync::Arc,
	time::Duration,
};

use noq::{RecvStream, SendStream};
use stencil_net::Conn;
use tokio::{
	io::{AsyncRead, AsyncWrite, AsyncWriteExt as _},
	net::{TcpListener, TcpStream},
	sync::Semaphore,
};

#[cfg(hosts)]
use super::access::Forward;
use super::proto::{self, Open, Opened, ReverseOpen, ReverseOpened};

/// How long a peer waits for a stream's opening frame ([`Open`] or
/// [`ReverseOpen`]).
const OPEN_WAIT: Duration = Duration::from_secs(10);
/// How long the host tries one address before the next.
#[cfg(hosts)]
const CONNECT_WAIT: Duration = Duration::from_secs(10);
/// Lowest TCP port a host may ask the client to listen on (never
/// privileged ports).
const MIN_REVERSE_PORT: u16 = 1024;
/// Default lifetime of a client loopback listener when `ttl_ms` is 0.
const DEFAULT_REVERSE_TTL: Duration = Duration::from_secs(300);
/// Maximum lifetime of a client loopback listener.
const MAX_REVERSE_TTL: Duration = Duration::from_secs(600);
/// Default maximum connections a client loopback listener accepts when
/// `max_conns` is 0 (leaves room for browser preconnects / favicon.ico).
const DEFAULT_REVERSE_MAX_CONNS: u32 = 16;
/// Hard ceiling on connections a single reverse listener may accept.
const MAX_REVERSE_MAX_CONNS: u32 = 64;
/// Hard ceiling on concurrent reverse listeners per connection.
const MAX_REVERSE_LISTENERS: usize = 4;
/// Hard ceiling on live/pending forwarded reverse sockets across all
/// listeners on a single connection.
const MAX_REVERSE_ACTIVE_CONNS: usize = 32;

/// If `url` is an `http`/`https` URL whose `redirect_uri` query parameter
/// targets `http://127.0.0.1:<port>` or `http://localhost:<port>` on an
/// unprivileged port (`>= MIN_REVERSE_PORT`), returns that port.
/// Never logs URL query parameters or secrets.
#[cfg(any(hosts, test))]
pub(super) fn loopback_redirect_port(url: &str) -> Option<u16> {
	let parsed = url::Url::parse(url).ok()?;
	if !matches!(parsed.scheme(), "http" | "https") {
		return None;
	}
	for (key, value) in parsed.query_pairs() {
		if key != "redirect_uri" {
			continue;
		}
		let Ok(redirect) = url::Url::parse(&value) else {
			continue;
		};
		if redirect.scheme() != "http" {
			continue;
		}
		let is_loopback = matches!(redirect.host_str(), Some("127.0.0.1" | "localhost"));
		if !is_loopback {
			continue;
		}
		let port = redirect.port()?;
		if port >= MIN_REVERSE_PORT {
			return Some(port);
		}
	}
	None
}

/// Opens a stream on `conn` to `host`'s TCP `port`, connected from the
/// host: the stream's halves, once the host connected.
///
/// # Errors
/// The link failed, or the host refused or could not connect
/// ([`io::ErrorKind::ConnectionRefused`], with the host's reason).
pub(super) async fn open(
	conn: &Conn,
	host: &str,
	port: u16,
) -> io::Result<(SendStream, RecvStream)> {
	let (mut send, mut recv) = conn.open_bi().await.map_err(io::Error::other)?;
	let dial = Open::Dial { host: host.to_owned(), port };
	proto::write_msg(&mut send, &dial).await?;
	match proto::read_opened(&mut recv).await? {
		Opened(Ok(())) => Ok((send, recv)),
		Opened(Err(why)) => Err(io::Error::new(io::ErrorKind::ConnectionRefused, why)),
	}
}

/// Serves the streams the client opens on `conn` (each on a task of its
/// own, [`serve`]) as `forward` allows, until the connection ends.
///
/// # Errors
/// When the connection ends.
#[cfg(hosts)]
pub(super) async fn accept(conn: &Conn, forward: Forward) -> io::Result<()> {
	loop {
		let (send, recv) = conn.accept_bi().await.map_err(io::Error::other)?;
		tokio::spawn(tracing::Instrument::instrument(
			serve(send, recv, forward),
			tracing::debug_span!("remote_tunnel"),
		));
	}
}

/// Serves one stream the client opened: reads its [`Open`], connects as
/// `forward` allows, answers, then carries the connection.
#[cfg(hosts)]
async fn serve(mut send: SendStream, mut recv: RecvStream, forward: Forward) {
	let open = match tokio::time::timeout(OPEN_WAIT, proto::read_open(&mut recv)).await {
		Ok(Ok(open)) => open,
		Ok(Err(error)) => {
			tracing::debug!(kind = ?error.kind(), "unreadable stream opening");
			let _ = send.reset(0u32.into());
			return;
		},
		Err(_) => {
			tracing::debug!("no stream opening in time");
			let _ = send.reset(0u32.into());
			return;
		},
	};
	let Open::Dial { host, port } = open;
	let tcp = dial(&host, port, forward).await;
	let answer = Opened(tcp.as_ref().map(|_| ()).map_err(Clone::clone));
	if proto::write_msg(&mut send, &answer).await.is_err() {
		return;
	}
	let Ok(tcp) = tcp else {
		let _ = send.finish();
		return;
	};
	tracing::debug!("forwarded connection open");
	let outcome = splice(tcp, send, recv).await;
	tracing::debug!(error = ?outcome.err().map(|e| e.kind()), "forwarded connection closed");
}

/// Connects to `host`'s TCP `port` at the first of its addresses `forward`
/// allows that answers; `Err` says why not, for the client.
#[cfg(hosts)]
async fn dial(host: &str, port: u16, forward: Forward) -> Result<TcpStream, String> {
	if forward == Forward::Off {
		return Err(String::from("this host forwards no connections for this login"));
	}
	let resolved = stencil_os::lookup(host, port).await.map_err(|e| {
		stencil_i18n::tr!(
			"daemon.remote_tunnel.does_resolve_host",
			host = stencil_i18n::Arg::display(&host),
			e = stencil_i18n::Arg::display(&e),
		)
	})?;
	let allowed: Vec<_> = resolved
		.iter()
		.filter(|addr| forward.allows(addr.ip()))
		.collect();
	if allowed.is_empty() {
		tracing::debug!(resolved = resolved.len(), ?forward, "forwarding refused by the policy");
		return Err(if resolved.is_empty() {
			format!("{host} does not resolve on this host")
		} else {
			format!("this host's access policy does not forward to {host}")
		});
	}
	let mut last = String::new();
	for addr in allowed {
		match tokio::time::timeout(CONNECT_WAIT, TcpStream::connect(addr)).await {
			Ok(Ok(tcp)) => {
				let _ = tcp.set_nodelay(true);
				return Ok(tcp);
			},
			Ok(Err(error)) => last = error.to_string(),
			Err(_) => last = String::from("timed out"),
		}
	}
	Err(stencil_i18n::tr!(
		"daemon.remote_tunnel.connect_host",
		host = stencil_i18n::Arg::display(&host),
		port = stencil_i18n::Arg::display(&port),
		last = stencil_i18n::Arg::display(&last),
	))
}

/// Carries bytes between `tcp` and a stream's halves until both ways
/// finished (each finishing its far side) or either fails.
///
/// # Errors
/// When either side fails.
pub(super) async fn splice(
	tcp: TcpStream,
	mut send: impl AsyncWrite + Unpin,
	mut recv: impl AsyncRead + Unpin,
) -> io::Result<()> {
	let (mut from_tcp, mut to_tcp) = tcp.into_split();
	let up = async {
		tokio::io::copy(&mut from_tcp, &mut send).await?;
		send.shutdown().await
	};
	let down = async {
		tokio::io::copy(&mut recv, &mut to_tcp).await?;
		to_tcp.shutdown().await
	};
	tokio::try_join!(up, down).map(|_| ())
}

/// Asks the client on `conn` to listen temporarily on `127.0.0.1:port`
/// and forward accepted connections back to `127.0.0.1:port` on the host.
///
/// # Errors
/// The link failed, or the client refused or could not bind `port`
/// ([`io::ErrorKind::ConnectionRefused`], with the client's reason).
#[cfg(any(hosts, test))]
pub(super) async fn open_reverse(
	conn: &Conn,
	port: u16,
	ttl: Duration,
	max_conns: u32,
) -> io::Result<()> {
	let ttl_ms = u32::try_from(ttl.as_millis()).unwrap_or(u32::MAX);
	let msg = ReverseOpen::Listen { port, ttl_ms, max_conns };
	tokio::time::timeout(OPEN_WAIT, async {
		let (mut send, mut recv) = conn.open_bi().await.map_err(io::Error::other)?;
		proto::write_msg(&mut send, &msg).await?;
		match proto::read_reverse_opened(&mut recv).await? {
			ReverseOpened(Ok(())) => Ok(()),
			ReverseOpened(Err(why)) => Err(io::Error::new(io::ErrorKind::ConnectionRefused, why)),
		}
	})
	.await
	.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "reverse open timed out"))?
}

/// Accepts [`ReverseOpen`] streams the host opens on `conn` and serves
/// each bounded loopback listener until the connection ends.
pub(super) async fn accept_reverse(conn: Conn) {
	// Clients default to 0 server-initiated bidi streams in `stencil-net`;
	// grant just enough credit for concurrent reverse-open control streams.
	conn.set_stream_limits(MAX_REVERSE_LISTENERS as u32 * 2, 1 << 16);
	let listener_permits = Arc::new(Semaphore::new(MAX_REVERSE_LISTENERS));
	let conn_permits = Arc::new(Semaphore::new(MAX_REVERSE_ACTIVE_CONNS));
	while let Ok((send, recv)) = conn.accept_bi().await {
		let conn = conn.clone();
		let listener_permits = Arc::clone(&listener_permits);
		let conn_permits = Arc::clone(&conn_permits);
		tokio::spawn(tracing::Instrument::instrument(
			serve_reverse(conn, send, recv, listener_permits, conn_permits),
			tracing::debug_span!("remote_reverse_tunnel"),
		));
	}
}

/// Serves one [`ReverseOpen`] stream from the host: validates the port,
/// acquires a listener slot, binds `127.0.0.1:port`, starts the TTL
/// deadline at bind, answers [`ReverseOpened`], then forwards up to
/// `max_conns` connections back to the host (bounded by `conn_permits`
/// across the connection) until the deadline expires or `conn` closes.
async fn serve_reverse(
	conn: Conn,
	mut send: SendStream,
	mut recv: RecvStream,
	listener_permits: Arc<Semaphore>,
	conn_permits: Arc<Semaphore>,
) {
	let request = match tokio::time::timeout(OPEN_WAIT, proto::read_reverse_open(&mut recv)).await {
		Ok(Ok(req)) => req,
		Ok(Err(error)) => {
			tracing::debug!(kind = ?error.kind(), "unreadable reverse stream opening");
			let _ = send.reset(0u32.into());
			return;
		},
		Err(_) => {
			tracing::debug!("no reverse stream opening in time");
			let _ = send.reset(0u32.into());
			return;
		},
	};
	let ReverseOpen::Listen { port, ttl_ms, max_conns } = request;
	if port < MIN_REVERSE_PORT {
		let _ = tokio::time::timeout(
			OPEN_WAIT,
			proto::write_msg(
				&mut send,
				&ReverseOpened(Err(format!("refusing privileged port {port}"))),
			),
		)
		.await;
		let _ = send.finish();
		return;
	}
	let Ok(permit) = listener_permits.try_acquire_owned() else {
		let _ = tokio::time::timeout(
			OPEN_WAIT,
			proto::write_msg(
				&mut send,
				&ReverseOpened(Err(String::from("too many active reverse listeners"))),
			),
		)
		.await;
		let _ = send.finish();
		return;
	};
	let listener = match TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
		Ok(listener) => listener,
		Err(error) => {
			let _ = tokio::time::timeout(
				OPEN_WAIT,
				proto::write_msg(
					&mut send,
					&ReverseOpened(Err(format!("cannot bind 127.0.0.1:{port}: {error}"))),
				),
			)
			.await;
			let _ = send.finish();
			return;
		},
	};

	let ttl = if ttl_ms == 0 {
		DEFAULT_REVERSE_TTL
	} else {
		Duration::from_millis(u64::from(ttl_ms)).min(MAX_REVERSE_TTL)
	};
	let max_conns = if max_conns == 0 {
		DEFAULT_REVERSE_MAX_CONNS
	} else {
		max_conns.min(MAX_REVERSE_MAX_CONNS)
	};
	// Start the TTL deadline immediately after bind so a stalled ack write
	// cannot keep the loopback port or listener slot open past `ttl`.
	let deadline = tokio::time::Instant::now() + ttl;
	let ack = tokio::time::timeout_at(deadline, async {
		proto::write_msg(&mut send, &ReverseOpened(Ok(()))).await?;
		let _ = send.finish();
		io::Result::Ok(())
	})
	.await;
	if !matches!(ack, Ok(Ok(()))) {
		let _ = send.reset(0u32.into());
		drop(listener);
		drop(permit);
		return;
	}

	tracing::debug!(port, ttl_ms = ttl.as_millis(), max_conns, "reverse loopback listener open");
	let sleep = tokio::time::sleep_until(deadline);
	tokio::pin!(sleep);
	let mut accepted: u32 = 0;
	loop {
		tokio::select! {
			biased;
			_ = conn.closed() => break,
			() = &mut sleep => break,
			incoming = listener.accept() => {
				let Ok((tcp, _)) = incoming else {
					break;
				};
				let Ok(conn_permit) = conn_permits.clone().try_acquire_owned() else {
					tracing::debug!(port, "reverse forwarded connection limit reached");
					drop(tcp);
					continue;
				};
				let _ = tcp.set_nodelay(true);
				let conn = conn.clone();
				tokio::spawn(async move {
					let _conn_permit = conn_permit;
					match tokio::time::timeout(OPEN_WAIT, open(&conn, "127.0.0.1", port)).await {
						Ok(Ok((send, recv))) => {
							let outcome = splice(tcp, send, recv).await;
							tracing::debug!(
								port,
								error = ?outcome.err().map(|e| e.kind()),
								"reverse forwarded connection closed"
							);
						},
						Ok(Err(error)) => {
							tracing::debug!(port, kind = ?error.kind(), "reverse dial failed");
						},
						Err(_) => {
							tracing::debug!(port, "reverse dial timed out");
						},
					}
				});
				accepted += 1;
				if accepted >= max_conns {
					break;
				}
			},
		}
	}
	drop(listener);
	drop(permit);
	tracing::debug!(port, accepted, "reverse loopback listener closed");
}

#[cfg(test)]
mod tests {
	use std::net::SocketAddr;

	use noq::Endpoint;
	use stencil_net::{NodeKey, tls};
	use tokio::io::AsyncReadExt as _;

	use super::{
		super::{HOST_KEYS, profile},
		*,
	};

	const TEST_IDLE: Duration = Duration::from_secs(30);

	struct TestPair {
		host:       Conn,
		client:     Conn,
		_server_ep: Endpoint,
		_client_ep: Endpoint,
	}

	/// Builds a loopback QUIC `(server, client)` pair of [`Conn`]s using
	/// Tern's own TLS/NodeKey helpers, keeping both endpoints alive.
	async fn quic_pair() -> TestPair {
		let dir = tempfile::tempdir().expect("tmp");
		let host = NodeKey::load_or_create(dir.path(), HOST_KEYS).expect("host key");
		let pinned = host.fingerprint().to_owned();
		let server_ep = Endpoint::server(
			tls::server_config(&host, &profile::tls(TEST_IDLE, true)).expect("server cfg"),
			SocketAddr::from(([127, 0, 0, 1], 0)),
		)
		.expect("server ep");
		let addr = server_ep.local_addr().expect("addr");

		let client_ep = Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))
			.expect("client ep");
		let client_cfg =
			tls::client_config(vec![pinned], Arc::default(), &profile::tls(TEST_IDLE, true))
				.expect("client cfg");

		let (server_conn, client_conn) = tokio::time::timeout(Duration::from_secs(5), async {
			tokio::join!(
				async { server_ep.accept().await.expect("incoming").await.expect("server conn") },
				async {
					client_ep
						.connect_with(client_cfg, addr, "tern")
						.expect("connect")
						.await
						.expect("client conn")
				},
			)
		})
		.await
		.expect("quic handshake timed out");
		TestPair {
			host:       Conn::from(server_conn),
			client:     Conn::from(client_conn),
			_server_ep: server_ep,
			_client_ep: client_ep,
		}
	}

	/// Binds an ephemeral loopback port held by the caller so the port
	/// cannot be stolen before the duplicate-bind assertion runs.
	async fn hold_ephemeral_port() -> (TcpListener, u16) {
		let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
			.await
			.expect("bind");
		let port = listener.local_addr().expect("addr").port();
		(listener, port)
	}

	/// Polls until `127.0.0.1:port` can be bound again, avoiding fixed sleeps.
	async fn wait_port_free(port: u16, limit: Duration) {
		let deadline = tokio::time::Instant::now() + limit;
		loop {
			if let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
				drop(listener);
				return;
			}
			assert!(
				tokio::time::Instant::now() < deadline,
				"port {port} remained bound after {limit:?}"
			);
			tokio::time::sleep(Duration::from_millis(10)).await;
		}
	}

	/// Reads from `recv` until the HTTP header terminator (`\r\n\r\n`) arrives.
	async fn read_http_head(recv: &mut RecvStream) -> String {
		let mut data = Vec::new();
		let mut chunk = [0u8; 128];
		while !data.windows(4).any(|w| w == b"\r\n\r\n") {
			let n = recv
				.read(&mut chunk)
				.await
				.expect("read")
				.expect("unexpected EOF before HTTP head");
			data.extend_from_slice(&chunk[..n]);
			assert!(data.len() <= 4096, "HTTP head too large");
		}
		String::from_utf8(data).expect("utf8")
	}

	#[test]
	fn loopback_redirect_port_parses_only_unprivileged_loopback_http() {
		assert_eq!(
			loopback_redirect_port(
				"https://idp.example/auth?redirect_uri=http%3A%2F%2F127.0.0.1%3A8085%2Fcb&state=secret"
			),
			Some(8085)
		);
		assert_eq!(
			loopback_redirect_port(
				"https://idp.example/auth?redirect_uri=http%3A%2F%2Flocalhost%3A1455%2Fcb"
			),
			Some(1455)
		);
		assert_eq!(
			loopback_redirect_port(
				"https://idp.example/auth?redirect_uri=http%3A%2F%2F127.0.0.1%3A80%2Fcb"
			),
			None
		);
		assert_eq!(
			loopback_redirect_port(
				"https://idp.example/auth?redirect_uri=https%3A%2F%2F127.0.0.1%3A8085%2Fcb"
			),
			None
		);
		assert_eq!(
			loopback_redirect_port(
				"https://idp.example/auth?redirect_uri=https%3A%2F%2Fevil.example%3A8085%2Fcb"
			),
			None
		);
		assert_eq!(loopback_redirect_port("not a url"), None);
	}

	#[tokio::test]
	async fn reverse_refuses_duplicate_port_bind() {
		let TestPair { host, client, .. } = quic_pair().await;
		let (held, port) = hold_ephemeral_port().await;
		let client_task = tokio::spawn(accept_reverse(client.clone()));

		let busy = tokio::time::timeout(
			Duration::from_secs(5),
			open_reverse(&host, port, Duration::from_secs(5), 1),
		)
		.await
		.expect("open_reverse timed out");
		assert!(busy.is_err(), "port already bound must fail");

		drop(held);
		client_task.abort();
		host.close(0, b"done");
		client.close(0, b"done");
	}

	#[tokio::test]
	async fn reverse_refuses_privileged_port() {
		let TestPair { host, client, .. } = quic_pair().await;
		let client_task = tokio::spawn(accept_reverse(client.clone()));

		let err = tokio::time::timeout(Duration::from_secs(5), open_reverse(&host, 80, Duration::from_secs(5), 1))
			.await
			.expect("open_reverse timed out")
			.expect_err("privileged port must fail");
		assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
		assert!(err.to_string().contains("privileged"), "{err}");

		client_task.abort();
		host.close(0, b"done");
		client.close(0, b"done");
	}

	#[tokio::test]
	async fn reverse_listener_closes_on_ttl_and_connection_close() {
		let TestPair { host, client, .. } = quic_pair().await;
		let (probe, port) = hold_ephemeral_port().await;
		drop(probe);
		let client_task = tokio::spawn(accept_reverse(client.clone()));

		tokio::time::timeout(
			Duration::from_secs(5),
			open_reverse(&host, port, Duration::from_millis(120), 4),
		)
		.await
		.expect("open_reverse timed out")
		.expect("reverse open");
		// While open, re-binding the same port fails.
		assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await.is_err());

		// After TTL expires, listener is dropped and port is free again.
		wait_port_free(port, Duration::from_secs(3)).await;

		// Open again and close the QUIC connection: listener drops right away.
		tokio::time::timeout(
			Duration::from_secs(5),
			open_reverse(&host, port, Duration::from_secs(30), 4),
		)
		.await
		.expect("second open_reverse timed out")
		.expect("reverse open");
		assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await.is_err());
		host.close(0, b"bye");
		wait_port_free(port, Duration::from_secs(3)).await;

		client_task.abort();
		client.close(0, b"bye");
	}

	#[tokio::test]
	async fn reverse_forwards_data_through_splice() {
		let TestPair { host, client, .. } = quic_pair().await;
		let (probe, port) = hold_ephemeral_port().await;
		drop(probe);
		let client_task = tokio::spawn(accept_reverse(client.clone()));

		// Host-side mock: accept the `Open::Dial` stream directly and reply
		// with an HTTP 200 callback response (stands in for the remote host's
		// own loopback server on `port`).
		let host_server = tokio::spawn({
			let host = host.clone();
			async move {
				let (mut send, mut recv) = host.accept_bi().await.expect("bi");
				let Open::Dial { host: target, port: target_port } =
					proto::read_open(&mut recv).await.expect("open");
				assert_eq!(target, "127.0.0.1");
				assert_eq!(target_port, port);
				proto::write_msg(&mut send, &Opened(Ok(()))).await.expect("opened");
				let req = read_http_head(&mut recv).await;
				assert!(req.contains("GET /callback?code=abc"), "{req}");
				send.write_all(b"HTTP/1.1 200 OK\r\n\r\nhello").await.expect("write");
				send.finish().expect("finish");
			}
		});

		tokio::time::timeout(
			Duration::from_secs(5),
			open_reverse(&host, port, Duration::from_secs(5), 1),
		)
		.await
		.expect("open_reverse timed out")
		.expect("reverse open");

		// Simulate local Chrome hitting `http://127.0.0.1:port/callback?code=abc`.
		let mut browser = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
			.await
			.expect("connect");
		browser
			.write_all(b"GET /callback?code=abc HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
			.await
			.expect("send");
		let mut resp = Vec::new();
		tokio::time::timeout(Duration::from_secs(5), browser.read_to_end(&mut resp))
			.await
			.expect("read timed out")
			.expect("read");
		assert_eq!(resp, b"HTTP/1.1 200 OK\r\n\r\nhello");

		host_server.await.expect("host server");
		// `max_conns = 1` closed the listener after the callback.
		tokio::time::sleep(Duration::from_millis(50)).await;
		assert!(TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await.is_ok());

		client_task.abort();
		host.close(0, b"done");
		client.close(0, b"done");
	}
}
