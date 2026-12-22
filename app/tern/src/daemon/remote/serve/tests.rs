#[cfg(unix)]
use std::{sync::atomic::Ordering, time::Instant};

use bytes::Bytes;
use noq::Endpoint;
use parking_lot::Mutex;
use stencil_net::{
	Conn,
	frame::{read_frame, read_stream_header, write_frame},
	gate::Arriving,
	proof,
};
use tokio::sync::watch;

use super::{
	accounts::names,
	auth::Cause,
	connection::{Authed, preauth},
	proxy::{
		AUDIO_PRIORITY, FRONT_PRIORITY, HISTORY_PRIORITY, Lane, Lanes, PANE_PRIORITY, Writers,
		downstream, stamp, upstream,
	},
	*,
};
#[cfg(unix)]
use super::{
	accounts::{admit_resolved, owned_authorized_keys, resolved},
	update::Wanted,
};
#[cfg(unix)]
use crate::daemon::remote::proto::Build;
use crate::daemon::{
	identity::{Hop, Identity, Method},
	outbox::{Budget, SendError},
	remote::{
		pair,
		proto::{self, ClientMsg, Codec, ServerMsg},
		tunnel,
	},
	wire::{self, Reply, Request, Route},
};

/// A login helper that never answers is given up on and ended; one that
/// answers is heard.
#[cfg(unix)]
#[tokio::test]
async fn a_silent_login_helper_is_given_up_on() {
	use std::process::Stdio;

	let helper = |script: &str| {
		tokio::process::Command::new("sh")
			.args(["-c", script])
			.stdin(Stdio::piped())
			.stdout(Stdio::piped())
			.spawn()
			.expect("sh runs")
	};
	let long = Duration::from_secs(30);

	let silent = helper("exec cat");
	let pid = silent.id().expect("runs");
	let error = attach::ready(silent, Duration::from_millis(50))
		.await
		.expect_err("says nothing");
	assert_eq!(error.kind(), io::ErrorKind::TimedOut);
	tokio::time::timeout(long, async {
		while stencil_os::process::alive(pid) {
			tokio::time::sleep(Duration::from_millis(5)).await;
		}
	})
	.await
	.expect("ended and reaped");

	let refused = attach::ready(helper("echo error no such user"), long)
		.await
		.expect_err("refused");
	assert_eq!(refused.to_string(), "login: no such user");

	let (socket, mut child) = attach::ready(helper("echo ready /run/a b.sock; exec cat"), long)
		.await
		.expect("ready");
	assert_eq!(socket, Path::new("/run/a b.sock"));
	assert!(child.try_wait().expect("asks").is_none(), "it holds the login open");
}

#[test]
fn arguments_parse_and_authorized_keys_are_user_mode_only() {
	let args = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
	let parsed = parse(&args(&["--user", "--listen", "127.0.0.1:0", "--authorized-keys", "/k"]))
		.expect("parses");
	assert!(parsed.user);
	assert_eq!(parsed.listen, Some(SocketAddr::from(([127, 0, 0, 1], 0))));
	assert_eq!(parsed.authorized_keys.as_deref(), Some(Path::new("/k")));
	// A Windows host has no system service: `--user` may be left out.
	let bare = parse(&args(&["--authorized-keys", "/k"]));
	assert_eq!(bare.is_ok(), cfg!(windows));
	assert!(parse(&args(&["--listen", "nowhere"])).is_err());
	assert!(parse(&args(&["--bogus"])).is_err());
	// Stencil's relay, through the environment's proxy, unless told
	// otherwise.
	let stencil = parsed.relay.relay.expect("a relay");
	assert_eq!(stencil.url.as_str(), "https://my.omp.sh/");
	assert!(stencil.ca.is_none());
	assert_eq!(parsed.relay.proxy, stencil_net::infra::ProxyMode::Environment);
	let own = parse(&args(&["--relay", "https://relay.example:8443"])).expect("parses");
	let own = own.relay.relay.expect("a relay");
	assert_eq!(own.url.as_str(), "https://relay.example:8443/");
	assert!(own.ca.is_none());
	assert!(
		parse(&args(&["--relay", "none"]))
			.expect("parses")
			.relay
			.relay
			.is_none()
	);
	assert!(parse(&args(&["--relay", "not a url"])).is_err());
	// STUN and router port mapping are on unless turned off, each alone.
	assert!(parsed.punch.stun_servers.is_none());
	assert!(parsed.punch.portmap);
	let no_stun = parse(&args(&["--no-stun"])).expect("parses").punch;
	assert_eq!(no_stun.stun_servers, Some(Vec::new()));
	assert!(no_stun.portmap);
	let no_portmap = parse(&args(&["--no-portmap"])).expect("parses").punch;
	assert!(no_portmap.stun_servers.is_none());
	assert!(!no_portmap.portmap);
	// The flags of the transport the relay replaced are unknown now.
	for gone in ["--pkarr", "--no-iroh"] {
		assert_eq!(parse(&args(&[gone, "none"])).err(), Some(format!("unknown argument {gone}")));
	}
	// `--relay-ca` pins a certificate, DER or PEM, for the relay.
	use stencil_encoding::base64::{Engine as _, STANDARD};
	let dir = tempfile::tempdir().expect("tempdir");
	// A host key from before hybrid keys (PKCS#8 of an Ed25519 seed): its
	// certificate is a file, which serves as any certificate here.
	let mut legacy = vec![
		0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
		0x20,
	];
	legacy.extend([7; 32]);
	std::fs::write(dir.path().join(HOST_KEYS.key), legacy).expect("legacy key");
	NodeKey::load_or_create(dir.path(), HOST_KEYS).expect("a key and its certificate");
	let der_path = dir.path().join(HOST_KEYS.cert);
	let der = std::fs::read(&der_path).expect("the certificate");
	let body = STANDARD.encode(&der);
	let lines: Vec<&str> = body
		.as_bytes()
		.chunks(64)
		.map(|line| std::str::from_utf8(line).expect("base64"))
		.collect();
	let pem_path = dir.path().join("relay.pem");
	let pem =
		format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n"));
	std::fs::write(&pem_path, pem).expect("write the PEM");
	let junk_path = dir.path().join("junk.der");
	std::fs::write(&junk_path, [0x30, 0x03, 0x02, 0x01, 0x00]).expect("write the junk");
	let with = |relay: &str, file: &Path| {
		parse(&args(&["--relay", relay, "--relay-ca", file.to_str().expect("UTF-8")]))
	};
	for file in [&der_path, &pem_path] {
		let target = with("https://127.0.0.1:4443", file)
			.expect("parses")
			.relay
			.relay
			.expect("a relay");
		assert_eq!(target.url.as_str(), "https://127.0.0.1:4443/");
		assert_eq!(target.ca.as_deref(), Some(der.as_slice()));
	}
	assert!(with("https://127.0.0.1:4443", &junk_path).is_err());
	assert!(with("https://127.0.0.1:4443", &dir.path().join("missing")).is_err());
	// A certificate for no relay is a mistake.
	assert!(with("none", &der_path).is_err());
}

#[test]
fn the_served_account_is_named_as_spelled_on_unix_and_in_any_case_on_windows() {
	assert!(names("can", "can"));
	assert_eq!(names("Can", "can"), cfg!(windows));
	assert_eq!(names("ÇAN", "çan"), cfg!(windows));
	assert!(!names("can", "cane"));
	assert!(!names("can", ""));
}

#[test]
#[cfg(unix)]
fn authorized_keys_writable_by_others_do_not_count() {
	use std::os::unix::fs::PermissionsExt as _;
	let chmod = |p: &Path, mode: u32| {
		std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).expect("chmod");
	};
	let dir = tempfile::tempdir().expect("tmp");
	let home = dir.path().join("home");
	let ssh = home.join(".ssh");
	std::fs::create_dir_all(&ssh).expect("mkdir");
	chmod(&home, 0o755);
	chmod(&ssh, 0o700);
	let file = ssh.join("authorized_keys");
	std::fs::write(&file, "keys\n").expect("write");
	chmod(&file, 0o600);
	let me = stencil_os::user::uid();
	assert_eq!(owned_authorized_keys(&home, me).as_deref(), Ok("keys\n"));
	assert!(owned_authorized_keys(&home, me + 1).is_err(), "someone else's file");
	chmod(&file, 0o606);
	assert!(owned_authorized_keys(&home, me).is_err(), "a world-writable file");
	chmod(&file, 0o600);
	chmod(&ssh, 0o707);
	assert!(owned_authorized_keys(&home, me).is_err(), "a world-writable .ssh");
	chmod(&ssh, 0o700);
	chmod(&home, 0o757);
	assert!(owned_authorized_keys(&home, me).is_err(), "a world-writable home");
	chmod(&home, 0o755);
	// Group write access counts only for a group of the user's alone
	// (stencil_os::strict tests the rule; which group a temporary folder
	// gets depends on the system).
	// A symlinked .ssh or authorized_keys is never followed, whoever
	// owns the target.
	let elsewhere = dir.path().join("elsewhere");
	std::fs::create_dir(&elsewhere).expect("mkdir");
	chmod(&elsewhere, 0o700);
	std::fs::write(elsewhere.join("authorized_keys"), "planted\n").expect("write");
	chmod(&elsewhere.join("authorized_keys"), 0o600);
	std::fs::remove_file(&file).expect("rm");
	std::os::unix::fs::symlink(elsewhere.join("authorized_keys"), &file).expect("symlink");
	assert!(owned_authorized_keys(&home, me).is_err(), "a symlinked file");
	std::fs::remove_file(&file).expect("rm");
	std::fs::remove_dir(&ssh).expect("rmdir");
	std::os::unix::fs::symlink(&elsewhere, &ssh).expect("symlink");
	assert!(owned_authorized_keys(&home, me).is_err(), "a symlinked .ssh");
}

#[test]
#[cfg(unix)]
fn the_system_state_must_be_roots_alone_and_a_given_directory_wins() {
	// /etc/tern, made by root below root's /etc, qualifies.
	root_only(&Path::new(SYSTEM_STATE_DIR).join("not-yet/made")).expect("root's /etc");
	if !stencil_os::user::is_root() {
		let mine = tempfile::tempdir().expect("tmp");
		let why = root_only(&mine.path().join("state")).expect_err("a user's directory");
		assert!(why.contains("owned by uid"), "{why}");
	}
	let dir = Path::new("/home/me/tern");
	assert_eq!(state_dir(false, Some(dir)).as_deref(), Some(dir));
	assert_eq!(state_dir(true, Some(dir)).as_deref(), Some(dir));
	let args = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
	let parsed = parse(&args(&["--state-dir", "/home/me/tern"])).expect("parses");
	assert_eq!(parsed.state_dir.as_deref(), Some(dir));
}

#[test]
#[cfg(unix)]
fn the_system_state_is_used_by_the_way_checked_never_through_a_users_link() {
	// Root's own links (macOS's /etc → private/etc) are followed, and the
	// service goes on with the path they lead to.
	let etc = Path::new("/etc");
	assert_eq!(root_only(etc), etc.canonicalize().map_err(|e| e.to_string()));
	if stencil_os::user::is_root() {
		return;
	}
	// A link of this user's into root's tree: it could be pointed
	// elsewhere once the service checked where it led.
	let mine = tempfile::tempdir().expect("tmp");
	let link = mine.path().join("state");
	std::os::unix::fs::symlink(etc, &link).expect("symlink");
	let why = root_only(&link).expect_err("a user's link");
	assert!(why.contains("owned by uid"), "{why}");
	assert!(root_only(&link.join("tern/access.toml")).is_err(), "nor anything below it");
	// Nor a way through a user's directory and back out of it.
	assert!(root_only(&mine.path().join("../etc")).is_err(), "through a user's directory");
}

#[test]
#[cfg(unix)]
fn host_key_shows_the_installed_services_key_or_says_who_can() {
	use install::Installed;
	fn system(state_dir: Option<&'static str>) -> impl Fn(bool) -> Option<Installed> {
		move |user| {
			(!user).then(|| Installed { user: false, state_dir: state_dir.map(PathBuf::from) })
		}
	}
	// Root without a service of its own: the system service, where it was
	// installed (or the default).
	let moved = Some(PathBuf::from("/home/.tern"));
	assert_eq!(key_service(true, system(Some("/home/.tern"))), Ok((false, moved)));
	assert_eq!(key_service(true, |_| None), Ok((false, None)));
	// Anyone else is not shown a key of their own in its place.
	assert!(key_service(false, system(None)).is_err_and(|why| why.contains("sudo")));
	// Their own user service (root's included, the system's installed or
	// not), or a system unit running a --user service (a cloud machine's),
	// or nothing installed: theirs.
	let mine = |user: bool| {
		user.then(|| Installed { user: true, state_dir: Some(PathBuf::from("/srv/me")) })
	};
	let both =
		|user: bool| Some(Installed { user, state_dir: user.then(|| PathBuf::from("/srv/me")) });
	assert_eq!(key_service(false, mine), Ok((true, Some(PathBuf::from("/srv/me")))));
	assert_eq!(key_service(true, mine), Ok((true, Some(PathBuf::from("/srv/me")))));
	assert_eq!(key_service(true, both), Ok((true, Some(PathBuf::from("/srv/me")))));
	let cloud = |user: bool| (!user).then_some(Installed { user: true, state_dir: None });
	assert_eq!(key_service(false, cloud), Ok((true, None)));
	assert!(key_service(true, cloud).is_err(), "root is not the user it runs as");
	assert_eq!(key_service(false, |_| None), Ok((true, None)));
}

/// An account for [`resolved`] and [`admit_resolved`].
#[cfg(unix)]
fn account(name: &str, uid: libc::uid_t) -> Account {
	Account {
		name: name.to_owned(),
		uid,
		gid: uid,
		home: PathBuf::from("/nonexistent"),
		shell: Some(PathBuf::from("/bin/sh")),
	}
}

#[test]
#[cfg(unix)]
fn root_rules_apply_to_the_resolved_uid_not_the_spelling() {
	let (wildcard, _) =
		Policy::parse("[[allow]]\nidentity = \"*\"\nusers = [\"*\"]\n").expect("parses");
	let key = |policy: &Policy, user: &str, answered: Option<Account>| {
		let account = resolved(user, answered)?;
		admit_resolved(policy, policy::Method::SshKey, "SHA256:k", &account).map(|()| account)
	};
	assert_eq!(key(&wildcard, "can", Some(account("can", 501))), Ok(account("can", 501)));
	assert_eq!(
		key(&wildcard, "toor", Some(account("toor", 0))),
		Err(Refusal::NoRule),
		"a uid-0 alias is root to `*`"
	);
	assert_eq!(key(&wildcard, "root", Some(account("root", 0))), Err(Refusal::NoRule));
	assert_eq!(
		key(&wildcard, "Can", Some(account("can", 501))),
		Err(Refusal::Alias(String::from("can"))),
		"the password database answered another name"
	);
	assert_eq!(key(&wildcard, "nobody-here", None), Err(Refusal::NoAccount));
	let (explicit, _) =
		Policy::parse("[[allow]]\nidentity = \"SHA256:k\"\nusers = [\"toor\"]\n").expect("parses");
	assert_eq!(key(&explicit, "toor", Some(account("toor", 0))), Ok(account("toor", 0)));
}

#[test]
fn only_clients_that_take_late_screens_get_scrollback_on_a_stream_of_its_own() {
	// An older window may get a pane's screen twice: its scrollback
	// stays behind both, on the pane's stream.
	let mut lanes = Lanes::default();
	assert_eq!(lanes.lane(Route::History(3)), Route::Pane(3), "before any hello");
	lanes.greeted(wire::LATE_SNAPSHOTS - 1);
	assert_eq!(lanes.lane(Route::History(3)), Route::Pane(3));
	lanes.greeted(wire::LATE_SNAPSHOTS);
	assert_eq!(lanes.lane(Route::History(3)), Route::History(3));
	assert_eq!(lanes.lane(Route::Pane(3)), Route::Pane(3));
	assert_eq!(lanes.lane(Route::Screen(3)), Route::Screen(3));
	lanes.greeted(wire::VERSION);
	assert_eq!(lanes.lane(Route::Audio(3)), Route::Audio(3));
}

/// Screen sound goes first, then control, screen frames and the shown
/// panes, the other panes next, scrollback last. A pane's open stream
/// moves as it comes on screen and leaves it; the others stay where they are.
#[test]
fn sound_goes_ahead_of_frames_and_shown_panes_go_ahead_of_the_others() {
	let mut lanes = Lanes::default();
	lanes.greeted(wire::VERSION);
	let asked =
		[Route::Pane(1), Route::Pane(2), Route::History(1), Route::Screen(9), Route::Audio(9)].map(
			|route| {
				let (priority, rx) = watch::channel(lanes.priority(route));
				let (frames, _) = Budget::default().channel();
				let (_done_tx, done) = tokio::sync::oneshot::channel();
				lanes.open.insert(route, Lane { frames, priority, done });
				rx
			},
		);
	let now = || asked.each_ref().map(|rx| *rx.borrow());
	let [.., frames, sound] = now();
	assert!(sound > frames, "sound goes ahead of screen frames");
	// Before the client says what it shows (one before the pull level
	// never does), every pane is behind control.
	let background =
		[PANE_PRIORITY, PANE_PRIORITY, HISTORY_PRIORITY, FRONT_PRIORITY, AUDIO_PRIORITY];
	assert_eq!(now(), background);
	lanes.show(&[2]);
	assert_eq!(now(), [
		PANE_PRIORITY,
		FRONT_PRIORITY,
		HISTORY_PRIORITY,
		FRONT_PRIORITY,
		AUDIO_PRIORITY
	]);
	assert!(asked[1].has_changed().expect("open"), "an open stream moves at once");
	assert!(!asked[0].has_changed().expect("open"), "an unmoved one is left alone");
	lanes.show(&[1, 3]);
	assert_eq!(now(), [
		FRONT_PRIORITY,
		PANE_PRIORITY,
		HISTORY_PRIORITY,
		FRONT_PRIORITY,
		AUDIO_PRIORITY
	]);
	assert_eq!(lanes.priority(Route::Pane(3)), FRONT_PRIORITY, "a stream yet to open");
	assert_eq!(lanes.priority(Route::History(3)), HISTORY_PRIORITY, "scrollback stays last");
	lanes.show(&[]);
	assert_eq!(now(), background);
}

/// The same two frames fit separately, but not together. Either send
/// path must end the attachment if the other spent its headroom first.
#[tokio::test(flavor = "current_thread")]
async fn control_and_pane_backlogs_share_one_remote_attachment_limit() {
	let dir = tempfile::tempdir().expect("tmp");
	let host = NodeKey::load_or_create(dir.path(), HOST_KEYS).expect("host key");
	let bind = SocketAddr::from(([127, 0, 0, 1], 0));
	let config = tls::server_config(&host, &profile::tls(IDLE, true)).expect("config");
	let endpoint = Endpoint::server(config, bind).expect("bind");
	let client = Endpoint::client(bind).expect("client");
	let accept = async {
		Conn::from(
			endpoint
				.accept()
				.await
				.expect("connection")
				.await
				.expect("handshake"),
		)
	};
	let (conn, peer) = tokio::join!(
		accept,
		dial(&client, host.fingerprint(), endpoint.local_addr().expect("addr")),
	);
	let stream = || async {
		let (mut request, recv) = peer.open_bi().await.expect("control");
		request.write_all(b"!").await.expect("opens the stream");
		let (send, _request) = conn.accept_bi().await.expect("control");
		(send, recv)
	};
	let pane =
		Reply::Output { pane: 7, bytes: Bytes::from(vec![7; 320]), seq: 0, credit: 0 }.encode();
	let control = Reply::Error { id: 3, error: "x".repeat(320) }.encode();
	let writers = || Writers::new(Budget::new(512), Codec::None, Arc::default());

	// A daemon that closes right behind its last reply still gets it
	// through the writer and onto the peer's control stream.
	let mut daemon = Vec::new();
	write_frame(&mut daemon, &control).await.expect("frame");
	let (send, mut recv) = stream().await;
	let lanes = Mutex::default();
	let (ended, heard) = tokio::join!(
		downstream(&conn, send, &daemon[..], &lanes, writers()),
		read_frame(&mut recv, wire::MAX_FRAME),
	);
	ended.expect("orderly EOF");
	assert_eq!(heard.expect("final reply"), control);

	// Reading these frames from a slice doesn't yield to the writer:
	// they are pending together, independent of the machine's link.
	for (first, second) in [(&pane, &control), (&control, &pane)] {
		daemon.clear();
		write_frame(&mut daemon, first).await.expect("first");
		write_frame(&mut daemon, second).await.expect("second");
		let (send, _recv) = stream().await;
		let ended = downstream(&conn, send, &daemon[..], &Mutex::default(), writers())
			.await
			.expect_err("the attachment must end rather than skip a frame");
		assert!(matches!(
			ended
				.get_ref()
				.and_then(|cause| cause.downcast_ref::<SendError>()),
			Some(SendError::Full)
		));
	}
}

#[tokio::test(flavor = "current_thread")]
async fn a_stopped_reply_lane_releases_its_backlog_for_other_streams() {
	let mut writers = Writers::new(Budget::new(512), Codec::None, Arc::default());
	let stopped = async { Err(io::ErrorKind::BrokenPipe.into()) };
	let lane = writers.spawn(stopped, PANE_PRIORITY, None);
	let frame = Bytes::from(vec![0; 400]);
	lane.frames.send(frame.clone()).expect("queued before stop");
	writers
		.jobs
		.join_next()
		.await
		.expect("writer")
		.expect("stopped");

	let (opening, canceled) = tokio::sync::oneshot::channel::<()>();
	let other = writers.spawn(
		async move {
			let _opening = opening;
			std::future::pending().await
		},
		FRONT_PRIORITY,
		None,
	);
	other
		.frames
		.send(frame.clone())
		.expect("the other stream still fits");
	assert!(matches!(lane.frames.send(frame.clone()), Err(SendError::Closed)));
	assert!(matches!(other.frames.send(frame), Err(SendError::Full)));
	drop(writers);
	assert!(
		tokio::time::timeout(Duration::from_secs(1), canceled)
			.await
			.expect("the attachment does not leave stream opens behind")
			.is_err()
	);
}

#[test]
fn lanes_close_and_retain_pane_routes_without_touching_screens() {
	let mut lanes = Lanes::default();
	lanes.greeted(wire::VERSION);
	let mut insert = |route| {
		let (priority, _) = watch::channel(lanes.priority(route));
		let (frames, _) = Budget::default().channel();
		let (_done_tx, done) = tokio::sync::oneshot::channel();
		lanes.open.insert(route, Lane { frames, priority, done });
	};
	for route in
		[Route::Pane(1), Route::History(1), Route::Pane(2), Route::Screen(9), Route::Audio(9)]
	{
		insert(route);
	}
	lanes.show(&[1, 2]);
	lanes.close_pane(1);
	assert!(!lanes.open.contains_key(&Route::Pane(1)));
	assert!(!lanes.open.contains_key(&Route::History(1)));
	assert!(lanes.open.contains_key(&Route::Pane(2)));
	assert!(lanes.open.contains_key(&Route::Screen(9)));
	assert!(lanes.open.contains_key(&Route::Audio(9)));
	assert_eq!(lanes.priority(Route::Pane(1)), FRONT_PRIORITY, "shown preserved after close_pane");

	lanes.retain_panes(&[3]);
	assert!(!lanes.open.contains_key(&Route::Pane(2)));
	assert!(lanes.open.contains_key(&Route::Screen(9)));
	assert!(lanes.open.contains_key(&Route::Audio(9)));
	assert_eq!(lanes.priority(Route::Pane(2)), FRONT_PRIORITY, "shown preserved after retain_panes");
}

#[tokio::test(flavor = "current_thread")]
async fn closing_panes_finish_remote_streams_while_connection_stays_open() {
	const TEST_WAIT: Duration = Duration::from_secs(5);
	let dir = tempfile::tempdir().expect("tmp");
	let host = NodeKey::load_or_create(dir.path(), HOST_KEYS).expect("host key");
	let bind = SocketAddr::from(([127, 0, 0, 1], 0));
	let config = tls::server_config(&host, &profile::tls(IDLE, true)).expect("config");
	let endpoint = Endpoint::server(config, bind).expect("bind");
	let client = Endpoint::client(bind).expect("client");
	let accept = async {
		Conn::from(
			endpoint
				.accept()
				.await
				.expect("connection")
				.await
				.expect("handshake"),
		)
	};
	let (conn, peer) = tokio::join!(
		accept,
		dial(&client, host.fingerprint(), endpoint.local_addr().expect("addr")),
	);
	let (mut req_tx, control_rx) = peer.open_bi().await.expect("control");
	tokio::io::AsyncWriteExt::write_all(&mut req_tx, b"!")
		.await
		.expect("opens stream");
	let (control_tx, mut control_recv) = conn.accept_bi().await.expect("server control");
	tokio::io::AsyncReadExt::read_exact(&mut control_recv, &mut [0u8; 1])
		.await
		.expect("reads opener");

	let (from_daemon, mut daemon_tx) = tokio::io::duplex(64 << 10);
	let lanes = Arc::new(Mutex::new(Lanes::default()));
	let writers = Writers::new(Budget::default(), Codec::Zstd, Arc::default());
	let downstream_lanes = Arc::clone(&lanes);
	let downstream_conn = conn.clone();
	let downstream_task = tokio::spawn(async move {
		downstream(&downstream_conn, control_tx, from_daemon, &downstream_lanes, writers).await
	});

	async fn write_reply(tx: &mut tokio::io::DuplexStream, reply: &Reply) {
		let frame = reply.encode();
		write_frame(tx, &frame).await.expect("write frame");
	}
	async fn accept_pane_stream(peer: &stencil_net::Conn) -> (u64, proto::Reader<noq::RecvStream>) {
		let mut uni = tokio::time::timeout(Duration::from_secs(5), peer.accept_uni())
			.await
			.expect("pane uni timeout")
			.expect("pane uni stream");
		let id = tokio::time::timeout(Duration::from_secs(5), read_stream_header(&mut uni))
			.await
			.expect("stream header timeout")
			.expect("stream header");
		let reader = proto::Reader::new(uni, Codec::Zstd, Arc::default()).expect("zstd reader");
		(id, reader)
	}
	async fn read_reply(reader: &mut proto::Reader<noq::RecvStream>) -> Reply {
		let frame = tokio::time::timeout(Duration::from_secs(5), read_frame(reader, wire::MAX_FRAME))
			.await
			.expect("read_reply timeout")
			.expect("frame");
		Reply::decode(Bytes::from(frame)).expect("decode reply")
	}

	let output =
		|pane| Reply::Output { pane, bytes: Bytes::from_static(b"hello"), seq: 1, credit: 0 };
	write_reply(&mut daemon_tx, &output(7)).await;
	write_reply(&mut daemon_tx, &output(8)).await;
	write_reply(&mut daemon_tx, &Reply::Synced {
		pane:       7,
		seq:        1,
		lines:      0,
		replayed:   false,
		gone:       true,
		generation: 0,
		child_pid:  None,
	})
	.await;
	// The window restarts the gone pane under its id: the daemon sends the
	// window that spawned it no snapshot, only its output, which must reach it
	// on a new stream that waits in `draining` until the old one delivered its
	// terminal Synced + EOF.
	write_reply(&mut daemon_tx, &Reply::Output {
		pane:   7,
		bytes:  Bytes::from_static(b"respawned"),
		seq:    1,
		credit: 0,
	})
	.await;
	write_reply(&mut daemon_tx, &output(9)).await;
	write_reply(&mut daemon_tx, &Reply::Failed {
		pane:       9,
		error:      String::from("gone"),
		terminal:   true,
		restart_id: 0,
	})
	.await;

	let mut control_reader =
		proto::Reader::new(control_rx, Codec::Zstd, Arc::default()).expect("ctl");
	let mut streams = stencil_hash::HashMap::default();
	for _ in 0..3 {
		let (id, reader) = accept_pane_stream(&peer).await;
		streams.insert(id, reader);
	}

	let mut r7 = streams.remove(&7).expect("pane 7 stream");
	assert!(matches!(read_reply(&mut r7).await, Reply::Output { pane: 7, .. }));
	assert!(matches!(read_reply(&mut r7).await, Reply::Synced { pane: 7, gone: true, .. }));
	assert!(
		tokio::time::timeout(TEST_WAIT, read_frame(&mut r7, wire::MAX_FRAME))
			.await
			.expect("pane 7 stream closes before daemon EOF")
			.is_err()
	);
	drop(r7);

	// The replacement stream for reused pane 7 arrives only after the old
	// stream ended, carrying the new pane's output without overtaking Synced.
	let (reused_id, mut r7_reused) = accept_pane_stream(&peer).await;
	assert_eq!(reused_id, 7);
	assert!(matches!(
		read_reply(&mut r7_reused).await,
		Reply::Output { pane: 7, ref bytes, .. } if bytes.as_ref() == b"respawned"
	));
	streams.insert(7, r7_reused);

	let r9 = streams.get_mut(&9).expect("pane 9 stream");
	assert!(matches!(read_reply(r9).await, Reply::Output { pane: 9, .. }));
	assert!(matches!(read_reply(r9).await, Reply::Failed { pane: 9, terminal: true, .. }));
	assert!(
		tokio::time::timeout(TEST_WAIT, read_frame(r9, wire::MAX_FRAME))
			.await
			.expect("pane 9 stream closes before daemon EOF")
			.is_err()
	);

	let r8 = streams.get_mut(&8).expect("pane 8 stream");
	assert!(matches!(read_reply(r8).await, Reply::Output { pane: 8, .. }));

	// Reply::Panes dropping panes 7 and 8 closes their streams without waiting
	// on daemon EOF.
	write_reply(&mut daemon_tx, &Reply::Panes { epoch: 1, panes: vec![10] }).await;
	assert!(matches!(read_reply(&mut control_reader).await, Reply::Panes { .. }));
	assert!(
		tokio::time::timeout(TEST_WAIT, read_frame(r8, wire::MAX_FRAME))
			.await
			.expect("pane 8 stream closes after Reply::Panes")
			.is_err()
	);
	let r7_reused = streams.get_mut(&7).expect("reused pane 7 stream");
	assert!(
		tokio::time::timeout(TEST_WAIT, read_frame(r7_reused, wire::MAX_FRAME))
			.await
			.expect("reused pane 7 stream closes after Reply::Panes")
			.is_err()
	);
	assert!(lanes.lock().open.is_empty());

	// Open pane 10 via downstream so a real Zstd writer and stream exist.
	write_reply(&mut daemon_tx, &output(10)).await;
	let (id10, mut r10) = accept_pane_stream(&peer).await;
	assert_eq!(id10, 10);
	assert!(matches!(read_reply(&mut r10).await, Reply::Output { pane: 10, .. }));

	// Upstream Request::Kill drops pane 10 and ignores late queued Reply::Output
	// for pane 10 rather than reopening a zombie lane.
	let identity =
		Identity { hops: vec![Hop::new("SHA256:k", Method::SshKey, "192.0.2.1", "server", "can")] };
	let (to_daemon_proxy, mut to_daemon_host) = tokio::io::duplex(8 << 10);
	let upstream_lanes = Arc::clone(&lanes);
	let upstream_task = tokio::spawn(async move {
		upstream(control_recv, None, to_daemon_proxy, identity, &upstream_lanes).await
	});
	let hello = Request::Hello {
		version:  wire::VERSION,
		identity: None,
		kind:     wire::ClientKind::Window,
		window:   String::new(),
		fresh:    false,
		every:    false,
		native:   false,
	}
	.encode();
	write_frame(&mut req_tx, &hello).await.expect("hello");
	write_frame(&mut req_tx, &Request::Kill { pane: 10 }.encode())
		.await
		.expect("kill 10");
	let _ = tokio::time::timeout(TEST_WAIT, read_frame(&mut to_daemon_host, wire::MAX_FRAME))
		.await
		.expect("host hello timeout")
		.expect("host reads hello");
	let killed = tokio::time::timeout(TEST_WAIT, read_frame(&mut to_daemon_host, wire::MAX_FRAME))
		.await
		.expect("host kill timeout")
		.expect("host reads kill");
	assert!(matches!(Request::decode(Bytes::from(killed)), Ok(Request::Kill { pane: 10 })));
	assert!(
		tokio::time::timeout(TEST_WAIT, read_frame(&mut r10, wire::MAX_FRAME))
			.await
			.expect("pane 10 stream closes after Kill")
			.is_err()
	);
	assert!(!lanes.lock().open.contains_key(&Route::Pane(10)));

	// Daemon emits a late queued Output for killed pane 10 ahead of pane 11.
	write_reply(&mut daemon_tx, &output(10)).await;
	write_reply(&mut daemon_tx, &output(11)).await;
	let (id11, mut r11) = accept_pane_stream(&peer).await;
	assert_eq!(id11, 11, "late output for killed pane 10 must not reopen a stream");
	assert!(matches!(read_reply(&mut r11).await, Reply::Output { pane: 11, .. }));
	{
		let open = &lanes.lock().open;
		assert!(!open.contains_key(&Route::Pane(10)), "killed pane 10 must stay closed");
		assert!(open.contains_key(&Route::Pane(11)));
	}

	// A tmux mirror shadow pane (listed in Reply::Tmux::mirrors) keeps its
	// single stream intact across Request::Kill because the daemon ignores it.
	let shadow_view = wire::TmuxView {
		session:     String::from("main"),
		windows:     Vec::new(),
		cols:        80,
		rows:        24,
		status_rows: 1,
		status_top:  false,
		overlays:    Vec::new(),
		mirrors:     vec![20],
	};
	write_reply(&mut daemon_tx, &Reply::Tmux { pane: 11, view: Some(shadow_view) }).await;
	assert!(matches!(read_reply(&mut r11).await, Reply::Tmux { pane: 11, .. }));
	write_reply(&mut daemon_tx, &Reply::Output {
		pane:   20,
		bytes:  Bytes::from_static(b"first"),
		seq:    1,
		credit: 0,
	})
	.await;
	let (id20, mut r20) = accept_pane_stream(&peer).await;
	assert_eq!(id20, 20);
	assert!(matches!(
		read_reply(&mut r20).await,
		Reply::Output { pane: 20, ref bytes, .. } if bytes.as_ref() == b"first"
	));

	write_frame(&mut req_tx, &Request::Kill { pane: 20 }.encode())
		.await
		.expect("kill 20");
	let killed_shadow =
		tokio::time::timeout(TEST_WAIT, read_frame(&mut to_daemon_host, wire::MAX_FRAME))
			.await
			.expect("host shadow kill timeout")
			.expect("host reads shadow kill");
	assert!(matches!(Request::decode(Bytes::from(killed_shadow)), Ok(Request::Kill { pane: 20 })));
	tokio::task::yield_now().await;
	write_reply(&mut daemon_tx, &Reply::Output {
		pane:   20,
		bytes:  Bytes::from_static(b"second"),
		seq:    2,
		credit: 0,
	})
	.await;
	assert!(matches!(
		read_reply(&mut r20).await,
		Reply::Output { pane: 20, ref bytes, .. } if bytes.as_ref() == b"second"
	));
	assert!(lanes.lock().open.contains_key(&Route::Pane(20)));

	drop(daemon_tx);
	drop(req_tx);
	tokio::time::timeout(TEST_WAIT, downstream_task)
		.await
		.expect("downstream join timeout")
		.expect("downstream")
		.expect("downstream ok");
	let _ = tokio::time::timeout(TEST_WAIT, upstream_task).await;
}

#[test]
fn remote_clients_must_say_hello_before_anything_else() {
	let identity =
		Identity { hops: vec![Hop::new("SHA256:k", Method::SshKey, "192.0.2.1", "server", "can")] };
	let mut greeted = false;
	let mut stamp = |payload: &Bytes| {
		let request = Request::decode(payload.clone()).ok();
		stamp(payload.clone(), request.as_ref(), &identity, &mut greeted)
	};
	let whoami = Bytes::from(Request::Whoami { pane: 1 }.encode());
	assert!(stamp(&whoami).is_err(), "no requests before the hello");
	let cli = wire::ClientKind::Cli;
	let claimed = Bytes::from(
		Request::Hello {
			version:  wire::VERSION,
			identity: Some(Identity::local()),
			kind:     cli,
			window:   String::from("2"),
			fresh:    false,
			every:    false,
			native:   true,
		}
		.encode(),
	);
	let heard = stamp(&claimed).expect("hello passes");
	assert_eq!(
		Request::decode(heard),
		Ok(Request::Hello {
			version:  wire::VERSION,
			identity: Some(identity.clone()),
			kind:     cli,
			window:   String::from("2"),
			fresh:    false,
			every:    false,
			native:   false,
		})
	);
	assert_eq!(stamp(&whoami).expect("after the hello"), whoami);
}

#[test]
fn each_refusal_is_logged_with_its_cause_and_key_but_sounds_the_same_to_the_peer() {
	use stencil_sshkey::{PrivateKey, Sshsig, sshsig_data};
	let dir = tempfile::tempdir().expect("tmp");
	let host = NodeKey::load_or_create(dir.path(), HOST_KEYS).expect("host key");
	let pinned = host.fingerprint().to_owned();
	let fresh = || PrivateKey::ed25519("").expect("key");
	let (listed, stranger) = (fresh(), fresh());
	let openssh = |key: &PrivateKey| key.public().to_openssh();
	let fingerprint = |key: &PrivateKey| proof::ssh::fingerprint(key.public());
	let authorized = dir.path().join("authorized_keys");
	std::fs::write(&authorized, openssh(&listed) + "\n").expect("authorized_keys");
	let me = Account::current().expect("an account");
	let rule = |identity: &str| {
		Policy::parse(&format!("[[allow]]\nidentity = \"{identity}\"\nusers = [\"{}\"]\n", me.name))
			.expect("parses")
			.0
	};
	// A signature by the listed key, but over another transcript.
	let signature = listed
		.sign(&sshsig_data(profile::DOMAIN.sshsig_namespace, b"another connection"))
		.expect("signs");
	let forged = Sshsig::new(listed.public(), profile::DOMAIN.sshsig_namespace, signature).to_pem();
	let cases = [
		// Not in authorized_keys, though a rule would let it in.
		(&stranger, rule("*")),
		// In authorized_keys, but no rule lets it in.
		(&listed, rule("SHA256:another-key")),
		// Listed and allowed, but its proof does not verify.
		(&listed, rule("*")),
	];
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.expect("runtime");
	let outcomes = runtime.block_on(async {
		let endpoint = Endpoint::server(
			tls::server_config(&host, &profile::tls(IDLE, true)).expect("config"),
			SocketAddr::from(([127, 0, 0, 1], 0)),
		)
		.expect("bind");
		let addr = endpoint.local_addr().expect("addr");
		let client = Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).expect("client");
		let mut outcomes = Vec::new();
		for (key, policy) in cases {
			let server = Arc::new(Server {
				mode:        Mode::User {
					account: me.clone(),
					policy,
					authorized: authorized.clone(),
					state: dir.path().to_path_buf(),
					forward: Forward::Any,
				},
				host:        String::from("test"),
				connections: Connections {
					gate:  Gate::new(GateOpts {
						max_pending: 1,
						deny_delay: BRIEF_DENY,
						..GateOpts::default()
					}),
					whois: Arc::new(Semaphore::new(1)),
				},
				updates:     Updates { takes: None, restart: Restart::default() },
			});
			let hello = ClientMsg::Hello {
				version:         proto::VERSION,
				user:            Some(me.name.clone()),
				tailscale:       false,
				keys:            vec![openssh(key)],
				prior:           Vec::new(),
				update:          false,
				pair:            None,
				proof:           None,
				compress:        Vec::new(),
				greeting:        None,
				reverse_forward: false,
			};
			let config =
				tls::client_config(vec![pinned.clone()], Arc::default(), &profile::tls(IDLE, true))
					.expect("client config");
			let serve = async {
				let incoming = endpoint.accept().await.expect("a connection");
				preauth(&server, Arriving::from(incoming)).await
			};
			let ask = async {
				let conn = client
					.connect_with(config, addr, "tern")
					.expect("connect")
					.await
					.expect("handshake");
				let (mut send, mut recv) = conn.open_bi().await.expect("stream");
				proto::write_msg(&mut send, &hello).await.expect("hello");
				let mut challenged = false;
				loop {
					match proto::read_server(&mut recv).await.expect("an answer") {
						ServerMsg::Challenge { .. } => {
							challenged = true;
							let proof = ClientMsg::Proof { signature: forged.clone() };
							proto::write_msg(&mut send, &proof).await.expect("proof");
						},
						answer => return (challenged, answer),
					}
				}
			};
			let (served, heard) = tokio::join!(serve, ask);
			let Err(Some(denial)) = served else {
				panic!("not refused with a decision");
			};
			outcomes.push((denial, heard));
		}
		outcomes
	});
	let [(unlisted, first), (unruled, second), (unproven, third)] =
		<[_; 3]>::try_from(outcomes).expect("three attempts");
	// The peer hears the same words whatever the cause (only the
	// challenge, by design, told the last one its key was accepted).
	let denied = ServerMsg::Denied { reason: String::from(proto::DENIED), detail: String::new() };
	assert_eq!([&first.1, &second.1, &third.1], [&denied, &denied, &denied]);
	assert_eq!([first.0, second.0, third.0], [false, false, true]);
	// The log names the key and the check it failed.
	let check = |key: &PrivateKey, authorized: Authorized, rule: bool| KeyCheck {
		algorithm:   Some(String::from("ssh-ed25519")),
		fingerprint: fingerprint(key),
		verdict:     Verdict::Failed { user: me.name.clone(), authorized, rule },
	};
	assert_eq!(unlisted.cause, Cause::NoKey);
	assert_eq!(unlisted.attempt.keys, [check(&stranger, Authorized::Unlisted(authorized), true)]);
	assert_eq!(unruled.cause, Cause::NoKey);
	assert_eq!(unruled.attempt.keys, [check(&listed, Authorized::Listed, false)]);
	assert!(
		matches!(&unproven.cause, Cause::Proof { fingerprint: f, .. } if *f == fingerprint(&listed)),
		"{:?}",
		unproven.cause
	);
	for (denial, key) in [(&unlisted, &stranger), (&unruled, &listed), (&unproven, &listed)] {
		assert!(denial.to_string().contains(&fingerprint(key)), "{denial}");
	}
}

/// A window updates a user's own service over its link: it learns the
/// service's target from the acceptance, resolves the newest build of it
/// on a (fake) build index, and the service downloads, checks and swaps
/// it into its installation, reporting the download, then asks to start
/// again as it. No session starts on such a login.
#[cfg(unix)]
#[test]
fn a_window_updates_a_users_service_over_its_link_from_the_build_index() {
	use sha2::Digest as _;
	use stencil_encoding::hex;
	use stencil_net::pins::KnownHosts;

	use super::super::{
		HostSpec,
		client::{self, Auth, Options},
		proto::Build,
	};
	use crate::update::{self as updates, tests as index};

	let dir = tempfile::tempdir().expect("tmp");
	// The build index, and the installation the service runs from.
	let (name, bytes, install) = index::package(dir.path(), "new");
	let sha = hex::encode(&sha2::Sha256::digest(&bytes));
	let (base, downloads) = index::serve(&name, bytes, &sha);
	// The service: a user's own, letting one key in.
	let host = NodeKey::load_or_create(&dir.path().join("state"), HOST_KEYS).expect("host key");
	let key = stencil_sshkey::PrivateKey::ed25519("").expect("key");
	let key_file = dir.path().join("id_ed25519");
	std::fs::write(&key_file, key.to_openssh()).expect("key file");
	let authorized = dir.path().join("authorized_keys");
	let public = key.public().to_openssh();
	std::fs::write(&authorized, public + "\n").expect("authorized_keys");
	let me = Account::current().expect("an account");
	let policy = Policy::parse(&format!("[[allow]]\nidentity = \"*\"\nusers = [\"{}\"]\n", me.name))
		.expect("parses")
		.0;
	let server = Arc::new(Server {
		mode:        Mode::User {
			account: me.clone(),
			policy,
			authorized,
			state: dir.path().join("state"),
			forward: Forward::Any,
		},
		host:        String::from("test"),
		connections: Connections {
			gate:  Gate::new(GateOpts { max_pending: 4, ..GateOpts::default() }),
			whois: Arc::new(Semaphore::new(1)),
		},
		updates:     Updates {
			takes:   Some(Takes::Build(install.clone())),
			restart: Restart::default(),
		},
	});
	let (bound, addr) = flume::bounded(1);
	let served = Arc::clone(&server);
	let config = tls::server_config(&host, &profile::tls(IDLE, true)).expect("config");
	stencil_thread::Builder::new("test-serve", stencil_thread::Qos::User)
		.spawn(move || {
			let runtime = tokio::runtime::Builder::new_current_thread()
				.enable_all()
				.build()
				.expect("runtime");
			runtime.block_on(async move {
				let endpoint =
					Endpoint::server(config, SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind");
				let _ = bound.send(endpoint.local_addr().expect("addr"));
				accept_loop(served, endpoint, None).await;
			});
		})
		.expect("spawn");
	let addr = addr.recv().expect("the service listens");
	let spec: HostSpec = format!("{}@127.0.0.1:{}", me.name, addr.port())
		.parse()
		.expect("spec");
	let known_hosts = dir.path().join("known_hosts");
	KnownHosts::at(&known_hosts)
		.trust(&spec.authority(), host.fingerprint())
		.expect("pin");
	let options = Options {
		auth: Auth::KeyFile(key_file),
		known_hosts,
		timeout: Duration::from_secs(10),
		window: String::new(),
		every: false,
		pair: None,
		bound: true,
		reverse_forward: true,
		legacy_until: stencil_net::LEGACY_UNTIL,
	};

	// The acceptance says what the service is.
	let service = client::service_of(&spec, &options).expect("the service answers");
	assert_eq!(service.version, crate::VERSION);
	assert_eq!(service.target, updates::target());
	assert!(service.updates && !service.system, "{service:?}");
	assert!(server.updates.restart.exe.lock().is_none(), "nothing asked of it yet");

	// The window resolves the build for that target and sends it.
	let offer = updates::latest(&base, &service.target, None)
		.expect("the index answers")
		.expect("a build");
	let mut seen = Vec::new();
	let installed = client::update_service(&spec, &options, &Build::from(&offer), &mut |d, s| {
		seen.push((d, s));
	});
	assert_eq!(installed, Ok(true));
	assert_eq!(std::fs::read_to_string(install.exe()).expect("exe"), "new");
	assert_eq!(downloads.load(Ordering::SeqCst), 1);
	assert_eq!(seen.last(), Some(&(offer.size, offer.size)), "the download's end was told");
	// It starts again as the build it installed once the window hung up.
	let deadline = Instant::now() + Duration::from_secs(5);
	while server.updates.restart.exe.lock().is_none() && Instant::now() < deadline {
		std::thread::sleep(Duration::from_millis(20));
	}
	assert_eq!(server.updates.restart.exe.lock().as_deref(), Some(install.exe()));
}

/// The system service installs as root no build a client names: it takes
/// only a request to fetch the newest build, and a user's own service only
/// the build its client resolved.
#[cfg(unix)]
#[test]
fn the_system_service_installs_no_build_a_client_names() {
	let dir = tempfile::tempdir().expect("tmp");
	let (_, _, install) = crate::update::tests::package(dir.path(), "new");
	let named = || ClientMsg::Update(Build::default());
	let system = Takes::Newest(install.clone());
	assert!(system.wanted(named()).is_err());
	assert!(matches!(system.wanted(ClientMsg::Fetch), Ok(Wanted::Newest)));
	let user = Takes::Build(install);
	assert!(matches!(user.wanted(named()), Ok(Wanted::Build(_))));
	assert!(user.wanted(ClientMsg::Fetch).is_err());
}

/// How long the services these tests run hold back a denial: as long for
/// every cause, and brief.
const BRIEF_DENY: Duration = Duration::from_millis(50);

/// A user's own service in `dir` letting `listed` in, and its host key.
fn letting_in(dir: &Path, listed: &proof::ssh::Credential) -> (Arc<Server>, NodeKey) {
	forwarding(dir, listed, Forward::Any)
}

/// [`letting_in`], connecting for its logins as `forward` allows.
fn forwarding(
	dir: &Path,
	listed: &proof::ssh::Credential,
	forward: Forward,
) -> (Arc<Server>, NodeKey) {
	let host = NodeKey::load_or_create(dir, HOST_KEYS).expect("host key");
	let authorized = dir.join("authorized_keys");
	std::fs::write(&authorized, listed.openssh() + "\n").expect("authorized_keys");
	let me = Account::current().expect("an account");
	let policy = Policy::parse(&format!("[[allow]]\nidentity = \"*\"\nusers = [\"{}\"]\n", me.name))
		.expect("parses")
		.0;
	let server = Arc::new(Server {
		mode:        Mode::User {
			account: me,
			policy,
			authorized,
			state: dir.to_path_buf(),
			forward,
		},
		host:        String::from("test"),
		connections: Connections {
			gate:  Gate::new(GateOpts {
				max_pending: 4,
				deny_delay: BRIEF_DENY,
				..GateOpts::default()
			}),
			whois: Arc::new(Semaphore::new(1)),
		},
		updates:     Updates { takes: None, restart: Restart::default() },
	});
	(server, host)
}

/// A client's connection to the service at `addr` whose key is
/// `pinned`, offering the bound login.
async fn dial(client: &Endpoint, pinned: &str, addr: SocketAddr) -> Conn {
	let config =
		tls::client_config(vec![pinned.to_owned()], Arc::default(), &profile::tls(IDLE, true))
			.expect("client config");
	let quic = client
		.connect_with(config, addr, "tern")
		.expect("connect")
		.await
		.expect("handshake");
	Conn::from(quic)
}

/// The bound proof `key` makes on `conn` for `user`.
fn bound_proof(conn: &Conn, key: &proof::ssh::Credential, user: &str) -> String {
	let exporter = tls::exporter(conn, &profile::BOUND).expect("exporter");
	let message = profile::bound_transcript(&exporter, user, &key.openssh());
	key.sign(&profile::BOUND, &message).expect("signs")
}

/// A hello asking for `user` offering `keys`, with the bound `proof`
/// and the daemon's hello `greeting`.
fn bound_hello(
	user: &str,
	keys: &[&proof::ssh::Credential],
	proof: String,
	greeting: Option<Bytes>,
) -> ClientMsg {
	ClientMsg::Hello {
		version: proto::VERSION,
		user: Some(user.to_owned()),
		tailscale: false,
		keys: keys.iter().map(|key| key.openssh()).collect(),
		prior: Vec::new(),
		update: false,
		pair: None,
		proof: Some(proof),
		compress: proto::Codec::offers(),
		greeting,
		reverse_forward: false,
	}
}

/// The bound login: a hello carrying the first key's proof over its
/// connection's exporter logs in with nothing more said, no challenge;
/// the same proof replayed on another connection is refused.
#[test]
fn a_bound_proof_logs_in_at_once_and_only_on_its_own_connection() {
	let dir = tempfile::tempdir().expect("tmp");
	let listed =
		proof::ssh::Credential::from_key(stencil_sshkey::PrivateKey::ed25519("").expect("key"));
	let (server, host) = letting_in(dir.path(), &listed);
	let pinned = host.fingerprint().to_owned();
	let me = Account::current().expect("an account").name;
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.expect("runtime");
	runtime.block_on(async {
		let endpoint = Endpoint::server(
			tls::server_config(&host, &profile::tls(IDLE, true)).expect("config"),
			SocketAddr::from(([127, 0, 0, 1], 0)),
		)
		.expect("bind");
		let addr = endpoint.local_addr().expect("addr");
		let client = Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).expect("client");
		let serve = async {
			let incoming = endpoint.accept().await.expect("a connection");
			preauth(&server, Arriving::from(incoming)).await
		};
		let ask = async {
			let conn = dial(&client, &pinned, addr).await;
			assert_eq!(conn.alpn().as_deref(), Some(profile::ALPN_BOUND));
			let proof = bound_proof(&conn, &listed, &me);
			let (mut send, recv) = conn.open_bi().await.expect("stream");
			let hello = bound_hello(&me, &[&listed], proof.clone(), None);
			proto::write_msg(&mut send, &hello).await.expect("hello");
			(conn, send, recv, proof)
		};
		let (served, (_first, _send, _recv, proof)) = tokio::join!(serve, ask);
		assert!(served.is_ok(), "logged in on the hello alone");

		let serve = async {
			let incoming = endpoint.accept().await.expect("a connection");
			preauth(&server, Arriving::from(incoming)).await
		};
		let replay = async {
			let conn = dial(&client, &pinned, addr).await;
			let (mut send, mut recv) = conn.open_bi().await.expect("stream");
			let hello = bound_hello(&me, &[&listed], proof, None);
			proto::write_msg(&mut send, &hello).await.expect("hello");
			proto::read_server(&mut recv).await.expect("an answer")
		};
		let (served, heard) = tokio::join!(serve, replay);
		let Err(Some(denial)) = served else {
			panic!("the replayed proof was not refused with a decision");
		};
		assert!(matches!(denial.cause, Cause::Proof { .. }), "{:?}", denial.cause);
		assert_eq!(heard, ServerMsg::Denied {
			reason: String::from(proto::DENIED),
			detail: String::new(),
		});
	});
}

/// A browser block's connection through the host: the page proxy on the
/// client's machine takes a `CONNECT` carrying its credentials, the host
/// connects to a TCP echo server on its loopback and bytes go round
/// trip; a host whose policy forwards nothing, or whose
/// `authorized_keys` says `no-port-forwarding` of the key, says so in its
/// acceptance, ends the `CONNECT` without an answer (a network error to
/// the engine) and tells a plain `http://` request its reason, and a
/// request without the proxy's credentials is asked for them. With
/// `localhost` on this machine, the same loopback server answers through
/// a host that forwards nothing: the connection stays here.
#[test]
fn a_page_proxy_tunnels_to_a_tcp_server_through_the_host_as_its_policy_allows() {
	use std::net::Ipv4Addr;

	use stencil_encoding::base64::{Engine as _, STANDARD};
	use tokio::{
		io::{AsyncReadExt as _, AsyncWriteExt as _},
		net::{TcpListener, TcpStream},
	};

	use super::super::pages::Tunnels;
	use crate::settings::RemoteLocalhost;

	/// Reads `stream` through its response head's blank line.
	async fn head(stream: &mut TcpStream) -> String {
		let mut read = Vec::new();
		while !read.ends_with(b"\r\n\r\n") {
			let byte = stream.read_u8().await.expect("a response");
			read.push(byte);
		}
		String::from_utf8(read).expect("text")
	}

	let listed =
		proof::ssh::Credential::from_key(stencil_sshkey::PrivateKey::ed25519("").expect("key"));
	let me = Account::current().expect("an account").name;
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.expect("runtime");
	runtime.block_on(async {
		let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
			.await
			.expect("bind");
		let echo_port = echo.local_addr().expect("addr").port();
		tokio::spawn(async move {
			while let Ok((mut socket, _)) = echo.accept().await {
				tokio::spawn(async move {
					let (mut from, mut to) = socket.split();
					let _ = tokio::io::copy(&mut from, &mut to).await;
				});
			}
		});
		// The policy's `forward`, the key's options and what they come to.
		for (policy, options, forward) in [
			(Forward::Any, "", Forward::Any),
			(Forward::Off, "", Forward::Off),
			(Forward::Any, "no-port-forwarding ", Forward::Off),
		] {
			let dir = tempfile::tempdir().expect("tmp");
			let (server, host) = forwarding(dir.path(), &listed, policy);
			std::fs::write(
				dir.path().join("authorized_keys"),
				format!("{options}{}\n", listed.openssh()),
			)
			.expect("authorized_keys");
			let pinned = host.fingerprint().to_owned();
			let endpoint = Endpoint::server(
				tls::server_config(&host, &profile::tls(IDLE, true)).expect("config"),
				SocketAddr::from(([127, 0, 0, 1], 0)),
			)
			.expect("bind");
			let addr = endpoint.local_addr().expect("addr");
			let client = Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).expect("client");
			// The host's side once it accepted the login, as `handle` and
			// `proxy` do.
			let serve = async {
				let incoming = endpoint.accept().await.expect("a connection");
				let Ok(mut admitted) = preauth(&server, Arriving::from(incoming)).await else {
					panic!("not logged in");
				};
				let forward = server.forward(&admitted.authed);
				let accepted = ServerMsg::Accepted {
					identity: admitted.authed.identity.clone(),
					compress: Codec::None,
					service:  Some(server.service(forward != Forward::Off)),
				};
				proto::write_msg(&mut admitted.send, &accepted)
					.await
					.expect("accepted");
				let _ = tunnel::accept(&admitted.conn, forward).await;
			};
			let browse = async {
				let conn = dial(&client, &pinned, addr).await;
				let proof = bound_proof(&conn, &listed, &me);
				let (mut send, mut recv) = conn.open_bi().await.expect("stream");
				let hello = bound_hello(&me, &[&listed], proof, None);
				proto::write_msg(&mut send, &hello).await.expect("hello");
				let ServerMsg::Accepted { service: Some(service), .. } =
					proto::read_server(&mut recv).await.expect("an answer")
				else {
					panic!("not accepted with what the service is");
				};
				assert_eq!(service.forward, forward == Forward::Any, "{forward:?}");
				let tunnels = Arc::new(Tunnels::default());
				tunnels.runs_on(tokio::runtime::Handle::current());
				tunnels.connected(&conn);
				let proxy = tunnels
					.proxy(RemoteLocalhost::Host)
					.expect("the proxy starts");
				assert_eq!(
					tunnels
						.proxy(RemoteLocalhost::Host)
						.expect("the same proxy"),
					proxy,
					"started once"
				);
				let token = STANDARD.encode(format!("{}:{}", proxy.user, proxy.password));
				let connect = |auth: bool| {
					let auth = if auth {
						format!("Proxy-Authorization: Basic {token}\r\n")
					} else {
						String::new()
					};
					format!("CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\n{auth}\r\n")
				};

				let mut stranger = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy.port))
					.await
					.expect("proxy");
				stranger
					.write_all(connect(false).as_bytes())
					.await
					.expect("request");
				let refused = head(&mut stranger).await;
				assert!(refused.starts_with("HTTP/1.1 407 "), "{refused}");

				let mut page = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy.port))
					.await
					.expect("proxy");
				page
					.write_all(connect(true).as_bytes())
					.await
					.expect("request");
				if forward == Forward::Any {
					let answer = head(&mut page).await;
					assert!(answer.starts_with("HTTP/1.1 200 "), "{answer}");
					page
						.write_all(b"ping through the host")
						.await
						.expect("write");
					let mut echoed = [0u8; 21];
					page.read_exact(&mut echoed).await.expect("echo");
					assert_eq!(&echoed, b"ping through the host");
				} else {
					let mut answer = String::new();
					page.read_to_string(&mut answer).await.expect("the end");
					assert_eq!(answer, "", "a refused tunnel ends unanswered");
					let mut plain = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy.port))
						.await
						.expect("proxy");
					plain
						.write_all(
							format!(
								"GET http://127.0.0.1:{echo_port}/ HTTP/1.1\r\nHost: \
								 127.0.0.1:{echo_port}\r\nProxy-Authorization: Basic {token}\r\n\r\n"
							)
							.as_bytes(),
						)
						.await
						.expect("request");
					let mut why = String::new();
					plain.read_to_string(&mut why).await.expect("the reason");
					assert!(why.starts_with("HTTP/1.1 502 "), "{why}");
					assert!(why.contains("forwards no connections"), "{why}");
				}

				let here = tunnels
					.proxy(RemoteLocalhost::ThisMachine)
					.expect("the same proxy");
				assert_eq!(here, proxy, "started once");
				let mut page = TcpStream::connect((Ipv4Addr::LOCALHOST, proxy.port))
					.await
					.expect("proxy");
				page
					.write_all(connect(true).as_bytes())
					.await
					.expect("request");
				let answer = head(&mut page).await;
				assert!(answer.starts_with("HTTP/1.1 200 "), "{forward:?}: {answer}");
				page
					.write_all(b"ping on this machine!")
					.await
					.expect("write");
				let mut echoed = [0u8; 21];
				page.read_exact(&mut echoed).await.expect("echo");
				assert_eq!(&echoed, b"ping on this machine!");
				conn.close(0, b"bye");
			};
			tokio::join!(serve, browse);
		}
	});
}

/// A page's `localhost` address on a remote host loads through a loopback
/// port here that the host connects onward: its first load passes the
/// gate on the files server, which sets the cookie and sends the page on
/// to that port, and from then on a request carrying the cookie reaches
/// the host's server byte for byte, Tern's cookie left out, both ways (an
/// upgraded WebSocket the same), while one without is refused. The
/// address the page reports maps back to the host's.
#[test]
fn a_remote_pages_localhost_loads_from_the_host_only_through_its_gate() {
	use std::net::Ipv4Addr;

	use tokio::{
		io::{AsyncReadExt as _, AsyncWriteExt as _},
		net::{TcpListener, TcpStream},
	};

	use super::super::{origin::Origins, pages::Tunnels};

	const SWITCHING: &str =
		"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";

	/// Reads `stream` through a request or response head's blank line.
	async fn head(stream: &mut TcpStream) -> String {
		let mut read = Vec::new();
		while !read.ends_with(b"\r\n\r\n") {
			let byte = stream.read_u8().await.expect("a response");
			read.push(byte);
		}
		String::from_utf8(read).expect("text")
	}

	let listed =
		proof::ssh::Credential::from_key(stencil_sshkey::PrivateKey::ed25519("").expect("key"));
	let me = Account::current().expect("an account").name;
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.expect("runtime");
	runtime.block_on(async {
		// The host's server confirms the upgrade, then echoes what reached it.
		let echo = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
			.await
			.expect("bind");
		let echo_port = echo.local_addr().expect("addr").port();
		tokio::spawn(async move {
			while let Ok((mut socket, _)) = echo.accept().await {
				tokio::spawn(async move {
					let request = head(&mut socket).await;
					socket
						.write_all(SWITCHING.as_bytes())
						.await
						.expect("upgrade");
					socket
						.write_all(request.as_bytes())
						.await
						.expect("echo request");
					let (mut from, mut to) = socket.split();
					let _ = tokio::io::copy(&mut from, &mut to).await;
				});
			}
		});
		let dir = tempfile::tempdir().expect("tmp");
		let (server, host) = forwarding(dir.path(), &listed, Forward::Local);
		let pinned = host.fingerprint().to_owned();
		let endpoint = Endpoint::server(
			tls::server_config(&host, &profile::tls(IDLE, true)).expect("config"),
			SocketAddr::from(([127, 0, 0, 1], 0)),
		)
		.expect("bind");
		let addr = endpoint.local_addr().expect("addr");
		let client = Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).expect("client");
		let serve = async {
			let incoming = endpoint.accept().await.expect("a connection");
			let Ok(mut admitted) = preauth(&server, Arriving::from(incoming)).await else {
				panic!("not logged in");
			};
			let accepted = ServerMsg::Accepted {
				identity: admitted.authed.identity.clone(),
				compress: Codec::None,
				service:  Some(server.service(true)),
			};
			proto::write_msg(&mut admitted.send, &accepted)
				.await
				.expect("accepted");
			let _ = tunnel::accept(&admitted.conn, server.forward(&admitted.authed)).await;
		};
		let browse = async {
			let conn = dial(&client, &pinned, addr).await;
			let proof = bound_proof(&conn, &listed, &me);
			let (mut send, mut recv) = conn.open_bi().await.expect("stream");
			let hello = bound_hello(&me, &[&listed], proof, None);
			proto::write_msg(&mut send, &hello).await.expect("hello");
			let ServerMsg::Accepted { .. } = proto::read_server(&mut recv).await.expect("an answer")
			else {
				panic!("not accepted");
			};
			let tunnels = Arc::new(Tunnels::default());
			tunnels.runs_on(tokio::runtime::Handle::current());
			tunnels.connected(&conn);
			let route = Origins::route(&tunnels, true, stencil_thread::Wake::default);
			let page = format!("http://localhost:{echo_port}/app?x=1");
			let loaded = route.0.load(&page).expect("forwarded");
			// The gate is on the files server: `/.tern-gate/<secret>/<port>/…`.
			let gated = loaded
				.strip_prefix("http://127.0.0.1:")
				.expect("a loopback port");
			let (files, target) = gated.split_at(gated.find('/').expect("a path"));
			let files: u16 = files.parse().expect("a port");
			let [_, _, _, local, _] = target.splitn(5, '/').collect::<Vec<_>>()[..] else {
				panic!("a gate address: {target}");
			};
			let local: u16 = local.parse().expect("the forwarded port");
			assert_ne!(local, echo_port);
			assert_ne!(local, files);
			assert_eq!(route.0.shown(&loaded).as_deref(), Some(page.as_str()));
			assert_eq!(
				route
					.0
					.shown(&format!("http://127.0.0.1:{local}/next"))
					.as_deref(),
				Some(format!("http://localhost:{echo_port}/next").as_str())
			);
			let ask = |port: u16, path: &str, cookie: &str| {
				format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{cookie}\r\n")
			};

			let mut first = TcpStream::connect((Ipv4Addr::LOCALHOST, files))
				.await
				.expect("connects");
			first
				.write_all(ask(files, target, "").as_bytes())
				.await
				.expect("asks");
			let opened = head(&mut first).await;
			assert!(opened.starts_with("HTTP/1.1 303 "), "{opened}");
			assert!(
				opened.contains(&format!("Location: http://127.0.0.1:{local}/app?x=1\r\n")),
				"{opened}"
			);
			let cookie = opened
				.lines()
				.find_map(|line| line.strip_prefix("Set-Cookie: "))
				.and_then(|c| c.split(';').next())
				.expect("a cookie")
				.to_owned();

			let mut stranger = TcpStream::connect((Ipv4Addr::LOCALHOST, local))
				.await
				.expect("connects");
			stranger
				.write_all(ask(local, "/app?x=1", "").as_bytes())
				.await
				.expect("asks");
			let refused = head(&mut stranger).await;
			assert!(refused.starts_with("HTTP/1.1 403 "), "{refused}");

			let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, local))
				.await
				.expect("connects");
			let headers = "Connection: Upgrade\r\nUpgrade: websocket\r\n";
			let upgrade = ask(local, "/socket", &format!("{headers}Cookie: {cookie}\r\n"));
			socket.write_all(upgrade.as_bytes()).await.expect("asks");
			assert_eq!(head(&mut socket).await, SWITCHING);
			// The host's server hears the request without Tern's cookie.
			let sent = ask(local, "/socket", headers);
			let mut echoed = vec![0u8; sent.len()];
			socket
				.read_exact(&mut echoed)
				.await
				.expect("the host's server heard it");
			assert_eq!(echoed, sent.as_bytes(), "the request reached the host, the secret left out");
			socket.write_all(b"frame").await.expect("writes");
			let mut frame = [0u8; 5];
			socket.read_exact(&mut frame).await.expect("echo");
			assert_eq!(&frame, b"frame");

			conn.close(0, b"bye");
		};
		tokio::join!(serve, browse);
	});
}

/// A bound hello whose first key may not log in has the next one
/// challenged, as without the bound login, and the daemon's hello it
/// carried reaches the session first, the client's later requests
/// behind it.
#[test]
fn a_bound_hello_whose_first_key_is_not_let_in_has_the_next_challenged() {
	let dir = tempfile::tempdir().expect("tmp");
	let fresh =
		|| proof::ssh::Credential::from_key(stencil_sshkey::PrivateKey::ed25519("").expect("key"));
	let (stranger, listed) = (fresh(), fresh());
	let (server, host) = letting_in(dir.path(), &listed);
	let pinned = host.fingerprint().to_owned();
	let me = Account::current().expect("an account").name;
	let greeting = Request::Hello {
		version:  wire::VERSION,
		identity: None,
		kind:     wire::ClientKind::Window,
		window:   String::from("1"),
		fresh:    false,
		every:    false,
		native:   false,
	}
	.encode();
	let runtime = tokio::runtime::Builder::new_current_thread()
		.enable_all()
		.build()
		.expect("runtime");
	let (challenged, heard) = runtime.block_on(async {
		let endpoint = Endpoint::server(
			tls::server_config(&host, &profile::tls(IDLE, true)).expect("config"),
			SocketAddr::from(([127, 0, 0, 1], 0)),
		)
		.expect("bind");
		let addr = endpoint.local_addr().expect("addr");
		let client = Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).expect("client");
		let serve = async {
			let incoming = endpoint.accept().await.expect("a connection");
			let Ok(admitted) = preauth(&server, Arriving::from(incoming)).await else {
				panic!("the challenged key was not let in");
			};
			// What the session hears, until the client finishes.
			let mut heard = Vec::new();
			let lanes = Mutex::new(Lanes::default());
			let Authed { identity, greeting, .. } = admitted.authed;
			let _ = upstream(admitted.recv, greeting, &mut heard, identity, &lanes).await;
			heard
		};
		let ask = async {
			let conn = dial(&client, &pinned, addr).await;
			let proof = bound_proof(&conn, &stranger, &me);
			let (mut send, mut recv) = conn.open_bi().await.expect("stream");
			let hello =
				bound_hello(&me, &[&stranger, &listed], proof, Some(Bytes::from(greeting.clone())));
			proto::write_msg(&mut send, &hello).await.expect("hello");
			let ServerMsg::Challenge { nonce, key, user } =
				proto::read_server(&mut recv).await.expect("an answer")
			else {
				panic!("not challenged");
			};
			let exporter = tls::exporter(&conn, &profile::DOMAIN).expect("exporter");
			let message =
				proof::ssh::transcript(&profile::DOMAIN, &exporter, &nonce, &user, &listed.openssh());
			let signature = listed.sign(&profile::DOMAIN, &message).expect("signs");
			proto::write_msg(&mut send, &ClientMsg::Proof { signature })
				.await
				.expect("proof");
			write_frame(&mut send, &Request::Whoami { pane: 1 }.encode())
				.await
				.expect("a request");
			send.finish().expect("finish");
			(conn, key)
		};
		let (heard, (_conn, key)) = tokio::join!(serve, ask);
		(key, heard)
	});
	assert_eq!(challenged, 1, "the second key was challenged");
	let mut heard = heard.as_slice();
	let mut next = || {
		let frame = runtime
			.block_on(read_frame(&mut heard, wire::MAX_FRAME))
			.expect("a frame");
		Request::decode(Bytes::from(frame)).expect("a request")
	};
	assert!(matches!(next(), Request::Hello { identity: Some(_), .. }), "the hello came first");
	assert_eq!(next(), Request::Whoami { pane: 1 });
}

/// A phone with a fresh key scans a "Connect from mobile" code: a wrong
/// code lets nothing in, the right one authorizes its key once, and from
/// then on it connects without any code (the spent one alone is
/// refused).
#[test]
fn a_fresh_device_pairs_once_with_a_code_and_reconnects_without_it() {
	use stencil_encoding::base64::{Engine as _, URL_SAFE_NO_PAD};
	use stencil_net::pins::KnownHosts;

	use super::super::{
		HostSpec,
		client::{self, Auth, Options},
	};

	let dir = tempfile::tempdir().expect("tmp");
	let state = dir.path().join("state");
	let host = NodeKey::load_or_create(&state, HOST_KEYS).expect("host key");
	let phone = stencil_sshkey::PrivateKey::ed25519("tern@iphone").expect("key");
	let key_file = dir.path().join("id_ed25519");
	std::fs::write(&key_file, phone.to_openssh()).expect("key file");
	let authorized = dir.path().join("ssh/authorized_keys");
	let me = Account::current().expect("an account");
	let server = Arc::new(Server {
		mode:        Mode::User {
			account:    me.clone(),
			policy:     Policy::own_keys(&me.name),
			authorized: authorized.clone(),
			state:      state.clone(),
			forward:    Forward::Any,
		},
		host:        String::from("test"),
		connections: Connections {
			gate:  Gate::new(GateOpts {
				max_pending: 4,
				deny_delay: BRIEF_DENY,
				..GateOpts::default()
			}),
			whois: Arc::new(Semaphore::new(1)),
		},
		updates:     Updates { takes: None, restart: Restart::default() },
	});
	let (bound, addr) = flume::bounded(1);
	let served = Arc::clone(&server);
	let config = tls::server_config(&host, &profile::tls(IDLE, true)).expect("config");
	stencil_thread::Builder::new("test-serve", stencil_thread::Qos::User)
		.spawn(move || {
			let runtime = tokio::runtime::Builder::new_current_thread()
				.enable_all()
				.build()
				.expect("runtime");
			runtime.block_on(async move {
				let endpoint =
					Endpoint::server(config, SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind");
				let _ = bound.send(endpoint.local_addr().expect("addr"));
				accept_loop(served, endpoint, None).await;
			});
		})
		.expect("spawn");
	let addr = addr.recv().expect("the service listens");
	let spec: HostSpec = format!("{}@127.0.0.1:{}", me.name, addr.port())
		.parse()
		.expect("spec");
	let known_hosts = dir.path().join("known_hosts");
	KnownHosts::at(&known_hosts)
		.trust(&spec.authority(), host.fingerprint())
		.expect("pin");
	let options = |pair: Option<String>| Options {
		auth: Auth::KeyFile(key_file.clone()),
		known_hosts: known_hosts.clone(),
		timeout: Duration::from_secs(10),
		window: String::new(),
		every: false,
		pair,
		bound: true,
		reverse_forward: true,
		legacy_until: stencil_net::LEGACY_UNTIL,
	};
	let listed = || {
		std::fs::read_to_string(&authorized).is_ok_and(|text| {
			stencil_sshkey::authorized_keys(&text).any(|e| e.key.blob() == phone.public().blob())
		})
	};
	let now = jiff::Timestamp::now().as_second();
	let offer = pair::mint(&state, now).expect("an offer");

	assert!(client::service_of(&spec, &options(None)).is_err(), "an unknown key");
	let wrong = URL_SAFE_NO_PAD.encode([3; pair::SECRET_LEN]);
	assert!(client::service_of(&spec, &options(Some(wrong))).is_err(), "a wrong code");
	assert!(!listed(), "nothing authorized");
	assert!(pair::pending(&state, &offer.id, now), "the code is still good");

	client::service_of(&spec, &options(Some(offer.secret.clone()))).expect("paired");
	assert!(listed(), "the phone's key is authorized");
	assert!(!pair::pending(&state, &offer.id, now), "the code is spent");

	client::service_of(&spec, &options(None)).expect("reconnects without a code");
	assert!(
		client::service_of(&spec, &options(Some(offer.secret))).is_err(),
		"a spent code is refused, whatever the key"
	);
}

/// A device that pinned a host's legacy Ed25519 key logs in to the host
/// that upgraded since (its old key vouching for its new one) and moves the
/// pin to the new key without asking; past the cutoff the old key vouches
/// for nothing, so the same device is refused until it has moved, and a pin
/// by legacy endpoint id is refused before anything is dialed.
#[cfg(unix)]
#[test]
fn a_device_pinned_to_a_hosts_legacy_key_moves_to_its_new_one() {
	use stencil_net::pins::KnownHosts;

	use super::super::{
		ConnectError, HostSpec,
		client::{self, Auth, Options},
	};

	let dir = tempfile::tempdir().expect("tmp");
	// SAFETY: nextest runs each test in a process of its own; nothing else
	// reads the environment here. Moving the host writes Tern's config.
	unsafe { std::env::set_var(crate::settings::CONFIG_DIR_ENV, dir.path().join("config")) };
	let host = NodeKey::from_seeds(&[5; 32], Some(&[6; 32])).expect("host key");
	let old = host.legacy_id().expect("a legacy key");
	let key = stencil_sshkey::PrivateKey::ed25519("").expect("key");
	let key_file = dir.path().join("id_ed25519");
	std::fs::write(&key_file, key.to_openssh()).expect("key file");
	let authorized = dir.path().join("authorized_keys");
	std::fs::write(&authorized, key.public().to_openssh() + "\n").expect("authorized_keys");
	let me = Account::current().expect("an account");
	let server = Arc::new(Server {
		mode:        Mode::User {
			account: me.clone(),
			policy: Policy::own_keys(&me.name),
			authorized,
			state: dir.path().join("state"),
			forward: Forward::Any,
		},
		host:        String::from("test"),
		connections: Connections {
			gate:  Gate::new(GateOpts { max_pending: 4, ..GateOpts::default() }),
			whois: Arc::new(Semaphore::new(1)),
		},
		updates:     Updates { takes: None, restart: Restart::default() },
	});
	let (bound, addr) = flume::bounded(1);
	let opts = tls::TlsOpts { legacy_until: u64::MAX, ..profile::tls(IDLE, true) };
	let config = tls::server_config(&host, &opts).expect("config");
	stencil_thread::Builder::new("test-serve", stencil_thread::Qos::User)
		.spawn(move || {
			let runtime = tokio::runtime::Builder::new_current_thread()
				.enable_all()
				.build()
				.expect("runtime");
			runtime.block_on(async move {
				let endpoint =
					Endpoint::server(config, SocketAddr::from(([127, 0, 0, 1], 0))).expect("bind");
				let _ = bound.send(endpoint.local_addr().expect("addr"));
				accept_loop(server, endpoint, None).await;
			});
		})
		.expect("spawn");
	let addr = addr.recv().expect("the service listens");
	let spec: HostSpec = format!("{}@127.0.0.1:{}", me.name, addr.port())
		.parse()
		.expect("spec");
	let known_hosts = dir.path().join("known_hosts");
	let known = KnownHosts::at(&known_hosts);
	known
		.trust(&spec.authority(), &old.fingerprint())
		.expect("pin the legacy key");
	let options = |legacy_until| Options {
		auth: Auth::KeyFile(key_file.clone()),
		known_hosts: known_hosts.clone(),
		timeout: Duration::from_secs(10),
		legacy_until,
		..Options::default()
	};

	let refused = client::service_of(&spec, &options(0)).expect_err("past the cutoff");
	assert!(refused.contains("changed"), "{refused}");
	assert_eq!(known.pinned(&spec.authority()), Some(old.fingerprint()), "nothing moved");

	client::service_of(&spec, &options(u64::MAX)).expect("the old key vouches");
	assert_eq!(known.pinned(&spec.authority()), Some(host.id().fingerprint()), "moved");
	client::service_of(&spec, &options(0)).expect("the new key needs no vouching");

	// By legacy endpoint id, past the cutoff: nothing to dial, and why.
	let by_id = HostSpec { host: old.to_string(), port: DEFAULT_PORT, user: None };
	let other = dir.path().join("other_known_hosts");
	KnownHosts::at(&other)
		.trust(&by_id.authority(), &old.fingerprint())
		.expect("pin");
	let error = client::probe(&by_id, &Options { known_hosts: other, ..options(0) })
		.expect_err("a legacy pin past the cutoff");
	assert_eq!(error, ConnectError::LegacyHost { authority: old.to_string() });
}

/// Real local end-to-end test through `preauth`, `tunnel::accept`,
/// `proxy::open_reverse_for_url`, and `tunnel::accept_reverse`:
/// 1. With `reverse_forward: true`, an OAuth callback URL triggers a client
///    loopback listener, the simulated browser hits `127.0.0.1:<port>`, the
///    request traverses the real host `tunnel::accept` into a real host
///    loopback HTTP listener, and the 200 OK body comes back.
/// 2. With `reverse_forward: false`, `proxy::open_reverse_for_url` returns
///    `ErrorKind::Unsupported` immediately instead of hanging.
#[test]
fn reverse_loopback_e2e_through_serve_and_opt_out() {
	use std::net::Ipv4Addr;

	use tokio::net::TcpListener;

	let dir = tempfile::tempdir().expect("tmp");
	let listed =
		proof::ssh::Credential::from_key(stencil_sshkey::PrivateKey::ed25519("").expect("key"));
	let me = Account::current().expect("the current user").name;
	let (server, host) = forwarding(dir.path(), &listed, Forward::Any);
	let pinned = host.fingerprint().to_owned();
	let runtime = tokio::runtime::Builder::new_multi_thread()
		.worker_threads(2)
		.enable_all()
		.build()
		.expect("runtime");
	runtime.block_on(async {
		let endpoint = Endpoint::server(
			tls::server_config(&host, &profile::tls(IDLE, true)).expect("config"),
			SocketAddr::from(([127, 0, 0, 1], 0)),
		)
		.expect("bind");
		let addr = endpoint.local_addr().expect("addr");
		let client = Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0))).expect("client");

		let probe = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
			.await
			.expect("probe port");
		let port = probe.local_addr().expect("addr").port();
		drop(probe);
		let auth_url = format!(
			"https://idp.example/authorize?redirect_uri=http%3A%2F%2F127.0.0.1%3A{port}%2Fcallback&state=xyz"
		);

		// Case 1: client opts in (reverse_forward: true) through real `preauth`,
		// `proxy::open_reverse_for_url`, and `tunnel::accept_reverse`.
		let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
		let serve_enabled = async {
			let incoming = endpoint.accept().await.expect("incoming");
			let Ok(mut admitted) = preauth(&server, Arriving::from(incoming)).await else {
				panic!("not logged in");
			};
			assert!(admitted.authed.reverse_forward);
			let forward = server.forward(&admitted.authed);
			let accepted = ServerMsg::Accepted {
				identity: admitted.authed.identity.clone(),
				compress: Codec::None,
				service:  Some(server.service(forward != Forward::Off)),
			};
			proto::write_msg(&mut admitted.send, &accepted)
				.await
				.expect("accepted");
			let streams = proxy::Streams {
				codec:           admitted.authed.codec,
				forward,
				reverse_forward: admitted.authed.reverse_forward,
			};
			let conn = admitted.conn.clone();
			let accept_task = tokio::spawn(async move {
				let _ = tunnel::accept(&conn, forward).await;
			});
			let opened = tokio::time::timeout(
				Duration::from_secs(5),
				proxy::open_reverse_for_url(
					&admitted.conn,
					streams,
					&auth_url,
					Duration::from_secs(10),
					2,
				),
			)
			.await
			.expect("open_reverse_for_url timed out")
			.expect("open_reverse_for_url ok");
			assert_eq!(opened, Some(port));
			// Non-loopback URLs are ignored without touching the client.
			let ignored = proxy::open_reverse_for_url(
				&admitted.conn,
				streams,
				"https://example.com/login",
				Duration::from_secs(10),
				2,
			)
			.await
			.expect("non-loopback url ok");
			assert_eq!(ignored, None);
			let _ = done_rx.await;
			accept_task.abort();
			admitted.conn.close(0, b"done");
		};
		let browse_enabled = async {
			let conn = dial(&client, &pinned, addr).await;
			let proof = bound_proof(&conn, &listed, &me);
			let (mut send, mut recv) = conn.open_bi().await.expect("stream");
			let ClientMsg::Hello {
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
				..
			} = bound_hello(&me, &[&listed], proof, None)
			else {
				unreachable!();
			};
			let hello = ClientMsg::Hello {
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
				reverse_forward: true,
			};
			proto::write_msg(&mut send, &hello).await.expect("hello");
			let ServerMsg::Accepted { .. } = proto::read_server(&mut recv).await.expect("answer")
			else {
				panic!("not accepted");
			};
			let reverse_task = tokio::spawn(tunnel::accept_reverse(conn.clone()));
			// Wait until the client reverse listener has bound `port`.
			let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
			while TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await.is_ok() {
				assert!(
					tokio::time::Instant::now() < deadline,
					"reverse listener never bound {port}"
				);
				tokio::time::sleep(Duration::from_millis(10)).await;
			}
			let _ = done_tx.send(());
			reverse_task.abort();
			conn.closed().await;
		};
		tokio::join!(serve_enabled, browse_enabled);

		// Case 2: client opts out (reverse_forward: false) — host fails fast
		// with ErrorKind::Unsupported instead of hanging on open_bi().
		let serve_disabled = async {
			let incoming = endpoint.accept().await.expect("incoming");
			let Ok(mut admitted) = preauth(&server, Arriving::from(incoming)).await else {
				panic!("not logged in");
			};
			assert!(!admitted.authed.reverse_forward);
			let forward = server.forward(&admitted.authed);
			let accepted = ServerMsg::Accepted {
				identity: admitted.authed.identity.clone(),
				compress: Codec::None,
				service:  Some(server.service(forward != Forward::Off)),
			};
			proto::write_msg(&mut admitted.send, &accepted)
				.await
				.expect("accepted");
			let streams = proxy::Streams {
				codec:           admitted.authed.codec,
				forward,
				reverse_forward: admitted.authed.reverse_forward,
			};
			let err = tokio::time::timeout(
				Duration::from_secs(2),
				proxy::open_reverse_for_url(
					&admitted.conn,
					streams,
					&auth_url,
					Duration::from_secs(10),
					2,
				),
			)
			.await
			.expect("opt-out must fail immediately")
			.expect_err("opt-out must return Unsupported");
			assert_eq!(err.kind(), io::ErrorKind::Unsupported);
			admitted.conn.close(0, b"done");
		};
		let browse_disabled = async {
			let conn = dial(&client, &pinned, addr).await;
			let proof = bound_proof(&conn, &listed, &me);
			let (mut send, mut recv) = conn.open_bi().await.expect("stream");
			let hello = bound_hello(&me, &[&listed], proof, None);
			proto::write_msg(&mut send, &hello).await.expect("hello");
			let ServerMsg::Accepted { .. } = proto::read_server(&mut recv).await.expect("answer")
			else {
				panic!("not accepted");
			};
			conn.closed().await;
		};
		tokio::join!(serve_disabled, browse_disabled);
	});
}
