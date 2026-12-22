//! Hosts: the machines a window's sessions run on.
//!
//! Every [`Space`](super::Space) belongs to one [`Host`]: this machine
//! ([`LOCAL`], its per-user daemon) or a remote one reached through
//! `tern remote serve` ([`crate::daemon::remote`]). The window attaches to
//! several daemons at once, one [`Client`] each, and keeps every host's
//! sessions, tabs and panes side by side in the one [`Session`].
//!
//! **Ids.** Each daemon hands a window its own block of ids, so two hosts'
//! ids may collide. The session keeps a remote host's ids tagged with its
//! slot in the top byte ([`host_of`]); the local host's slot is 0, so its
//! ids are the daemon's own. Ids travel to a daemon (spawns, input, the
//! published structure) untagged ([`native`]) and come back tagged.
//!
//! **Connecting.** [`Session::add_host`] connects on a worker thread. A
//! host met for the first time stops at [`HostState::Verify`] with its key's
//! fingerprint until the user pins it ([`Session::trust_host`]); once
//! attached, the host's saved structure is adopted and the host is
//! remembered ([`remote::add_host`]) so the next launch reconnects to it
//! ([`Session::restore_hosts`]). A connected client reconnects by itself;
//! its [`LinkState`] shows as [`HostState::Stalled`] while the host is
//! silent, [`HostState::Reconnecting`] once the connection is lost (for as
//! long as it takes) and, when the host refuses for good,
//! [`HostState::Failed`]; in each the user may retry
//! ([`Session::retry_host`]).
//! Reopening an unreachable saved cloud host first asks its recorded provider:
//! paused machines show [`HostState::Resuming`] while waking, running machines
//! retry, and discarded machines are forgotten. An attached cloud host does
//! the same when its link starts reconnecting, leaving the client's reconnect
//! loop to restore the connection. Provider checks are single-flight per host
//! and at least 30 seconds apart. Both handshakes use the same known-hosts pin;
//! changed cloud-provider settings are never guessed around.

use std::{sync::Arc, time::Duration};

#[cfg(native)]
use flume::{Receiver, Sender};
use stencil_term::{Config, Theme};
#[cfg(desktop)]
use stencil_thread::Wake;
use tern_lens::Registry;
use tern_plugins::{
	catalog::Catalog,
	lens::{Lenses, Rules},
	widget::HostWidget,
};
use web_time::Instant;

#[cfg(native)]
use super::{DEFAULT_SPACE, Toast};
use super::{Park, PathBuf, Session, Space};
#[cfg(native)]
use crate::daemon::client::Update;
#[cfg(native)]
use crate::daemon::{
	client::Welcome,
	remote::{self, ConnectError, HostSpec},
};
use crate::daemon::{
	client::{Client, GitLink, LinkState},
	identity::Identity,
	remote::{Service, Upgrade},
	wire::{SharedHost, Viewers},
};

/// The longest wait between two tries to close a window on a remote host
/// ([`Session::close_remote`]).
#[cfg(native)]
const CLOSE_RETRY_MOST: Duration = Duration::from_secs(30);

/// The shortest interval between lifecycle checks for a reconnecting host.
#[cfg(desktop)]
const CLOUD_RESUME_EVERY: Duration = Duration::from_secs(30);

/// A host's slot in the session (the top byte of its tagged ids).
pub type HostId = u8;

/// This machine.
pub const LOCAL: HostId = 0;

/// Where the slot sits in a tagged id.
const SHIFT: u32 = 56;
/// The daemon's own bits of a tagged id.
const NATIVE: u64 = (1 << SHIFT) - 1;

/// The host a tagged space, tab, split or pane id belongs to.
pub fn host_of(id: u64) -> HostId {
	HostId::try_from(id >> SHIFT).unwrap_or(LOCAL)
}

/// Daemon id `id` of host `host`, tagged for the session.
pub(crate) fn tagged(host: HostId, id: u64) -> u64 {
	(u64::from(host) << SHIFT) | (id & NATIVE)
}

/// Tagged id `id` as its daemon knows it.
pub const fn native(id: u64) -> u64 {
	id & NATIVE
}

/// How prose names this machine mid-sentence: "this Mac", "this PC", else
/// "this computer".
pub const THIS_MACHINE: &str = if cfg!(target_os = "macos") {
	"this Mac"
} else if cfg!(windows) {
	"this PC"
} else {
	"this computer"
};

/// [`THIS_MACHINE`] starting a sentence or label.
pub const THIS_MACHINE_LABEL: &str = if cfg!(target_os = "macos") {
	"This Mac"
} else if cfg!(windows) {
	"This PC"
} else {
	"This computer"
};

/// Localized prose name for this machine mid-sentence ("this Mac", "this PC",
/// else "this computer").
pub fn this_machine() -> std::borrow::Cow<'static, str> {
	if cfg!(target_os = "macos") {
		stencil_i18n::tr!("core.machine.this_mac")
	} else if cfg!(windows) {
		stencil_i18n::tr!("core.machine.this_pc")
	} else {
		stencil_i18n::tr!("core.machine.this_computer")
	}
}

/// Localized label for this machine starting a sentence or heading ("This Mac",
/// "This PC", else "This computer").
pub fn this_machine_label() -> std::borrow::Cow<'static, str> {
	if cfg!(target_os = "macos") {
		stencil_i18n::tr!("core.machine.this_mac_label")
	} else if cfg!(windows) {
		stencil_i18n::tr!("core.machine.this_pc_label")
	} else {
		stencil_i18n::tr!("core.machine.this_computer_label")
	}
}

/// Whether host `host`'s programs run on this machine.
///
/// This machine's own,
/// except in a browser tab, whose one host is the machine serving the page
/// (a directory, shell or home there is its daemon's to resolve).
pub const fn on_this_machine(host: HostId) -> bool {
	host == LOCAL && !cfg!(wasm)
}

/// Whether host `host`'s repositories run in this process (git, workers,
/// omp): this machine's, in a build that runs git itself; every other
/// host's run through its link.
pub const fn runs_git_here(host: HostId) -> bool {
	stencil_git::IN_PROCESS && on_this_machine(host)
}

/// Whether `host` (a shell's OSC 7 host) names this machine.
///
/// Its host name,
/// compared case-insensitively, with either side's short name (before the
/// first `.`) accepted too. A browser tab has no machine of its own.
pub fn names_this_machine(host: &str) -> bool {
	[stencil_os::user::host_name(), stencil_os::user::dns_host_name()]
		.into_iter()
		.flatten()
		.any(|me| same_host(host, &me))
}

/// Whether `name` (a shell's OSC 7 host) names the machine host `host`'s shells
/// run on.
///
/// This machine for a window's own daemon, else the machine
/// its daemon's connection reached (the identity chain's last hop) — a
/// browser tab's one host, a remote host.
pub fn names_machine_of(hosts: &[Host], host: HostId, name: &str) -> bool {
	if on_this_machine(host) && names_this_machine(name) {
		return true;
	}
	hosts
		.iter()
		.filter(|h| h.id == host)
		.filter_map(|h| h.link.identity.as_ref()?.hops.last())
		.any(|hop| !hop.host.is_empty() && same_host(name, &hop.host))
}

/// Whether host names `a` and `b` name one machine: equal ignoring case, or
/// one is the other's short name (`box` and `box.lan`).
pub(crate) fn same_host(a: &str, b: &str) -> bool {
	let short = |s: &str| s.split('.').next().unwrap_or(s).to_owned();
	a.eq_ignore_ascii_case(b)
		|| a.eq_ignore_ascii_case(&short(b))
		|| short(a).eq_ignore_ascii_case(b)
}

/// Where a host is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostKind {
	/// This machine.
	Local,
	/// A machine running `tern remote serve`, by its `user@host:port`
	/// address.
	Remote(String),
}

/// A host's connection, as the views show it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostState {
	/// Connecting (first contact, a retry or a relaunch).
	Connecting,
	/// Its cloud provider is waking a paused machine before reconnecting.
	Resuming,
	/// First contact: the host's key (this fingerprint) waits for the user
	/// to pin it (trust on first use).
	Verify(String),
	/// Attached and live.
	Connected,
	/// Attached, but the host has not answered for a few seconds; what the
	/// user types is kept and goes out when it answers.
	Stalled,
	/// The link dropped; the client is reconnecting (this attempt, the last
	/// error).
	Reconnecting {
		/// Attempts so far.
		attempt: u32,
		/// Why the last one failed.
		error:   String,
	},
	/// It could not connect, or gave up reconnecting.
	Failed(String),
}

impl HostState {
	/// One calm word or phrase for the state (tooltips, the popover).
	pub fn describe(&self) -> String {
		match self {
			Self::Connecting => stencil_i18n::tr!("cli.session_hosts.connecting").into_owned(),
			Self::Resuming => stencil_i18n::tr!("cli.session_hosts.resuming").into_owned(),
			Self::Verify(_) => {
				stencil_i18n::tr!("cli.session_hosts.waiting_for_you_to_verify_its_key").into_owned()
			},
			Self::Connected => stencil_i18n::tr!("cli.session_hosts.connected").into_owned(),
			Self::Stalled => {
				stencil_i18n::tr!("cli.session_hosts.no_answer_for_a_few_seconds_typing").into_owned()
			},
			Self::Reconnecting { attempt, .. } => stencil_i18n::tr!(
				"cli.session_hosts.reconnecting_attempt",
				attempt = stencil_i18n::Arg::display(&attempt),
			),
			Self::Failed(error) => {
				stencil_i18n::tr!("cli.session_hosts.disconnected", error = error.as_str())
			},
		}
	}

	/// Whether the user can have it connect again
	/// ([`Session::retry_host`]): it failed, or its link is stalled or
	/// reconnecting.
	pub const fn retryable(&self) -> bool {
		matches!(self, Self::Stalled | Self::Reconnecting { .. } | Self::Failed(_))
	}
}

/// Where a host whose daemon kept nothing opens its first session: a
/// kicked-off project, its session named after it at its folder there
/// ([`Session::open_fresh_at`]).
#[derive(Clone, Debug, PartialEq)]
pub struct Start {
	/// The session's name.
	pub name: String,
	/// The first tab's directory (the daemon expands `~`).
	pub cwd:  PathBuf,
	/// The first tab, when one was sent: its splits and what each pane
	/// runs, in place of one pane at `cwd`.
	pub tab:  Option<StartTab>,
}

/// A tab a host's first session opens with ([`Start::tab`]): a tab sent to
/// a cloud machine, rebuilt there.
#[derive(Clone, Debug, PartialEq)]
pub struct StartTab {
	/// Its splits with what each leaf runs, and its name
	/// ([`Session::build_tab`]).
	pub spec:  super::TabSpec,
	/// What each pane's shell is typed once it starts, in reading order
	/// (`omp --resume '<file>'`); `None`: nothing.
	pub typed: Vec<Option<String>>,
	/// The pane (reading order) that takes focus.
	pub focus: usize,
	/// Its color.
	pub color: Option<super::TabColor>,
}

/// A machine the window's sessions run on.
#[derive(Debug)]
pub struct Host {
	/// Its slot.
	pub id:            HostId,
	/// What the views call it: the display name the user gave it, else the
	/// host name.
	pub name:          String,
	/// Where it is.
	pub kind:          HostKind,
	/// Its connection ([`HostLink`]).
	pub link:          HostLink,
	/// Its id block and published structure ([`HostIds`]).
	pub(super) ids:    HostIds,
	/// The space shown last on it (for switching back to the host).
	pub(super) space:  Option<u64>,
	/// Show its sessions once attached (added from the palette, or the
	/// host the window showed before a relaunch).
	pub(super) show:   Option<Show>,
	/// Where its first session opens when its daemon kept nothing (a
	/// kicked-off project); taken once it attaches.
	pub(super) start:  Option<Start>,
	/// Its repositories' link, kept across its connections: a new one
	/// reattaches it ([`Session::link_git`]).
	pub(super) git:    Option<GitLink>,
	/// Its plugins ([`HostPlugins`]).
	pub plugins:       HostPlugins,
	/// The settings shared by terminal restores while the host's inputs agree.
	mirror_config:     Option<Arc<Config>>,
	/// How to reach it (remote hosts).
	#[cfg(native)]
	pub(super) spec:   Option<HostSpec>,
	/// Whether [`Self::name`] is a display name the user gave it (kept over
	/// the name its identity suggests).
	#[cfg(native)]
	pub(super) named:  bool,
	/// The window key its daemon took this window as, as its last welcome
	/// said (remote hosts): it may hand the window sessions it kept under
	/// another key ([`Session::connect_host`], [`Session::close_remote`]).
	#[cfg(native)]
	pub(super) key:    Option<String>,
	/// The window of its own the user chose for this window to show there
	/// ([`Session::show_host_window`]): asked for over [`Self::key`] and
	/// this window's own key, and never closed with this window (another
	/// window, there or elsewhere, owns it).
	#[cfg(native)]
	pub(super) picked: Option<String>,
	/// Its daemon kept no sessions for the window key it took this window
	/// as when it last attached, so the window opened a new session there
	/// (remote hosts): Add remote host then offers the host's running
	/// windows instead (`view::picker::offer_host_windows`).
	#[cfg(native)]
	pub new_session:   bool,
	/// A reconnecting cloud host's lifecycle worker and displayed link.
	#[cfg(desktop)]
	cloud_resume:      CloudResume,
	/// Its last connection attempt failed in a way setting the machine up
	/// over SSH may fix (no answer, refused, nothing to log in with): the
	/// Add remote host dialog offers that.
	pub settable:      bool,
	/// Its last connection attempt was refused because the host presented
	/// this key (`SHA256:…`) instead of the pinned one: the user may trust it.
	pub changed_key:   Option<String>,
	/// What its Tern service is, standing in for what its link heard
	/// (automation: goldens show a host's version without a network).
	pub(super) staged: Option<Service>,
	/// Its own host preferences, once the Settings screen asked for them
	/// (remote hosts; [`Session::ask_host_prefs`]).
	pub prefs:         Option<super::host_prefs::HostPrefs>,
	/// The hosts its machine saved and shares, as its daemon last said
	/// them (remote hosts; [`Session::shared_hosts`]).
	pub(super) shared: Vec<SharedHost>,
}

/// What closing the window for good does to the programs of each host it
/// shows blocks of ([`Session::close_fate`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CloseFate {
	/// The hosts whose programs end.
	pub ends:    Vec<HostId>,
	/// The hosts whose programs run on: another window holds them there.
	pub stays:   Vec<HostId>,
	/// Who holds them, by name ([`Viewers::keeping`]).
	pub keeping: Vec<String>,
	/// Who has some that end on screen, by name ([`Viewers::losing`]).
	pub losing:  Vec<String>,
}

impl CloseFate {
	/// Whether it ends programs, or takes them from someone, that `said`
	/// did not.
	pub fn exceeds(&self, said: &Self) -> bool {
		self.ends.iter().any(|host| !said.ends.contains(host))
			|| self.losing.iter().any(|who| !said.losing.contains(who))
	}
}

/// What to show once a host attaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Show {
	/// The session and tab its saved structure showed.
	Saved,
	/// This session (daemon id), then its tab (daemon id).
	#[cfg_attr(
		wasm,
		expect(dead_code, reason = "only a relaunch reconnecting remote hosts shows one")
	)]
	At(u64, Option<u64>),
}

/// A host's connection: its state, its daemon client and who acts there.
#[derive(Debug)]
pub struct HostLink {
	/// Window-local authorization boundary. A reconnect to the same daemon is
	/// still a new grant scope.
	pub(crate) incarnation: u64,
	/// Its connection.
	pub state:              HostState,
	/// When its link tries again while [`HostState::Reconnecting`]: the
	/// client waits out its backoff after reporting an attempt
	/// ([`retry_wait`]); `None` otherwise. Once past, an attempt is under
	/// way.
	pub retry_at:           Option<Instant>,
	/// Who acts there: the identity chain the daemon reported.
	pub identity:           Option<Identity>,
	/// A round trip standing in for its link's (automation: an in-process
	/// daemon's link has none; goldens set one to show predictive echo).
	pub(super) rtt:         Option<Duration>,
	/// From when its programs' output is held back, as if the link stalled
	/// (automation: goldens show typing whose echo is still on its way).
	pub(super) held:        Option<Instant>,
	/// Its daemon; `None` while connecting, after a failure or (local)
	/// without a daemon.
	pub(super) client:      Option<Client>,
}

/// A host's id block and the structure the window last published there.
#[derive(Debug)]
pub(super) struct HostIds {
	/// The next id of its block (daemon numbering).
	pub(super) next:      u64,
	/// The structure last published to its daemon (JSON).
	pub(super) published: String,
	/// What this window knows of the structure its daemon keeps: the edits
	/// it publishes go in over that one ([`super::layout_sync`]).
	pub(super) sync:      super::layout_sync::LayoutSync,
}

/// A host's plugins: its catalog, lens claims and widgets.
#[derive(Debug)]
pub struct HostPlugins {
	/// Its plugins, as its daemon (or, for this machine without one, the
	/// window's own host runtime) reported them.
	pub catalog:       Catalog,
	/// Its plugins' lens claims, shared with every screen mirroring one of
	/// its panes and updated in place when its catalog changes.
	pub(super) rules:  Rules,
	/// The lenses its mirrored screens run: its claims, then the built-in
	/// lenses the window leaves on.
	pub(super) lenses: Arc<Lenses>,
	/// Bumped whenever its catalog changes.
	pub version:       u64,
	/// The widgets its plugins' host halves offer the widget bar, with
	/// what each shows now, as its daemon (or, for this machine without one,
	/// the window's own host runtime) last told.
	pub widgets:       Vec<HostWidget>,
	/// Its plugins' own icons, drawable while it has them.
	icons:             tern_surface::icons::PackageIcons,
}

impl HostLink {
	/// A link in `state` with no daemon attached yet; `identity`: who acts
	/// there, when known before its daemon says.
	const fn new(state: HostState, identity: Option<Identity>) -> Self {
		Self { state, incarnation: 0, retry_at: None, identity, rtt: None, held: None, client: None }
	}

	/// Its daemon's client while attached.
	pub const fn client(&self) -> Option<&Client> {
		self.client.as_ref()
	}

	/// Whether its daemon is attached.
	pub(super) const fn attached(&self) -> bool {
		self.client.is_some()
	}

	/// Whether its last connection attempt failed.
	pub(super) const fn failed(&self) -> bool {
		matches!(self.state, HostState::Failed(_))
	}

	/// Whether it is on its way: connecting (or resuming) with no daemon
	/// attached yet.
	const fn arriving(&self) -> bool {
		self.client.is_none() && matches!(self.state, HostState::Connecting | HostState::Resuming)
	}

	/// Its round trip: the one stood in for it, else its client's measured
	/// one.
	fn round_trip(&self) -> Option<Duration> {
		self.rtt.or_else(|| self.client.as_ref()?.rtt())
	}

	/// Holds its output back once `after` has passed from now (`None`:
	/// releases it), as if the link stalled.
	fn hold(&mut self, after: Option<Duration>) {
		self.held = after.map(|after| Instant::now() + after);
	}

	/// Whether its output is held back at `now`.
	fn holds(&self, now: Instant) -> bool {
		self.held.is_some_and(|at| now >= at)
	}

	/// Attaches `client`, whose daemon reported `identity`: connected, and a
	/// client it replaces detached.
	pub(super) fn attach(&mut self, client: Client, identity: Identity) {
		self.incarnation += 1;
		self.identity = Some(identity);
		self.state = HostState::Connected;
		if let Some(old) = self.client.replace(client) {
			old.detach();
		}
	}

	/// Its daemon went away: its client goes, and a remote link that had
	/// not failed already failed as closed (a retry reattaches it).
	pub(super) fn lose(&mut self, remote: bool) {
		self.incarnation += 1;
		self.client = None;
		if remote && !self.failed() {
			self.state = HostState::Failed(
				stencil_i18n::tr!("cli.session_hosts.the_connection_closed").into_owned(),
			);
		}
	}

	/// Has its client hold what is typed into its panes while the link is
	/// lost (stalled, reconnecting or failed: the views count it and offer
	/// to drop it), and send it once the link is back.
	fn hold_input(&self) {
		if let Some(client) = &self.client {
			client.hold_input(self.state.retryable());
		}
	}

	/// Puts it in `state`, with no retry scheduled.
	#[cfg(native)]
	fn set_state(&mut self, state: HostState) {
		self.state = state;
		self.retry_at = None;
	}

	/// Has a reconnecting link try again `after` from now; false when it is
	/// not reconnecting.
	#[cfg(native)]
	fn retry_in(&mut self, after: Duration) -> bool {
		if !matches!(self.state, HostState::Reconnecting { .. }) {
			return false;
		}
		self.retry_at = Some(Instant::now() + after);
		true
	}

	/// The client ended its backoff: the next attempt starts now. False when
	/// it waited for none.
	#[cfg(native)]
	fn retry_now(&mut self) -> bool {
		if self.retry_at.is_none() {
			return false;
		}
		self.retry_at = Some(Instant::now());
		true
	}
}

impl HostIds {
	/// A block whose next id is `next`, with nothing published yet.
	fn new(next: u64) -> Self {
		Self { next, published: String::new(), sync: super::layout_sync::LayoutSync::default() }
	}

	/// Hands out the next id of its block (daemon numbering).
	pub(super) const fn take(&mut self) -> u64 {
		let id = self.next;
		self.next += 1;
		id
	}

	/// Its daemon's welcome said its block goes on from `next`: ids the
	/// window handed out already stay taken.
	pub(super) fn continue_at(&mut self, next: u64) {
		self.next = self.next.max(next);
	}

	/// Its daemon's welcome kept structure `kept` (JSON) for this window,
	/// which made `own` of it: both are what the daemon holds now.
	pub(super) fn welcomed(&mut self, kept: String, own: String) {
		self.sync.welcomed(kept.clone(), own);
		self.published = kept;
	}

	/// Whether its daemon holds structure `json` already: the window
	/// published it last, or it is what the window made of the welcome's.
	pub(super) fn holds(&self, json: &str) -> bool {
		json == self.published || self.sync.as_welcomed(json)
	}

	/// Sends structure `json` to its daemon through `client` when it is not
	/// the one published last: as an edit over the structure the daemon
	/// last kept when it swaps layouts ([`Client::swaps_layouts`]; refused
	/// when another client's came in first, which the window makes its
	/// edit again over as it takes it), else whole.
	pub(super) fn publish(&mut self, client: &Client, json: String) {
		if json == self.published {
			return;
		}
		if client.swaps_layouts() {
			let edit = client.publish_over(self.sync.revision, json.clone());
			self.sync.sent(edit, json.clone());
		} else {
			client.publish(json.clone());
		}
		self.published = json;
	}

	/// The window took another client's structure at `revision` and makes
	/// `own` of it: what it would publish now, so nothing goes back.
	pub(super) fn took(&mut self, revision: u64, own: String) {
		self.sync.took(revision, own.clone());
		self.published = own;
	}

	/// The window took another client's structure `json` at `revision` and
	/// made its own edits again over it: they go out with the next publish.
	pub(super) fn rebased(&mut self, revision: u64, json: String) {
		self.sync.took(revision, json);
		self.published.clear();
	}
}

impl HostPlugins {
	/// No plugins yet: its screens run the built-in lenses `builtin` leaves
	/// on.
	fn new(builtin: Registry) -> Self {
		let rules = Rules::default();
		Self {
			lenses: Lenses::mirror(rules.clone(), builtin),
			rules,
			catalog: Catalog::default(),
			version: 0,
			widgets: Vec::new(),
			icons: tern_surface::icons::PackageIcons::default(),
		}
	}

	/// Makes `catalog` its own: its lens claims follow at once and its
	/// version bumps. False when it is its catalog already.
	pub(super) fn change_catalog(&mut self, catalog: Catalog) -> bool {
		if self.catalog == catalog {
			return false;
		}
		self.rules.set(catalog.clone());
		self.icons.set(catalog.icons());
		self.catalog = catalog;
		self.version += 1;
		true
	}
}

impl Host {
	/// The name its address gives it ([`HostSpec::name`]), which a blank
	/// rename goes back to; `None` for this machine.
	#[cfg(native)]
	pub fn own_name(&self) -> Option<String> {
		self.spec.as_ref().map(HostSpec::name)
	}

	/// This machine, before its daemon attaches; ids start at `next`, and
	/// its screens run the built-in lenses `builtin` leaves on.
	pub(super) fn local(next: u64, builtin: Registry) -> Self {
		Self {
			mirror_config: None,
			plugins: HostPlugins::new(builtin),
			id: LOCAL,
			name: crate::daemon::identity::hostname(),
			kind: HostKind::Local,
			link: HostLink::new(HostState::Connected, Some(Identity::local())),
			ids: HostIds::new(next),
			space: None,
			show: None,
			start: None,
			git: None,
			#[cfg(native)]
			spec: None,
			#[cfg(native)]
			named: false,
			#[cfg(native)]
			key: None,
			#[cfg(native)]
			picked: None,
			#[cfg(native)]
			new_session: false,
			#[cfg(desktop)]
			cloud_resume: CloudResume::default(),
			settable: false,
			changed_key: None,
			staged: None,
			prefs: None,
			shared: Vec::new(),
		}
	}

	/// The settings for restoring this host's terminals with the window's
	/// current look.
	pub(super) fn mirror_config(&mut self, theme: &Theme, scrollback: usize) -> Arc<Config> {
		if let Some(config) = &self.mirror_config
			&& config.scrollback_lines == scrollback
			&& &config.theme == theme
			&& config.lenses.as_ref().is_some_and(|lenses| {
				std::ptr::addr_eq(Arc::as_ptr(lenses), Arc::as_ptr(&self.plugins.lenses))
			}) {
			return Arc::clone(config);
		}
		let config =
			Arc::new(super::profile::config(*theme, scrollback, self.plugins.lenses.clone()));
		self.mirror_config = Some(Arc::clone(&config));
		config
	}

	/// Whether it is this machine.
	pub const fn is_local(&self) -> bool {
		self.id == LOCAL
	}

	/// What its Tern service said it is when its link last logged in
	/// ([`Client::service`]); `None` for this machine and while not
	/// attached.
	pub fn service(&self) -> Option<Service> {
		if self.is_local() {
			return None;
		}
		self
			.staged
			.clone()
			.or_else(|| self.link.client().and_then(Client::service))
	}

	/// How to update it, while attached and running a Tern older than this
	/// one, or any this development build could update
	/// ([`Service::upgrade`]).
	pub fn upgrade(&self) -> Option<Upgrade> {
		self.service()?.upgrade(crate::release())
	}

	/// The hosts its machine saved and shares, as its daemon last said them
	/// (none for this machine).
	pub fn shared(&self) -> &[SharedHost] {
		&self.shared
	}

	/// Its address (`user@host:port`), empty for this machine.
	pub fn address(&self) -> &str {
		match &self.kind {
			HostKind::Local => "",
			HostKind::Remote(address) => address,
		}
	}
}

/// The remote session a window showed, as the local daemon keeps it for
/// the next launch.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct Shown {
	/// The host's address.
	pub host:  String,
	/// The session (daemon id).
	pub space: u64,
	/// The tab (daemon id).
	pub tab:   Option<u64>,
}

/// A host another host's machine saved and shares, for this window to
/// connect to as well ([`Session::shared_hosts`]).
#[cfg(native)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offered {
	/// The remote host whose machine shares it.
	pub from:    HostId,
	/// Its address (`user@host:port`).
	pub address: String,
	/// What that machine calls it, else its host name.
	pub name:    String,
}

/// Why a window asks to reconnect saved remote hosts once its local daemon
/// settles.
#[cfg(native)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum RestoreIntent {
	/// A launch's primary window (`attach_daemon` without predecessor keys).
	#[default]
	Launch,
	/// An explicitly restored window (restart replacement or `Open::Restore`).
	Restore,
	/// An explicitly fresh desktop window (`Open::New`, Linux `Open::Launch`).
	Fresh,
	/// Quick Terminal (`Open::Quick`): local-only unless it had a saved remote
	/// foreground session.
	Quick,
}

/// Remote hosts to reconnect to at the next wake (a relaunch).
#[cfg(native)]
#[derive(Clone, Debug, Default)]
pub(super) struct Restore {
	/// Why this window asks to restore remote hosts.
	pub intent: RestoreIntent,
	/// The remote session the window showed last, to show again.
	pub shown:  Option<Shown>,
	/// Narrow restoration to one saved host address (e.g. a Quick Terminal
	/// resuming its saved remote foreground).
	pub only:   Option<String>,
}

/// How long a remote client waits before reconnect attempt `attempt`
/// ([`stencil_net::live::backoff`]: the client draws its own jitter, so
/// this is its wait give or take a fifth).
#[cfg(native)]
fn retry_wait(attempt: u32) -> Duration {
	stencil_net::live::backoff(attempt)
}

/// A browser tab's link never reconnects on its own.
#[cfg(wasm)]
const fn retry_wait(_attempt: u32) -> Duration {
	Duration::ZERO
}

/// When a link reporting `link` at `now` tries again: after its wait while
/// it reconnects, else never.
fn retry_at(link: &LinkState, now: Instant) -> Option<Instant> {
	match link {
		LinkState::Reconnecting { attempt, .. } => Some(now + retry_wait(*attempt)),
		_ => None,
	}
}

/// The displayed state of a link, without a lifecycle worker's overlay.
fn link_state(link: LinkState) -> HostState {
	match link {
		LinkState::Connected => HostState::Connected,
		LinkState::Stalled => HostState::Stalled,
		LinkState::Reconnecting { attempt, error } => HostState::Reconnecting { attempt, error },
		LinkState::Failed(error) => HostState::Failed(error),
	}
}

/// Whether to check a reconnecting host's saved cloud machine. An unknown
/// record is resolved on the worker; a known non-cloud host never resumes.
#[cfg(desktop)]
fn cloud_resume_due(
	cloud_record: Option<bool>,
	in_flight: bool,
	last_attempt: Option<Instant>,
	link: &LinkState,
	now: Instant,
) -> bool {
	cloud_record != Some(false)
		&& !in_flight
		&& matches!(link, LinkState::Reconnecting { .. })
		&& last_attempt.is_none_or(|last| now.duration_since(last) >= CLOUD_RESUME_EVERY)
}

/// Lifecycle worker ownership is separate from its display: a connected link
/// clears the overlay immediately, but cannot start another concurrent worker.
#[cfg(desktop)]
#[derive(Debug, Default)]
struct CloudResume {
	in_flight:    Option<Instant>,
	last_attempt: Option<Instant>,
	reconnecting: bool,
	resuming:     bool,
	pending:      Option<HostState>,
}

#[cfg(desktop)]
impl CloudResume {
	fn link_changed(&mut self, link: LinkState) -> HostState {
		self.reconnecting = matches!(link, LinkState::Reconnecting { .. });
		let state = link_state(link);
		if !self.reconnecting {
			self.resuming = false;
			self.pending = None;
		}
		if self.resuming && self.in_flight.is_some() {
			self.pending = Some(state);
			HostState::Resuming
		} else {
			state
		}
	}

	fn resuming(&mut self, started: Instant, state: &mut HostState) {
		if self.in_flight != Some(started) || !self.reconnecting {
			return;
		}
		self.resuming = true;
		if *state != HostState::Resuming {
			self.pending = Some(std::mem::replace(state, HostState::Resuming));
		}
	}

	fn finish(&mut self, started: Instant, state: &mut HostState) -> bool {
		if self.in_flight != Some(started) {
			return false;
		}
		self.in_flight = None;
		self.resuming = false;
		if let Some(pending) = self.pending.take() {
			*state = pending;
		}
		true
	}
}

/// Carried by the attempt, not the host: a restore can finish after a user
/// action.
#[cfg(native)]
#[derive(Clone, Copy)]
enum ConnectReason {
	Restore,
	SwitchWindow,
	Explicit,
}

/// A connection attempt's outcome, from its worker thread.
#[cfg(native)]
enum Attempt {
	/// A finished handshake.
	Finished {
		host:   HostId,
		reason: ConnectReason,
		result: Result<(Client, Welcome), ConnectError>,
	},
	/// A finished handshake with a "Connect from mobile" code, to the host
	/// it calls `name`.
	Paired { host: HostId, result: Result<(Client, Welcome), ConnectError>, name: String },
	/// The provider is waking the paused machine.
	#[cfg(hosts)]
	Resuming { host: HostId, started: Option<Instant> },
	/// A lifecycle check finished; the client still owns reconnecting.
	#[cfg(hosts)]
	ResumeFinished {
		host:    HostId,
		started: Instant,
		result:  Result<Option<ResumeAction>, String>,
	},
	/// The provider no longer has this machine.
	#[cfg(hosts)]
	Gone { host: HostId, started: Option<Instant> },
}

/// The channel connection workers report on.
#[cfg(native)]
pub(super) struct Attempts {
	/// Cloned into each worker.
	tx: Sender<Attempt>,
	/// Drained by [`Session::poll`].
	rx: Receiver<Attempt>,
}

#[cfg(native)]
impl Default for Attempts {
	fn default() -> Self {
		let (tx, rx) = flume::unbounded();
		Self { tx, rx }
	}
}

impl Session {
	/// Every host, this machine first.
	pub fn hosts(&self) -> &[Host] {
		&self.hosts
	}

	/// Host `id`.
	pub fn host(&self, id: HostId) -> Option<&Host> {
		self.hosts.iter().find(|h| h.id == id)
	}

	/// What closing this window for good ([`Self::close_window`]) does now:
	/// a host's programs end unless another window holds them, as its
	/// daemon last said ([`Client::viewers`]), or the user picked that
	/// window of the host to show here.
	pub fn close_fate(&self) -> CloseFate {
		let mut fate = CloseFate::default();
		for host in &self.hosts {
			if !self.panes.iter().any(|p| host_of(p.id) == host.id) {
				continue;
			}
			let viewers: Viewers = host.link.client().map(Client::viewers).unwrap_or_default();
			#[cfg(native)]
			let picked = host.picked.is_some();
			#[cfg(not(native))]
			let picked = false;
			if picked || !viewers.keeping.is_empty() {
				fate.stays.push(host.id);
				fate.keeping.extend(viewers.keeping);
			} else {
				fate.ends.push(host.id);
				fate.losing.extend(viewers.losing);
			}
		}
		for names in [&mut fate.keeping, &mut fate.losing] {
			names.sort_unstable();
			names.dedup();
		}
		fate
	}

	/// Where host `id` moves one place up (`up`) or down among the remote
	/// hosts: the neighbour's index in [`Self::hosts`], `None` at the ends
	/// and for this machine.
	fn host_neighbor(&self, id: HostId, up: bool) -> Option<usize> {
		if id == LOCAL {
			return None;
		}
		let at = self.hosts.iter().position(|h| h.id == id)?;
		let to = if up { at.checked_sub(1)? } else { at + 1 };
		self.hosts.get(to).filter(|h| !h.is_local()).map(|_| to)
	}

	/// Whether remote host `id` can move one place up (`up`) or down.
	pub fn can_move_host(&self, id: HostId, up: bool) -> bool {
		self.host_neighbor(id, up).is_some()
	}

	/// Host `id`, mutably.
	pub(super) fn host_mut(&mut self, id: HostId) -> Option<&mut Host> {
		self.hosts.iter_mut().find(|h| h.id == id)
	}

	/// Whether remote host `address` says in a notice that it cannot be
	/// reached or that its connection dropped: the `host_notices` setting
	/// on, and the host not quieted ([`Self::host_quiet`]).
	pub fn host_notices(&self, address: &str) -> bool {
		self.settings.host_notices && !self.host_quiet(address)
	}

	/// Whether remote host `address`'s notices are quieted (the
	/// `quiet_hosts` setting).
	pub fn host_quiet(&self, address: &str) -> bool {
		self.settings.quiet_hosts.iter().any(|q| q == address)
	}

	/// Quiets remote host `address`'s notices (`quiet`) or lets them show
	/// again, and saves the settings.
	pub fn set_host_quiet(&mut self, address: &str, quiet: bool) {
		if set_listed(&mut self.settings.quiet_hosts, address, quiet) {
			self.save_settings();
		}
	}

	/// Whether saved host `address` stays private to this machine: the
	/// devices that connect here are not offered it (the `private_hosts`
	/// setting).
	pub fn host_private(&self, address: &str) -> bool {
		self.settings.private_hosts.iter().any(|p| p == address)
	}

	/// Keeps saved host `address` private to this machine (`private`) or
	/// shares it again with the devices that connect here, and saves the
	/// settings.
	pub fn set_host_private(&mut self, address: &str, private: bool) {
		if set_listed(&mut self.settings.private_hosts, address, private) {
			self.save_settings();
		}
	}

	/// Has host `id`'s machine share `hosts` as if its daemon said them
	/// (automation: an in-process daemon shares nothing of its own).
	pub fn set_host_shared(&mut self, id: HostId, hosts: Vec<SharedHost>) {
		self.hear_shared_hosts(id, hosts);
	}

	/// Host `id`'s daemon said the hosts its machine saved and shares.
	pub(super) fn hear_shared_hosts(&mut self, id: HostId, hosts: Vec<SharedHost>) {
		if let Some(host) = self.host_mut(id).filter(|h| !h.is_local())
			&& host.shared != hosts
		{
			host.shared = hosts;
			self.touch();
		}
	}

	/// Opens remote host `id`'s first session at `start` (a kicked-off
	/// project) when its daemon kept nothing, instead of the default
	/// session at home; set before the host attaches.
	pub fn open_fresh_at(&mut self, id: HostId, start: Start) {
		if let Some(host) = self.host_mut(id).filter(|h| !h.is_local()) {
			host.start = Some(start);
		}
	}

	/// Whether the session is headless (no saved state, nothing looked up
	/// on the network).
	pub const fn is_ephemeral(&self) -> bool {
		self.ephemeral
	}

	/// Whether sessions run on a host other than this machine.
	pub fn spans_hosts(&self) -> bool {
		self.spaces.iter().any(|s| host_of(s.id) != LOCAL)
	}

	/// Whether the views name `host` (the tab list's heads, the palette, the
	/// host popover): a remote host always, this machine only while
	/// sessions run on another host too ([`Self::spans_hosts`]).
	pub fn named(&self, host: &Host) -> bool {
		!host.is_local() || self.spans_hosts()
	}

	/// The host the current space runs on.
	pub fn current_host(&self) -> HostId {
		host_of(self.space)
	}

	/// The remote host a relaunch reconnects to: one on its way
	/// ([`Self::arriving`]), else one the window showed before the relaunch
	/// whose connection failed before it attached (the phone's welcome keeps
	/// naming it, with Retry, rather than falling back to how to connect a
	/// computer).
	pub fn returning(&self) -> Option<&Host> {
		self.arriving().or_else(|| {
			self
				.hosts
				.iter()
				.find(|h| !h.is_local() && !h.link.attached() && h.show.is_some() && h.link.failed())
		})
	}

	/// The remote host whose sessions the window waits for: one connecting
	/// (or resuming) without having attached since launch, preferably the
	/// one whose sessions show once it attaches (the one the window showed
	/// before a relaunch, or one just added). `None` while none is on its
	/// way.
	pub fn arriving(&self) -> Option<&Host> {
		let on_its_way = |h: &&Host| !h.is_local() && h.link.arriving();
		self
			.hosts
			.iter()
			.filter(on_its_way)
			.find(|h| h.show.is_some())
			.or_else(|| self.hosts.iter().find(on_its_way))
	}

	/// The host pane `id` runs on, when it is remote (the views mark it).
	pub fn remote_host_of(&self, id: u64) -> Option<&Host> {
		self.host(host_of(id)).filter(|h| !h.is_local())
	}

	/// Pane `id`'s smoothed round-trip time, for a remote pane with a live
	/// link (predictive echo), or the one [`Self::set_host_rtt`] stood in.
	pub fn pane_rtt(&self, id: u64) -> Option<Duration> {
		self.host_rtt(host_of(id))
	}

	/// Host `id`'s measured round-trip time, or its automation override.
	pub fn host_rtt(&self, id: HostId) -> Option<Duration> {
		self.host(id).filter(|h| !h.is_local())?.link.round_trip()
	}

	/// Stands `rtt` in for remote host `id`'s link round trip (`None`: the
	/// link's own again). Automation: an in-process daemon has no link, so
	/// goldens set one to show predictive echo.
	pub fn set_host_rtt(&mut self, id: HostId, rtt: Option<Duration>) {
		if let Some(host) = self.host_mut(id).filter(|h| !h.is_local()) {
			host.link.rtt = rtt;
			self.touch();
		}
	}

	/// Holds back remote host `id`'s output once `after` has passed (what
	/// is already on its way lands first), as if its link stalled: what its
	/// programs print waits in the client until released (`None`).
	/// Automation: goldens show typing whose echo is still on its way.
	pub fn hold_host(&mut self, id: HostId, after: Option<Duration>) {
		if let Some(host) = self.host_mut(id).filter(|h| !h.is_local()) {
			host.link.hold(after);
			self.touch();
		}
	}

	/// Whether every hold [`Self::hold_host`] asked for is in force.
	pub fn holds_in_force(&self) -> bool {
		let now = Instant::now();
		self
			.hosts
			.iter()
			.all(|h| h.link.held.is_none() || h.link.holds(now))
	}

	/// The hosts whose output is held back now ([`Self::hold_host`]).
	pub(super) fn held_hosts(&self) -> Vec<HostId> {
		let now = Instant::now();
		self
			.hosts
			.iter()
			.filter(|h| h.link.holds(now))
			.map(|h| h.id)
			.collect()
	}

	/// Where pane `id`'s files are: this machine, or its host's daemon
	/// (Go to directory and Insert path browse there).
	pub fn source_of(&self, id: u64) -> crate::browse::Source {
		self.source_on(host_of(id))
	}

	/// Where host `host`'s files are: this machine, or its daemon (pickers
	/// that know a host but not a pane browse there).
	pub fn source_on(&self, host: HostId) -> crate::browse::Source {
		self
			.files_client(host)
			.map_or(crate::browse::Source::Local, crate::browse::Source::Remote)
	}

	/// Host `host`'s daemon client when it is remote and attached (the Files
	/// pane browses its trees through it, pickers through [`Self::source_on`]).
	pub fn files_client(&self, host: HostId) -> Option<Client> {
		(!on_this_machine(host))
			.then(|| self.host(host).and_then(|h| h.link.client().cloned()))
			.flatten()
	}

	/// Host `host`'s daemon client while attached, this machine's too: a
	/// screen block's display is shared by the daemon of its pane's host.
	pub fn screen_client(&self, host: HostId) -> Option<&Client> {
		self.host(host).and_then(|h| h.link.client())
	}

	/// Whether `host` answers now: it is this process, or connected and live.
	pub fn reaches(&self, host: HostId) -> bool {
		on_this_machine(host)
			|| self
				.host(host)
				.is_some_and(|h| h.link.state == HostState::Connected)
	}

	/// Makes this machine's next fresh ids start at `next`, as a daemon
	/// past many id blocks hands them out.
	#[cfg(test)]
	pub(crate) fn continue_ids_at(&mut self, next: u64) {
		if let Some(h) = self.host_mut(LOCAL) {
			h.ids.next = next;
		}
	}

	/// A fresh id on host `host` (from its daemon's block).
	pub(super) fn id_on(&mut self, host: HostId) -> u64 {
		let Some(h) = self.host_mut(host) else {
			return 0;
		};
		tagged(host, h.ids.take())
	}

	/// The spaces of host `host`, in switcher order.
	pub fn host_spaces(&self, host: HostId) -> Vec<&Space> {
		self
			.spaces
			.iter()
			.filter(|s| host_of(s.id) == host)
			.collect()
	}

	/// Switches to host `id`: the session shown there last, else its first,
	/// else a new one.
	pub fn switch_host(&mut self, id: HostId) {
		if self.host(id).is_none() || id == self.current_host() {
			return;
		}
		let last = self
			.host(id)
			.and_then(|h| h.space)
			.filter(|&s| self.space_of(s).is_some());
		match last.or_else(|| self.host_spaces(id).first().map(|s| s.id)) {
			Some(space) => self.switch_space(space),
			None => {
				self.new_space_on(id, None);
			},
		}
	}

	/// Creates a session on host `host` named `name` (`None`: a random
	/// name), switches to it and opens its first tab (in the host's home
	/// directory when it is remote); returns its id.
	pub fn new_space_on(&mut self, host: HostId, name: Option<String>) -> u64 {
		let name = name
			.map(|n| n.trim().to_owned())
			.filter(|n| !n.is_empty())
			.unwrap_or_else(|| self.random_name());
		let id = self.id_on(host);
		self.spaces.push(Space {
			id,
			name,
			shared_tab: None,
			key: super::webdata::space_key(),
			locked: false,
			protected: Vec::new(),
			folded: false,
			note: None,
			park: Park::default(),
		});
		self.switch_space(id);
		let cwd = if host == LOCAL {
			self.start_dir()
		} else {
			remote_home()
		};
		self.open_tab(id, cwd);
		self.share_first_tab_name(id);
		id
	}

	/// Notes the space shown on its host, for [`Self::switch_host`].
	pub(super) fn note_host_space(&mut self) {
		let space = self.space;
		if let Some(host) = self.host_mut(host_of(space)) {
			host.space = Some(space);
		}
	}

	/// Drops host `id`'s sessions, tabs and panes from the window (their
	/// programs keep running on it); the current session moves to this
	/// machine when it was there.
	#[cfg(native)]
	pub(super) fn drop_host_state(&mut self, id: HostId) {
		if let Some(host) = self.host_mut(id) {
			host.git = None;
		}
		let gone = stencil_i18n::tr!("cli.session_hosts.the_host_is_not_connected").into_owned();
		self.repos.set_gateway(id, Err(gone.clone()));
		self.repos.set_link(id, Err(gone));
		let current = self.current_host() == id;
		let shown = self.tab().map(|t| t.id);
		self.spaces.retain(|s| host_of(s.id) != id);
		self.tabs.retain(|t| host_of(t.id) != id);
		self.panes.retain(|p| host_of(p.id) != id);
		self.nav.recent.retain(|&s, _| host_of(s) != id);
		if self.spaces.is_empty() {
			let space = self.id_on(LOCAL);
			self.spaces.push(Space {
				id:         space,
				name:       String::from(DEFAULT_SPACE),
				shared_tab: None,
				key:        super::webdata::space_key(),
				locked:     false,
				protected:  Vec::new(),
				folded:     false,
				note:       None,
				park:       Park::default(),
			});
			self.space = space;
			self.open_tab(space, self.local_home());
			self.share_first_tab_name(space);
		}
		if current {
			let local = self
				.host(LOCAL)
				.and_then(|h| h.space)
				.filter(|&s| self.space_of(s).is_some());
			let space = local.unwrap_or(self.spaces[0].id);
			self.space = space;
			self.switch_space(space);
		} else if let Some(index) = shown.and_then(|t| self.tab_index(t)) {
			self.nav.active = index;
		}
		self.touch();
	}
}

/// Puts `item` in `list` (`on`) or takes it out; whether `list` changed.
fn set_listed(list: &mut Vec<String>, item: &str, on: bool) -> bool {
	let at = list.iter().position(|i| i == item);
	match (at, on) {
		(None, true) => list.push(item.to_owned()),
		(Some(at), false) => {
			list.remove(at);
		},
		_ => return false,
	}
	true
}

/// Where a new remote session starts: the acting user's home (the daemon
/// expands `~`).
pub(super) fn remote_home() -> PathBuf {
	PathBuf::from("~")
}

impl Session {
	/// Applies host `id`'s link news; true when the link came back on a new
	/// connection (what the daemon announced meanwhile was lost), not when
	/// a stalled one answers again.
	pub(super) fn link_changed(&mut self, id: HostId, link: LinkState) -> bool {
		let Some(host) = self.host(id) else {
			return false;
		};
		let back = link == LinkState::Connected && host.link.state != HostState::Stalled;
		#[cfg(desktop)]
		self.resume_reconnecting_host(id, &link);
		let host = self.host_mut(id).expect("the host remains registered");
		if back {
			host.link.incarnation += 1;
		}
		host.link.retry_at = retry_at(&link, Instant::now());
		#[cfg(desktop)]
		{
			host.link.state = host.cloud_resume.link_changed(link);
		}
		#[cfg(not(desktop))]
		{
			host.link.state = link_state(link);
		}
		host.link.hold_input();
		// The daemon reached again may be another build: git follows it.
		if back {
			self.link_git(id);
		}
		self.touch();
		back
	}

	/// Runs host `id`'s repositories through its connection when its daemon
	/// runs git sessions, and their AI help through its omp, else says why
	/// not ([`Repos::set_link`]); none for a host whose repositories run in
	/// this process ([`runs_git_here`]). A link kept from an earlier
	/// connection to the same daemon moves to the current one: the
	/// repositories stay open, with their selection and composer.
	///
	/// [`Repos::set_link`]: stencil_git::repos::Repos::set_link
	pub(super) fn link_git(&mut self, id: HostId) {
		if runs_git_here(id) {
			return;
		}
		let Some(host) = self.hosts.iter_mut().find(|h| h.id == id) else {
			return;
		};
		if let (Some(client), Some(git)) = (host.link.client(), &host.git)
			&& self.repos.linked(id)
			&& git.reattach(client)
		{
			return;
		}
		let name = host.name.as_str();
		let link = match host.link.client() {
			Some(c) if c.runs_git() => Ok(c.git_link(name)),
			Some(_) => {
				let old = crate::view::hosts::too_old(name, "open git blocks on it");
				Err(format!("{}. {}", old.title, old.detail))
			},
			None => Err(stencil_i18n::tr!(
				"cli.session_hosts.is_not_connected",
				name = stencil_i18n::Arg::display(&name),
			)),
		};
		match link {
			Ok(link) => {
				host.git = Some(link.clone());
				self.repos.set_gateway(id, link.gateway());
				self.repos.set_link(id, Ok(Box::new(link)));
			},
			Err(why) => {
				host.git = None;
				self.repos.set_gateway(id, Err(why.clone()));
				self.repos.set_link(id, Err(why));
			},
		}
	}
}

// Remote hosts are reached over QUIC, which a browser tab cannot speak: the
// one host it has is the page's.
#[cfg(native)]
impl Session {
	/// Connects to the host at `address` (`user@host:port`, port and user
	/// optional) and shows its sessions once attached; a host already
	/// added is switched to instead (retried when it failed). Returns its
	/// id.
	///
	/// # Errors
	/// When the address does not parse, or every host slot is taken.
	pub fn add_host(&mut self, address: &str) -> Result<HostId, String> {
		self.add_named(address, None)
	}

	/// Connects to host `offered`, which another host's machine shares
	/// ([`Self::shared_hosts`]), as [`Self::add_host`] does; it keeps the
	/// name that machine gave it, saved with it once it attaches.
	///
	/// # Errors
	/// When the address does not parse, or every host slot is taken.
	pub fn add_shared_host(&mut self, offered: &Offered) -> Result<HostId, String> {
		self.add_named(&offered.address, Some(offered.name.clone()))
	}

	/// Shows the demo computer ([`HostSpec::demo`]), adding it the first
	/// time.
	///
	/// # Errors
	/// When every host slot is taken.
	#[cfg(unix)]
	pub fn open_demo(&mut self) -> Result<HostId, String> {
		let name = stencil_i18n::tr!("cli.session_hosts.demo_computer").into_owned();
		self.add_named(&HostSpec::demo().to_string(), Some(name))
	}

	/// [`Self::add_host`], called `name` unless the hosts file names it.
	fn add_named(&mut self, address: &str, name: Option<String>) -> Result<HostId, String> {
		let spec = parse(address)?;
		let address = spec.to_string();
		if let Some(host) = self.hosts.iter().find(|h| h.address() == address) {
			let id = host.id;
			self.retry_host(id);
			self.switch_host(id);
			return Ok(id);
		}
		let name = remote::saved_name(&spec).or(name);
		let id = self.register_host(spec, name, Some(Show::Saved))?;
		self.connect_host(id, ConnectReason::Explicit);
		Ok(id)
	}

	/// The hosts the machines of the remote hosts in the window saved and
	/// share, but those saved here or in the window already: each once, by
	/// the first host offering it, in their order.
	pub fn shared_hosts(&self) -> Vec<Offered> {
		let saved: Vec<String> = if self.ephemeral {
			Vec::new()
		} else {
			remote::hosts().iter().map(|h| h.spec.to_string()).collect()
		};
		let mut offered: Vec<Offered> = Vec::new();
		for host in self.hosts.iter().filter(|h| !h.is_local()) {
			for shared in &host.shared {
				let Ok(spec) = shared.address.parse::<HostSpec>() else {
					continue;
				};
				let address = spec.to_string();
				let known = saved.contains(&address)
					|| self.hosts.iter().any(|h| h.address() == address)
					|| offered.iter().any(|o| o.address == address);
				if !known {
					offered.push(Offered {
						from: host.id,
						name: shared.name.clone().unwrap_or_else(|| spec.name()),
						address,
					});
				}
			}
		}
		offered
	}

	/// Pairs with the host a "Connect from mobile" code names (the phone's
	/// camera opened its `tern://pair` link): pins the host key the link
	/// names, for its endpoint id and each address it gives (so no
	/// fingerprint question follows, and every later connection tries them
	/// all), makes sure this device has a key, and connects with the code's
	/// secret by whichever of those ways answers first. Once the host
	/// accepts, it is saved under the link's name and its sessions show; a
	/// refusal of the code says so, any other failure what it was. A host
	/// already connected is just shown. An ephemeral session (automation)
	/// only adds the host, waiting in [`HostState::Connecting`]: no pins,
	/// keys or network. Returns its id.
	///
	/// # Errors
	/// When every host slot is taken.
	pub fn pair_host(&mut self, link: &remote::pair::Link) -> Result<HostId, String> {
		let spec = link.spec();
		let address = spec.to_string();
		let found = self
			.hosts
			.iter()
			.find(|h| h.address() == address)
			.map(|h| h.id);
		if let Some(id) = found
			&& self
				.host(id)
				.is_some_and(|h| h.link.state == HostState::Connected)
		{
			self.switch_host(id);
			self.touch();
			return Ok(id);
		}
		if self.ephemeral {
			return match found {
				Some(id) => Ok(id),
				None => self.register_host(spec, Some(link.name.clone()), Some(Show::Saved)),
			};
		}
		// Every way pinned to the key is one connecting tries.
		let mut pins = vec![spec.authority()];
		pins.extend(link.addr_specs().map(|s| s.authority()));
		if let Some(path) = remote::known_hosts_path() {
			let known = stencil_net::pins::KnownHosts::at(path);
			for authority in &pins {
				if let Err(error) = known.trust(authority, &link.fingerprint) {
					tracing::warn!(error = %error, "cannot pin the paired host's key");
				}
			}
		}
		let id = match found {
			Some(id) => id,
			None => self.register_host(spec, Some(link.name.clone()), Some(Show::Saved))?,
		};
		self.connect_paired(id, link.clone());
		Ok(id)
	}

	/// Starts pairing with remote host `id` on a worker thread
	/// ([`Self::pair_host`]).
	fn connect_paired(&mut self, id: HostId, link: remote::pair::Link) {
		tracing::debug!(host = id, "remote pairing requested");
		let Some(host) = self.host_mut(id) else {
			return;
		};
		let Some(spec) = host.spec.clone() else {
			return;
		};
		host.link.state = HostState::Connecting;
		host.settable = false;
		host.changed_key = None;
		let tx = self.daemon.attempts.tx.clone();
		let wake = self.wakes.wake.clone();
		let options = remote::Options {
			window: self.window_key.clone(),
			pair: Some(link.secret.clone()),
			reverse_forward: self.settings.remote_reverse_forward,
			..remote::Options::default()
		};
		let secrets = stencil_secrets::secrets();
		let spawned =
			stencil_thread::Builder::new("tern-pair", stencil_thread::Qos::User).spawn(move || {
				let _span = tracing::debug_span!("remote_pair", host = id).entered();
				// The key the host authorizes: the first one offered.
				if let Err(error) = crate::device::key(&secrets) {
					tracing::warn!(error = %error, "no device key to pair with");
				}
				let mut result = remote::connect_with(&spec, &options);
				// The host refuses a code it already took, though the key it
				// authorized then logs in: an attempt that reached it and ran
				// out of time spent the code, or this one was scanned again.
				if matches!(
					&result,
					Err(ConnectError::Denied(denial)) if denial.stage == remote::DenialStage::Hello
				) {
					tracing::debug!(host = id, "code refused; logging in without it");
					let options = remote::Options { pair: None, ..options };
					if let Ok(connected) = remote::connect_with(&spec, &options) {
						result = Ok(connected);
					}
				}
				let _ = tx.send(Attempt::Paired { host: id, result, name: link.name });
				wake.wake();
			});
		if let Err(error) = spawned {
			host_failed(self, id, ConnectReason::Explicit, error.to_string());
		}
		self.touch();
	}

	/// Host `id`, paired with a "Connect from mobile" code, was just
	/// accepted: it keeps the name `name` the code gave it, its sessions
	/// show, and a toast says so.
	fn paired(&mut self, id: HostId, name: &str) {
		self.rename_host(id, name);
		self.switch_host(id);
		self.out.toasts.push(Toast {
			level: stencil_kit::ToastLevel::Success,
			text:  stencil_i18n::tr!(
				"cli.session_hosts.paired_with",
				name = stencil_i18n::Arg::display(&name),
			),
			sub:   String::new(),
			pane:  None,
		});
	}

	/// Adds a host at `address` without connecting, waiting in
	/// [`HostState::Connecting`] (automation: goldens stage the add-host
	/// flow's steps with [`Self::set_host_state`]).
	///
	/// # Errors
	/// When the address does not parse, or every host slot is taken.
	pub fn stage_host(&mut self, address: &str) -> Result<HostId, String> {
		self.register_host(parse(address)?, None, Some(Show::Saved))
	}

	/// Adds a host at `address` over an already connected `client` (a
	/// daemon reached some other way: goldens attach an in-process daemon
	/// as a stand-in remote host) and shows its sessions; returns its id.
	///
	/// # Errors
	/// When the address does not parse, or every host slot is taken.
	pub fn attach_client(
		&mut self,
		address: &str,
		client: Client,
		welcome: Welcome,
	) -> Result<HostId, String> {
		let id = self.register_host(parse(address)?, None, Some(Show::Saved))?;
		self.attach_host(id, client, welcome);
		self.name_by_identity(id);
		Ok(id)
	}

	/// Calls host `id`, when reached by endpoint id and not named by the
	/// user, what its verified hop says it is (`user@host`) rather than by
	/// the id.
	fn name_by_identity(&mut self, id: HostId) {
		if let Some(h) = self.host_mut(id)
			&& !h.named
			&& h.spec.as_ref().is_some_and(|s| s.endpoint_id().is_some())
			&& let Some(hop) = h.link.identity.as_ref().and_then(|i| i.hops.last())
			&& !hop.host.is_empty()
		{
			h.name = format!("{}@{}", hop.user, hop.host);
		}
	}

	/// Remote host `id` moved to its new key, which `spec` names: connecting
	/// proved it, and [`remote::rekey`] moved this device's stores. The
	/// window goes by the new spec too (its address, its name unless the
	/// user gave one, its quieted and private marks), so the next connection
	/// dials the new key.
	fn host_moved(&mut self, id: HostId, spec: HostSpec) {
		let Some(host) = self.host(id) else {
			return;
		};
		let Some((old, new)) = host
			.spec
			.as_ref()
			.and_then(HostSpec::endpoint_id)
			.zip(spec.endpoint_id())
		else {
			return;
		};
		let address = spec.to_string();
		tracing::info!(host = id, %address, "remote host goes by its new key");
		#[cfg(not(hosts))]
		if self.attached.last_shown == host.address() {
			self.attached.last_shown.clone_from(&address);
		}
		let Some(host) = self.host_mut(id) else {
			return;
		};
		if !host.named {
			host.name = spec.name();
		}
		host.kind = HostKind::Remote(address);
		host.spec = Some(spec);
		if remote::rekey_settings(&mut self.settings, old, new) {
			self.save_settings();
		}
		self.touch();
	}

	/// Gives remote host `id` the display name `name` (blank: back to its
	/// host name) and remembers it in the hosts file. Cosmetic: the
	/// connection and the pinned key stay as they are.
	pub fn rename_host(&mut self, id: HostId, name: &str) {
		let ephemeral = self.ephemeral;
		let Some(host) = self.host_mut(id) else {
			return;
		};
		let Some(spec) = host.spec.clone() else {
			return;
		};
		let name = name.trim();
		host.named = !name.is_empty();
		host.name = if host.named {
			name.to_owned()
		} else {
			spec.name()
		};
		if !host.named {
			self.name_by_identity(id);
		}
		if !ephemeral && let Err(error) = remote::rename_host(&spec, Some(name)) {
			tracing::warn!(host = id, error = %error, "cannot save remote host name");
			self.out.toasts.push(Toast {
				level: stencil_kit::ToastLevel::Error,
				text:  stencil_i18n::tr!("cli.session_hosts.could_not_save_the_host_s_name")
					.into_owned(),
				sub:   error.to_string(),
				pane:  None,
			});
		}
		self.touch();
	}

	/// Adds remote host `spec` in the first free slot, not connected yet,
	/// called `name` when the user named it; `show`: what to show once it
	/// attaches.
	fn register_host(
		&mut self,
		spec: HostSpec,
		name: Option<String>,
		show: Option<Show>,
	) -> Result<HostId, String> {
		let id = (1..=HostId::MAX)
			.find(|slot| self.host(*slot).is_none())
			.ok_or_else(|| stencil_i18n::tr!("cli.session_hosts.too_many_hosts").into_owned())?;
		self.hosts.push(Host {
			id,
			mirror_config: None,
			plugins: HostPlugins::new(self.lenses.clone()),
			named: name.is_some(),
			name: name.unwrap_or_else(|| spec.name()),
			kind: HostKind::Remote(spec.to_string()),
			link: HostLink::new(HostState::Connecting, None),
			ids: HostIds::new(1),
			space: None,
			show,
			start: None,
			git: None,
			spec: Some(spec),
			key: None,
			picked: None,
			new_session: false,
			#[cfg(hosts)]
			cloud_resume: CloudResume::default(),
			settable: false,
			changed_key: None,
			staged: None,
			prefs: None,
			shared: Vec::new(),
		});
		self.touch();
		Ok(id)
	}

	/// How many keys typed into remote pane `pane` wait for its host's link
	/// to come back ([`Client::hold_input`]).
	pub fn held_keys(&self, pane: u64) -> u32 {
		self
			.remote_host_of(pane)
			.and_then(|h| h.link.client())
			.map_or(0, |c| c.held_keys(native(pane)))
	}

	/// Forgets the keys typed into remote pane `pane` while its host's link
	/// is lost: they never reach its program.
	pub fn drop_held(&mut self, pane: u64) {
		if let Some(client) = self.remote_host_of(pane).and_then(|h| h.link.client()) {
			client.drop_held(native(pane));
			self.touch();
		}
	}

	/// Puts host `id` in `state` as if its link reported it (automation:
	/// goldens show link states an in-process daemon never goes through).
	pub fn set_host_state(&mut self, id: HostId, state: HostState) {
		if let Some(host) = self.host_mut(id).filter(|h| !h.is_local()) {
			host.link.set_state(state);
			host.link.hold_input();
			self.touch();
		}
	}

	/// Has reconnecting host `id` try again `after` from now, as if its link
	/// reported an attempt with that backoff (automation: goldens show the
	/// countdown without a network).
	pub fn set_host_retry(&mut self, id: HostId, after: Duration) {
		if self.host_mut(id).is_some_and(|h| h.link.retry_in(after)) {
			self.touch();
		}
	}

	/// Has host `id`'s pairing end as a computer refusing the code ends it
	/// (automation: goldens show the refusal without a network).
	pub fn refuse_pairing(&mut self, id: HostId) {
		let Some(name) = self.host(id).map(|h| h.name.clone()) else {
			return;
		};
		let denial = remote::Denial {
			user:      None,
			keys:      Vec::new(),
			tailscale: false,
			stage:     remote::DenialStage::Hello,
			reason:    stencil_i18n::tr!("cli.session_hosts.permission_denied").into_owned(),
		};
		let result = Err(ConnectError::Denied(Box::new(denial)));
		let _ = self
			.daemon
			.attempts
			.tx
			.send(Attempt::Paired { host: id, result, name });
		self.poll_attempts();
	}

	/// Sets host `id`'s identity chain (automation: a stand-in daemon on
	/// this machine reports a local chain).
	pub fn set_host_identity(&mut self, id: HostId, identity: Identity) {
		if let Some(host) = self.host_mut(id) {
			host.link.identity = Some(identity);
			self.touch();
		}
	}

	/// Has host `id`'s Tern service be `service` as if its link heard it
	/// (automation: goldens show an outdated host without a network).
	pub fn set_host_service(&mut self, id: HostId, service: Service) {
		if let Some(host) = self.host_mut(id).filter(|h| !h.is_local()) {
			host.staged = Some(service);
			self.touch();
		}
	}

	/// Pins host `id`'s key after the user compared its fingerprint, and
	/// connects again.
	pub fn trust_host(&mut self, id: HostId) {
		let Some(host) = self.host(id) else {
			return;
		};
		let (HostState::Verify(fingerprint), Some(spec)) = (&host.link.state, &host.spec) else {
			return;
		};
		if let Err(error) = remote::trust(spec, fingerprint) {
			tracing::warn!(host = id, error = %error, "cannot pin remote host key");
			let name = host.name.clone();
			if let Some(host) = self.host_mut(id) {
				host.link.state = HostState::Failed(stencil_i18n::tr!(
					"cli.session_hosts.could_not_pin_its_key",
					error = stencil_i18n::Arg::display(&error),
				));
			}
			self.out.toasts.push(Toast {
				level: stencil_kit::ToastLevel::Error,
				text:  stencil_i18n::tr!(
					"cli.session_hosts.could_not_trust",
					name = stencil_i18n::Arg::display(&name),
				),
				sub:   error.to_string(),
				pane:  None,
			});
			self.touch();
			return;
		}
		self.connect_host(id, ConnectReason::Explicit);
	}

	/// Pins the new key host `id` presented when it was refused for a changed
	/// key ([`Host::changed_key`]), after the user compared it, and connects
	/// again.
	pub fn retrust_host(&mut self, id: HostId) {
		let Some(host) = self.host(id) else {
			return;
		};
		let (Some(fingerprint), Some(spec)) = (host.changed_key.clone(), host.spec.clone()) else {
			return;
		};
		if let Err(error) = remote::trust(&spec, &fingerprint) {
			tracing::warn!(host = id, error = %error, "cannot pin changed remote host key");
			let name = host.name.clone();
			self.out.toasts.push(Toast {
				level: stencil_kit::ToastLevel::Error,
				text:  stencil_i18n::tr!(
					"cli.session_hosts.could_not_trust_s_new_key",
					name = stencil_i18n::Arg::display(&name),
				),
				sub:   error.to_string(),
				pane:  None,
			});
			self.touch();
			return;
		}
		self.connect_host(id, ConnectReason::Explicit);
	}

	/// Connects to host `id` again: a failed one afresh, one whose link is
	/// stalled or reconnecting on a fresh connection at once
	/// ([`Client::reconnect`]).
	pub fn retry_host(&mut self, id: HostId) {
		let Some(host) = self.host_mut(id) else {
			return;
		};
		if host.link.failed() {
			self.connect_host(id, ConnectReason::Explicit);
		} else if host.link.state.retryable()
			&& let Some(client) = host.link.client()
		{
			tracing::debug!(host = id, "remote reconnect requested");
			client.reconnect();
			// The client ends its wait: the next attempt starts now.
			if host.link.retry_now() {
				self.touch();
			}
		}
	}

	/// Adds host `spec`, which `tern remote setup` just set up (its key is
	/// pinned, so no trust prompt follows), remembers it as `name` at once
	/// and connects; a host already added is retried instead. Returns its
	/// id.
	///
	/// # Errors
	/// When every host slot is taken.
	#[cfg(hosts)]
	pub fn add_set_up_host(&mut self, spec: &HostSpec, name: &str) -> Result<HostId, String> {
		let id = self.add_host(&spec.to_string())?;
		if !self.ephemeral
			&& let Err(error) = remote::add_host(spec)
		{
			tracing::warn!(host = id, error = %error, "cannot remember remote host");
			self.out.toasts.push(Toast {
				level: stencil_kit::ToastLevel::Error,
				text:  stencil_i18n::tr!("cli.session_hosts.could_not_remember_the_host").into_owned(),
				sub:   error.to_string(),
				pane:  None,
			});
		}
		self.rename_host(id, name);
		Ok(id)
	}

	/// Marks failed host `id` as one setting up over SSH may fix
	/// (automation: goldens show the dialog's offer without a network).
	#[cfg(hosts)]
	pub fn offer_setup(&mut self, id: HostId) {
		if let Some(host) = self.host_mut(id).filter(|h| h.link.failed()) {
			host.settable = true;
			self.touch();
		}
	}

	/// Opens a tab on this machine running shell command line `command`
	/// in the start folder (home unless set), switching to this machine's
	/// sessions first when another host's show.
	#[cfg(hosts)]
	pub fn open_here(&mut self, command: String) {
		self.switch_host(LOCAL);
		let home = self.local_home();
		self.open_tab_running(self.space, home, Some(command));
	}

	/// How to reach remote host `id`.
	pub fn host_spec(&self, id: HostId) -> Option<HostSpec> {
		self.host(id)?.spec.clone()
	}

	/// Opens a tab on remote host `id` running shell command line `command`
	/// in its home directory, showing that host's sessions first.
	pub fn open_on(&mut self, id: HostId, command: String) {
		if id == LOCAL || self.host(id).is_none() {
			return;
		}
		self.switch_host(id);
		self.open_tab_running(self.space, remote_home(), Some(command));
	}

	/// Starts connecting to remote host `id` on a worker thread.
	fn connect_host(&mut self, id: HostId, reason: ConnectReason) {
		tracing::debug!(host = id, "remote daemon connection requested");
		let own = self.window_key.clone();
		let ephemeral = self.ephemeral;
		let Some(host) = self.host_mut(id) else {
			return;
		};
		let Some(spec) = host.spec.clone() else {
			return;
		};
		host.link.state = HostState::Connecting;
		host.settable = false;
		host.changed_key = None;
		if host.picked.is_none() && !ephemeral {
			host.picked = remote::picked_window(&spec, &own);
		}
		// The window of the host the user picked, else the sessions the
		// host gave this window last time, else its own.
		let window = host.picked.clone().or_else(|| host.key.clone());
		let tx = self.daemon.attempts.tx.clone();
		let wake = self.wakes.wake.clone();
		let options = remote::Options {
			window: window.unwrap_or(own),
			reverse_forward: self.settings.remote_reverse_forward,
			..remote::Options::default()
		};
		// A host through the relay: the link to it comes up while the
		// connection gets ready (at launch, for every restored host).
		remote::warm_relay(&spec, &options);
		#[cfg(hosts)]
		let secrets = stencil_secrets::secrets();
		let spawned =
			stencil_thread::Builder::new("tern-connect", stencil_thread::Qos::User).spawn(move || {
				let _span = tracing::debug_span!("remote_handshake", host = id).entered();
				#[cfg_attr(
					not(hosts),
					expect(unused_mut, reason = "only hosts resume a cloud machine")
				)]
				let mut result = remote::connect_with(&spec, &options);
				#[cfg(hosts)]
				if matches!(&result, Err(ConnectError::Unreachable(_))) {
					match resume_cloud(
						&spec.to_string(),
						secrets,
						|| {
							let _ = tx.send(Attempt::Resuming { host: id, started: None });
							wake.wake();
						},
						|| result = remote::connect_with(&spec, &options),
					) {
						Ok(Some(ResumeAction::Retry | ResumeAction::Resume)) => {},
						Ok(Some(ResumeAction::Gone)) => {
							let _ = tx.send(Attempt::Gone { host: id, started: None });
							wake.wake();
							return;
						},
						Ok(None) => {},
						Err(error) => result = Err(ConnectError::Protocol(error)),
					}
				}
				let _ = tx.send(Attempt::Finished { host: id, reason, result });
				wake.wake();
			});
		if let Err(error) = spawned {
			host_failed(self, id, reason, error.to_string());
		}
		self.touch();
	}

	/// The window key of remote host `id` this window shows: the one the
	/// user picked ([`Self::show_host_window`]), else the one its daemon
	/// took this window as, else this window's own key.
	pub fn host_window(&self, id: HostId) -> String {
		self
			.host(id)
			.and_then(|h| h.picked.clone().or_else(|| h.key.clone()))
			.unwrap_or_else(|| self.window_key.clone())
	}

	/// Follows what remote host `id`'s windows show ([`Client::attend`]):
	/// each summary names the window keys a window shows and those whose
	/// sessions its daemon keeps, and every pane with its key. Fails, with
	/// why for the user, when the host isn't connected or its daemon is too
	/// old to say.
	///
	/// # Errors
	/// When there is nothing to follow.
	pub fn follow_host_windows(
		&self,
		id: HostId,
	) -> Result<crate::daemon::client::AttentionFeed, &'static str> {
		let client = self
			.host(id)
			.filter(|h| !h.is_local() && h.link.state == HostState::Connected)
			.and_then(|h| h.link.client())
			.ok_or("It isn't connected.")?;
		client
			.attend()
			.ok_or("It runs an older Tern: update Tern there to list its windows.")
	}

	/// Shows remote host `id`'s window of key `key` in this window in place
	/// of the one shown there now: the host's sessions leave the window
	/// (their programs keep running there) and the link attaches again as
	/// that window, mirroring it beside whichever window shows it there,
	/// and shows the session it showed. Remembered for this window
	/// (`remote::set_picked_window`), so it shows that window there after
	/// a relaunch too; this window's own key there is no pick. Closing this
	/// window never closes a picked window of the host.
	pub fn show_host_window(&mut self, id: HostId, key: String) {
		let own = self.window_key.clone();
		let ephemeral = self.ephemeral;
		let Some(host) = self.host_mut(id).filter(|h| !h.is_local()) else {
			return;
		};
		let shown = host
			.picked
			.clone()
			.or_else(|| host.key.clone())
			.unwrap_or_else(|| own.clone());
		if shown == key && host.link.attached() {
			self.switch_host(id);
			self.touch();
			return;
		}
		tracing::info!(host = id, from = %shown, to = %key, "showing another window of the host");
		host.picked = (key != own).then_some(key);
		host.key = None;
		host.show = Some(Show::Saved);
		host.ids.published.clear();
		let (spec, picked) = (host.spec.clone(), host.picked.clone());
		if let Some(client) = host.link.client.take() {
			client.detach();
		}
		self.drop_host_state(id);
		if !ephemeral
			&& let Some(spec) = &spec
			&& let Err(error) = remote::set_picked_window(spec, &own, picked.as_deref())
		{
			tracing::warn!(host = id, error = %error, "cannot remember the host's window");
		}
		self.connect_host(id, ConnectReason::SwitchWindow);
	}

	/// Shows window `key` of the saved host at `address` in this window
	/// (`tern remote attach`): [`Self::show_host_window`] when the window
	/// has the host already, else connects to it showing that window rather
	/// than a session of this window's own key, remembered as
	/// [`Self::show_host_window`] remembers it.
	///
	/// # Errors
	/// When the address does not parse, the host is neither in the window
	/// nor saved (a link alone never adds a host), or every host slot is
	/// taken.
	#[cfg(hosts)]
	pub fn attach_host_window(&mut self, address: &str, key: String) -> Result<HostId, String> {
		let spec = parse(address)?;
		let address = spec.to_string();
		if let Some(id) = self
			.hosts
			.iter()
			.find(|h| h.address() == address)
			.map(|h| h.id)
		{
			self.show_host_window(id, key);
			return Ok(id);
		}
		let saved = remote::hosts()
			.into_iter()
			.find(|h| h.spec == spec)
			.ok_or_else(|| {
				stencil_i18n::tr!("cli.session_hosts.not_a_saved_host", address = address.as_str())
			})?;
		// Until this machine's daemon took the window (a launch the link
		// started), its own key may still change: the pick stays explicit
		// and is not remembered under a key that may not be the window's.
		let own = self.window_key.clone();
		let settled = self.attached();
		let picked = (key != own || !settled).then_some(key);
		if settled
			&& !self.ephemeral
			&& let Err(error) = remote::set_picked_window(&spec, &own, picked.as_deref())
		{
			tracing::warn!(error = %error, "cannot remember the host's window");
		}
		let id = self.register_host(spec, saved.name, Some(Show::Saved))?;
		if let Some(host) = self.host_mut(id) {
			host.picked = picked;
		}
		self.connect_host(id, ConnectReason::Explicit);
		Ok(id)
	}

	/// The window remote host `id` was picked to show is gone there (its
	/// daemon took this window as `given` instead): this window shows the
	/// host's window it was given from now on, and forgets the pick.
	pub(super) fn picked_gone(&mut self, id: HostId, given: &str) {
		let own = self.window_key.clone();
		let ephemeral = self.ephemeral;
		let Some(host) = self.host_mut(id) else {
			return;
		};
		if host.picked.as_deref().is_none_or(|picked| picked == given) {
			return;
		}
		tracing::info!(host = id, given, "the host's picked window is gone");
		host.picked = None;
		if !ephemeral
			&& let Some(spec) = &host.spec
			&& let Err(error) = remote::set_picked_window(spec, &own, None)
		{
			tracing::warn!(host = id, error = %error, "cannot forget the host's window");
		}
	}

	/// Checks a dropped link's cloud lifecycle without replacing its client.
	#[cfg(hosts)]
	fn resume_reconnecting_host(&mut self, id: HostId, link: &LinkState) {
		let Some(host) = self.host_mut(id) else {
			return;
		};
		let Some(spec) = host.spec.as_ref() else {
			return;
		};
		let started = Instant::now();
		let resume = &mut host.cloud_resume;
		// The saved record is read on the worker, not the UI thread.
		if !cloud_resume_due(None, resume.in_flight.is_some(), resume.last_attempt, link, started) {
			return;
		}
		let address = spec.to_string();
		resume.in_flight = Some(started);
		resume.last_attempt = Some(started);
		let tx = self.daemon.attempts.tx.clone();
		let wake = self.wakes.wake.clone();
		let secrets = stencil_secrets::secrets();
		let spawned =
			stencil_thread::Builder::new("tern-resume", stencil_thread::Qos::User).spawn(move || {
				let _span = tracing::debug_span!("remote_resume", host = id).entered();
				let result = wake_cloud(&address, secrets, || {
					let _ = tx.send(Attempt::Resuming { host: id, started: Some(started) });
					wake.wake();
				});
				let attempt = if matches!(&result, Ok(Some(ResumeAction::Gone))) {
					Attempt::Gone { host: id, started: Some(started) }
				} else {
					Attempt::ResumeFinished { host: id, started, result }
				};
				let _ = tx.send(attempt);
				wake.wake();
			});
		if let Err(error) = spawned {
			self.finish_cloud_resume(id, started, Err(error.to_string()));
		}
	}

	/// Releases a lifecycle worker, retaining the client's latest link state.
	#[cfg(hosts)]
	fn finish_cloud_resume(
		&mut self,
		id: HostId,
		started: Instant,
		result: Result<Option<ResumeAction>, String>,
	) {
		let Some(host) = self.host_mut(id) else {
			return;
		};
		if !host.cloud_resume.finish(started, &mut host.link.state) {
			return;
		}
		match result {
			Ok(Some(ResumeAction::Gone)) => self.cloud_host_gone(id),
			Err(error) => {
				tracing::warn!(host = id, error = %error, "cannot resume reconnecting cloud host");
			},
			Ok(_) => {},
		}
	}

	/// Forgets a saved host whose provider has discarded its machine.
	#[cfg(hosts)]
	fn cloud_host_gone(&mut self, id: HostId) {
		if let Some(host) = self.host(id) {
			let name = host.name.clone();
			self.disconnect_host(id);
			self.out.toasts.push(Toast {
				level: stencil_kit::ToastLevel::Error,
				text:  stencil_i18n::tr!(
					"cli.session_hosts.is_gone_its_cloud_machine_was_discarded",
					name = stencil_i18n::Arg::display(&name),
				),
				sub:   String::new(),
				pane:  None,
			});
		}
	}

	/// Carries the close of window `key` for good to remote host `spec` on a
	/// worker that outlives the window: over `client` (the window's link,
	/// which may be reconnecting), else a link of its own as that window.
	/// The close is said again, after outages over a link dialled afresh,
	/// until the daemon answers a question asked after it (answers come in
	/// order); it is given up only when the host refuses this machine for
	/// good. One still undelivered when Tern quits is lost: that window's
	/// sessions keep running there, as after a quit.
	#[cfg(native)]
	pub(super) fn close_remote(spec: HostSpec, key: String, client: Option<Client>) {
		let spawned = stencil_thread::Builder::new(
			"tern-close-window",
			stencil_thread::Qos::Background,
		)
		.spawn(move || {
			let _span = tracing::debug_span!("remote_close_window", host = %spec.name()).entered();
			let mut link = client;
			let mut wait = Duration::from_secs(1);
			loop {
				let client = if let Some(client) = link.take() {
					client
				} else {
					let options = remote::Options { window: key.clone(), ..Default::default() };
					match remote::connect_with(&spec, &options) {
						// The host keeps nothing under this window's key and
						// handed the link sessions kept for another: there is
						// nothing to close, and those must not end.
						Ok((client, welcome)) if welcome.window.as_ref().is_some_and(|w| *w != key) => {
							tracing::info!("window kept nothing on its host");
							client.detach();
							return;
						},
						Ok((client, _)) => client,
						Err(error) if error.fatal() => {
							tracing::warn!(error = %error, "cannot close a window on its host");
							return;
						},
						Err(error) => {
							tracing::debug!(error = %error, "window close waits for its host");
							std::thread::sleep(wait);
							wait = (wait * 2).min(CLOSE_RETRY_MOST);
							continue;
						},
					}
				};
				client.close_window();
				if client.inspect().is_ok() {
					tracing::info!("window closed on its host");
					client.detach();
					return;
				}
				// A link the host refused for good is dialled afresh;
				// another waits out its outage.
				let lost = client.updates().iter().any(|u| matches!(u, Update::Lost));
				if !lost {
					link = Some(client);
				}
				std::thread::sleep(wait);
				wait = (wait * 2).min(CLOSE_RETRY_MOST);
			}
		});
		if let Err(error) = spawned {
			tracing::error!(error = %error, "cannot start closing a window on its host");
		}
	}

	/// Disconnects from remote host `id` and forgets it: its sessions leave
	/// the window (their programs keep running there) and the next launch
	/// no longer reconnects.
	pub fn disconnect_host(&mut self, id: HostId) {
		let Some(host) = self.take_host(id) else {
			return;
		};
		if let Some(spec) = &host.spec
			&& !self.ephemeral
			&& let Err(error) = remote::remove_host(spec)
		{
			tracing::warn!(host = id, error = %error, "cannot forget remote host");
			self.out.toasts.push(Toast {
				level: stencil_kit::ToastLevel::Error,
				text:  stencil_i18n::tr!(
					"cli.session_hosts.could_not_forget",
					value_1 = stencil_i18n::Arg::display(&host.name),
				),
				sub:   error.to_string(),
				pane:  None,
			});
		}
		self.drop_host_state(id);
	}

	/// Disconnects from remote host `id` but keeps it saved: its sessions
	/// leave the window (their programs keep running there) and Settings ›
	/// Hosts lists it with Connect (the next launch still reconnects).
	pub fn detach_host(&mut self, id: HostId) {
		if self.take_host(id).is_some() {
			self.drop_host_state(id);
		}
	}

	/// Moves remote host `id` one place up (`up`) or down, in the window's
	/// list and in the hosts file (it takes its neighbour's saved place).
	pub fn move_host(&mut self, id: HostId, up: bool) {
		let Some(to) = self.host_neighbor(id, up) else {
			return;
		};
		let Some(at) = self.hosts.iter().position(|h| h.id == id) else {
			return;
		};
		self.hosts.swap(at, to);
		if self.ephemeral {
			return;
		}
		let (Some(spec), Some(other)) = (&self.hosts[to].spec, &self.hosts[at].spec) else {
			return;
		};
		let Some(place) = remote::hosts().iter().position(|h| &h.spec == other) else {
			return;
		};
		if let Err(error) = remote::move_host(spec, place) {
			tracing::warn!(host = id, error = %error, "cannot reorder saved hosts");
			self.out.toasts.push(Toast {
				level: stencil_kit::ToastLevel::Error,
				text:  stencil_i18n::tr!(
					"cli.session_hosts.could_not_move",
					value_1 = stencil_i18n::Arg::display(&(self.hosts[to].name)),
				),
				sub:   error.to_string(),
				pane:  None,
			});
		}
	}

	/// Takes remote host `id` out of the window and detaches its client;
	/// the host taken, `None` for this machine or an unknown id.
	fn take_host(&mut self, id: HostId) -> Option<Host> {
		if id == LOCAL {
			return None;
		}
		let at = self.hosts.iter().position(|h| h.id == id)?;
		let mut host = self.hosts.remove(at);
		tracing::info!(host = id, "remote daemon detached");
		if let Some(client) = host.link.client.take() {
			client.detach();
		}
		Some(host)
	}

	/// Reconnects to every host the last session remembered (a relaunch):
	/// they attach in the background; the one the window showed shows
	/// again.
	pub(super) fn restore_hosts(&mut self, restore: Restore) {
		if self.ephemeral {
			return;
		}
		let saved = remote::hosts();
		// iOS keeps no local structure naming the session shown: the host
		// shown last shows its own saved one (else the first, when that host
		// was forgotten since).
		#[cfg(not(hosts))]
		let first = {
			let last = remote::last_shown().unwrap_or_default();
			let at = saved
				.iter()
				.position(|h| h.spec.to_string() == last)
				.unwrap_or(0);
			self.attached.last_shown = last;
			at
		};
		for (i, remote::SavedHost { spec, name }) in saved.into_iter().enumerate() {
			let address = spec.to_string();
			if restore.only.as_deref().is_some_and(|only| only != address) {
				continue;
			}
			if self.hosts.iter().any(|h| h.address() == address) {
				continue;
			}
			let show = restore
				.shown
				.as_ref()
				.filter(|shown| shown.host == address)
				.map(|shown| Show::At(shown.space, shown.tab));
			#[cfg(not(hosts))]
			let show = show.or_else(|| (i == first).then_some(Show::Saved));
			#[cfg(hosts)]
			let _ = i;
			let id = match self.register_host(spec, name, show) {
				Ok(id) => id,
				Err(error) => {
					tracing::warn!(error = %error, "cannot restore remote host");
					return;
				},
			};
			self.connect_host(id, ConnectReason::Restore);
		}
	}

	/// Applies finished connection attempts; true when any finished.
	pub(super) fn poll_attempts(&mut self) -> bool {
		let mut attempts: Vec<Attempt> = Vec::new();
		while let Ok(attempt) = self.daemon.attempts.rx.try_recv() {
			attempts.push(attempt);
		}
		let changed = !attempts.is_empty();
		for attempt in attempts {
			let (host, result, reason, paired) = match attempt {
				Attempt::Finished { host, reason, result } => (host, result, reason, None),
				Attempt::Paired { host, result, name } => {
					(host, result, ConnectReason::Explicit, Some(name))
				},
				#[cfg(hosts)]
				Attempt::Resuming { host, started } => {
					if let Some(h) = self.host_mut(host) {
						match started {
							Some(started) => h.cloud_resume.resuming(started, &mut h.link.state),
							None => h.link.state = HostState::Resuming,
						}
					}
					continue;
				},
				#[cfg(hosts)]
				Attempt::ResumeFinished { host, started, result } => {
					self.finish_cloud_resume(host, started, result);
					continue;
				},
				#[cfg(hosts)]
				Attempt::Gone { host, started } => {
					if let Some(started) = started {
						self.finish_cloud_resume(host, started, Ok(Some(ResumeAction::Gone)));
					} else {
						self.cloud_host_gone(host);
					}
					continue;
				},
			};
			if self.host(host).is_none() {
				// Canceled while connecting.
				if let Ok((client, _)) = result {
					client.detach();
				}
				continue;
			}
			match result {
				Ok((client, welcome)) => {
					if let Some(moved) = client.moved_to() {
						self.host_moved(host, moved);
					}
					let first = self.host(host).is_some_and(|h| h.show == Some(Show::Saved));
					// A name it came with (a shared host's) is saved with it.
					let named = self
						.host(host)
						.and_then(|h| h.named.then(|| h.name.clone()));
					self.attach_host(host, client, welcome);
					self.name_by_identity(host);
					// iOS runs nothing locally: its placeholder session (a pane
					// explaining that shells run on hosts) goes once one attaches;
					// it comes back only when no host's session is left.
					#[cfg(not(hosts))]
					if self.spaces.iter().any(|s| host_of(s.id) != LOCAL) {
						self.drop_host_state(LOCAL);
					}
					if first
						&& !self.ephemeral
						&& let Some(spec) = self.host(host).and_then(|h| h.spec.clone())
						&& let Err(error) = remote::add_host(&spec).and_then(|()| {
							named.map_or(Ok(()), |name| remote::rename_host(&spec, Some(&name)))
						}) {
						tracing::warn!(host, error = %error, "cannot remember remote host");
						self.out.toasts.push(Toast {
							level: stencil_kit::ToastLevel::Error,
							text:  stencil_i18n::tr!("cli.session_hosts.could_not_remember_the_host")
								.into_owned(),
							sub:   error.to_string(),
							pane:  None,
						});
					}
					if let Some(name) = paired {
						self.paired(host, &name);
					}
				},
				// Refused before any key was challenged: the host took no key
				// for the code. It says no more by design (its log says which:
				// the code expired, was used or withdrawn, or the service there
				// cannot pair). A refusal after the challenge means the code
				// was taken, so it is the host's to explain below.
				Err(ConnectError::Denied(denial))
					if paired.is_some() && denial.stage == remote::DenialStage::Hello =>
				{
					tracing::warn!(
						host,
						reason = %denial.reason,
						"pairing refused: no key taken for the code"
					);
					let why =
						stencil_i18n::tr!("cli.session_hosts.the_computer_refused_the_pairing_code")
							.into_owned();
					if let Some(h) = self.host_mut(host) {
						h.link.state = HostState::Failed(why);
					}
					self.out.toasts.push(Toast {
						level: stencil_kit::ToastLevel::Error,
						text:  stencil_i18n::tr!("cli.session_hosts.your_computer_refused_this_code")
							.into_owned(),
						sub:   stencil_i18n::tr!("cli.session_hosts.codes_work_once_for_minutes_if_a")
							.into_owned(),
						pane:  None,
					});
				},
				Err(ConnectError::UnknownHost { fingerprint }) => {
					if let Some(h) = self.host_mut(host) {
						h.link.state = HostState::Verify(fingerprint);
					}
				},
				Err(error) => {
					let changed = match &error {
						ConnectError::HostKeyMismatch { got, .. } => Some(got.clone()),
						_ => None,
					};
					let settable = matches!(
						error,
						ConnectError::Unreachable(_)
							| ConnectError::Denied(_)
							| ConnectError::NoCredentials(_)
					);
					host_failed(self, host, reason, error.to_string());
					// An endpoint id names no machine ssh could reach.
					if let Some(h) = self.host_mut(host) {
						h.settable =
							settable && h.spec.as_ref().is_some_and(|s| s.endpoint_id().is_none());
						h.changed_key = changed;
					}
				},
			}
		}
		if changed {
			self.settle_remote_first();
			self.touch();
		}
		changed
	}
}

/// What reopening a stored cloud machine must do before another handshake.
#[cfg(desktop)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ResumeAction {
	Resume,
	Retry,
	Gone,
}

#[cfg(desktop)]
fn resume_decision(
	state: Result<stencil_e2b::State, stencil_e2b::Error>,
) -> Result<ResumeAction, stencil_e2b::Error> {
	match state {
		Ok(stencil_e2b::State::Paused) => Ok(ResumeAction::Resume),
		Ok(stencil_e2b::State::Running) => Ok(ResumeAction::Retry),
		Err(stencil_e2b::Error::NotFound) => Ok(ResumeAction::Gone),
		Err(error) => Err(error),
	}
}

/// Applies lifecycle recovery with injectable provider and persistence
/// operations.
#[cfg(desktop)]
fn recover_cloud(
	state: Result<stencil_e2b::State, stencil_e2b::Error>,
	resuming: impl FnOnce(),
	connect: impl FnOnce() -> Result<(), stencil_e2b::Error>,
	forget: impl FnOnce() -> Result<(), String>,
) -> Result<ResumeAction, String> {
	let action = resume_decision(state).map_err(|error| error.to_string())?;
	match action {
		ResumeAction::Resume => {
			resuming();
			match connect() {
				Ok(()) => {},
				Err(stencil_e2b::Error::NotFound) => {
					forget()?;
					return Ok(ResumeAction::Gone);
				},
				Err(error) => return Err(error.to_string()),
			}
		},
		ResumeAction::Gone => forget()?,
		ResumeAction::Retry => {},
	}
	Ok(action)
}

/// The saved identity and its authenticated provider, resolved only on workers.
#[cfg(desktop)]
struct CloudRecovery {
	store:    crate::cloud::machines::Store,
	sandbox:  String,
	provider: crate::cloud::provider::Provider,
}

#[cfg(desktop)]
fn cloud_recovery(
	host: &str,
	secrets: stencil_secrets::Secrets,
) -> Result<Option<CloudRecovery>, String> {
	use crate::cloud::{machines, provider::Provider};
	let store = machines::Store::load().map_err(|error| error.to_string())?;
	let Some(machine) = store.host(host) else {
		return Ok(None);
	};
	let settings = crate::settings::Settings::load().cloud;
	// Compare identities before accessing credentials or making provider calls.
	let matches = match (&machine.provider, settings.provider) {
		(machines::ProviderId::Stencil, crate::settings::cloud::Provider::Stencil) => true,
		(machines::ProviderId::SelfHosted { api }, crate::settings::cloud::Provider::SelfHosted) => {
			settings
				.self_hosted
				.api()
				.is_some_and(|current| current.trim_end_matches('/') == api)
		},
		_ => false,
	};
	if !matches {
		return Err(
			stencil_i18n::tr!("cli.session_hosts.this_machine_s_cloud_provider_no_longer")
				.into_owned(),
		);
	}
	let worker =
		crate::account::Worker::start(secrets, Wake::Noop).map_err(|error| error.to_string())?;
	let provider =
		Provider::new(&settings, Some(worker.access())).map_err(|error| error.to_string())?;
	if provider.id != machine.provider {
		return Err(
			stencil_i18n::tr!("cli.session_hosts.this_machine_s_cloud_provider_no_longer")
				.into_owned(),
		);
	}
	let sandbox = machine.sandbox.clone();
	Ok(Some(CloudRecovery { store, sandbox, provider }))
}

/// Wakes a saved machine, leaving reconnecting to the caller or its client.
#[cfg(desktop)]
fn wake_cloud(
	host: &str,
	secrets: stencil_secrets::Secrets,
	resuming: impl FnOnce(),
) -> Result<Option<ResumeAction>, String> {
	let Some(CloudRecovery { mut store, sandbox, provider }) = cloud_recovery(host, secrets)? else {
		return Ok(None);
	};
	recover_cloud(
		provider.client.get(&sandbox).map(|sandbox| sandbox.state),
		resuming,
		|| {
			provider
				.client
				.connect(&sandbox, u64::from(provider.pause_after_min) * 60)
				.map(|_| ())
		},
		|| {
			store
				.remove(&provider.id, &sandbox)
				.map_err(|error| error.to_string())
		},
	)
	.map(Some)
}

#[cfg(desktop)]
fn resume_cloud(
	host: &str,
	secrets: stencil_secrets::Secrets,
	resuming: impl FnOnce(),
	reconnect: impl FnOnce(),
) -> Result<Option<ResumeAction>, String> {
	let action = wake_cloud(host, secrets, resuming)?;
	if matches!(action, Some(ResumeAction::Retry | ResumeAction::Resume)) {
		reconnect();
	}
	Ok(action)
}

/// `address` as a host spec.
#[cfg(native)]
fn parse(address: &str) -> Result<HostSpec, String> {
	address.trim().parse().map_err(|e| format!("{e}"))
}

/// Keep the failure in Hosts even when the attempt doesn't warrant a toast.
#[cfg(native)]
fn host_failed(session: &mut Session, id: HostId, reason: ConnectReason, error: String) {
	tracing::warn!(host = id, error = %error, "remote daemon connection failed");
	let notify = match reason {
		ConnectReason::Restore => false,
		ConnectReason::SwitchWindow => session
			.host(id)
			.is_some_and(|h| session.host_notices(h.address())),
		ConnectReason::Explicit => true,
	};
	let Some(host) = session.host_mut(id) else {
		return;
	};
	let toast = notify.then(|| Toast {
		level: stencil_kit::ToastLevel::Error,
		text:  stencil_i18n::tr!(
			"cli.session_hosts.could_not_connect_to",
			name = stencil_i18n::Arg::display(&host.name),
		),
		sub:   error.clone(),
		pane:  None,
	});
	host.link.state = HostState::Failed(error);
	session.out.toasts.extend(toast);
}

#[cfg(test)]
mod tests;
