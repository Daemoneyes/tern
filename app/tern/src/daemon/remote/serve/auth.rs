//! Authentication on a connection's control stream: the client's Tailscale
//! identity, or an SSH key that the policy and the user's `authorized_keys`
//! both let in, and the operator's account of a refusal.

use std::{fmt, io, path::PathBuf, sync::Arc};

use noq::{RecvStream, SendStream};
use stencil_net::{
	Conn, Interfaces, Network,
	gate::PeerAddr,
	policy::{self, Policy},
	proof, tailscale, tls,
};
use stencil_os::user::Account;
use stencil_sshkey::{AuthorizedKey, PublicKey};

use super::{
	Authorized, KeyCheck, Mode, Refusal, Server, Verdict,
	accounts::{Accounts, admit_resolved},
	connection::Authed,
};
use crate::daemon::{
	identity::{Hop, Identity, Method, sanitize},
	remote::{
		pair, profile,
		proto::{self, ClientMsg, Codec, ServerMsg},
	},
};

/// Keys a client may offer.
const MAX_KEYS: usize = 16;

/// Runs the handshake on the control stream, noting in `attempt` what it
/// learns; `Err` says why it failed (for the log only). Accounts are
/// looked up and `authorized_keys` read on a blocking thread: the password
/// database may be a network service (LDAP, NIS), and the service's one
/// event loop carries every other connection.
#[tracing::instrument(level = "debug", skip_all, name = "remote_authenticate")]
pub(super) async fn authenticate(
	server: &Arc<Server>,
	conn: &Conn,
	peer: &PeerAddr,
	send: &mut SendStream,
	recv: &mut RecvStream,
	attempt: &mut Attempt,
) -> Result<Authed, Cause> {
	let io = |e: io::Error| Cause::Handshake(e.to_string());
	let ClientMsg::Hello {
		version,
		user,
		tailscale,
		keys,
		prior,
		update,
		pair,
		proof: ahead,
		compress,
		greeting,
		reverse_forward,
	} = proto::read_client(recv).await.map_err(io)?
	else {
		return Err(Cause::Handshake(String::from("did not start with hello")));
	};
	let codec = if update {
		Codec::None
	} else {
		Codec::pick(&compress)
	};
	attempt.hello = true;
	attempt.user.clone_from(&user);
	if version != proto::VERSION {
		tracing::info!(
			client = version,
			ours = proto::VERSION,
			"a client of another handshake version; serving what both know"
		);
	}
	let policy = server.policy().map_err(Cause::Policy)?;
	attempt.policy = Some(policy.describe());
	if let Some(secret) = pair {
		pair_key(server, secret, keys.first().cloned()).await?;
	}
	let from = peer.origin();
	// Tailscale only when the policy turns it on and the connection came in
	// directly over the Tailscale interface (a tailnet source address alone
	// can be spoofed from anywhere, Cloudflare Mesh included; relayed peers
	// never count).
	let tailnet = (tailscale
		&& !peer.relayed()
		&& policy.tailscale()
		&& tailscale::is_tailnet(peer.remote.ip())
		&& peer
			.local
			.and_then(|local| Interfaces::current().carrying(local))
			== Some(Network::Tailscale))
	.then_some(peer.remote);
	let lookup = if tailnet.is_some() {
		Arc::clone(&server.connections.whois)
			.try_acquire_owned()
			.ok()
	} else {
		None
	};
	if tailnet.is_some() && lookup.is_none() {
		attempt.tailscale = Some(String::from("whois: too many lookups in progress"));
	}
	if let (Some(permit), Some(remote)) = (lookup, tailnet) {
		let (served, rules, asked) = (Arc::clone(server), policy.clone(), user.clone());
		let whois = stencil_os::unblock(stencil_thread::Qos::User, move || {
			let who = {
				let _permit = permit;
				tailscale::whois(remote)
			};
			who.map(|who| {
				let accounts = served.accounts();
				let target = asked.or_else(|| {
					accounts.default_user(&rules, policy::Method::Tailscale, &who.principal)
				});
				let admitted = target.map(|u| {
					let admitted = accounts.admit(&rules, policy::Method::Tailscale, &who.principal, &u);
					(admitted, u)
				});
				(who, admitted)
			})
		})
		.await
		.map_err(|e| Cause::Handshake(e.to_string()))?;
		match whois {
			Ok((who, admitted)) => {
				let principal = sanitize(&who.principal);
				match admitted {
					Some((Ok(account), _)) => {
						let node = who.node.split('.').next().unwrap_or_default();
						let from = if node.is_empty() {
							from
						} else {
							format!("{node} ({from})")
						};
						let hop = Hop::new(
							&who.principal,
							Method::Tailscale,
							&from,
							&server.host,
							&account.name,
						);
						return Ok(Authed {
							identity: Identity::chain(prior, hop),
							account,
							port_forwarding: true,
							update,
							greeting,
							codec,
							reverse_forward: reverse_forward && !update,
						});
					},
					Some((Err(refusal), target)) => {
						attempt.tailscale =
							Some(format!("{principal} cannot act as {}: {refusal}", sanitize(&target)));
					},
					None => {
						attempt.tailscale =
							Some(format!("{principal}: no user named, and no [[allow]] rule names one"));
					},
				}
			},
			Err(error) => attempt.tailscale = Some(format!("whois: {error}")),
		}
	}
	// SSH keys: the first offered key that may act as the user and that
	// the user's authorized_keys lists gets the challenge; each one looked
	// at until then is noted with what it lacked.
	attempt.ignored = keys.len().saturating_sub(MAX_KEYS);
	let served = Arc::clone(server);
	let asked = user.clone();
	let (checks, chosen, keys) = stencil_os::unblock(stencil_thread::Qos::User, move || {
		let (checks, chosen) = choose_key(served.accounts(), &policy, asked.as_deref(), &keys);
		(checks, chosen, keys)
	})
	.await
	.map_err(|e| Cause::Handshake(e.to_string()))?;
	attempt.keys = checks;
	let Some(Chosen { index, key, account, authorized }) = chosen else {
		return Err(Cause::NoKey);
	};
	// The bound login (`profile::BOUND`): the hello's proof is the first
	// key's, signed over this connection's exporter; any other key chosen
	// is challenged as before.
	let (domain, message, signature) = match ahead {
		Some(signature) if index == 0 => {
			let exporter = tls::exporter(conn, &profile::BOUND).map_err(io)?;
			let message =
				profile::bound_transcript(&exporter, user.as_deref().unwrap_or_default(), &keys[0]);
			(&profile::BOUND, message, signature)
		},
		_ => {
			let mut nonce = [0; 32];
			getrandom::fill(&mut nonce).map_err(|e| Cause::Handshake(e.to_string()))?;
			let challenge = ServerMsg::Challenge {
				nonce,
				key: u32::try_from(index).unwrap_or(u32::MAX),
				user: account.name.clone(),
			};
			proto::write_msg(send, &challenge).await.map_err(io)?;
			let ClientMsg::Proof { signature } = proto::read_client(recv).await.map_err(io)? else {
				return Err(Cause::Handshake(String::from(
					"answered the challenge with something else",
				)));
			};
			let exporter = tls::exporter(conn, &profile::DOMAIN).map_err(io)?;
			let message = proof::ssh::transcript(
				&profile::DOMAIN,
				&exporter,
				&nonce,
				&account.name,
				&keys[index],
			);
			(&profile::DOMAIN, message, signature)
		},
	};
	let verified = proof::ssh::verify(domain, &key, &authorized, &signature, &message);
	let grant = verified.map_err(|why| Cause::Proof {
		fingerprint: proof::ssh::fingerprint(&key),
		why:         why.to_string(),
	})?;
	let principal = proof::ssh::principal(&key);
	let hop = Hop::new(&principal, Method::SshKey, &from, &server.host, &account.name);
	Ok(Authed {
		identity: Identity::chain(prior, hop),
		account,
		port_forwarding: grant.port_forwarding,
		update,
		greeting,
		codec,
		reverse_forward: reverse_forward && !update,
	})
}

/// A hello carrying a "Connect from mobile" secret: consumes the offer and
/// authorizes `key` (the first offered) in the served user's
/// `authorized_keys`, on a blocking thread, before the usual challenge
/// (which the key must still pass). Only a user's own service pairs.
async fn pair_key(server: &Arc<Server>, secret: String, key: Option<String>) -> Result<(), Cause> {
	let (authorized, state) = match &server.mode {
		Mode::User { authorized, state, .. } => (authorized.clone(), state.clone()),
		#[cfg(unix)]
		Mode::System { .. } => {
			return Err(Cause::Pair(String::from("pairing is for a user's own service")));
		},
	};
	let now = jiff::Timestamp::now();
	let today = now.strftime("%Y-%m-%d").to_string();
	let admitted = stencil_os::unblock(stencil_thread::Qos::User, move || {
		pair::admit(&state, &secret, key.as_deref(), &authorized, now.as_second(), &today)
	})
	.await
	.map_err(|e| Cause::Handshake(e.to_string()))?;
	match admitted {
		Ok((key, added)) => {
			tracing::info!(
				key = %proof::ssh::fingerprint(&key),
				added,
				"a device paired with a Connect from mobile code"
			);
			Ok(())
		},
		Err(error) => Err(Cause::Pair(error.to_string())),
	}
}

/// The offered key that gets the challenge, with what it may log in as.
struct Chosen {
	/// Its place among the offered keys.
	index:      usize,
	/// The key.
	key:        PublicKey,
	/// The account it may act as.
	account:    Account,
	/// Every entry of the account's `authorized_keys` that counts.
	authorized: Vec<AuthorizedKey>,
}

/// The first of the offered `keys` (at most [`MAX_KEYS`]) that may act as
/// `user` under `policy` and that the account's `authorized_keys` lists,
/// with what each key looked at until then lacked. Blocks: it looks up
/// accounts and reads their files.
fn choose_key(
	accounts: Accounts<'_>,
	policy: &Policy,
	user: Option<&str>,
	keys: &[String],
) -> (Vec<KeyCheck>, Option<Chosen>) {
	let mut checker = Checker::new(accounts, policy, user);
	let mut checks = Vec::new();
	for (index, text) in keys.iter().take(MAX_KEYS).enumerate() {
		let Ok(key) = PublicKey::from_openssh(text) else {
			checks.push(KeyCheck::unreadable());
			continue;
		};
		let (check, passed) =
			checker.check(&proof::ssh::fingerprint(&key), Some(key.algorithm().to_owned()));
		checks.push(check);
		if let Some((account, authorized)) = passed {
			return (checks, Some(Chosen { index, key, account, authorized }));
		}
	}
	(checks, None)
}

/// What the service learned of one authentication attempt: the operator's
/// account of a refusal. The peer hears one undifferentiated "permission
/// denied" whatever it holds.
#[derive(Debug, Default)]
pub(super) struct Attempt {
	/// Whether the hello arrived.
	hello:           bool,
	/// Whom the hello asked to act as (`None`: each key's default).
	user:            Option<String>,
	/// The policy in force ([`Policy::describe`]).
	policy:          Option<String>,
	/// Why the peer's Tailscale identity did not count, when it was tried.
	tailscale:       Option<String>,
	/// What became of each offered key looked at, in order.
	pub(super) keys: Vec<KeyCheck>,
	/// Keys offered past [`MAX_KEYS`], never looked at.
	ignored:         usize,
}

/// Why an attempt failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Cause {
	/// It broke off before a decision: the stream, a message out of turn,
	/// the clock.
	Handshake(String),
	/// The access policy could not be read.
	Policy(String),
	/// PAM refused the account or the system service could not check it.
	#[cfg(unix)]
	UpdateAccount(String),
	/// A "Connect from mobile" code that admitted no key (expired, used,
	/// or not an Ed25519 key offered first).
	Pair(String),
	/// No offered key (nor Tailscale identity) may act as the user: the
	/// keys' [`KeyCheck`]s say what each lacked.
	NoKey,
	/// The challenged key, listed and allowed, did not prove itself.
	Proof {
		/// Its `SHA256:` fingerprint.
		fingerprint: String,
		/// What was wrong with the proof.
		why:         String,
	},
}

/// A refused attempt, as the operator's log tells it: one line with the
/// transport, the user asked for, the policy read and every key looked at.
#[derive(Debug)]
pub(super) struct Denial {
	/// How the peer came (`UDP`, `relay`).
	pub(super) transport: &'static str,
	/// What the attempt said and what became of it.
	pub(super) attempt:   Attempt,
	/// Why it failed.
	pub(super) cause:     Cause,
}

impl fmt::Display for Denial {
	fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
		let Attempt { hello, user, policy, tailscale, keys, ignored } = &self.attempt;
		write!(f, "denied over {}: ", self.transport)?;
		match &self.cause {
			Cause::Handshake(why) => f.write_str(why)?,
			Cause::Policy(why) => write!(f, "the access policy cannot be read: {why}")?,
			#[cfg(unix)]
			Cause::UpdateAccount(why) => write!(f, "cannot authorize the service update: {why}")?,
			Cause::Pair(why) => write!(f, "pairing refused: {why}")?,
			Cause::NoKey if keys.is_empty() && *ignored == 0 => f.write_str("no SSH key offered")?,
			Cause::NoKey => f.write_str("no offered key may log in")?,
			Cause::Proof { fingerprint, why } => {
				write!(f, "{fingerprint} is listed and allowed, but its proof failed: {why}")?;
			},
		}
		if *hello {
			match user {
				Some(user) => write!(f, "; as {}", sanitize(user))?,
				None => f.write_str("; as the default user")?,
			}
		}
		if let Some(policy) = policy {
			write!(f, "; policy {policy}")?;
		}
		if let Some(tailscale) = tailscale {
			write!(f, "; tailscale: {tailscale}")?;
		}
		for key in keys {
			write!(f, "; key {key}")?;
		}
		if *ignored > 0 {
			write!(f, "; {ignored} more keys ignored (at most {MAX_KEYS} count)")?;
		}
		Ok(())
	}
}

/// Checks offered keys against the policy and their user's
/// `authorized_keys`, looking each user up and reading their file once.
pub(super) struct Checker<'a> {
	/// Where accounts and their keys come from.
	accounts: Accounts<'a>,
	/// The policy in force.
	policy:   &'a Policy,
	/// The user the client asked for (`None`: each key's default).
	user:     Option<&'a str>,
	/// The users looked up so far.
	targets:  Vec<Target>,
}

/// A user keys were checked against.
struct Target {
	/// The name asked for.
	user:  String,
	/// What it stands for, or why it cannot be acted as.
	found: Result<Found, Refusal>,
}

/// An account and its `authorized_keys`.
struct Found {
	/// The account.
	account: Account,
	/// Where its `authorized_keys` is.
	path:    PathBuf,
	/// The entries it lists with their keys' fingerprints, or why it does
	/// not count.
	keys:    Result<Vec<(String, AuthorizedKey)>, String>,
}

impl<'a> Checker<'a> {
	/// A checker for keys wanting to act as `user` under `policy`.
	pub(super) const fn new(
		accounts: Accounts<'a>,
		policy: &'a Policy,
		user: Option<&'a str>,
	) -> Self {
		Self { accounts, policy, user, targets: Vec::new() }
	}

	/// What the key with `fingerprint` (and `algorithm`, when known; else
	/// the `authorized_keys` line listing it says) may do; when it may log
	/// in, the account and every entry of its `authorized_keys` that counts.
	pub(super) fn check(
		&mut self,
		fingerprint: &str,
		algorithm: Option<String>,
	) -> (KeyCheck, Option<(Account, Vec<AuthorizedKey>)>) {
		let policy = self.policy;
		let named = self.user.map(str::to_owned).or_else(|| {
			self
				.accounts
				.default_user(policy, policy::Method::SshKey, fingerprint)
		});
		let checked =
			|algorithm, verdict| KeyCheck { algorithm, fingerprint: fingerprint.to_owned(), verdict };
		let Some(user) = named else {
			return (checked(algorithm, Verdict::NoUser), None);
		};
		let found = match &self.target(&user).found {
			Ok(found) => found,
			Err(refusal) => {
				return (checked(algorithm, Verdict::Refused { user, refusal: refusal.clone() }), None);
			},
		};
		let rule =
			admit_resolved(policy, policy::Method::SshKey, fingerprint, &found.account).is_ok();
		let (authorized, listed) = match &found.keys {
			Err(why) => (Authorized::Unreadable(why.clone()), None),
			Ok(keys) => match keys.iter().find(|(f, _)| f == fingerprint) {
				Some((_, entry)) => (Authorized::Listed, Some(entry.key.algorithm().to_owned())),
				None => (Authorized::Unlisted(found.path.clone()), None),
			},
		};
		let algorithm = algorithm.or(listed);
		if rule && authorized == Authorized::Listed {
			let keys = found
				.keys
				.as_ref()
				.map_or_default(|keys| keys.iter().map(|(_, k)| k.clone()).collect());
			let passed = (found.account.clone(), keys);
			return (checked(algorithm, Verdict::Passed { user }), Some(passed));
		}
		(checked(algorithm, Verdict::Failed { user, authorized, rule }), None)
	}

	/// `user`, looked up (and their `authorized_keys` read) the first time.
	fn target(&mut self, user: &str) -> &Target {
		if let Some(index) = self.targets.iter().position(|t| t.user == user) {
			return &self.targets[index];
		}
		let accounts = self.accounts;
		let found = accounts.resolve(user).map(|account| Found {
			path: accounts.authorized_path(&account),
			keys: accounts.authorized_keys(&account).map(|entries| {
				entries
					.into_iter()
					.map(|e| (proof::ssh::fingerprint(&e.key), e))
					.collect()
			}),
			account,
		});
		self
			.targets
			.push_mut(Target { user: user.to_owned(), found })
	}
}
