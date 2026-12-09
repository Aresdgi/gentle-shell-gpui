//! The machines this computer reaches. Each one is added from the pairing
//! link its host shows (Configuration → Remote access → Machines): this
//! computer pairs with it under the name the person gives, showing the code
//! that host's owner confirms it by, pins its key and
//! saves it in `<remote>/machines.json` (`gentle_core::remote_machines`),
//! next to `identity.key`, the key this computer is known by as a host and
//! as a device alike. Or it is added by its SSH or tailnet address, when it
//! runs `gentle-shell-server`: this computer's `ssh` reaches it
//! (`pi_rpc::remote::ssh`), or a TCP connection over Tailscale
//! (`pi_rpc::remote::tailnet`), and sessions can be started there too
//! ([`open_session`]). While the app is open each machine is kept
//! connected: a connection that drops, fails or is refused is tried again
//! every [`RETRY`].
//!
//! One machine may be the host (Make host, [`make_host`]): its server keeps
//! the machine list every computer shares. This computer remembers which
//! one (`<remote>/machines-host`), reads the list from it whenever it
//! connects and sends it each change made here; `machines.json` stays as
//! the copy read at start and used while the host is unreachable. The
//! host's list as last heard (`<remote>/machines-shared.json`) tells what
//! changed here since: a list from the host is merged with those changes
//! (`remote_machines::merge_shared`), never taken over them, and the
//! host is sent the result when it differs, so an add or a removal made
//! while the host was unreachable reaches it once it is back. A computer
//! that knows no host takes the one whose `hello` says it is, its own
//! machines joining the host's.
//!
//! A connected machine lists its sessions, and a tab follows one through
//! the machine's connection ([`follow`]): what the host sends for a session
//! goes to the tabs following it. When the connection drops they show they
//! are reconnecting, and once it is back they attach again and get a fresh
//! snapshot.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};
use std::time::Duration;

use gentle_core::remote_machines::{self, HostOffer, Machine as Saved, NewMachine, ServerAddress};
use gpui_kit::component::WindowExt as _;
use gpui_kit::component::notification::Notification;
use gpui_kit::*;
use pi_rpc::Incoming;
use pi_rpc::remote::relay::{self as wire, MachineList, SessionInfo};
use pi_rpc::remote::{Connection, Execs, Identity, PairingLink, RemoteSession, plain};
use serde_json::{Value, json};

use super::{Remote, Runner, SessionRef, TerminalInfo};
use crate::shared::language;

/// The machine list, in the host's directory.
const FILE: &str = "machines.json";

/// The key of the machine that is the host, beside the list.
const HOST_FILE: &str = "machines-host";

/// The host's machine list as this computer last heard it, beside the list.
const SHARED_FILE: &str = "machines-shared.json";

/// How long a machine waits before it is tried again.
const RETRY: Duration = Duration::from_secs(5);

const BAD_LINK: &str = "That isn't a pairing link. Copy the whole link the other machine \
                        shows, starting with gentle-shell://pair.";
const BAD_CODE: &str = "The pairing code is wrong, expired or already used. Create a new \
                        code on the other machine and paste its link.";
const NO_DIR: &str = "This system has no data folder for the machine list.";
const GONE: &str = "This machine is no longer in the list of machines.";
const OPEN: &str = "This session is already open in a tab.";

/// What a machine's folder holds, from `browse`: its absolute path (`/`
/// between parts) and entries; why not, otherwise.
pub type Browsed = Result<(String, Vec<pi_rpc::remote::relay::FolderEntry>), String>;

/// How a machine's connection stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Connecting,
    Connected,
    /// Why it can't be reached; it is tried again.
    Unreachable(String),
    /// Why it, or this computer, refused the connection; it is tried again.
    Refused(String),
}

/// A machine this computer reaches.
pub struct Machine {
    pub saved: Saved,
    pub state: State,
    /// Its sessions as it last listed them. They stay while it is
    /// unreachable, as last seen then.
    pub sessions: Vec<SessionInfo>,
    /// The ids of the sessions a tab closed that its server keeps running
    /// hidden for a while, so reopening the tab follows them again: listed
    /// `closed`, never shown.
    closed: Vec<String>,
    /// Its server said in its `hello` that a `close` with `undo` keeps the
    /// agent running that long; one that didn't stops it at once.
    close_undo: bool,
    terminal_sessions: bool,
    /// Live shells reported by the relay since the machine attached.
    pub(crate) terminals: Option<Vec<TerminalInfo>>,
    /// Why its terminals couldn't be listed the last time, until a listing works.
    pub(crate) terminals_error: Option<String>,
    /// Orders inventory requests made on the same follower connection.
    terminal_refresh: u64,
    /// The system its server runs on, as its `hello` said.
    os: Option<String>,
    /// Its server is older than the app and this app doesn't stop it, so an
    /// update of this machine's server is pending: Configuration › App says
    /// so (`Remote::server_update_pending`), until a server that isn't older
    /// answers.
    pub update_pending: bool,
    /// Its server said in its `hello` that it retires itself when idle, so an
    /// older one updates by itself once nothing runs; one that didn't keeps
    /// the previous version until it is restarted.
    pub retires_when_idle: bool,
    /// Its server said in its `hello` that it runs `exec` for the machine's
    /// owner: its tabs' git runs there ([`session_folder`]).
    exec: bool,
    /// Its server said in its `hello` that it reads its Engram for the
    /// machine's owner: its tabs' Memory reads there ([`engram_folder`]).
    engram: bool,
    /// Its server said in its `hello` that it lists and reads its files for
    /// the machine's owner: its tabs' Files show them there, read-only
    /// ([`files_folder`]).
    files: bool,
    /// Its server said in its `hello` that it signs in to providers there
    /// for the machine's owner, with its own helper and `auth.json`: its
    /// tabs' Sign in acts there ([`login_target`]).
    login: bool,
    /// Runs programs there through its connection, off the UI thread.
    runner: Runner,
    /// When its connection was lost (Unix ms), while it is; `None` while
    /// connected, or before it ever was.
    pub last_seen: Option<u64>,
    /// It listed its sessions since it connected: a tab can tell whether
    /// the session it had is still there.
    listed: bool,
    /// The id of the `open` sent and not answered yet.
    opening: Option<String>,
    /// The `browse` requests sent and not answered yet, by id.
    browsing: HashMap<String, async_channel::Sender<Browsed>>,
    /// The `open` requests a local tab sent and not answered yet, by id:
    /// the session started, or why not.
    starting: HashMap<String, async_channel::Sender<Result<String, String>>>,
    /// Why the last session it was asked to start didn't.
    pub open_error: Option<String>,
    connection: Option<Arc<Connection>>,
    /// The tabs following its sessions.
    followers: Vec<Weak<RemoteSession>>,
    /// Connects, reads and reconnects; dropping it closes the connection.
    _follow: Task<()>,
}

pub(super) struct Machines {
    /// `<app data dir>/remote`; `None` when the system has no data dir.
    dir: Option<PathBuf>,
    pub(super) list: Vec<Machine>,
    /// Why the list could not be read or saved.
    pub(super) error: Option<String>,
    pub(super) adding: bool,
    pub(super) add_error: Option<String>,
    /// What the last add that worked did, said in words.
    pub(super) added: Option<String>,
    /// Counts adds that worked, so the form can clear its field once.
    pub(super) adds: u64,
    /// The code this computer shows while the machine being added from a
    /// link waits for its owner to confirm it.
    pub(super) confirming: Option<String>,
    /// This computer's key, read on first use.
    identity: Option<Identity>,
    /// The key of the machine that keeps the shared list, once one was
    /// made host.
    pub(super) host: Option<String>,
    /// The Make host sent and not answered yet.
    making: Option<Making>,
    /// Numbers `open` requests.
    opens: u64,
    _adding: Task<()>,
}

/// A machine asked to be the host, and the previous host (its name and
/// connection) to step down to it, at its address when it has one.
struct Making {
    name: String,
    fingerprint: String,
    id: String,
    previous: Option<(String, Arc<Connection>)>,
    at: Option<String>,
}

impl Machines {
    /// Read the saved machines and start connecting to each, after this
    /// machine when `this_machine` (its own server; not in tests).
    pub(super) fn load(dir: Option<PathBuf>, this_machine: bool, cx: &mut App) -> Self {
        let mut machines = Self {
            dir,
            list: Vec::new(),
            error: None,
            adding: false,
            add_error: None,
            added: None,
            adds: 0,
            confirming: None,
            identity: None,
            host: None,
            making: None,
            opens: 0,
            _adding: Task::ready(()),
        };
        machines.host = machines
            .dir
            .as_deref()
            .and_then(|dir| std::fs::read_to_string(dir.join(HOST_FILE)).ok())
            .map(|host| host.trim().to_string())
            .filter(|host| !host.is_empty());
        let saved = match machines.dir.as_deref().map(|dir| read(dir, FILE)) {
            None => Vec::new(),
            Some(Ok(saved)) => saved,
            Some(Err(error)) => {
                machines.error = Some(error);
                Vec::new()
            }
        };
        let identity = if saved.is_empty() {
            None
        } else {
            match machines.identity() {
                Ok(identity) => Some(identity),
                Err(error) => {
                    machines.error = Some(error);
                    None
                }
            }
        };
        // This machine first, always: its server runs the local tabs.
        if this_machine {
            machines
                .list
                .push(Machine::follow(Saved::this_machine(), None, None, cx));
        }
        if let Some(identity) = identity {
            machines.list.extend(
                saved
                    .into_iter()
                    .map(|saved| Machine::follow(saved, Some(identity.clone()), None, cx)),
            );
        }
        machines
    }

    fn identity(&mut self) -> Result<Identity, String> {
        if let Some(identity) = &self.identity {
            return Ok(identity.clone());
        }
        let dir = self.dir.as_deref().ok_or(NO_DIR)?;
        let identity = Identity::load_or_create(dir).map_err(|err| format!("{err:#}"))?;
        self.identity = Some(identity.clone());
        Ok(identity)
    }

    /// Read the saved list, `edit` it and save it; the list saved.
    fn change(&self, edit: impl FnOnce(&mut Vec<Saved>)) -> Result<Vec<Saved>, String> {
        let dir = self.dir.as_deref().ok_or(NO_DIR)?;
        let mut list = read(dir, FILE)?;
        edit(&mut list);
        write(dir, FILE, &list)?;
        Ok(list)
    }

    /// Remember `host` as the machine that keeps the list, or none: then the
    /// host's list heard last goes too, so a host taken later gets all of
    /// this computer's machines.
    fn set_host(&mut self, host: Option<String>) {
        if self.host == host {
            return;
        }
        if let Some(dir) = self.dir.as_deref() {
            let removed = |file: &str| {
                let path = dir.join(file);
                std::fs::remove_file(&path)
                    .or_else(|error| match error.kind() {
                        std::io::ErrorKind::NotFound => Ok(()),
                        _ => Err(error),
                    })
                    .map_err(|error| format!("Couldn't save {}: {error}", path.display()))
            };
            let saved = match &host {
                Some(host) => {
                    let path = dir.join(HOST_FILE);
                    std::fs::create_dir_all(dir)
                        .and_then(|()| std::fs::write(&path, host))
                        .map_err(|error| format!("Couldn't save {}: {error}", path.display()))
                }
                None => removed(HOST_FILE).and_then(|()| removed(SHARED_FILE)),
            };
            if let Err(error) = saved {
                self.error = Some(error);
            }
        }
        self.host = host;
    }

    /// The connection to the host, while it is up.
    fn host_connection(&self) -> Option<Arc<Connection>> {
        let host = self.host.as_deref()?;
        self.list
            .iter()
            .find(|machine| machine.saved.fingerprint == host)?
            .connection
            .clone()
    }
}

impl Machine {
    pub(crate) fn supports_terminals(&self) -> bool {
        self.state == State::Connected && self.terminal_sessions
    }

    /// Whether its row offers Make host.
    pub fn host_offer(&self) -> HostOffer {
        remote_machines::host_offer(&self.saved, self.os.as_deref())
    }

    /// How its session `info` reads now: what it does, or, while this
    /// machine is unreachable, what it did when last seen.
    pub fn status(&self, info: &SessionInfo) -> Option<remote_machines::SessionStatus> {
        use pi_rpc::remote::relay::Activity as Wire;
        use remote_machines::Activity;
        let activity = info.activity.map(|activity| match activity {
            Wire::Working => Activity::Working,
            Wire::Idle => Activity::Idle,
            Wire::Waiting => Activity::Waiting,
            Wire::Error => Activity::Error,
        });
        remote_machines::session_status(
            activity,
            info.since,
            info.error.as_deref(),
            info.restored,
            self.last_seen,
            crate::features::usage::now_ms().max(0) as u64,
            crate::features::usage::local_offset_secs(),
        )
    }

    /// Keep `saved` connected, starting with `connection` when there is one
    /// (and its server's `hello`, and whether its server is an older one the
    /// app replaces once idle). `identity` is this computer's key, for a
    /// paired host.
    fn follow(
        saved: Saved,
        identity: Option<Identity>,
        connection: Option<(Connection, Value, bool)>,
        cx: &mut App,
    ) -> Self {
        let state = if connection.is_some() {
            State::Connected
        } else {
            State::Connecting
        };
        let target = saved.clone();
        let follow = cx.spawn(async move |cx| {
            let mut next = connection;
            loop {
                let connected = match next.take() {
                    Some(connection) => Ok(connection),
                    None => {
                        let (target, identity) = (target.clone(), identity.clone());
                        on_own_thread(move || reach(&target, identity.as_ref())).await
                    }
                };
                let state = match connected {
                    Ok((connection, hello, update_pending)) => {
                        let connection = Arc::new(connection);
                        let incoming = connection.incoming();
                        let execs = cx.update(|cx| {
                            attached(&target.fingerprint, connection, &hello, update_pending, cx)
                        });
                        serve(&target.fingerprint, incoming, &execs, cx).await
                    }
                    Err(error) => failure(&error, &target, false),
                };
                cx.update(|cx| set_state(&target.fingerprint, state, cx));
                cx.background_executor().timer(RETRY).await;
            }
        });
        let runner = Runner::new(&saved.fingerprint, &saved.name);
        Self {
            saved,
            state,
            sessions: Vec::new(),
            closed: Vec::new(),
            close_undo: false,
            terminal_sessions: false,
            terminals: None,
            terminals_error: None,
            terminal_refresh: 0,
            os: None,
            update_pending: false,
            retires_when_idle: false,
            exec: false,
            engram: false,
            files: false,
            login: false,
            runner,
            last_seen: None,
            listed: false,
            opening: None,
            browsing: HashMap::new(),
            starting: HashMap::new(),
            open_error: None,
            connection: None,
            followers: Vec::new(),
            _follow: follow,
        }
    }

    /// Take `sessions` as its list: the closed ones apart, never shown.
    fn list(&mut self, sessions: Vec<SessionInfo>) {
        let (closed, shown) = sessions
            .into_iter()
            .partition::<Vec<_>, _>(|session| session.closed);
        self.sessions = shown;
        self.closed = closed.into_iter().map(|session| session.id).collect();
        self.listed = true;
    }

    /// The tabs following its sessions, while they do.
    fn followers(&mut self) -> Vec<Arc<RemoteSession>> {
        self.followers
            .retain(|follower| follower.upgrade().is_some_and(|f| f.following()));
        self.followers.iter().filter_map(Weak::upgrade).collect()
    }
}

/// The machine whose key is `fingerprint`.
fn machine<'a>(fingerprint: &str, cx: &'a mut App) -> Option<&'a mut Machine> {
    if !cx.has_global::<Remote>() {
        return None;
    }
    let machines = &mut cx.global_mut::<Remote>().machines;
    machines
        .list
        .iter_mut()
        .find(|machine| machine.saved.fingerprint == fingerprint)
}

/// Whether another machine's server opens terminals for this computer, as
/// its `hello` says: over SSH, the tailnet or paired alike (it refuses a
/// client that may not run programs there). This machine's own terminals
/// are this computer's, not its server's.
fn terminal_capability(saved: &Saved, hello: &Value) -> bool {
    !saved.is_this_machine() && plain::supports_terminal_sessions(hello)
}

/// Where a terminal of the machine whose key is `fingerprint` is opened:
/// the machine, and this computer's key for a paired one. The follower's
/// capability is a UI hint; terminal requests recheck on a fresh connection.
pub(crate) fn terminal_target(fingerprint: &str, cx: &App) -> Option<(Saved, Option<Identity>)> {
    let machines = &cx.try_global::<Remote>()?.machines;
    machines
        .list
        .iter()
        .find(|machine| machine.saved.fingerprint == fingerprint && machine.supports_terminals())
        .map(|machine| (machine.saved.clone(), machines.identity.clone()))
}

/// Where a tab following a session of the machine whose key is
/// `fingerprint` signs in: that machine, and this computer's key for a
/// paired one, when its server signs in there; else why not, by its name
/// (`name` once it isn't listed): it isn't connected, or its server is
/// from before signing in there.
pub(crate) fn login_target(
    fingerprint: &str,
    name: &str,
    cx: &App,
) -> Result<(Saved, Option<Identity>), String> {
    let remote = cx.try_global::<Remote>();
    let machine = remote.and_then(|remote| {
        remote
            .machines
            .list
            .iter()
            .find(|machine| machine.saved.fingerprint == fingerprint)
    });
    let why = match machine {
        Some(machine) if machine.state == State::Connected && machine.login => {
            let identity = remote.and_then(|remote| remote.machines.identity.clone());
            return Ok((machine.saved.clone(), identity));
        }
        Some(machine) if machine.state == State::Connected => "providers.machine.unoffered",
        _ => "providers.machine.offline",
    };
    let name = machine.map_or(name, |machine| machine.saved.name.as_str());
    Err(language::text(cx, why).replace("{}", name))
}

/// The machine whose key is `fingerprint`, when its server opens
/// terminals for this computer; else why a terminal can't open there, by
/// its name (`name` once it isn't listed): it isn't connected, or its
/// server doesn't offer terminals.
pub(crate) fn terminal_machine<'a>(
    fingerprint: &str,
    name: &str,
    cx: &'a App,
) -> Result<&'a Machine, String> {
    let machine = cx.try_global::<Remote>().and_then(|remote| {
        remote
            .machines
            .list
            .iter()
            .find(|machine| machine.saved.fingerprint == fingerprint)
    });
    let why = match machine {
        Some(machine) if machine.supports_terminals() => return Ok(machine),
        Some(machine) if machine.state == State::Connected && machine.connection.is_some() => {
            "remote.terminal_unoffered"
        }
        _ => "remote.terminal_offline",
    };
    let name = machine.map_or(name, |machine| machine.saved.name.as_str());
    Err(language::text(cx, why).replace("{}", name))
}

pub(crate) fn set_terminal_list(fingerprint: &str, terminals: Vec<TerminalInfo>, cx: &mut App) {
    if let Some(machine) = machine(fingerprint, cx) {
        machine.terminals = Some(terminals);
        machine.terminals_error = None;
        cx.refresh_windows();
    }
}

/// Ask the machine whose key is `fingerprint` for its terminals, once: a
/// listing that fails is logged and shown under the machine (kept until
/// one works), never asked again by itself.
pub(crate) fn refresh_terminals(fingerprint: &str, cx: &mut App) {
    let Some(current) = machine(fingerprint, cx).filter(|m| m.supports_terminals()) else {
        return;
    };
    let Some(connection) = current.connection.as_ref().map(Arc::downgrade) else {
        return;
    };
    current.terminal_refresh += 1;
    let revision = current.terminal_refresh;
    let Some(target) = terminal_target(fingerprint, cx) else {
        return;
    };
    let unavailable = language::text(cx, "workspace.machines.terminal_unavailable");
    cx.spawn(async move |cx| {
        let (fingerprint, name) = (target.0.fingerprint.clone(), target.0.name.clone());
        let listed = super::terminals::list_terminals(target, unavailable, cx).await;
        if let Err(why) = &listed {
            eprintln!("gentle-shell-gpui: could not list the terminals of {name}: {why:#}");
        }
        cx.update(|cx| {
            let Some(current) = machine(&fingerprint, cx).filter(|m| {
                m.terminal_refresh == revision
                    && m.connection
                        .as_ref()
                        .is_some_and(|current| connection.ptr_eq(&Arc::downgrade(current)))
            }) else {
                return;
            };
            match listed {
                Ok(terminals) => set_terminal_list(&fingerprint, terminals, cx),
                Err(why) => {
                    current.terminals_error = Some(format!("{why:#}"));
                    cx.refresh_windows();
                }
            }
        });
    })
    .detach();
}

pub(crate) fn terminal_ended(fingerprint: &str, id: &str, cx: &mut App) {
    if let Some(terminals) = machine(fingerprint, cx).and_then(|m| m.terminals.as_mut()) {
        terminals.retain(|info| info.terminal != id);
        cx.refresh_windows();
    }
    refresh_terminals(fingerprint, cx);
}

/// Ends a shell without taking control or creating a pane.
pub(crate) fn close_detached_terminal(
    fingerprint: &str,
    id: &str,
    cx: &mut App,
) -> anyhow::Result<Task<anyhow::Result<()>>> {
    let unavailable = language::text(cx, "workspace.machines.terminal_unavailable");
    let target =
        terminal_target(fingerprint, cx).ok_or_else(|| anyhow::anyhow!("{unavailable}"))?;
    let id = id.to_owned();
    Ok(cx.spawn(async move |cx| {
        let fingerprint = target.0.fingerprint.clone();
        let result = super::terminals::close_terminal(target, &id, unavailable, cx).await;
        cx.update(|cx| {
            if result.is_ok() {
                terminal_ended(&fingerprint, &id, cx);
            } else {
                refresh_terminals(&fingerprint, cx);
            }
        });
        result
    }))
}

/// Run `reach` (connecting or pairing) on a thread of its own and wait for
/// it: it blocks, resolving the name without a bound and then for up to the
/// handshake's deadline, and the shared background executor may have only
/// two threads, which a few machines that are down would hold.
pub(super) async fn on_own_thread<T: Send + 'static>(
    reach: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> anyhow::Result<T> {
    let (done, result) = async_channel::bounded(1);
    std::thread::Builder::new()
        .name("remote-reach".into())
        .spawn(move || {
            let _ = done.send_blocking(reach());
        })?;
    result
        .recv()
        .await
        .unwrap_or_else(|_| Err(anyhow::anyhow!("the connecting thread stopped")))
}

fn set_state(fingerprint: &str, state: State, cx: &mut App) {
    if let Some(machine) = machine(fingerprint, cx)
        && machine.state != state
    {
        machine.state = state;
        cx.refresh_windows();
    }
}

/// Read the machine's connection until it ends: each message from
/// `incoming` goes to the exec waiting for it through `execs`, else to whom
/// it is for; then its execs still waiting fail at once and its tabs show
/// they reconnect. What the machine shows next: refused, or connecting.
async fn serve(
    fingerprint: &str,
    incoming: async_channel::Receiver<Value>,
    execs: &Execs,
    cx: &mut AsyncApp,
) -> State {
    let mut refused = None;
    while let Ok(message) = incoming.recv().await {
        // An exec's answer goes to the run waiting for it.
        if execs.deliver(&message) {
            continue;
        }
        // After `hello`: the host can't serve it now.
        if message["type"] == "refused" {
            let reason = message["reason"].as_str().unwrap_or("no reason");
            refused = Some(refused_by_host(reason));
        } else {
            cx.update(|cx| route(fingerprint, &message, cx));
        }
    }
    execs.lost();
    cx.update(|cx| lost(fingerprint, cx));
    refused.unwrap_or(State::Connecting)
}

/// `connection` to the machine is up, its server's `hello` saying how it
/// closes, whether it runs exec and reads Engram, what it runs on and whether it is the
/// host: it is asked for its sessions, the host for the machine list, and
/// the tabs following them attach again. The execs its runner sends over
/// it, whose answers whoever reads it gives them ([`serve`]). `update_pending`
/// says its server is older and that the app stops none of them: this one's
/// owner updates it, and a server that isn't older clears it, and the restart
/// Configuration › App was asking about, once it answers.
fn attached(
    fingerprint: &str,
    connection: Arc<Connection>,
    hello: &Value,
    update_pending: bool,
    cx: &mut App,
) -> Arc<Execs> {
    let execs = Arc::new(Execs::default());
    let _ = connection.send(&json!({"type": "list"}));
    if fingerprint == remote_machines::THIS_MACHINE {
        super::this_machine_connected(&connection, cx);
    }
    if cx.has_global::<Remote>() {
        let machines = &mut cx.global_mut::<Remote>().machines;
        // Made host from another computer: this one shares its list too.
        if machines.host.is_none() && plain::is_host(hello) {
            machines.set_host(Some(fingerprint.to_string()));
        }
        if machines.host.as_deref() == Some(fingerprint) {
            let _ = connection.send(&wire::machines());
        }
    }
    // A server that isn't older answers: its update is not pending any more,
    // so the restart Configuration › App was asking about goes with it.
    if fingerprint == remote_machines::THIS_MACHINE && !update_pending && cx.has_global::<Remote>()
    {
        cx.global_mut::<Remote>().restart_asking = false;
    }
    let Some(machine) = self::machine(fingerprint, cx) else {
        return execs;
    };
    let close_undo = plain::closes_with_undo(hello);
    machine.os = plain::server_os(hello).map(str::to_string);
    machine.update_pending = update_pending;
    machine.retires_when_idle = plain::stops_when_idle(hello);
    machine.exec = plain::runs_exec(hello);
    machine.engram = plain::runs_engram(hello);
    machine.files = plain::runs_files(hello);
    machine.login = plain::runs_login(hello);
    machine
        .runner
        .connect(Some((connection.clone(), execs.clone())));
    for follower in machine.followers() {
        follower.attach(connection.clone());
    }
    machine.connection = Some(connection);
    machine.close_undo = close_undo;
    machine.terminal_sessions = terminal_capability(&machine.saved, hello);
    machine.state = State::Connected;
    machine.last_seen = None;
    refresh_terminals(fingerprint, cx);
    cx.refresh_windows();
    execs
}

/// Give `message` from the machine to whom it is for: its session list to
/// the machine, the host's machine list to this computer's, a session's
/// messages to the tabs following that session.
pub(super) fn route(fingerprint: &str, message: &Value, cx: &mut App) {
    // What this machine's server says of its host.
    if fingerprint == remote_machines::THIS_MACHINE && super::heard_from_this_machine(message, cx) {
        return;
    }
    made_host(fingerprint, message, cx);
    if step_down_refused(fingerprint, message, cx) {
        return;
    }
    if message["type"] == "machines" {
        let from_host = cx
            .try_global::<Remote>()
            .is_some_and(|remote| remote.machines.host.as_deref() == Some(fingerprint));
        if from_host && let Some(list) = wire::parse_machine_list(message) {
            heard_list(fingerprint, list, cx);
        }
        return;
    }
    let Some(machine) = machine(fingerprint, cx) else {
        return;
    };
    // A local tab's session started, or why not.
    if matches!(message["type"].as_str(), Some("opened" | "error"))
        && let Some(id) = message["id"].as_str()
        && let Some(answer) = machine.starting.remove(id)
    {
        let started = match message["type"].as_str() {
            Some("opened") => message["session"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| "the server's answer named no session".to_string()),
            _ => Err(message["message"]
                .as_str()
                .unwrap_or("the server refused")
                .to_string()),
        };
        let _ = answer.try_send(started);
        return;
    }
    // A folder explorer's answer, or why there is none.
    if matches!(message["type"].as_str(), Some("folder" | "error"))
        && let Some(id) = message["id"].as_str()
        && let Some(answer) = machine.browsing.remove(id)
    {
        let browsed = match message["type"].as_str() {
            Some("folder") => pi_rpc::remote::relay::parse_folder(message)
                .ok_or_else(|| "The machine's answer had no folder.".to_string()),
            _ => match message["message"].as_str() {
                // A server from before folders could be browsed.
                Some(why) if why.starts_with("unknown message type") => Err(format!(
                    "{}'s gentle-shell-server can't list folders yet: update it there.",
                    machine.saved.name
                )),
                Some(why) => Err(why.to_string()),
                None => Err("The machine couldn't read that folder.".into()),
            },
        };
        let _ = answer.try_send(browsed);
        return;
    }
    match message["type"].as_str() {
        Some("sessions") => {
            machine.list(pi_rpc::remote::relay::parse_sessions(message));
            cx.refresh_windows();
            return;
        }
        Some("opened") if machine.opening.is_some() && message["id"] == json!(machine.opening) => {
            machine.opening = None;
            let session = message["session"].as_str().unwrap_or_default();
            let title = machine
                .sessions
                .iter()
                .find(|listed| listed.id == session)
                .map_or_else(|| session.to_string(), |listed| listed.title.clone());
            let at = SessionRef {
                machine: machine.saved.fingerprint.clone(),
                machine_name: machine.saved.name.clone(),
                session: session.to_string(),
                title,
            };
            // Where the person asked for it: the window in front.
            if let Some(window) = cx.active_window().or_else(|| cx.windows().first().copied()) {
                let _ = window.update(cx, |_, window, cx| {
                    window.dispatch_action(Box::new(super::OpenSession(at)), cx)
                });
            }
            cx.refresh_windows();
            return;
        }
        Some("error") if machine.opening.is_some() && message["id"] == json!(machine.opening) => {
            machine.opening = None;
            machine.open_error = message["message"].as_str().map(str::to_string);
            // Said where the person asked for it too: it may have been
            // asked from the folder explorer, which is gone by now.
            let said = machine
                .open_error
                .as_ref()
                .map(|why| format!("{} couldn't start a session: {why}", machine.saved.name));
            if let Some(why) = said
                && let Some(window) = cx.active_window().or_else(|| cx.windows().first().copied())
            {
                let _ = window.update(cx, |_, window, cx| {
                    window.push_notification(Notification::warning(why), cx)
                });
            }
            cx.refresh_windows();
            return;
        }
        _ => {}
    }
    if let Some(session) = message["session"].as_str() {
        for follower in machine.followers() {
            if follower.session() == session {
                follower.deliver(message);
            }
        }
    }
}

/// `message` from `fingerprint` answering its Make host: the host now (the
/// previous one steps down), or refused, why shown and the host unchanged.
fn made_host(fingerprint: &str, message: &Value, cx: &mut App) {
    if !cx.has_global::<Remote>() {
        return;
    }
    let machines = &mut cx.global_mut::<Remote>().machines;
    let Some(making) = machines.making.take_if(|making| {
        making.fingerprint == fingerprint
            && (message["type"] == "machines" && message["host"] == true
                || message["type"] == "error" && message["id"] == making.id.as_str())
    }) else {
        return;
    };
    if message["type"] == "error" {
        let why = message["message"].as_str().unwrap_or_default();
        let error = language::text(cx, "settings.remote.machines.host_refused")
            .replacen("{}", &making.name, 1)
            .replacen("{}", why, 1);
        cx.global_mut::<Remote>().machines.error = Some(error);
    } else {
        machines.set_host(Some(making.fingerprint));
        if let Some((previous, connection)) = making.previous {
            // Told where the host is now, or the person told why not.
            let stepped = match making.at {
                Some(at) => {
                    machines.opens += 1;
                    let mut message = wire::step_down(&at);
                    message["id"] = json!(format!("{STEP_DOWN}{}", machines.opens));
                    connection.send(&message).map_err(|err| {
                        language::text(cx, "settings.remote.machines.step_down_failed")
                            .replacen("{}", &previous, 1)
                            .replacen("{}", &format!("{err:#}"), 1)
                    })
                }
                None => Err(
                    language::text(cx, "settings.remote.machines.step_down_no_address")
                        .replace("{}", &previous),
                ),
            };
            if let Err(error) = stepped {
                cx.global_mut::<Remote>().machines.error = Some(error);
            }
        }
    }
    cx.refresh_windows();
}

/// The start of a `step_down`'s id.
const STEP_DOWN: &str = "step-down-";

/// Whether `message` is `fingerprint`'s refusal to step down; then said.
fn step_down_refused(fingerprint: &str, message: &Value, cx: &mut App) -> bool {
    let refused = message["type"] == "error"
        && message["id"]
            .as_str()
            .is_some_and(|id| id.starts_with(STEP_DOWN));
    if !refused {
        return false;
    }
    let Some(name) = machine(fingerprint, cx).map(|machine| machine.saved.name.clone()) else {
        return true;
    };
    let why = message["message"].as_str().unwrap_or_default();
    let error = language::text(cx, "settings.remote.machines.step_down_failed")
        .replacen("{}", &name, 1)
        .replacen("{}", why, 1);
    cx.global_mut::<Remote>().machines.error = Some(error);
    cx.refresh_windows();
    true
}

/// How the other computers reach this machine, were it the host: its
/// tailnet address while its server listens there; none otherwise (the
/// pairing link's address is a bare host, where no server is reached).
fn this_machine_at(cx: &App) -> Option<String> {
    Some(cx.try_global::<Remote>()?.tailnet()?.address.clone())
}

/// The host's machine list `list` came from `from`: this computer's list
/// becomes it; or, from a host that stepped down, the machine it names is
/// the host now (none when it isn't one of this computer's).
fn heard_list(from: &str, list: MachineList, cx: &mut App) {
    if list.host {
        let machines = list
            .machines
            .into_iter()
            .filter_map(|machine| serde_json::from_value::<Saved>(machine).ok())
            .filter(|machine| !machine.is_this_machine())
            .collect();
        adopt(machines, cx);
        return;
    }
    let this_machine = this_machine_at(cx);
    let machines = &mut cx.global_mut::<Remote>().machines;
    let known: Vec<Saved> = machines.list.iter().map(|m| m.saved.clone()).collect();
    let moved = list
        .moved
        .as_deref()
        .and_then(|moved| remote_machines::moved_host(&known, moved, this_machine.as_deref()))
        .map(|machine| machine.fingerprint.clone())
        .filter(|moved| moved != from);
    machines.set_host(moved);
    if let Some(connection) = machines.host_connection() {
        let _ = connection.send(&wire::machines());
    }
    cx.refresh_windows();
}

/// Take `heard`, the host's list, merged with what changed here since the
/// host's list was last heard, as this computer's machines: saved as the
/// copy read at start, the machines gone from it forgotten, the new ones
/// connected, and sent to the host when it differs from `heard`. The host
/// itself stays, whatever its list says.
fn adopt(heard: Vec<Saved>, cx: &mut App) {
    let machines = &mut cx.global_mut::<Remote>().machines;
    let host = machines.host.clone();
    let (local, mut base) = match machines.dir.as_deref() {
        Some(dir) => match read(dir, FILE) {
            // Not heard yet, or unreadable: every machine here is kept.
            Ok(local) => (local, read(dir, SHARED_FILE).unwrap_or_default()),
            Err(error) => {
                // This computer's list unread: nothing is replaced.
                machines.error = Some(error);
                cx.refresh_windows();
                return;
            }
        },
        None => (Vec::new(), Vec::new()),
    };
    // The host is never one this computer added: kept here, never sent
    // to it for that.
    if let Some(own) = local
        .iter()
        .find(|saved| Some(&saved.fingerprint) == host.as_ref())
        && !base
            .iter()
            .any(|saved| saved.fingerprint == own.fingerprint)
    {
        base.push(own.clone());
    }
    let shared = remote_machines::merge_shared(&base, &local, &heard);
    let mut list = shared.clone();
    let kept = machines.list.iter().find(|machine| {
        !machine.saved.is_this_machine() && Some(&machine.saved.fingerprint) == host.as_ref()
    });
    if let Some(kept) = kept
        && !list
            .iter()
            .any(|saved| saved.fingerprint == kept.saved.fingerprint)
    {
        list.push(kept.saved.clone());
    }
    if let Some(dir) = machines.dir.as_deref()
        && let Err(error) = write(dir, FILE, &list).and_then(|()| write(dir, SHARED_FILE, &heard))
    {
        machines.error = Some(error);
    }
    if shared != heard {
        share(&shared, cx);
    }
    let machines = &mut cx.global_mut::<Remote>().machines;
    let listed = |machine: &Machine| {
        machine.saved.is_this_machine()
            || list
                .iter()
                .any(|saved| saved.fingerprint == machine.saved.fingerprint)
    };
    for machine in &mut machines.list {
        if !listed(machine) {
            for follower in machine.followers() {
                follower.end(GONE.into());
            }
        }
    }
    machines.list.retain(listed);
    for machine in &mut machines.list {
        if let Some(saved) = list
            .iter()
            .find(|saved| saved.fingerprint == machine.saved.fingerprint)
        {
            machine.saved = saved.clone();
        }
    }
    let new: Vec<Saved> = list
        .into_iter()
        .filter(|saved| {
            !machines
                .list
                .iter()
                .any(|machine| machine.saved.fingerprint == saved.fingerprint)
        })
        .collect();
    let identity = if new.is_empty() {
        None
    } else {
        match machines.identity() {
            Ok(identity) => Some(identity),
            Err(error) => {
                machines.error = Some(error);
                None
            }
        }
    };
    if let Some(identity) = identity {
        for saved in new {
            let machine = Machine::follow(saved, Some(identity.clone()), None, cx);
            cx.global_mut::<Remote>().machines.list.push(machine);
        }
    }
    cx.refresh_windows();
}

/// `list` as the relay carries it.
fn entries(list: &[Saved]) -> Vec<Value> {
    list.iter()
        .filter_map(|saved| serde_json::to_value(saved).ok())
        .collect()
}

/// A change to the list made here, `list` now, goes to the host, which
/// every computer reads it from. Unreachable, the host misses it.
fn share(list: &[Saved], cx: &App) {
    let connection = cx
        .try_global::<Remote>()
        .and_then(|remote| remote.machines.host_connection());
    if let Some(connection) = connection {
        let _ = connection.send(&wire::put_machines(&entries(list)));
    }
}

/// Make the machine whose key is `fingerprint` the host: its server is
/// given this computer's machine list and keeps it, and the previous host,
/// when there is one and it is connected, steps down, pointing to it. From
/// then on the list is read and changed through it. Why not, when it can't
/// be.
pub fn make_host(fingerprint: &str, cx: &mut App) -> Result<(), String> {
    if !cx.has_global::<Remote>() {
        return Ok(());
    }
    let this_machine = this_machine_at(cx);
    let machines = &cx.global::<Remote>().machines;
    let target = machines
        .list
        .iter()
        .find(|machine| machine.saved.fingerprint == fingerprint)
        .ok_or(GONE)?;
    match target.host_offer() {
        HostOffer::Offered => {}
        HostOffer::Windows => {
            return Err(language::text(cx, "settings.remote.machines.host_windows"));
        }
        HostOffer::Never => return Err(language::text(cx, "settings.remote.machines.host_paired")),
    }
    let connection = target.connection.clone().ok_or_else(|| {
        language::text(cx, "settings.remote.machines.host_not_connected")
            .replace("{}", &target.saved.name)
    })?;
    let list = match machines.dir.as_deref() {
        Some(dir) => read(dir, FILE)?,
        None => Vec::new(),
    };
    let previous = machines
        .host
        .as_deref()
        .filter(|host| *host != fingerprint)
        .and_then(|host| {
            let machine = machines.list.iter().find(|m| m.saved.fingerprint == host)?;
            Some((machine.saved.name.clone(), machine.connection.clone()?))
        });
    let at = remote_machines::reached_at(&target.saved, this_machine.as_deref());
    let name = target.saved.name.clone();
    let machines = &mut cx.global_mut::<Remote>().machines;
    machines.opens += 1;
    let id = format!("host-{}", machines.opens);
    let mut message = wire::make_host(&entries(&list));
    message["id"] = json!(id);
    connection
        .send(&message)
        .map_err(|err| format!("{err:#}"))?;
    let fingerprint = fingerprint.to_string();
    machines.making = Some(Making {
        name,
        fingerprint,
        id,
        previous,
        at,
    });
    Ok(())
}

/// Start a session in `folder` on the machine whose key is `fingerprint`
/// (one running `gentle-shell-server`); it opens as a tab once started.
/// Why not, when it can't be asked.
pub fn open_session(fingerprint: &str, folder: &str, cx: &mut App) -> Result<(), String> {
    let folder = folder.trim();
    if folder.is_empty() {
        return Err("Enter a folder on that machine, like ~/code/app.".into());
    }
    if !cx.has_global::<Remote>() {
        return Ok(());
    }
    let machines = &mut cx.global_mut::<Remote>().machines;
    machines.opens += 1;
    let id = format!("open-{}", machines.opens);
    let machine = machines
        .list
        .iter_mut()
        .find(|machine| machine.saved.fingerprint == fingerprint)
        .ok_or(GONE)?;
    let connection = machine
        .connection
        .as_ref()
        .ok_or("That machine isn't connected right now.")?;
    connection
        .send(&pi_rpc::remote::relay::open(&id, folder))
        .map_err(|err| format!("{err:#}"))?;
    machine.opening = Some(id);
    machine.open_error = None;
    cx.refresh_windows();
    Ok(())
}

/// Stop the session `session` on the machine whose key is `fingerprint`:
/// its agent ends there, and the tabs following it are told. With `undo`
/// (seconds; a server only), its agent runs on hidden that long, and
/// following it again meanwhile brings it back; a server that didn't say in
/// its `hello` that it can isn't asked at all. Why not, when it can't be
/// asked.
pub fn close(
    fingerprint: &str,
    session: &str,
    undo: Option<u64>,
    cx: &mut App,
) -> Result<(), String> {
    let machine = machine(fingerprint, cx).ok_or(GONE)?;
    let connection = machine
        .connection
        .as_ref()
        .ok_or("That machine isn't connected right now.")?;
    let Some(secs) = undo else {
        return connection
            .send(&pi_rpc::remote::relay::close(session))
            .map_err(|err| format!("{err:#}"));
    };
    if !machine.close_undo {
        // Its server would stop the agent at once: the tab's detach leaves
        // it running and listed, as before the undo window.
        return Ok(());
    }
    connection
        .send(&pi_rpc::remote::relay::close_undoable(session, secs))
        .map_err(|err| format!("{err:#}"))?;
    // Hidden now, not once the server says so: no detached row between.
    machine.sessions.retain(|listed| listed.id != session);
    machine.closed.push(session.to_string());
    cx.refresh_windows();
    Ok(())
}

/// Whether the machine whose key is `fingerprint` runs
/// `gentle-shell-server` (this machine's, or one reached over SSH or the
/// tailnet), whose closed sessions can be brought back.
pub fn is_server(fingerprint: &str, cx: &App) -> bool {
    cx.try_global::<Remote>().is_some_and(|remote| {
        remote
            .machines
            .list
            .iter()
            .any(|machine| machine.saved.fingerprint == fingerprint && machine.saved.is_server())
    })
}

/// List the folder `path` (empty or `~`: the home) on the machine whose key
/// is `fingerprint`, one running `gentle-shell-server`. The answer comes on
/// the receiver; it closes unanswered when the connection drops. Why not,
/// when it can't be asked.
pub fn browse(
    fingerprint: &str,
    path: &str,
    cx: &mut App,
) -> Result<async_channel::Receiver<Browsed>, String> {
    if !cx.has_global::<Remote>() {
        return Err(GONE.into());
    }
    let machines = &mut cx.global_mut::<Remote>().machines;
    machines.opens += 1;
    let id = format!("browse-{}", machines.opens);
    let machine = machines
        .list
        .iter_mut()
        .find(|machine| machine.saved.fingerprint == fingerprint)
        .ok_or(GONE)?;
    let connection = machine
        .connection
        .as_ref()
        .ok_or("That machine isn't connected right now.")?;
    connection
        .send(&pi_rpc::remote::relay::browse(&id, path))
        .map_err(|err| format!("{err:#}"))?;
    let (answer, answered) = async_channel::bounded(1);
    machine.browsing.insert(id, answer);
    Ok(answered)
}

/// Whether the machine whose key is `fingerprint` is starting a session.
pub fn opening(fingerprint: &str, cx: &App) -> bool {
    cx.try_global::<Remote>().is_some_and(|remote| {
        remote
            .machines
            .list
            .iter()
            .any(|machine| machine.saved.fingerprint == fingerprint && machine.opening.is_some())
    })
}

/// The connection to the machine is gone: its tabs show they reconnect.
fn lost(fingerprint: &str, cx: &mut App) {
    if fingerprint == remote_machines::THIS_MACHINE {
        super::this_machine_lost(cx);
    }
    let Some(machine) = machine(fingerprint, cx) else {
        return;
    };
    machine.connection = None;
    machine.runner.connect(None);
    machine.terminal_sessions = false;
    machine.terminals = None;
    machine.terminals_error = None;
    machine.listed = false;
    // Its sessions stay, as last seen: from the first loss, not each retry.
    if machine.last_seen.is_none() && !machine.sessions.is_empty() {
        machine.last_seen = Some(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_millis() as u64),
        );
    }
    // Their answers won't come: the explorers waiting on them say so.
    machine.browsing.clear();
    machine.starting.clear();
    for follower in machine.followers() {
        follower.lost();
    }
    cx.refresh_windows();
}

/// Send `message` to this machine's server; why not when it isn't
/// connected.
pub(super) fn tell_this_machine(message: &Value, cx: &App) -> Result<(), String> {
    cx.try_global::<Remote>()
        .and_then(|remote| {
            remote
                .machines
                .list
                .iter()
                .find(|machine| machine.saved.is_this_machine())
        })
        .and_then(|machine| machine.connection.clone())
        .ok_or("this machine's gentle-shell-server isn't connected")?
        .send(message)
        .map_err(|err| format!("{err:#}"))
}

/// How this machine's server stands; `None` when the app doesn't reach it
/// (tests). Connecting until it listed its sessions.
pub fn this_machine(cx: &App) -> Option<State> {
    let machine = cx
        .try_global::<Remote>()?
        .machines
        .list
        .iter()
        .find(|machine| machine.saved.is_this_machine())?;
    Some(match &machine.state {
        State::Connected if !machine.listed => State::Connecting,
        state => state.clone(),
    })
}

/// Put this machine first in the list as `state`, never reached: what local
/// tabs do with its server in that state, without starting one.
#[cfg(all(test, unix))]
pub(crate) fn set_this_machine(state: State, cx: &mut App) {
    let list = &mut cx.global_mut::<Remote>().machines.list;
    list.retain(|machine| !machine.saved.is_this_machine());
    list.insert(0, unreached(Saved::this_machine(), state));
}

/// `saved` in `state`, never reached.
#[cfg(test)]
fn unreached(saved: Saved, state: State) -> Machine {
    let runner = Runner::new(&saved.fingerprint, &saved.name);
    Machine {
        saved,
        state,
        sessions: Vec::new(),
        closed: Vec::new(),
        close_undo: false,
        terminal_sessions: false,
        terminals: None,
        terminals_error: None,
        terminal_refresh: 0,
        os: None,
        update_pending: false,
        retires_when_idle: false,
        exec: false,
        engram: false,
        files: false,
        login: false,
        runner,
        last_seen: None,
        listed: false,
        opening: None,
        browsing: HashMap::new(),
        starting: HashMap::new(),
        open_error: None,
        connection: None,
        followers: Vec::new(),
        _follow: Task::ready(()),
    }
}

/// Where git runs for a tab following `at`: its session's folder on that
/// machine, through its server, when that server runs exec and listed the
/// folder; `None` otherwise (a server from before exec, or a session not
/// listed with its folder), and the tab's Git stays conversation-only.
pub fn session_folder(at: &SessionRef, cx: &App) -> Option<crate::features::backend::Folder> {
    listed_folder(at, |machine| machine.exec, cx)
}

/// Where Memory reads Engram for a tab following `at`: its session's folder
/// on that machine, whose server reads its own Engram, when that server
/// says it does and listed the folder; `None` otherwise (a server from
/// before `engram`, or a session not listed with its folder), and the
/// tab's Memory keeps saying why it shows nothing.
pub fn engram_folder(at: &SessionRef, cx: &App) -> Option<crate::features::backend::Folder> {
    listed_folder(at, |machine| machine.engram, cx)
}

/// Where Files lists for a tab following `at`: its session's folder on
/// that machine, whose server lists and reads its files, read-only, when
/// that server says it does and listed the folder; `None` otherwise, and
/// the tab's Files keeps saying why it shows nothing.
pub fn files_folder(at: &SessionRef, cx: &App) -> Option<crate::features::backend::Folder> {
    listed_folder(at, |machine| machine.files, cx)
}

/// A machine in the list, other than this computer, whose server reads its
/// Engram: one Memory's machine picker offers.
pub struct EngramMachine {
    pub fingerprint: String,
    pub name: String,
    pub runner: Runner,
    /// A folder there to read its Engram for: the first of its sessions'
    /// folders as it listed them, else the first of its shells'; `None`
    /// when it listed neither.
    pub folder: Option<crate::features::backend::Folder>,
}

/// The machines in the list, other than this computer, whose server reads
/// its Engram, in the list's order.
pub fn engram_machines(cx: &App) -> Vec<EngramMachine> {
    let Some(remote) = cx.try_global::<Remote>() else {
        return Vec::new();
    };
    remote
        .machines
        .list
        .iter()
        .filter(|machine| machine.engram && !machine.saved.is_this_machine())
        .map(|machine| {
            let sessions = machine.sessions.iter().filter_map(|s| s.cwd.as_deref());
            let terminals = machine.terminals.iter().flatten().map(|t| t.cwd.as_str());
            let folder = sessions
                .chain(terminals)
                .find(|cwd| !cwd.is_empty())
                .map(|cwd| crate::features::backend::Folder::on(machine.runner.clone(), cwd));
            EngramMachine {
                fingerprint: machine.saved.fingerprint.clone(),
                name: machine.saved.name.clone(),
                runner: machine.runner.clone(),
                folder,
            }
        })
        .collect()
}

/// Whether the machine `runner` reaches is still in the list, that same
/// machine (not one removed and added again), and its server reads its
/// files: `None` once it was removed, so nothing keeps asking a runner no
/// connection serves any more.
pub fn offers_files(runner: &Runner, cx: &App) -> Option<bool> {
    offers(runner, |machine| machine.files, cx)
}

/// Whether the machine `runner` reaches is still in the list, as
/// [`offers_files`] says it, and its server reads its Engram.
pub fn offers_engram(runner: &Runner, cx: &App) -> Option<bool> {
    offers(runner, |machine| machine.engram, cx)
}

/// Whether the machine `runner` reaches is still in the list, as
/// [`offers_files`] says it, and its server runs programs (git) for this app.
pub fn offers_exec(runner: &Runner, cx: &App) -> Option<bool> {
    offers(runner, |machine| machine.exec, cx)
}

/// The folder the shell `id` of the machine whose key is `fingerprint` runs
/// in there, as that machine last listed its shells, while it is in the
/// list; `None` otherwise (removed, or the shell not listed yet).
pub fn terminal_folder(
    fingerprint: &str,
    id: &str,
    cx: &App,
) -> Option<crate::features::backend::Folder> {
    let machine = cx
        .try_global::<Remote>()?
        .machines
        .list
        .iter()
        .find(|machine| machine.saved.fingerprint == fingerprint)?;
    let cwd = &machine
        .terminals
        .as_ref()?
        .iter()
        .find(|terminal| terminal.terminal == id)?
        .cwd;
    (!cwd.is_empty()).then(|| crate::features::backend::Folder::on(machine.runner.clone(), cwd))
}

/// What `can` says of the machine `runner` reaches while it is still in
/// the list, that same machine; `None` once it was removed.
fn offers(runner: &Runner, can: impl Fn(&Machine) -> bool, cx: &App) -> Option<bool> {
    cx.try_global::<Remote>()?
        .machines
        .list
        .iter()
        .find(|machine| machine.runner.is(runner))
        .map(can)
}

/// The machine whose key is `fingerprint` runs what its tabs ask over
/// `connection` from now on (tests: a played machine).
#[cfg(all(test, unix))]
pub(crate) fn run_over(fingerprint: &str, connection: Connection, cx: &mut App) {
    if let Some(machine) = machine(fingerprint, cx) {
        machine.runner.answer_over(connection);
    }
}

/// `at`'s folder on its machine, as that machine listed it; `None` when it
/// didn't. Its past conversations (`/resume`) are that folder's there.
pub fn session_cwd(at: &SessionRef, cx: &App) -> Option<std::path::PathBuf> {
    listed_folder(at, |_| true, cx).map(|folder| folder.path().to_path_buf())
}

/// `at`'s folder on its machine, when the machine `can` and listed it.
fn listed_folder(
    at: &SessionRef,
    can: impl Fn(&Machine) -> bool,
    cx: &App,
) -> Option<crate::features::backend::Folder> {
    let machine = cx
        .try_global::<Remote>()?
        .machines
        .list
        .iter()
        .find(|machine| machine.saved.fingerprint == at.machine)?;
    if !can(machine) {
        return None;
    }
    let cwd = machine
        .sessions
        .iter()
        .find(|session| session.id == at.session)?
        .cwd
        .clone()?;
    Some(crate::features::backend::Folder::on(
        machine.runner.clone(),
        cwd,
    ))
}

/// Whether this machine's server, as it last listed its sessions, still
/// runs `served`: listed, and its agent not stopped on a failure.
pub fn serves(served: Option<&str>, cx: &App) -> bool {
    let Some(served) = served else {
        return false;
    };
    cx.try_global::<Remote>()
        .and_then(|remote| {
            remote
                .machines
                .list
                .iter()
                .find(|machine| machine.saved.is_this_machine())
        })
        .is_some_and(|machine| {
            machine.listed
                && machine.sessions.iter().any(|session| {
                    session.id == served
                        && session.activity != Some(pi_rpc::remote::relay::Activity::Error)
                })
        })
}

/// Put this machine first in the list, connected over `connection` to the
/// server the app ships and having listed `sessions`: what a local tab asks
/// its server goes there.
#[cfg(all(test, unix))]
pub(crate) fn serve_this_machine(connection: Connection, sessions: Vec<SessionInfo>, cx: &mut App) {
    set_this_machine(State::Connected, cx);
    let machine = &mut cx.global_mut::<Remote>().machines.list[0];
    machine.connection = Some(Arc::new(connection));
    machine.close_undo = true;
    machine.list(sessions);
}

/// Add `saved` to the list, connected over `connection` after its server's
/// `hello` and having listed `sessions`: what a tab following one of them
/// asks goes there.
#[cfg(test)]
pub(crate) fn serve_machine(
    saved: Saved,
    connection: Connection,
    hello: &Value,
    sessions: Vec<SessionInfo>,
    cx: &mut App,
) {
    let mut machine = unreached(saved, State::Connected);
    machine.connection = Some(Arc::new(connection));
    machine.close_undo = plain::closes_with_undo(hello);
    machine.terminal_sessions = terminal_capability(&machine.saved, hello);
    machine.os = plain::server_os(hello).map(str::to_string);
    machine.exec = plain::runs_exec(hello);
    machine.engram = plain::runs_engram(hello);
    machine.files = plain::runs_files(hello);
    machine.login = plain::runs_login(hello);
    machine.list(sessions);
    machine.retires_when_idle = plain::stops_when_idle(hello);
    cx.global_mut::<Remote>().machines.list.push(machine);
}

/// The machine whose key is `fingerprint` loses its connection, and with
/// `connection` has it back after its server's `hello`, read as the
/// machine's own loop reads it until it ends.
#[cfg(test)]
pub(crate) fn reconnect(
    fingerprint: &str,
    connection: Option<Connection>,
    hello: &Value,
    cx: &mut App,
) {
    reconnect_as(fingerprint, connection, hello, false, cx);
}

/// [`reconnect`] with an older server: one the app replaces once it is
/// idle, so its update is pending until one that isn't older answers.
#[cfg(test)]
pub(crate) fn reconnect_pending(
    fingerprint: &str,
    connection: Connection,
    hello: &Value,
    cx: &mut App,
) {
    reconnect_as(fingerprint, Some(connection), hello, true, cx);
}

/// [`reconnect`] with `update_pending` saying its server is an older one.
#[cfg(test)]
fn reconnect_as(
    fingerprint: &str,
    connection: Option<Connection>,
    hello: &Value,
    update_pending: bool,
    cx: &mut App,
) {
    lost(fingerprint, cx);
    if let Some(connection) = connection {
        let connection = Arc::new(connection);
        let incoming = connection.incoming();
        let execs = attached(fingerprint, connection, hello, update_pending, cx);
        let target = fingerprint.to_string();
        let reading = cx.spawn(async move |cx| {
            serve(&target, incoming, &execs, cx).await;
        });
        if let Some(machine) = machine(fingerprint, cx) {
            machine._follow = reading;
        }
    }
}

/// Run a local tab's agent in this machine's server, started by `launch`
/// in `cwd`, resuming `resume`: the session `served` again when the server
/// still has it (just followed when `attach`, else restarted), a closed one
/// it keeps running hidden too, else a new one. The receiver gets the
/// session's id, or why not.
pub fn start_here(
    served: Option<&str>,
    attach: bool,
    cwd: &str,
    launch: &pi_rpc::remote::relay::Launch,
    resume: Option<&str>,
    cx: &mut App,
) -> Result<async_channel::Receiver<Result<String, String>>, String> {
    if !cx.has_global::<Remote>() {
        return Err(GONE.into());
    }
    let machines = &mut cx.global_mut::<Remote>().machines;
    machines.opens += 1;
    let id = format!("here-{}", machines.opens);
    let machine = machines
        .list
        .iter_mut()
        .find(|machine| machine.saved.is_this_machine())
        .ok_or(GONE)?;
    let connection = machine
        .connection
        .clone()
        .ok_or("this machine's server isn't connected")?;
    let (answer, answered) = async_channel::bounded(1);
    let listed = served.filter(|served| {
        machine.sessions.iter().any(|s| s.id == *served)
            || machine.closed.iter().any(|closed| closed == served)
    });
    let sent = match listed {
        Some(session) if attach => {
            let _ = answer.try_send(Ok(session.to_string()));
            Ok(())
        }
        Some(session) => {
            // Its error, if any, reaches the tab following it.
            let _ = answer.try_send(Ok(session.to_string()));
            connection.send(&pi_rpc::remote::relay::restart(
                session,
                cwd,
                Some(launch),
                resume,
            ))
        }
        None => {
            machine.starting.insert(id.clone(), answer);
            connection.send(&pi_rpc::remote::relay::open_with(&id, cwd, launch, resume))
        }
    };
    sent.map_err(|err| format!("{err:#}"))?;
    Ok(answered)
}

/// Follow `at` in a tab: what its host sends for it comes on the receiver.
/// It attaches now when its machine is connected, else once it is.
pub fn follow(
    at: &SessionRef,
    cx: &mut App,
) -> Result<(Arc<RemoteSession>, async_channel::Receiver<Incoming>), String> {
    let machine = machine(&at.machine, cx).ok_or(GONE)?;
    let followers = machine.followers();
    if followers.iter().any(|f| f.session() == at.session) {
        return Err(OPEN.into());
    }
    let (follower, incoming) = RemoteSession::new(&at.session);
    match &machine.connection {
        Some(connection) => follower.attach(connection.clone()),
        None => follower.lost(),
    }
    machine.followers.push(Arc::downgrade(&follower));
    Ok((follower, incoming))
}

/// Connect to `target` the way it was added: over SSH, over the tailnet,
/// as a paired host with its pinned key, or, for this machine, through the
/// server program the app ships with. With its server's `hello` (a paired
/// host's comes over TLS from its pairing host, with the same capabilities
/// and without the machine list's role), and whether an update of this
/// machine's server is pending: an older server here is asked to retire
/// when it can and is never stopped by the app, and only this machine's
/// server is ever replaced, so another machine's is left as it is.
pub(super) fn reach(
    target: &Saved,
    identity: Option<&Identity>,
) -> anyhow::Result<(Connection, Value, bool)> {
    if target.is_this_machine() {
        let (program, env) = super::this_machine_server()?;
        let reached = pi_rpc::remote::local::connect(&program, &env, env!("CARGO_PKG_VERSION"))?;
        return Ok((reached.connection, reached.hello, reached.update_pending));
    }
    let server = if let Some(ssh) = target.ssh() {
        pi_rpc::remote::ssh::connect(&ssh.destination, ssh.port)?
    } else if let Some(tailnet) = target.tailnet() {
        pi_rpc::remote::tailnet::connect(&tailnet.host, tailnet.port)?
    } else {
        let identity = identity.ok_or_else(|| anyhow::anyhow!(NO_DIR))?;
        pi_rpc::remote::connect(&target.host, target.port, &target.fingerprint, identity)?
    };
    Ok((server.0, server.1, false))
}

fn refused_by_host(reason: &str) -> State {
    let reason = reason.trim_end_matches('.');
    State::Refused(format!("The other machine refused: {reason}."))
}

/// Why reaching `target` failed, in plain words. `pairing`: it was being
/// added, so nothing was saved.
pub(super) fn failure(error: &anyhow::Error, target: &Saved, pairing: bool) -> State {
    // A server's failures (ssh's, the tailnet's) are already in plain
    // words, and name the address.
    if target.is_server() {
        return if error.is::<pi_rpc::remote::Unreachable>() {
            State::Unreachable(format!("{error:#}."))
        } else {
            State::Refused(format!("{error:#}."))
        };
    }
    if error.is::<pi_rpc::remote::Unreachable>() {
        return State::Unreachable(format!(
            "Couldn't reach {}:{}. Check that the other machine is on, hosting and \
             reachable from this network. ({error:#})",
            target.host, target.port
        ));
    }
    if let Some(reason) = error.to_string().strip_prefix("the host refused: ") {
        return match reason {
            "the pairing code is wrong, expired or already used" => State::Refused(BAD_CODE.into()),
            _ => refused_by_host(reason),
        };
    }
    if error
        .root_cause()
        .to_string()
        .ends_with("the host's key does not match the pinned fingerprint")
    {
        return State::Refused(if pairing {
            "The machine that answered isn't the one that made this link: its key \
             doesn't match. Nothing was saved."
                .into()
        } else {
            "The machine that answered isn't the one paired: its key changed. If it was \
             set up again, remove it and pair again."
                .into()
        });
    }
    State::Refused(format!(
        "Couldn't connect to {}:{}: {error:#}.",
        target.host, target.port
    ))
}

/// Add the machine `text` names, as Add a machine's field holds it: pair
/// with it when it is a pairing link, this computer named `device` there;
/// reach its server when it is an SSH or tailnet address. Why not, when it
/// is neither.
pub fn add(text: &str, device: &str, cx: &mut App) {
    if !cx.has_global::<Remote>() {
        return;
    }
    match NewMachine::parse(text) {
        Ok(NewMachine::PairingLink) => pair(text, device, cx),
        Ok(NewMachine::Server(address)) => add_server(&address, cx),
        Err(why) => {
            let machines = &mut cx.global_mut::<Remote>().machines;
            if machines.adding {
                return;
            }
            machines.added = None;
            machines.add_error = Some(why.to_string());
            cx.refresh_windows();
        }
    }
}

/// Pair with the machine whose pairing link is `link`, this computer named
/// `device` there, and save it. A machine paired again keeps its name.
fn pair(link: &str, device: &str, cx: &mut App) {
    let machines = &mut cx.global_mut::<Remote>().machines;
    if machines.adding {
        return;
    }
    machines.added = None;
    let checked = PairingLink::parse(link.trim())
        .map_err(|_| BAD_LINK.to_string())
        .and_then(|link| {
            let device = remote_machines::parse_name(device)
                .map_err(|_| "Enter a name for this computer.".to_string())?;
            Ok((link, device, machines.identity()?))
        });
    let (link, device, identity) = match checked {
        Ok(checked) => checked,
        Err(error) => {
            machines.add_error = Some(error);
            cx.refresh_windows();
            return;
        }
    };
    machines.adding = true;
    machines.add_error = None;
    // The code the other machine's owner checks, shown here while they do.
    let (show, shown) = async_channel::bounded::<String>(1);
    cx.spawn(async move |cx| {
        if let Ok(code) = shown.recv().await {
            cx.update(|cx| {
                let machines = &mut cx.global_mut::<Remote>().machines;
                if machines.adding {
                    machines.confirming = Some(code);
                }
                cx.refresh_windows();
            });
        }
    })
    .detach();
    let pairing = cx.spawn(async move |cx| {
        let paired = {
            let (link, identity) = (link.clone(), identity.clone());
            on_own_thread(move || {
                pi_rpc::remote::pair(&link, &device, &identity, |code| {
                    let _ = show.try_send(code.to_string());
                })
            })
            .await
        };
        let new = Saved {
            name: link.host.clone(),
            host: link.host,
            port: link.port,
            fingerprint: link.fingerprint,
        };
        // A paired machine is never this one, so no server of this
        // machine's to replace: nothing pending.
        let paired = paired.map(|(connection, hello)| (connection, hello, false));
        cx.update(|cx| added(new, identity, paired, cx));
    });
    cx.global_mut::<Remote>().machines._adding = pairing;
    cx.refresh_windows();
}

/// Add the machine at `address` (SSH, or `tailscale://`), which runs
/// `gentle-shell-server`, once this computer reaches it.
fn add_server(address: &ServerAddress, cx: &mut App) {
    let machines = &mut cx.global_mut::<Remote>().machines;
    if machines.adding {
        return;
    }
    machines.added = None;
    let checked = machines
        .identity()
        .map(|identity| (address.machine(), identity));
    let (new, identity) = match checked {
        Ok(checked) => checked,
        Err(error) => {
            machines.add_error = Some(error);
            cx.refresh_windows();
            return;
        }
    };
    // The same address again would only reconnect it, silently.
    let known = machines
        .list
        .iter()
        .find(|known| known.saved.fingerprint == new.fingerprint)
        .map(|known| known.saved.name.clone());
    if let Some(name) = known {
        machines.add_error = None;
        machines.added = Some(format!("{name} is already in your machines."));
        machines.adds += 1;
        cx.refresh_windows();
        return;
    }
    machines.adding = true;
    machines.add_error = None;
    let reaching = cx.spawn(async move |cx| {
        let reached = {
            let (new, identity) = (new.clone(), identity.clone());
            on_own_thread(move || reach(&new, Some(&identity))).await
        };
        cx.update(|cx| added(new, identity, reached, cx));
    });
    cx.global_mut::<Remote>().machines._adding = reaching;
    cx.refresh_windows();
}

/// Reaching `new` to add it ended: save the machine and keep it connected,
/// or say why not.
fn added(
    new: Saved,
    identity: Identity,
    reached: anyhow::Result<(Connection, Value, bool)>,
    cx: &mut App,
) {
    let machines = &mut cx.global_mut::<Remote>().machines;
    machines.adding = false;
    machines.confirming = None;
    let connection = match reached {
        Ok(connection) => connection,
        Err(error) => {
            machines.add_error = Some(match failure(&error, &new, true) {
                State::Unreachable(words) | State::Refused(words) => words,
                State::Connecting | State::Connected => format!("{error:#}"),
            });
            cx.refresh_windows();
            return;
        }
    };
    let saved = machines.change(|list| remote_machines::add(list, new.clone()));
    let (saved, shared) = match saved {
        Ok(list) => {
            let saved = list
                .iter()
                .find(|saved| saved.fingerprint == new.fingerprint)
                .cloned()
                .unwrap_or(new);
            (saved, list)
        }
        Err(error) => {
            machines.add_error = Some(format!(
                "Added, but the machine list couldn't be saved: {error}"
            ));
            cx.refresh_windows();
            return;
        }
    };
    machines.error = None;
    machines.added = Some(format!("Added {}.", saved.name));
    machines.adds += 1;
    share(&shared, cx);
    let fingerprint = saved.fingerprint.clone();
    let mut machine = Machine::follow(saved, Some(identity), Some(connection), cx);
    let list = &mut cx.global_mut::<Remote>().machines.list;
    match list
        .iter_mut()
        .find(|known| known.saved.fingerprint == fingerprint)
    {
        Some(known) => {
            machine.followers = std::mem::take(&mut known.followers);
            *known = machine;
        }
        None => list.push(machine),
    }
    cx.refresh_windows();
}

/// Forget the machine whose key is `fingerprint`: its connection closes.
pub fn remove(fingerprint: &str, cx: &mut App) {
    if !cx.has_global::<Remote>() || fingerprint == remote_machines::THIS_MACHINE {
        return;
    }
    let machines = &mut cx.global_mut::<Remote>().machines;
    match machines.change(|list| list.retain(|saved| saved.fingerprint != fingerprint)) {
        Ok(list) => {
            // The host removed: the list is this computer's alone again.
            if machines.host.as_deref() == Some(fingerprint) {
                machines.set_host(None);
            }
            share(&list, cx);
            let machines = &mut cx.global_mut::<Remote>().machines;
            machines.error = None;
            machines.added = None;
            for machine in &mut machines.list {
                if machine.saved.fingerprint == fingerprint {
                    for follower in machine.followers() {
                        follower.end(GONE.into());
                    }
                }
            }
            machines
                .list
                .retain(|machine| machine.saved.fingerprint != fingerprint);
        }
        Err(error) => machines.error = Some(error),
    }
    cx.refresh_windows();
}

/// Call the machine whose key is `fingerprint` `name`, or say why `name`
/// can't be one. A save that fails is kept in the list's error.
pub fn rename(fingerprint: &str, name: &str, cx: &mut App) -> Result<(), &'static str> {
    let name = remote_machines::parse_name(name)?;
    if !cx.has_global::<Remote>() || fingerprint == remote_machines::THIS_MACHINE {
        return Ok(());
    }
    let machines = &mut cx.global_mut::<Remote>().machines;
    let saved = machines.change(|list| {
        if let Some(saved) = list.iter_mut().find(|s| s.fingerprint == fingerprint) {
            saved.name = name.clone();
        }
    });
    match saved {
        Ok(list) => {
            share(&list, cx);
            let machines = &mut cx.global_mut::<Remote>().machines;
            machines.error = None;
            if let Some(machine) = machines
                .list
                .iter_mut()
                .find(|machine| machine.saved.fingerprint == fingerprint)
            {
                machine.saved.name = name;
            }
        }
        Err(error) => machines.error = Some(error),
    }
    cx.refresh_windows();
    Ok(())
}

/// The machines saved in `file`; none when it doesn't exist yet.
fn read(dir: &Path, file: &str) -> Result<Vec<Saved>, String> {
    let path = dir.join(file);
    match std::fs::read_to_string(&path) {
        Ok(text) => remote_machines::parse(&text).map_err(|e| format!("{} is {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("Couldn't read {}: {e}", path.display())),
    }
}

/// Save `list` in `file` atomically: a temp file renamed over it.
fn write(dir: &Path, file: &str, list: &[Saved]) -> Result<(), String> {
    let path = dir.join(file);
    let temp = dir.join(format!(".{file}.{}.tmp", std::process::id()));
    let written = std::fs::create_dir_all(dir)
        .and_then(|()| std::fs::write(&temp, remote_machines::to_text(list)))
        .and_then(|()| std::fs::rename(&temp, &path));
    written.map_err(|e| {
        let _ = std::fs::remove_file(&temp);
        format!("Couldn't save {}: {e}", path.display())
    })
}
