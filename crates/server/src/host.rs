//! The server proper: agent sessions with no window, served to clients over
//! the session relay (`pi_rpc::remote::relay`).
//!
//! A session is one `gentle-shell --mode rpc` the server started in a
//! folder a client chose (`open`). It runs until a client closes it, its
//! agent exits or the server stops; clients come and go meanwhile. The
//! server is the only reader of each agent's stream: it keeps the dialogs
//! the agent is waiting on (so the first answer, from any client, wins and
//! one that times out is resolved for everyone) and logs its stderr.
//!
//! Clients attach the way devices attach to a window's tab: a tap on the
//! agent's records (`PiProcess::tap`), a snapshot made of `get_messages`
//! and `get_state`, then every record in order, each through a forwarder
//! thread per attachment that never makes the agent or another client
//! wait. A client [`BACKLOG`] records behind is dropped. Requests go to the
//! agent with ids it numbers itself (`PiProcess::relay`), and each response
//! goes back to its client under the client's id.
//!
//! Who may connect is who can open its local endpoint (`local.rs`): a
//! socket in a folder that is the owner's alone, or on Windows a loopback
//! port whose token only the owner can read. SSH clients arrive through
//! `stdio` as that same account. With `--tailnet`, or switched on from
//! this machine (`tailnet`), the server also listens on its machine's
//! tailnet addresses and lets in whom the machine's Tailscale says the
//! caller is, when [`crate::tailnet`]'s policy allows it. A client admitted
//! as the machine's owner (this machine's programs, SSH, a paired device,
//! the owner over the tailnet) may also run a program here ([`crate::exec`])
//! and, on Unix, open a terminal here ([`crate::terminal`]), read this
//! machine's Engram the way the app's Memory does ([`crate::engram`]), and
//! list and read its files, read-only, the way the app's Files does
//! ([`crate::files`]), and sign in to model providers here, on this
//! machine's `auth.json`, the way the app's Sign in does ([`crate::login`]);
//! anyone else is refused all of them
//! ([`Via::runs_programs`]). Made host
//! (`make_host`), it keeps the owner's machine list ([`crate::role`]),
//! keeps those machines connected ([`crate::hub`]) and, switched on
//! (`--web`, or `web` from this machine), serves the phone on loopback
//! ([`crate::web`]).

use std::collections::HashMap;
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Weak, mpsc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result, bail};
use pi_rpc::remote::relay::{self as wire, Activity, DeviceMessage, Launch, SessionInfo};
use pi_rpc::remote::{Connection, Stream, plain};
use pi_rpc::{Incoming, PiProcess, UiAnswer, UiRequest};
use serde_json::{Value, json};

use crate::hub::Hub;
use crate::local;
use crate::pairing::Pairing;
use crate::paths::{self, Paths};
use crate::role::Role;
use crate::saved::{self, Saved};
use crate::tailnet::{self, Tailscale};
use crate::web;

/// How the server listens besides its socket.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Options {
    /// Listen on the machine's tailnet addresses on this port.
    pub tailnet: Option<u16>,
    /// Let in anyone Tailscale identifies, not only the machine's owner.
    pub allow_identified: bool,
    /// Serve the phone on this loopback port while this machine is host.
    pub web: Option<u16>,
    /// Serve the phone requests without `Tailscale-User-Login` too.
    pub web_local: bool,
}

impl Options {
    /// Parse options for `run`, `start` and `install`, in any order.
    pub fn parse(args: &[String]) -> Result<Self> {
        let mut options = Self::default();
        let port = |arg: &str, port: &str| {
            let port = port.parse::<u16>().ok().filter(|port| *port > 0);
            port.with_context(|| format!("{arg}: not a port"))
        };
        for arg in args {
            match arg.as_str() {
                "--tailnet" => options.tailnet = Some(pi_rpc::remote::tailnet::DEFAULT_PORT),
                "--tailnet-allow-identified" => options.allow_identified = true,
                "--web" => options.web = Some(web::DEFAULT_PORT),
                "--web-local" => options.web_local = true,
                other => {
                    if let Some(given) = other.strip_prefix("--tailnet=") {
                        options.tailnet = Some(port(other, given)?);
                    } else if let Some(given) = other.strip_prefix("--web=") {
                        options.web = Some(port(other, given)?);
                    } else {
                        bail!("unknown option {other:?}; see gentle-shell-server help");
                    }
                }
            }
        }
        if options.allow_identified && options.tailnet.is_none() {
            bail!("--tailnet-allow-identified needs --tailnet");
        }
        Ok(options)
    }

    /// The arguments that give these options again.
    pub fn args(&self) -> Vec<String> {
        let mut args = Vec::new();
        if let Some(port) = self.tailnet {
            args.push(format!("--tailnet={port}"));
        }
        if self.allow_identified {
            args.push("--tailnet-allow-identified".into());
        }
        if let Some(port) = self.web {
            args.push(format!("--web={port}"));
        }
        if self.web_local {
            args.push("--web-local".into());
        }
        args
    }
}

/// Why phone access is off although it is switched on.
const NOT_HOST: &str = "this machine isn't the host: make it the host to serve phone access";

/// How often phone access switched on, on the host, but not serving (its
/// port taken) is tried again, until it serves, is switched off, the
/// machine steps down or the server stops.
const WEB_RETRY: Duration = Duration::from_secs(30);

/// How many of a session's records may wait for one client. One that falls
/// this far behind is dropped: its connection closes.
const BACKLOG: usize = 256;

/// Bytes a client may have unread before its forwarder waits for it.
const WINDOW: usize = 1024 * 1024;

/// How often a forwarder waiting on its client looks again.
const WAIT_STEP: Duration = Duration::from_millis(20);

/// How long a tailnet listener sleeps with nothing to accept: its stop's wait.
const ACCEPT_PAUSE: Duration = Duration::from_millis(50);

/// How often a tailnet switched on but not listening at start (Tailscale
/// not running yet) is tried again, at first and then after
/// [`TAILNET_RETRY_FAST_FOR`].
const TAILNET_RETRY: Duration = Duration::from_secs(5);
const TAILNET_RETRY_FAST_FOR: Duration = Duration::from_secs(180);
const TAILNET_RETRY_SLOW: Duration = Duration::from_secs(60);

/// How long a client has to say `hello`.
const HELLO_DEADLINE: Duration = Duration::from_secs(10);

/// How long an agent has to exit after it is asked to.
const STOP_GRACE: Duration = Duration::from_secs(5);

const NOT_ATTACHED: &str = "this client is not attached to that session";
const NO_SESSION: &str = "there is no such session";
const NOT_OWNER_EXEC: &str = "only this machine's owner may run commands on it";
const NOT_OWNER_ENGRAM: &str = "only this machine's owner may read its memory";
const NOT_OWNER_FILES: &str = "only this machine's owner may read its files";
const NOT_OWNER_LOGIN: &str = "only this machine's owner may sign in to its providers";

/// How long an agent has to say which conversation file it writes.
const FILE_DEADLINE: Duration = Duration::from_secs(5);

/// Serve at the endpoint in `paths`, and on the tailnet when `options` say
/// so, until a client asks the server to stop.
pub fn serve(paths: &Paths, options: &Options) -> Result<()> {
    paths.create()?;
    // With --tailnet it listens there or doesn't start; else as this
    // machine's programs last switched it.
    let mut switch = tailnet::Switch::load(&paths.dir);
    let tailnet = match options.tailnet {
        Some(port) => {
            let bound = listen_on_tailnet(port, options.allow_identified)?;
            // Its port is kept, for when the switch is turned on later.
            if switch.port != port {
                let kept = tailnet::Switch { port, ..switch };
                if let Err(error) = kept.save(&paths.dir) {
                    eprintln!("could not save the tailnet switch: {error:#}");
                }
            }
            switch = tailnet::Switch {
                enabled: true,
                port,
            };
            Some(bound)
        }
        None => None,
    };
    // With --web it serves the phone while host; else as last switched.
    let web_file = paths.dir.join("web.json");
    let mut web_switch = tailnet::Switch::read(&web_file, web::DEFAULT_PORT);
    if let Some(port) = options.web {
        web_switch = tailnet::Switch {
            enabled: true,
            port,
        };
        if let Err(error) = web_switch.write(&web_file) {
            eprintln!("could not save the phone access switch: {error:#}");
        }
    }
    let listener = local::Listener::bind(paths)?;
    eprintln!(
        "gentle-shell-server {} listening at {}",
        crate::VERSION,
        listener.describe()
    );
    // Without them it still serves everything else, and says it has none.
    #[cfg(unix)]
    let terminals = crate::terminal::Terminals::start()
        .inspect_err(|error| eprintln!("serving without terminals: {error}"))
        .ok();
    #[cfg(unix)]
    let has_terminals = terminals.is_some();
    #[cfg(not(unix))]
    let has_terminals = false;
    let server = Arc::new(Server {
        paths: paths.clone(),
        state: Mutex::default(),
        quiet: quiet_window(),
        counter: AtomicU64::new(0),
        pairing: Mutex::new(Pairing::load(&paths.dir, hello(has_terminals))),
        tailnet: Mutex::new(Tailnet {
            switch,
            allow_identified: options.allow_identified,
            listening: None,
            error: None,
        }),
        role: Mutex::new(Role::load(&paths.dir)),
        instance: saved::new_id(),
        hub: Mutex::default(),
        #[cfg(unix)]
        terminals,
        logins: Arc::default(),
        web: Mutex::new(Web {
            switch: web_switch,
            local: options.web_local,
            running: None,
            error: None,
            retry: None,
        }),
    });
    server.restore();
    server.apply_hosting(None);
    // Its own endpoint listens: the hub reaches this machine there.
    server.apply_web(None, None);
    match tailnet {
        Some(bound) => {
            let listening = server.run_tailnet(bound);
            server.tailnet.lock().unwrap().listening = Some(listening);
        }
        None if switch.enabled => {
            server.apply_tailnet(None);
            if server.tailnet.lock().unwrap().listening.is_none() {
                server.retry_tailnet();
            }
        }
        None => {}
    }
    let token: Option<Arc<str>> = listener.token().map(Arc::from);
    loop {
        let socket = listener.accept();
        if server.stopping() {
            server.stop();
            break;
        }
        let Ok(socket) = socket else {
            continue;
        };
        let (server, token) = (server.clone(), token.clone());
        let spawned = std::thread::Builder::new()
            .name("client".into())
            .spawn(move || {
                let Ok(connection) = Connection::plain(local::relay_stream(socket), "local".into())
                else {
                    return;
                };
                // Windows: the token first, or nothing.
                if let Some(token) = token {
                    let first = plain::first_message(&connection, HELLO_DEADLINE);
                    if !first.is_some_and(|first| local::presents(&first, &token)) {
                        return;
                    }
                }
                server.admit(connection, Via::Local, None);
            });
        if let Err(error) = spawned {
            eprintln!("could not serve a client: {error}");
        }
    }
    // Dropping the listener removes the endpoint.
    drop(listener);
    eprintln!("stopped");
    Ok(())
}

/// The `hello` the server answers every client with: its version, what it
/// does (`terminals`: whether it has terminals) and the system it runs on.
/// Its pairing host answers paired devices with it as it is (`pairing.rs`);
/// the other clients' adds the machine list's role and this run's id, which
/// a paired device may not read.
pub fn hello(terminals: bool) -> Value {
    let mut hello = plain::hello();
    hello["server"] = json!(crate::VERSION);
    // `close` with `undo` keeps the agent that long (plain::closes_with_undo).
    hello["closeUndo"] = json!(true);
    // It runs `exec` for the machine's owner (plain::runs_exec), reads its
    // Engram (plain::runs_engram) and its files (plain::runs_files) for the
    // same clients, and when it has terminals (Unix) opens them for them
    // too (plain::supports_terminal_sessions).
    hello["exec"] = json!(true);
    hello["engram"] = json!(true);
    hello["files"] = json!(true);
    // It signs in to providers here for the same clients (plain::runs_login).
    hello["login"] = json!(true);
    // `stop_server` with `when` `idle` waits for it (plain::stops_when_idle).
    hello["stopWhenIdle"] = json!(true);
    if terminals {
        hello["terminalSessions"] = json!(true);
    }
    hello["os"] = json!(std::env::consts::OS);
    hello
}

/// The tailnet listeners bound, with who may come in that way and, when
/// MagicDNS names the machine, its address there.
type Bound = (Tailscale, tailnet::Policy, Vec<TcpListener>, Option<String>);

/// Bind `port` on each of this machine's tailnet addresses, and read who
/// may come in that way and, when MagicDNS names the machine, its address
/// there (`tailscale://<name>:<port>`).
fn listen_on_tailnet(port: u16, allow_identified: bool) -> Result<Bound> {
    let tailscale = Tailscale::find()?;
    let status = tailscale.status()?;
    let policy = tailnet::Policy::new(&status, allow_identified)?;
    let mut listeners = Vec::new();
    for ip in &status.addresses {
        let listener = TcpListener::bind((*ip, port))
            .with_context(|| format!("could not listen on {ip} port {port}"))?;
        eprintln!("listening on the tailnet at {}", listener.local_addr()?);
        // Polled, so a stop needs no caller to wake it.
        listener.set_nonblocking(true)?;
        listeners.push(listener);
    }
    eprintln!("{}", policy.describe());
    let reached = status
        .name
        .as_ref()
        .map(|name| format!("tailscale://{name}:{port}"));
    Ok((tailscale, policy, listeners, reached))
}

struct Server {
    /// Where it listens, to wake the accept loop when it stops.
    paths: Paths,
    state: Mutex<State>,
    /// How long its agents must be quiet for a retire (`quiet_window`).
    quiet: Duration,
    /// Numbers clients and attachments; sessions have saved ids.
    counter: AtomicU64,
    /// Its pairing host, for devices that pair with a code.
    pairing: Mutex<Pairing>,
    tailnet: Mutex<Tailnet>,
    /// Whether it keeps the machine list.
    role: Mutex<Role>,
    /// This run of the server, in `hello`: a host tells itself by it.
    instance: String,
    /// While host, its machines kept connected.
    hub: Mutex<Option<Arc<Hub>>>,
    /// Phone access.
    web: Mutex<Web>,
    /// Terminals ([`crate::terminal`]), for whoever may run a program here;
    /// `None` when they couldn't start.
    #[cfg(unix)]
    terminals: Option<crate::terminal::Terminals>,
    /// Sign-in helpers ([`crate::login`]), for the same clients.
    logins: Arc<crate::login::Logins>,
}

/// Phone access: how it is switched, and while it serves, where.
struct Web {
    switch: tailnet::Switch,
    /// `--web-local`.
    local: bool,
    running: Option<web::Running>,
    /// Why it doesn't serve although it is switched on.
    error: Option<String>,
    /// While it is tried again ([`WEB_RETRY`]); dropped to stop that.
    retry: Option<mpsc::Sender<()>>,
}

/// The tailnet listener: how it is switched, and while it listens, where.
struct Tailnet {
    switch: tailnet::Switch,
    /// `--tailnet-allow-identified`.
    allow_identified: bool,
    listening: Option<Listening>,
    /// Why it isn't listening although it is switched on.
    error: Option<String>,
}

/// A tailnet listener running: a thread per address.
struct Listening {
    /// Where the tailnet reaches it, with MagicDNS.
    address: Option<String>,
    /// Tells its threads to stop, which they check between callers.
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<()>>,
}

impl Listening {
    /// Stop listening: once this returns, nothing listens on its port.
    fn stop(self) {
        self.stop.store(true, Ordering::SeqCst);
        for thread in self.threads {
            let _ = thread.join();
        }
    }
}

/// How a client came in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Via {
    /// The local endpoint: a program of this account on this machine (the
    /// app, or `stdio` over SSH).
    Local,
    /// The tailnet listener, as whom its policy lets in: the machine's
    /// owner in Tailscale, or not (`--tailnet-allow-identified`).
    Tailnet { owner: bool },
    /// The pairing host, as a paired device.
    Paired,
}

impl Via {
    fn is_owner(self) -> bool {
        matches!(self, Self::Local | Self::Tailnet { owner: true })
    }

    /// Whether it may run a program here (`exec`), open a terminal, read
    /// this machine's Engram or files, or sign in to providers here: this
    /// machine's own programs
    /// (SSH comes in as one), a device the owner paired and confirmed, and
    /// the owner over the tailnet; not someone let in only by
    /// `--tailnet-allow-identified`.
    fn runs_programs(self) -> bool {
        matches!(
            self,
            Self::Local | Self::Paired | Self::Tailnet { owner: true }
        )
    }
}

/// When a `stop_server` a client sends takes effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum When {
    /// At once, as it always did.
    Now,
    /// Once no session has anything going and no agent has written for a
    /// while (`"when":"idle"`): the quiet window below.
    Idle,
}

/// When `message`, a `stop_server`, takes effect: at once, unless it asks
/// for `"when":"idle"`, which a `when` that is there must say exactly.
fn stop_when(message: &Value) -> Result<When, String> {
    match message.get("when") {
        None => Ok(When::Now),
        Some(when) if when.as_str() == Some("idle") => Ok(When::Idle),
        Some(_) => Err("when must be \"idle\"".into()),
    }
}

/// How long every agent must have written nothing, and no client admitted a
/// command, for a retire asked for one to take effect: `GENTLE_SHELL_SERVER_QUIET_SECS`
/// seconds when it is set (below a minute, for tests), 60 s otherwise.
fn quiet_window() -> Duration {
    let seconds = std::env::var("GENTLE_SHELL_SERVER_QUIET_SECS")
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .filter(|seconds: &u64| *seconds > 0);
    seconds.map_or(QUIET, Duration::from_secs)
}

/// The quiet window a server retires on when nothing shortens it
/// (`quiet_window`).
const QUIET: Duration = Duration::from_secs(60);

/// Why a retire already decided refuses what would run a program here or
/// reach an agent: it would be cut by the stop.
const STOPPING: &str = "the server is stopping";

/// What the retire a client asked for does at this moment.
enum Retire {
    /// Nobody asked, or there is nothing left to wait for that an end brings
    /// on by itself (an agent's last record, an answer, a close): no timer.
    Nothing,
    /// It stops: the retire takes effect now.
    Stopped,
    /// Looked at again this far from now: the end of the quiet window, or,
    /// while a program runs here, a window from now (`retire_step`).
    Wait(Duration),
}

/// A program being started here for a client (`State::starting`: the
/// terminal sessions in `crate::terminal`, the sign-in helpers in
/// `crate::login`, a session's agent in `Server::start`, and the folder
/// `Server::open` and `Server::restart` resolve before it): counted under
/// the lock the retire is decided in, before it starts or its agent is
/// resolved, and dropped once it is where the retire sees it run, so
/// nothing is admitted and then cut. That lock is what refuses it, too,
/// once the retire is decided.
struct Starting(Arc<Server>);

impl Starting {
    /// Count a program about to start; `Err` once the retire is decided.
    fn start(server: &Arc<Server>) -> Result<Self, String> {
        let mut state = server.state.lock().unwrap();
        if state.stopping {
            return Err(STOPPING.into());
        }
        state.starting += 1;
        Ok(Self(server.clone()))
    }
}

impl Drop for Starting {
    fn drop(&mut self) {
        self.0.state.lock().unwrap().starting -= 1;
    }
}

/// An `exec` that runs (`State::execs`): made before its thread is, and
/// dropped once its program ended, which starts a fresh quiet window and
/// looks at the retire again. Dropped without running at all, when no
/// thread could take it, it frees the retire just the same.
struct Executing(Arc<Server>);

impl Executing {
    /// Count the `exec` about to run; `Err` once the retire is decided.
    fn start(server: &Arc<Server>) -> Result<Self, String> {
        let mut state = server.state.lock().unwrap();
        if state.stopping {
            return Err(STOPPING.into());
        }
        state.execs += 1;
        Ok(Self(server.clone()))
    }
}

impl Drop for Executing {
    fn drop(&mut self) {
        {
            let mut state = self.0.state.lock().unwrap();
            state.execs -= 1;
            // Its program ended: a window from here.
            state.stirred();
        }
        self.0.apply_retire();
    }
}

struct State {
    sessions: Vec<Session>,
    clients: Vec<Client>,
    stopping: bool,
    /// A client on this machine asked the server to retire once every
    /// session has nothing left and the quiet window has passed
    /// (`stop_server` with `"when":"idle"`).
    retiring: bool,
    /// The last record an agent wrote, or command a client admitted: the
    /// quiet window starts over from it.
    quiet_since: Instant,
    /// The re-check waiting for the quiet window to end, while one waits.
    quiet_recheck: Option<mpsc::Sender<()>>,
    /// A terminal session was open, and a sign-in helper ran, at the last
    /// look: one that ended since then starts a fresh window, as closing it
    /// does (`apply_retire`).
    terminal_open: bool,
    helper_open: bool,
    /// Programs admitted here and not yet where the retire sees them run
    /// (`Starting`): a terminal being opened, a sign-in helper being
    /// started, an agent being started. Each runs on, or ends, before this
    /// drops.
    starting: usize,
    /// `exec`s running (`Server::exec`): each runs a program of this
    /// machine's owner until it ends, so the server isn't idle.
    execs: usize,
}

impl Default for State {
    fn default() -> Self {
        Self {
            sessions: Vec::new(),
            clients: Vec::new(),
            stopping: false,
            retiring: false,
            quiet_since: Instant::now(),
            quiet_recheck: None,
            terminal_open: false,
            helper_open: false,
            starting: 0,
            execs: 0,
        }
    }
}

struct Session {
    id: String,
    title: String,
    cwd: PathBuf,
    process: Arc<PiProcess>,
    /// Bumped each time the agent is replaced (`restart`), so the follower
    /// of an agent that was replaced leaves the session alone.
    generation: u64,
    /// How its agent was started, when a client on this machine chose
    /// (`open` with `launch`): a restart starts it the same way.
    launch: Option<Launch>,
    /// The dialogs the agent waits on, oldest first.
    questions: Vec<UiRequest>,
    /// A run is going: from `agent_start` to `agent_settled`, as the list
    /// reads it.
    running: bool,
    /// The same, as its agent's own records say: the watcher keeps this one,
    /// which never lags behind them, and the retire goes by it.
    agent_running: bool,
    /// The commands relayed to its agent that haven't answered yet, by the
    /// agent's id of each: a retire waits for them, whatever they are.
    unanswered: std::collections::BTreeSet<String>,
    /// The watcher lost the agent's records (its tap was dropped for being
    /// full): nothing it says now can be trusted to be complete, so the
    /// session counts as busy until its agent exits or restarts. A retire
    /// waits; it never stops on accounting that was lost.
    lost_accounting: bool,
    /// Subagents and background jobs it started that still run (`agent:` or
    /// `job:` and their id): it works on while they do, its turn over.
    background: std::collections::BTreeSet<String>,
    /// Why the agent stopped on its own, failing. The session stays listed
    /// with it until a client closes it.
    ended: Option<String>,
    /// A client closed it, so its agent's exit is no failure.
    closing: bool,
    /// A client closed it with an undo window: its agent runs on, listed
    /// `closed` and not saved, until the close is undone by an attach or
    /// its window ends ([`Server::close_later`]). Dropping it (an undo, a
    /// newer close, the session gone) ends that close's timer at once.
    closed: Option<mpsc::Sender<()>>,
    /// What the list last said it was doing, and since when (Unix ms).
    activity: Activity,
    since: u64,
    /// Its conversation file, as `get_state` last said: what a restart
    /// resumes.
    session_file: Option<String>,
    /// Brought back after a restart, and no run since.
    restored: bool,
    /// It came back with a turn to resume: one was running when it was last
    /// saved (a stop, a crash or a reboot cut it), or one an earlier save cut
    /// and nobody has resumed since. An app shows it as a notice that offers
    /// to resume it; a new turn here answers it ([`Self::agent_running`] says
    /// whether one runs now).
    interrupted: bool,
}

impl Session {
    /// Whether it has anything going, or may have: a turn running, a
    /// command relayed that hasn't answered, a question open, a subagent or
    /// job it started still running, or records the watcher lost. One whose
    /// agent stopped on its own has none.
    fn busy(&self) -> bool {
        self.agent_running
            || !self.unanswered.is_empty()
            || self.lost_accounting
            || !self.questions.is_empty()
            || !self.background.is_empty()
    }

    /// What it is doing now: a failure, then a question, then a run or
    /// work it left running in the background.
    fn current(&self) -> Activity {
        if self.ended.is_some() {
            Activity::Error
        } else if !self.questions.is_empty() {
            Activity::Waiting
        } else if self.running || !self.background.is_empty() {
            Activity::Working
        } else {
            Activity::Idle
        }
    }
}

/// Keep `background` up to date with a tool result's or notice's `details`:
/// a Gentle Agents subagent (`gentleAgents`, by `taskId`) or a background
/// job (`gentleJobs`, by `jobId`) runs while its status says so. Whether it
/// changed.
fn note_background(background: &mut std::collections::BTreeSet<String>, details: &Value) -> bool {
    let (key, live) = if let Some(agent) = details.get("gentleAgents") {
        let Some(id) = agent["taskId"].as_str() else {
            return false;
        };
        let status = agent["status"].as_str().unwrap_or_default();
        (
            format!("agent:{id}"),
            matches!(
                status,
                "running" | "queued" | "starting" | "started" | "pending"
            ),
        )
    } else if let Some(job) = details.get("gentleJobs") {
        let Some(id) = job["jobId"].as_str() else {
            return false;
        };
        (format!("job:{id}"), job["status"] == "running")
    } else {
        return false;
    };
    if live {
        background.insert(key)
    } else {
        background.remove(&key)
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_millis() as u64)
}

struct Client {
    number: u64,
    connection: Arc<Connection>,
    attached: Vec<Attachment>,
    /// Only one that came in through the local endpoint may choose how an
    /// agent starts; a paired device may not touch the machine list.
    via: Via,
    /// Held by an exec's, an Engram read's or a file read's answer from
    /// waiting for the client to catch up
    /// until it is sent, so answers go one at a time: however many end
    /// together, at most one large answer is queued beyond [`WINDOW`].
    exec_turn: Arc<Mutex<()>>,
}

/// What starting a session's agent takes.
struct Start {
    id: String,
    title: String,
    cwd: PathBuf,
    launch: Option<Launch>,
    resume: Option<String>,
    restored: bool,
    interrupted: bool,
}

struct Attachment {
    session: String,
    number: u64,
    /// The client's id of each request in flight, by the agent's.
    pending: Pending,
    gate: Gate,
    process: Weak<PiProcess>,
    /// Its forwarder's records: closed when it ends, so a forwarder waiting
    /// on a quiet agent stops now and lets go of the client's connection.
    records: async_channel::Receiver<Value>,
}

impl Drop for Attachment {
    fn drop(&mut self) {
        self.gate.close();
        self.records.close();
    }
}

type Pending = Arc<Mutex<HashMap<String, String>>>;

/// Whether an attachment's forwarder may still send. A send holds it, and
/// it is closed before the client is told it was detached, so nothing the
/// forwarder sends follows that message.
#[derive(Clone, Default)]
struct Gate(Arc<Mutex<bool>>);

impl Gate {
    fn close(&self) {
        *self.0.lock().unwrap() = true;
    }

    fn send(&self, connection: &Connection, message: &Value) -> Result<(), End> {
        let closed = self.0.lock().unwrap();
        if *closed {
            return Err(End::Detached);
        }
        connection.send(message).map_err(|_| End::Behind)
    }
}

/// Why a forwarder stopped.
enum End {
    /// The client fell [`BACKLOG`] records behind, or its connection closed.
    Behind,
    /// The session's agent stopped.
    Stopped,
    /// The attachment is gone: its gate closed.
    Detached,
}

impl State {
    fn client(&mut self, number: u64) -> Option<&mut Client> {
        self.clients
            .iter_mut()
            .find(|client| client.number == number)
    }

    /// Session `id` while generation `generation` of its agent runs.
    fn live(&mut self, id: &str, generation: u64) -> Option<&mut Session> {
        self.session(id)
            .filter(|session| session.generation == generation)
    }

    fn session(&mut self, id: &str) -> Option<&mut Session> {
        self.sessions.iter_mut().find(|session| session.id == id)
    }

    fn sessions(&self) -> Value {
        let list: Vec<SessionInfo> = self
            .sessions
            .iter()
            .map(|s| SessionInfo {
                id: s.id.clone(),
                title: s.title.clone(),
                cwd: Some(s.cwd.display().to_string()),
                activity: Some(s.activity),
                since: Some(s.since),
                error: s.ended.clone(),
                restored: s.restored,
                interrupted: s.interrupted,
                closed: s.closed.is_some(),
            })
            .collect();
        wire::sessions(&list)
    }

    /// Bring session `id`'s listed activity up to date; whether it changed,
    /// so the list must be sent again.
    fn refresh(&mut self, id: &str) -> bool {
        let Some(session) = self.session(id) else {
            return false;
        };
        let now = session.current();
        if now == session.activity {
            return false;
        }
        session.activity = now;
        session.since = now_ms();
        true
    }

    /// [`Self::refresh`], then send the list when it changed.
    fn touched(&mut self, id: &str) {
        if self.refresh(id) {
            self.announce();
        }
    }

    /// A client entry reached an agent, or started, restarted or resumed one
    /// (a relayed request, an answer to a question, `open`, `restart`,
    /// `close`): the quiet window starts over, so a retire never reuses
    /// silence from before it. Read-only entries (`list`, `attach`,
    /// `detach`, the machine list, pairing, the switches) don't.
    fn stirred(&mut self) {
        self.quiet_since = Instant::now();
    }

    /// What the retire a client asked for (`stop_server` with `"when":"idle"`)
    /// does now: it takes effect when nothing is left to cut (no session with
    /// anything going, no program running here or starting: `programs` counts
    /// `exec`s, terminals and sign-in helpers, see `Server::programs`) and no
    /// agent has written, and no client admitted a command, for `quiet`. Read
    /// under this lock, the one that admits commands and notes their answers,
    /// so nothing is admitted and then cut by a decision made before it.
    fn retire_step(&mut self, quiet: Duration, programs: bool) -> Retire {
        if !self.retiring || self.stopping {
            return Retire::Nothing;
        }
        // A program here holds the retire. A look each window is what
        // notices one that ends without telling anyone its life changed (a
        // shell that exits by itself, a helper whose output ends): it starts
        // the window over then, and the retire goes a full one after it.
        if programs {
            return Retire::Wait(quiet);
        }
        if self.sessions.iter().any(Session::busy) {
            return Retire::Nothing;
        }
        let waited = self.quiet_since.elapsed();
        if waited >= quiet {
            self.stopping = true;
            return Retire::Stopped;
        }
        Retire::Wait(quiet - waited)
    }

    /// Send every client the session list, after it changed.
    fn announce(&self) {
        let sessions = self.sessions();
        for client in &self.clients {
            let _ = client.connection.send(&sessions);
        }
    }

    /// Save the sessions to bring back after a restart, at `path`. Not
    /// while stopping: they are taken out then, and must stay saved.
    fn persist(&self, path: &std::path::Path) {
        if self.stopping {
            return;
        }
        // One closed and waiting to stop doesn't come back after a restart.
        let list: Vec<Saved> = self
            .sessions
            .iter()
            .filter(|s| s.closed.is_none())
            .map(|s| Saved {
                id: s.id.clone(),
                title: s.title.clone(),
                cwd: s.cwd.display().to_string(),
                session_file: s.session_file.clone(),
                launch: s.launch.clone(),
                // A turn running now, or one this server brought back and
                // nobody resumed: either way there is a turn to resume.
                interrupted: s.agent_running || s.interrupted,
            })
            .collect();
        if let Err(error) = saved::write(path, &list) {
            eprintln!("could not save the sessions: {error:#}");
        }
    }
}

impl Server {
    fn next(&self) -> u64 {
        self.counter.fetch_add(1, Ordering::Relaxed) + 1
    }

    /// Where the sessions to bring back after a restart are saved.
    fn saved_path(&self) -> PathBuf {
        self.paths.dir.join("sessions.json")
    }

    /// Start again the sessions saved by a previous run, with their ids and
    /// conversations. One whose folder is gone, or whose agent can't start,
    /// is dropped, and the log says why.
    fn restore(self: &Arc<Self>) {
        let saved = match saved::read(&self.saved_path()) {
            Ok(saved) => saved,
            Err(error) => {
                eprintln!("no sessions restored: {error:#}");
                return;
            }
        };
        for entry in saved {
            let cwd = PathBuf::from(&entry.cwd);
            // A conversation file that is gone starts the agent afresh.
            let resume = entry
                .session_file
                .filter(|file| std::path::Path::new(file).is_file());
            let started = if cwd.is_dir() {
                self.start(Start {
                    id: entry.id.clone(),
                    title: entry.title,
                    cwd,
                    launch: entry.launch,
                    resume,
                    restored: true,
                    interrupted: entry.interrupted,
                })
            } else {
                Err(format!("its folder {} is gone", entry.cwd))
            };
            match started {
                Ok(()) => eprintln!("session {}: restored", entry.id),
                Err(why) => eprintln!("session {}: not restored: {why}", entry.id),
            }
        }
        self.state.lock().unwrap().persist(&self.saved_path());
    }

    /// Ask session `id`'s agent for its conversation file, on a thread of
    /// its own, and save it when it changed.
    fn remember_file_later(self: &Arc<Self>, id: &str) {
        let server = Arc::downgrade(self);
        let id = id.to_string();
        let _ = std::thread::Builder::new()
            .name("session-file".into())
            .spawn(move || {
                if let Some(server) = server.upgrade() {
                    server.remember_file(&id);
                }
            });
    }

    /// [`Self::remember_file_later`], waiting for the answer here.
    fn remember_file(&self, id: &str) {
        let process = {
            let mut state = self.state.lock().unwrap();
            let Some(session) = state.session(id) else {
                return;
            };
            session.process.clone()
        };
        let file = match process.request_blocking(json!({"type": "get_state"}), FILE_DEADLINE) {
            Ok(response) => response.data["sessionFile"].as_str().map(str::to_string),
            Err(error) => {
                eprintln!("session {id}: could not read its conversation file: {error:#}");
                return;
            }
        };
        let mut state = self.state.lock().unwrap();
        let Some(session) = state.session(id) else {
            return;
        };
        if file.is_some() && session.session_file != file {
            session.session_file = file;
            state.persist(&self.saved_path());
        }
    }

    fn stopping(&self) -> bool {
        self.state.lock().unwrap().stopping
    }

    /// Listen on the tailnet listeners `bound`, a thread each.
    fn run_tailnet(self: &Arc<Self>, bound: Bound) -> Listening {
        let (tailscale, policy, listeners, address) = bound;
        let tailscale = Arc::new(tailscale);
        let stop = Arc::new(AtomicBool::new(false));
        let mut threads = Vec::new();
        for listener in listeners {
            let (server, tailscale, stop) = (self.clone(), tailscale.clone(), stop.clone());
            match std::thread::Builder::new()
                .name("tailnet".into())
                .spawn(move || server.serve_tailnet(&listener, &tailscale, policy, &stop))
            {
                Ok(thread) => threads.push(thread),
                Err(error) => eprintln!("could not listen on the tailnet: {error}"),
            }
        }
        Listening {
            address,
            stop,
            threads,
        }
    }

    /// Switched on but not listening at start: try again in the background,
    /// every [`TAILNET_RETRY`] and after [`TAILNET_RETRY_FAST_FOR`] every
    /// [`TAILNET_RETRY_SLOW`], until it listens, the switch is turned off or
    /// the server stops. Each try tells this machine's clients how it stands.
    fn retry_tailnet(self: &Arc<Self>) {
        let server = Arc::downgrade(self);
        let spawned = std::thread::Builder::new()
            .name("tailnet-retry".into())
            .spawn(move || {
                let started = Instant::now();
                loop {
                    std::thread::sleep(if started.elapsed() < TAILNET_RETRY_FAST_FOR {
                        TAILNET_RETRY
                    } else {
                        TAILNET_RETRY_SLOW
                    });
                    let Some(server) = server.upgrade() else {
                        return;
                    };
                    let waiting = {
                        let tailnet = server.tailnet.lock().unwrap();
                        tailnet.switch.enabled && tailnet.listening.is_none()
                    };
                    if !waiting || server.stopping() {
                        return;
                    }
                    server.apply_tailnet(None);
                }
            });
        if let Err(error) = spawned {
            eprintln!("could not try the tailnet again: {error}");
        }
    }

    /// Listen on the tailnet as `enabled` switches it (saved), or as it is
    /// switched; how it stands then. Switched off, the listener stops and
    /// whoever came in that way is let go. Every local client is told.
    fn apply_tailnet(self: &Arc<Self>, enabled: Option<bool>) -> wire::Hosting {
        let (on, stopped) = {
            let mut tailnet = self.tailnet.lock().unwrap();
            if let Some(enabled) = enabled {
                tailnet.switch.enabled = enabled;
                if let Err(error) = tailnet.switch.save(&self.paths.dir) {
                    eprintln!("could not save the tailnet switch: {error:#}");
                }
            }
            let mut stopped = None;
            if !tailnet.switch.enabled {
                tailnet.error = None;
                stopped = tailnet.listening.take();
            } else if tailnet.listening.is_none() {
                match listen_on_tailnet(tailnet.switch.port, tailnet.allow_identified) {
                    Ok(bound) => {
                        tailnet.error = None;
                        tailnet.listening = Some(self.run_tailnet(bound));
                    }
                    Err(error) => {
                        eprintln!("could not listen on the tailnet: {error:#}");
                        tailnet.error = Some(format!("{error:#}"));
                    }
                }
            }
            (tailnet.switch.enabled, stopped)
        };
        // Out of the lock: how it stands is read meanwhile.
        if let Some(listening) = stopped {
            listening.stop();
            eprintln!("stopped listening on the tailnet");
        }
        if !on {
            for client in &self.state.lock().unwrap().clients {
                if matches!(client.via, Via::Tailnet { .. }) {
                    client.connection.finish();
                }
            }
        }
        let status = self.hosting();
        self.tell_local(&self.hosting_message());
        status
    }

    /// Take tailnet callers on `listener`: each is served once the
    /// machine's Tailscale names it and `policy` lets it in, and refused
    /// with why otherwise. Ends within a pause of `stop`.
    fn serve_tailnet(
        self: Arc<Self>,
        listener: &TcpListener,
        tailscale: &Arc<Tailscale>,
        policy: tailnet::Policy,
        stop: &AtomicBool,
    ) {
        while !stop.load(Ordering::SeqCst) {
            let Ok((socket, _)) = listener.accept() else {
                std::thread::sleep(ACCEPT_PAUSE);
                continue;
            };
            // Accepted sockets may inherit the listener's non-blocking mode.
            if socket.set_nonblocking(false).is_err() {
                continue;
            }
            let (server, tailscale) = (self.clone(), tailscale.clone());
            let _ = std::thread::Builder::new()
                .name("tailnet-client".into())
                .spawn(move || {
                    let Ok(peer) = socket.peer_addr() else {
                        return;
                    };
                    let caller = tailscale.whois(peer);
                    let refusal = match &caller {
                        Ok(caller) => policy.admits(caller).err(),
                        Err(error) => {
                            Some(format!("Tailscale could not say who {peer} is: {error:#}"))
                        }
                    };
                    let owner = caller.as_ref().is_ok_and(|caller| policy.is_owner(caller));
                    let label = match &caller {
                        Ok(caller) => format!("{} on {}", caller.login, caller.node),
                        Err(_) => peer.to_string(),
                    };
                    eprintln!(
                        "tailnet: {label} {}",
                        refusal
                            .as_deref()
                            .map_or("connected".into(), |why| format!("refused: {why}"))
                    );
                    if let Ok(connection) = Connection::plain(Stream::Tcp(socket), label) {
                        server.admit(connection, Via::Tailnet { owner }, refusal);
                    }
                });
        }
    }

    /// Serve `connection` until it closes: `hello`, then its messages in
    /// order. With a `refusal`, it is told why after its `hello`, and closed.
    fn admit(self: Arc<Self>, connection: Connection, via: Via, refusal: Option<String>) {
        let hello = plain::first_message(&connection, HELLO_DEADLINE);
        if hello
            .as_ref()
            .is_none_or(|hello| plain::check_hello(hello).is_err())
        {
            let _ = connection.send(&wire::refused("a client starts with hello in version 1"));
            connection.finish();
            return;
        }
        if let Some(refusal) = refusal {
            let _ = connection.send(&wire::refused(&refusal));
            connection.finish();
            return;
        }
        #[cfg(unix)]
        let mut hello = self::hello(self.terminals.is_some());
        #[cfg(not(unix))]
        let mut hello = self::hello(false);
        let role = wire::machine_list(self.role.lock().unwrap().list());
        hello["host"] = role["host"].clone();
        hello["hostMoved"] = role["hostMoved"].clone();
        hello["instance"] = json!(self.instance);
        if connection.send(&hello).is_err() {
            return;
        }
        self.serve_client(connection, via);
    }

    /// Serve `connection`, past `hello`, until it closes: its messages in
    /// order.
    fn serve_client(self: Arc<Self>, connection: Connection, via: Via) {
        let local = via == Via::Local;
        let messages = connection.incoming();
        let number = self.next();
        self.state.lock().unwrap().clients.push(Client {
            number,
            connection: Arc::new(connection),
            attached: Vec::new(),
            via,
            exec_turn: Arc::default(),
        });
        while let Ok(message) = messages.recv_blocking() {
            // Only this machine's own programs stop the server.
            if message["type"] == "stop_server" && local {
                let when = match stop_when(&message) {
                    Ok(when) => when,
                    Err(why) => {
                        self.tell_client(number, &wire::error(&message, &why));
                        continue;
                    }
                };
                if when == When::Now {
                    self.state.lock().unwrap().stopping = true;
                    self.wake_stop();
                    break;
                }
                // Once every session has nothing left and the quiet window
                // has passed. Served until then; this client hears it is on.
                self.state.lock().unwrap().retiring = true;
                self.apply_retire();
                if self.stopping() {
                    break;
                }
                self.tell_client(number, &wire::retiring());
                continue;
            }
            if !self.handle(number, &message) {
                break;
            }
        }
        #[cfg(unix)]
        if let Some(terminals) = &self.terminals {
            terminals.detach(number);
        }
        // Its sign-in helpers stop with it: a fresh window from here, as
        // from closing one.
        self.logins.detach(number);
        self.apply_retire();
        self.state
            .lock()
            .unwrap()
            .clients
            .retain(|client| client.number != number);
    }

    /// Send `message` to client `number`, if it is still connected.
    fn tell_client(&self, number: u64, message: &Value) {
        if let Some(client) = self.state.lock().unwrap().client(number) {
            let _ = client.connection.send(message);
        }
    }

    /// Whether a terminal session is open and whether a sign-in helper runs
    /// ([`crate::terminal`], [`crate::login`]): each is a program of this
    /// machine, so the server isn't idle while one does. Read while the
    /// retire's own lock is held, and never waiting on more than a look: a
    /// counter for terminals (never their registry's lock, which a close
    /// holds while it reaps a shell), the list for helpers (which ends
    /// outside that lock).
    #[cfg(unix)]
    fn programs(&self) -> (bool, bool) {
        (
            self.terminals
                .as_ref()
                .is_some_and(crate::terminal::Terminals::any_open),
            self.logins.any_open(),
        )
    }

    /// Windows has no terminal sessions.
    #[cfg(not(unix))]
    fn programs(&self) -> (bool, bool) {
        (false, self.logins.any_open())
    }

    /// Wake the accept loop, blocked on the endpoint: one more connection,
    /// and it stops a server that is stopping.
    fn wake_stop(&self) {
        let _ = local::connect(&self.paths);
    }

    /// Act on the retire a client asked for: stop now, wait for the quiet
    /// window to end, or nothing left to wait for.
    fn apply_retire(self: &Arc<Self>) {
        let (stopped, wait) = {
            let mut state = self.state.lock().unwrap();
            let (terminals, helpers) = self.programs();
            // A terminal or a sign-in helper that ended since the last look
            // starts the window over, as closing it does: the retire waits a
            // full one after the last one ended, not the silence from before.
            if (state.terminal_open && !terminals) || (state.helper_open && !helpers) {
                state.stirred();
            }
            state.terminal_open = terminals;
            state.helper_open = helpers;
            let programs = terminals || helpers || state.starting > 0 || state.execs > 0;
            match state.retire_step(self.quiet, programs) {
                Retire::Stopped => {
                    state.quiet_recheck = None;
                    (true, None)
                }
                Retire::Wait(after) => (false, Some(after)),
                Retire::Nothing => {
                    state.quiet_recheck = None;
                    (false, None)
                }
            }
        };
        if stopped {
            self.wake_stop();
        } else if let Some(after) = wait {
            self.retire_later(after);
        }
    }

    /// Look at the retire again once the quiet window has passed, unless a
    /// look is already waiting: a record or a command restarts the window,
    /// and that look finds the later end then.
    fn retire_later(self: &Arc<Self>, after: Duration) {
        let mut state = self.state.lock().unwrap();
        if state.quiet_recheck.is_some() || state.stopping {
            return;
        }
        let (cancel, cancelled) = mpsc::channel::<()>();
        let server = Arc::downgrade(self);
        let spawned = std::thread::Builder::new()
            .name("retire".into())
            .spawn(move || {
                if !matches!(
                    cancelled.recv_timeout(after),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ) {
                    return;
                }
                let Some(server) = server.upgrade() else {
                    return;
                };
                server.state.lock().unwrap().quiet_recheck = None;
                server.apply_retire();
            });
        if spawned.is_ok() {
            state.quiet_recheck = Some(cancel);
        }
        drop(state);
    }

    /// Listen for paired devices as `setting` says (saved), or as the saved
    /// setting does; how the pairing host stands then. Every local client
    /// is told.
    fn apply_hosting(self: &Arc<Self>, setting: Option<wire::HostSetting>) -> wire::Hosting {
        let incoming = self.pairing.lock().unwrap().apply(setting);
        let status = self.hosting();
        if let Some((incoming, requests)) = incoming {
            let server = Arc::downgrade(self);
            let _ = std::thread::Builder::new()
                .name("pairing-requests".into())
                .spawn(move || {
                    // A device asks to pair, or its request ends: this
                    // machine's clients show it, or stop.
                    while requests.recv_blocking().is_ok() {
                        let Some(server) = server.upgrade() else {
                            return;
                        };
                        server.tell_local(&server.hosting_message());
                    }
                });
            let server = Arc::downgrade(self);
            let _ = std::thread::Builder::new()
                .name("paired".into())
                .spawn(move || {
                    // Ends when the listener goes (a new setting, or off).
                    while let Ok(connection) = incoming.recv_blocking() {
                        let Some(server) = server.upgrade() else {
                            return;
                        };
                        // A device that just paired is in the list now.
                        server.announce_devices();
                        let _ = std::thread::Builder::new()
                            .name("device".into())
                            .spawn(move || server.serve_client(connection, Via::Paired));
                    }
                });
        }
        self.tell_local(&self.hosting_message());
        status
    }

    /// `hosting`, with how phone access stands (`web`).
    fn hosting_message(&self) -> Value {
        let mut message = wire::hosting(&self.hosting());
        let web = self.web.lock().unwrap();
        message["web"] = wire::WebStatus {
            on: web.switch.enabled,
            port: web.switch.port,
            error: web.error.clone(),
            prefix: web
                .running
                .as_ref()
                .map(|running| running.prefix.clone())
                .unwrap_or_default(),
        }
        .to_json();
        message
    }

    /// Keep the hub as the role and phone access (`on`) say: while host with
    /// phone access on, it follows the machine list; otherwise it doesn't run,
    /// so no machine is connected (and its server started again) for a phone
    /// that can't come. The hub, while it runs.
    fn apply_role(&self, on: bool) -> Option<Arc<Hub>> {
        let list = self.role.lock().unwrap().list().clone();
        let stale = {
            let mut hub = self.hub.lock().unwrap();
            match hub.as_ref() {
                Some(hub) if list.host && on => {
                    hub.set_machines(&list.machines);
                    None
                }
                None if list.host && on => {
                    let started =
                        Hub::start(self.paths.clone(), self.instance.clone(), &list.machines);
                    *hub = Some(started);
                    None
                }
                _ => hub.take(),
            }
        };
        if let Some(hub) = stale {
            hub.stop();
        }
        self.hub.lock().unwrap().clone()
    }

    /// Serve the phone as `enabled` and `port` switch it (saved), or as it
    /// is switched, while this machine is the host. Its hub runs only while
    /// it serves; failing to (its port taken), it is tried again every
    /// [`WEB_RETRY`]. Every local client is told how it stands.
    fn apply_web(self: &Arc<Self>, enabled: Option<bool>, port: Option<u16>) {
        let stopped = {
            let mut web = self.web.lock().unwrap();
            let before = web.switch;
            if let Some(enabled) = enabled {
                web.switch.enabled = enabled;
            }
            if let Some(port) = port {
                web.switch.port = port;
            }
            if web.switch != before
                && let Err(error) = web.switch.write(&self.paths.dir.join("web.json"))
            {
                eprintln!("could not save the phone access switch: {error:#}");
            }
            let (port, local) = (web.switch.port, web.local);
            let host = self.role.lock().unwrap().list().host;
            if !(web.switch.enabled && host) {
                self.apply_role(false);
                web.retry = None;
                web.error = web.switch.enabled.then(|| NOT_HOST.to_string());
                web.running.take()
            } else if web
                .running
                .as_ref()
                .is_some_and(|running| running.port == port)
            {
                self.apply_role(true);
                None
            } else {
                let stale = web.running.take();
                // The port first: the hub starts only once it is taken.
                let started = web::bind(port, &self.paths.dir).and_then(|bound| {
                    let hub = self
                        .apply_role(true)
                        .ok_or_else(|| anyhow::anyhow!(NOT_HOST))?;
                    bound.serve(hub, local)
                });
                match started {
                    Ok(running) => {
                        web.running = Some(running);
                        web.error = None;
                        web.retry = None;
                    }
                    Err(error) => {
                        eprintln!("phone access: {error:#}");
                        self.apply_role(false);
                        web.error = Some(format!("{error:#}"));
                        if web.retry.is_none() {
                            web.retry = self.retry_web();
                        }
                    }
                }
                stale
            }
        };
        // Out of the lock: how it stands is read meanwhile.
        if let Some(stopped) = stopped {
            stopped.stop();
            eprintln!("phone access: stopped");
        }
        self.tell_local(&self.hosting_message());
    }

    /// Try phone access again every [`WEB_RETRY`] until the sender returned
    /// is dropped (it serves, is switched off, or this machine steps down)
    /// or the server stops.
    fn retry_web(self: &Arc<Self>) -> Option<mpsc::Sender<()>> {
        let (cancel, cancelled) = mpsc::channel::<()>();
        let server = Arc::downgrade(self);
        let spawned = std::thread::Builder::new()
            .name("web-retry".into())
            .spawn(move || {
                while let Err(mpsc::RecvTimeoutError::Timeout) = cancelled.recv_timeout(WEB_RETRY) {
                    let Some(server) = server.upgrade() else {
                        return;
                    };
                    if server.stopping() {
                        return;
                    }
                    server.apply_web(None, None);
                }
            });
        match spawned {
            Ok(_) => Some(cancel),
            Err(error) => {
                eprintln!("could not try phone access again: {error}");
                None
            }
        }
    }

    /// How its pairing host stands, and its tailnet listener.
    fn hosting(&self) -> wire::Hosting {
        let tailnet = self.tailnet.lock().unwrap();
        wire::Hosting {
            tailnet: tailnet.switch.enabled.then(|| wire::TailnetStatus {
                address: tailnet
                    .listening
                    .as_ref()
                    .and_then(|listening| listening.address.clone()),
                error: tailnet.error.clone(),
            }),
            ..self.pairing.lock().unwrap().status()
        }
    }

    /// Send `message` to every client on this machine.
    fn tell_local(&self, message: &Value) {
        self.tell(message, |via| via == Via::Local);
    }

    /// Send `message` to every client that came in a way `to` takes.
    fn tell(&self, message: &Value, to: impl Fn(Via) -> bool) {
        for client in &self.state.lock().unwrap().clients {
            if to(client.via) {
                let _ = client.connection.send(message);
            }
        }
    }

    /// Change the machine list with `change`; every client but paired
    /// devices hears the list that follows, and the hub follows it.
    fn change_role(
        self: &Arc<Self>,
        change: impl FnOnce(&mut Role) -> Result<(), String>,
    ) -> Result<Option<Value>, String> {
        let list = {
            let mut role = self.role.lock().unwrap();
            change(&mut role)?;
            wire::machine_list(role.list())
        };
        self.tell(&list, |via| via != Via::Paired);
        self.apply_web(None, None);
        Ok(None)
    }

    /// The paired devices, to every client on this machine.
    fn announce_devices(&self) {
        let devices = self.pairing.lock().unwrap().devices();
        match devices {
            Ok(devices) => self.tell_local(&wire::devices(&devices)),
            Err(error) => eprintln!("could not read the paired devices: {error}"),
        }
    }

    /// Stop every session, once the server is stopping: clients are told,
    /// and the agents asked to exit. The sessions stay saved, with their
    /// latest conversation files, for the next run. The accept loop runs it
    /// before `serve` returns, so the process outlives it: `stop` (the
    /// command) wakes that loop again each time it checks whether the server
    /// is gone.
    fn stop(&self) {
        #[cfg(unix)]
        if let Some(terminals) = &self.terminals {
            terminals.stop();
        }
        // Before the local endpoint closes and `stop` (the command) returns,
        // so a server started next can listen on the same port.
        self.pairing.lock().unwrap().close();
        let serving = {
            let mut web = self.web.lock().unwrap();
            web.retry = None;
            web.running.take()
        };
        if let Some(serving) = serving {
            serving.stop();
        }
        let hub = self.hub.lock().unwrap().take();
        if let Some(hub) = hub {
            hub.stop();
        }
        let ids: Vec<String> = {
            let state = self.state.lock().unwrap();
            state.sessions.iter().map(|s| s.id.clone()).collect()
        };
        for id in &ids {
            self.remember_file(id);
        }
        let (sessions, clients) = {
            let mut state = self.state.lock().unwrap();
            (
                std::mem::take(&mut state.sessions),
                std::mem::take(&mut state.clients),
            )
        };
        for client in &clients {
            for attachment in &client.attached {
                attachment.gate.close();
                let _ = client
                    .connection
                    .send(&wire::detached(&attachment.session, "the server stopped"));
            }
            client.connection.finish();
        }
        for session in &sessions {
            session.process.shutdown(STOP_GRACE);
        }
        // Wait for them, so a service manager stopping the server next
        // finds nothing left to kill.
        for session in &sessions {
            for _ in 0..(STOP_GRACE.as_millis() / 50 + 20) {
                if session.process.ended() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
        // `finish` only queues what the clients were told: it goes out on
        // each connection's writer thread, which ends with this process.
        let until = Instant::now() + STOP_GRACE;
        for client in &clients {
            while client.connection.unsent() > 0 && Instant::now() < until {
                std::thread::sleep(WAIT_STEP);
            }
        }
    }

    /// Act on one message from client `number` and answer it: an error, and
    /// nothing changed, when it is malformed or can't be done. `false` once
    /// the client is gone.
    fn handle(self: &Arc<Self>, number: u64, message: &Value) -> bool {
        if self.state.lock().unwrap().client(number).is_none() {
            return false;
        }
        let reply = match DeviceMessage::parse(message) {
            Ok(parsed) => self.act(number, parsed),
            Err(reason) => Err(reason),
        };
        let reply = match reply {
            Ok(None) => return true,
            Ok(Some(reply)) => reply,
            Err(reason) => wire::error(message, &reason),
        };
        self.tell_client(number, &reply);
        true
    }

    fn act(self: &Arc<Self>, number: u64, message: DeviceMessage) -> Result<Option<Value>, String> {
        // How an agent starts is for this machine's own programs to choose.
        let via = || {
            let mut state = self.state.lock().unwrap();
            state.client(number).map(|client| client.via)
        };
        let local = || via() == Some(Via::Local);
        // The machine list is the owner's: read by any client but a
        // paired device, changed only by this machine's programs or its
        // owner over the tailnet.
        let unpaired = |what: &str| {
            if via() == Some(Via::Paired) {
                Err(format!("a paired device may not {what}"))
            } else {
                Ok(())
            }
        };
        let owner = |what: &str| {
            unpaired(what)?;
            if via().is_some_and(Via::is_owner) {
                Ok(())
            } else {
                Err(format!("only this machine's owner may {what}"))
            }
        };
        let choose = |launch: &Option<Launch>, resume: &Option<String>| {
            if (launch.is_some() || resume.is_some()) && !local() {
                Err("only a client on this machine may choose how an agent starts".to_string())
            } else {
                Ok(())
            }
        };
        let only_here = |what: &str| {
            if local() {
                Ok(())
            } else {
                Err(format!("only a client on this machine may {what}"))
            }
        };
        match message {
            DeviceMessage::List => Ok(Some(self.state.lock().unwrap().sessions())),
            DeviceMessage::TerminalList { .. }
            | DeviceMessage::TerminalOpen { .. }
            | DeviceMessage::TerminalAttach { .. }
            | DeviceMessage::TerminalInput { .. }
            | DeviceMessage::TerminalResize { .. }
            | DeviceMessage::TerminalClose { .. } => {
                // A shell runs programs: whoever may `exec`, refused alike.
                if !via().is_some_and(Via::runs_programs) {
                    return Err(NOT_OWNER_EXEC.into());
                }
                #[cfg(unix)]
                if let Some(terminals) = &self.terminals {
                    // Opening one counts a program before its shell starts
                    // (`Starting`): a retire already decided refuses it. Only
                    // an open or a close changes what a retire waits for.
                    let (opening, changes) = match &message {
                        DeviceMessage::TerminalOpen { .. } => (Some(Starting::start(self)?), true),
                        DeviceMessage::TerminalClose { .. } => (None, true),
                        _ => (None, false),
                    };
                    let connection = self
                        .state
                        .lock()
                        .unwrap()
                        .client(number)
                        .map(|client| client.connection.clone())
                        .ok_or("terminal connection is closed")?;
                    let reply = terminals.act(number, &connection, message);
                    drop(opening);
                    if changes {
                        self.apply_retire();
                    }
                    return reply;
                }
                Err("terminal sessions are unavailable".into())
            }
            DeviceMessage::Host { setting } => {
                only_here("change how devices pair")?;
                if let Some(setting) = setting {
                    self.apply_hosting(Some(setting));
                }
                Ok(Some(self.hosting_message()))
            }
            DeviceMessage::Pair { id, reach } => {
                only_here("change how devices pair")?;
                let link = self.pairing.lock().unwrap().pair(&reach)?;
                Ok(Some(wire::pairing(&id, &link)))
            }
            DeviceMessage::Devices => {
                only_here("change how devices pair")?;
                let devices = self.pairing.lock().unwrap().devices()?;
                Ok(Some(wire::devices(&devices)))
            }
            DeviceMessage::Revoke { key } => {
                only_here("change how devices pair")?;
                self.pairing.lock().unwrap().revoke(&key)?;
                self.announce_devices();
                Ok(None)
            }
            // Every local client hears the `hosting` that follows.
            DeviceMessage::Decide { key, confirmed } => {
                only_here("change how devices pair")?;
                self.pairing.lock().unwrap().decide(&key, confirmed)?;
                Ok(None)
            }
            DeviceMessage::Open {
                id,
                cwd,
                launch,
                resume,
            } => {
                choose(&launch, &resume)?;
                let session = self.open(&cwd, launch, resume)?;
                Ok(Some(wire::opened(&id, &session)))
            }
            DeviceMessage::Restart {
                session,
                cwd,
                launch,
                resume,
            } => {
                choose(&launch, &resume)?;
                self.restart(&session, &cwd, launch, resume).map(|()| None)
            }
            DeviceMessage::Browse { id, path } => {
                let (path, entries) = browse(&path)?;
                Ok(Some(wire::folder(&id, &path, &entries)))
            }
            DeviceMessage::Close { session, undo } => {
                let mut state = self.state.lock().unwrap();
                // Its session, before anything changes: a close of one that
                // isn't there answers that, and leaves the quiet window
                // alone.
                if state.session(&session).is_none() {
                    return Err(NO_SESSION.into());
                }
                // Another client still follows it: a close it could undo
                // only lets go of this client, as a detach.
                let followed = state.clients.iter().any(|client| {
                    client.number != number && client.attached.iter().any(|a| a.session == session)
                });
                // An agent's life changes here, unless this close only lets
                // go of this client: a fresh window from here.
                if undo.is_none() || !followed {
                    state.stirred();
                }
                let found = state.session(&session).ok_or(NO_SESSION)?;
                if found.ended.is_some() {
                    // Its agent is gone already: closing only unlists it.
                    state.sessions.retain(|s| s.id != session);
                    state.persist(&self.saved_path());
                    state.announce();
                } else if undo.is_some() && followed {
                    drop(state);
                    return Ok(self.detach(number, &session).unwrap_or(None));
                } else if let Some(secs) = undo {
                    // A newer close replaces the timer of an older one.
                    let (pending, cancelled) = mpsc::channel();
                    found.closed = Some(pending);
                    state.persist(&self.saved_path());
                    state.announce();
                    drop(state);
                    eprintln!("session {session}: closed, undoable for {secs} s");
                    self.close_later(&session, cancelled, Duration::from_secs(secs));
                } else {
                    found.closing = true;
                    found.process.shutdown(STOP_GRACE);
                }
                Ok(None)
            }
            DeviceMessage::Attach { session } => self.attach(number, session).map(|()| None),
            DeviceMessage::Detach { session } => self.detach(number, &session),
            DeviceMessage::Request {
                session,
                id,
                command,
            } => self.request(number, &session, id, |tag| {
                wire::tagged_command(command, tag)
            }),
            // Tagged with the attachment, so its answer reaches only it.
            DeviceMessage::Desktop {
                session,
                id,
                payload,
            } => self.request(number, &session, id, |tag| {
                wire::desktop_command(&payload, tag)
            }),
            DeviceMessage::Answer {
                session,
                id,
                answer,
            } => {
                let mut state = self.state.lock().unwrap();
                let attached = state
                    .client(number)
                    .is_some_and(|client| client.attached.iter().any(|a| a.session == session));
                if !attached {
                    return Err(NOT_ATTACHED.into());
                }
                let found = state.session(&session).ok_or(NO_SESSION)?;
                answer_question(found, &id, answer)?;
                // Written to the agent: a fresh window from here.
                state.stirred();
                state.touched(&session);
                drop(state);
                self.apply_retire();
                Ok(None)
            }
            DeviceMessage::Tailnet { enabled } => {
                only_here("switch listening on the tailnet")?;
                match enabled {
                    // Every local client hears the `hosting` that follows.
                    Some(enabled) => {
                        self.apply_tailnet(Some(enabled));
                        Ok(None)
                    }
                    None => Ok(Some(self.hosting_message())),
                }
            }
            DeviceMessage::Web { enabled, port } => {
                only_here("switch phone access")?;
                if enabled.is_none() && port.is_none() {
                    return Ok(Some(self.hosting_message()));
                }
                // Every local client hears the `hosting` that follows.
                self.apply_web(enabled, port);
                Ok(None)
            }
            DeviceMessage::MakeHost { machines } => {
                owner("make this machine the host")?;
                self.change_role(|role| role.make_host(machines))
            }
            DeviceMessage::Machines => {
                unpaired("read the machine list")?;
                Ok(Some(wire::machine_list(self.role.lock().unwrap().list())))
            }
            DeviceMessage::PutMachines { machines } => {
                owner("change the machine list")?;
                self.change_role(|role| role.put(machines))
            }
            DeviceMessage::StepDown { host } => {
                owner("change which machine is the host")?;
                self.change_role(|role| role.step_down(host))
            }
            // An ntfy topic's URL is as good as a password: read only by
            // whoever may change it.
            DeviceMessage::Notify { ntfy } => {
                owner("change its notifications")?;
                let dir = &self.paths.dir;
                let mut channels = crate::notify::Channels::load(dir);
                if let Some(ntfy) = ntfy {
                    channels = channels.with_ntfy(ntfy);
                    channels.save(dir).map_err(|error| format!("{error:#}"))?;
                }
                let phones = crate::push::Store::load(dir).list().len();
                Ok(Some(wire::notify_status(&channels.status(phones))))
            }
            // Running a program here is the owner's (`Via::runs_programs`).
            DeviceMessage::Exec { id, exec } => {
                if via().is_some_and(Via::runs_programs) {
                    self.exec(number, id, exec)
                } else {
                    Ok(Some(wire::exec_error(&id, NOT_OWNER_EXEC)))
                }
            }
            // This machine's memory is its owner's, as running a program
            // here is; read on a thread of its own, as an exec runs.
            DeviceMessage::Engram { id, read } => {
                if !via().is_some_and(Via::runs_programs) {
                    return Err(NOT_OWNER_ENGRAM.into());
                }
                self.answer_apart(number, "engram", move |_| {
                    match crate::engram::read(&read) {
                        Ok(answer) => wire::engram_result(&id, &answer),
                        Err(error) => json!({"type": "error", "id": id, "message": error}),
                    }
                })
                .map(|()| None)
                .map_err(|error| format!("could not read Engram: {error}"))
            }
            // This machine's files are its owner's too: listed and read,
            // never written, on a thread of their own.
            DeviceMessage::FsList {
                id,
                path,
                show_ignored,
            } => {
                if !via().is_some_and(Via::runs_programs) {
                    return Err(NOT_OWNER_FILES.into());
                }
                self.answer_apart(number, "fs-list", move |_| {
                    match crate::files::list(&path, show_ignored) {
                        Ok(entries) => wire::fs_list_result(&id, &entries),
                        Err(error) => json!({"type": "error", "id": id, "message": error}),
                    }
                })
                .map(|()| None)
                .map_err(|error| format!("could not list it: {error}"))
            }
            DeviceMessage::FsRead { id, path, limit } => {
                if !via().is_some_and(Via::runs_programs) {
                    return Err(NOT_OWNER_FILES.into());
                }
                self.answer_apart(number, "fs-read", move |_| {
                    match crate::files::read(&path, limit) {
                        Ok(file) => wire::fs_read_result(&id, &file),
                        Err(error) => json!({"type": "error", "id": id, "message": error}),
                    }
                })
                .map(|()| None)
                .map_err(|error| format!("could not read it: {error}"))
            }
            // Signing in to a provider here writes this machine's
            // credentials: the owner's, as running a program here is.
            DeviceMessage::LoginOpen { id } => {
                if !via().is_some_and(Via::runs_programs) {
                    return Err(NOT_OWNER_LOGIN.into());
                }
                let connection = self
                    .state
                    .lock()
                    .unwrap()
                    .client(number)
                    .map(|client| client.connection.clone())
                    .ok_or("the client's connection is closed")?;
                // A helper is a program here: counted before it starts, and
                // refused once the retire is decided (`Starting`).
                let opening = Starting::start(self)?;
                let opened = self.logins.open(number, &id, connection);
                drop(opening);
                opened?;
                // It runs: a look finds it, and one of its end.
                self.apply_retire();
                Ok(None)
            }
            DeviceMessage::LoginInput { id, request } => {
                if !via().is_some_and(Via::runs_programs) {
                    return Err(NOT_OWNER_LOGIN.into());
                }
                self.logins.input(number, &id, &request).map(|()| None)
            }
            DeviceMessage::LoginClose { id } => {
                if !via().is_some_and(Via::runs_programs) {
                    return Err(NOT_OWNER_LOGIN.into());
                }
                self.logins.close(number, &id)?;
                // One ended: a fresh window from here, as for a terminal.
                self.apply_retire();
                Ok(None)
            }
            // Sent on a thread of its own: a slow service holds up nothing
            // else this client asked for.
            DeviceMessage::NotifyTest { channel } => {
                owner("change its notifications")?;
                let server = self.clone();
                std::thread::Builder::new()
                    .name("notify-test".into())
                    .spawn(move || {
                        let outcome = crate::notify::test(&server.paths.dir, channel);
                        let reply = wire::notify_tested(channel, &outcome);
                        if let Some(client) = server.state.lock().unwrap().client(number) {
                            let _ = client.connection.send(&reply);
                        }
                    })
                    .map_err(|error| format!("could not send a test: {error}"))?;
                Ok(None)
            }
        }
    }

    /// Run `exec` for client `number` on a thread of its own, so its other
    /// messages go on meanwhile, and answer it under `id` once it ends;
    /// `exec_error` now when no thread can run it, and why not when the
    /// retire is already decided ([`STOPPING`]). It is stopped when the
    /// client's connection closes (it left, or was revoked).
    fn exec(
        self: &Arc<Self>,
        number: u64,
        id: String,
        exec: wire::Exec,
    ) -> Result<Option<Value>, String> {
        let answer_id = id.clone();
        // Counted from here, under the lock the retire is decided in, until
        // its program ended: a retire waits for it, and one already decided
        // refuses it (`Executing::start`).
        let running = Executing::start(self)?;
        let spawned = self.answer_apart(number, "exec", move |connection| {
            let gone = || connection.incoming().is_closed();
            let outcome = crate::exec::run(&exec, gone);
            // Its program ended: a window from here (`Executing::drop`).
            drop(running);
            match outcome {
                Ok(output) => wire::exec_result(&answer_id, &output),
                Err(error) => wire::exec_error(&answer_id, &error),
            }
        });
        Ok(match spawned {
            Ok(()) => None,
            Err(error) => Some(wire::exec_error(&id, &format!("could not run it: {error}"))),
        })
    }

    /// Make client `number`'s answer with `work` on a thread named `name`,
    /// so its other messages go on meanwhile, and send it once made; why
    /// not when no thread can make it. Nothing when the client is gone.
    fn answer_apart(
        self: &Arc<Self>,
        number: u64,
        name: &str,
        work: impl FnOnce(&Connection) -> Value + Send + 'static,
    ) -> std::io::Result<()> {
        let client = {
            let mut state = self.state.lock().unwrap();
            state
                .client(number)
                .map(|client| (client.connection.clone(), client.exec_turn.clone()))
        };
        let Some((connection, turn)) = client else {
            return Ok(());
        };
        std::thread::Builder::new()
            .name(name.into())
            .spawn(move || {
                let reply = work(&connection);
                // Its turn, then once the client caught up, as a forwarder
                // waits: answers ending together never pile up unread
                // past the connection's bound, which would close it.
                let _turn = turn.lock().unwrap();
                while connection.unsent() > WINDOW && !connection.incoming().is_closed() {
                    std::thread::sleep(WAIT_STEP);
                }
                let _ = connection.send(&reply);
            })
            .map(drop)
    }

    /// Write client `number`'s command to attached `session`'s agent, its
    /// response to come back under the client's `id`; `command` is given
    /// the attachment's number.
    fn request(
        &self,
        number: u64,
        session: &str,
        id: String,
        command: impl FnOnce(u64) -> Result<Value, String>,
    ) -> Result<Option<Value>, String> {
        let mut state = self.state.lock().unwrap();
        // The retire already decided: a command sent now would be cut.
        if state.stopping {
            return Err(STOPPING.into());
        }
        let attachment = state
            .client(number)
            .and_then(|client| client.attached.iter().find(|a| a.session == session))
            .ok_or(NOT_ATTACHED)?;
        let command = command(attachment.number)?;
        let process = attachment
            .process
            .upgrade()
            .ok_or("that session's agent stopped")?;
        let pending = attachment.pending.clone();
        // Held while the command is written and noted, so its response can't
        // reach the forwarder before its id is known.
        let mut pending = pending.lock().unwrap();
        let ours = process.relay(command).map_err(|err| format!("{err:#}"))?;
        pending.insert(ours.clone(), id);
        // Noted under this lock, the one the taps' reader needs to note the
        // answer: the command always counts before its answer does. It is
        // one more thing a retire waits for, and one more over the quiet
        // window, whatever it is.
        state.stirred();
        if let Some(session) = state.session(session) {
            session.unanswered.insert(ours);
        }
        drop(pending);
        Ok(None)
    }

    /// Tap generation `generation` of session `id`'s agent for what its
    /// relayed commands leave running, on a thread of its own: the agent
    /// writes answers and events to the taps in one order (`PiProcess::tap`),
    /// the order this bookkeeping needs.
    fn watch_later(
        self: &Arc<Self>,
        id: &str,
        generation: u64,
        records: async_channel::Receiver<Value>,
    ) -> Result<(), String> {
        let server = self.clone();
        let session = id.to_string();
        std::thread::Builder::new()
            .name(format!("session-{id}-relayed"))
            .spawn(move || server.watch(&session, generation, &records))
            .map(|_| ())
            .map_err(|err| err.to_string())
    }

    /// Follow session `id`'s agent for what a retire waits on, until its
    /// output ends: whether a run is going, which commands it answered, and
    /// the last thing it wrote, which holds the quiet window open.
    fn watch(
        self: &Arc<Self>,
        id: &str,
        generation: u64,
        records: &async_channel::Receiver<Value>,
    ) {
        while let Ok(record) = records.recv_blocking() {
            let mut turn = false;
            {
                let mut state = self.state.lock().unwrap();
                if state.live(id, generation).is_none() {
                    return;
                }
                // Any record, whatever it says: an agent with nothing to do
                // is silent.
                state.quiet_since = Instant::now();
                let answer = record["id"].as_str().unwrap_or_default();
                if let Some(session) = state.live(id, generation) {
                    match record["type"].as_str() {
                        Some("agent_start") => {
                            // Saved as it starts: a crash, a power loss or a
                            // stop from here on finds the turn running.
                            session.agent_running = true;
                            session.interrupted = false;
                            turn = true;
                        }
                        Some("agent_settled") => {
                            session.agent_running = false;
                            turn = true;
                        }
                        Some("response") => {
                            session.unanswered.remove(answer);
                        }
                        _ => {}
                    }
                }
                // The turn a session was saved with, right when it starts and
                // when it ends: what a server that never gets to save at the
                // end leaves behind.
                if turn {
                    state.persist(&self.saved_path());
                }
            }
            self.apply_retire();
        }
        // Its tap is gone: the agent's output ended (its exit is noted where
        // it follows), or it was dropped for being full, and with it what the
        // watcher hadn't read yet.
        let mut state = self.state.lock().unwrap();
        if let Some(session) = state.live(id, generation)
            && !session.process.ended()
        {
            session.lost_accounting = true;
        }
    }

    /// Start an agent in `cwd` (`~` is this account's home), by `launch`
    /// when given, resuming `resume`; list it and save it.
    fn open(
        self: &Arc<Self>,
        cwd: &str,
        launch: Option<Launch>,
        resume: Option<String>,
    ) -> Result<String, String> {
        // Admitted before its folder is resolved: once the retire is decided
        // this starts nothing, whatever the folder is, and a folder that
        // isn't there starts nothing either (`Starting`).
        let _admitted = Starting::start(self)?;
        let cwd = folder(cwd)?;
        let title = cwd
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| cwd.display().to_string());
        let id = saved::new_id();
        eprintln!("session {id}: started in {}", cwd.display());
        self.start(Start {
            id: id.clone(),
            title,
            cwd,
            launch,
            resume,
            restored: false,
            interrupted: false,
        })?;
        Ok(id)
    }

    /// Start an agent in `cwd` as the server resolves `gentle-shell`, with
    /// what a local tab's `launch` adds (its allowed variables, the app's
    /// instructions, extensions and toolchain folders), resuming the
    /// conversation in `resume`.
    fn spawn_agent(
        cwd: &std::path::Path,
        launch: Option<&Launch>,
        resume: Option<&str>,
    ) -> Result<(Arc<PiProcess>, async_channel::Receiver<Incoming>), String> {
        let mut spec = match launch {
            Some(launch) => pi_rpc::resolve_backend_with(cwd, &launch.options()),
            None => pi_rpc::resolve_backend(cwd),
        }
        .map_err(|err| format!("{err:#}"))?;
        if let Some(launch) = launch {
            spec.env.extend(
                launch
                    .env
                    .iter()
                    .map(|(key, value)| (key.clone(), value.into())),
            );
        }
        if let Some(file) = resume {
            spec.args.push("--session".into());
            spec.args.push(file.to_string());
        }
        PiProcess::spawn(&spec).map_err(|err| format!("{err:#}"))
    }

    /// Start a session's agent as `start` says, then list and save it and
    /// follow its agent.
    fn start(self: &Arc<Self>, start: Start) -> Result<(), String> {
        // Admitted under the lock the retire is decided in, before its agent
        // is resolved: once the retire is decided this starts nothing, and
        // one admitted before it holds the retire until its agent is a
        // session like any other (`Starting`).
        let _admitted = Starting::start(self)?;
        let (process, incoming) =
            Self::spawn_agent(&start.cwd, start.launch.as_ref(), start.resume.as_deref())?;
        // Tapped before anyone can choose it: no answer to a command relayed
        // to it is missed (`tapped`).
        let records = tapped(&process);
        let id = start.id;
        {
            let mut state = self.state.lock().unwrap();
            if state.stopping {
                process.shutdown(STOP_GRACE);
                return Err(STOPPING.into());
            }
            // Started: its silence from before doesn't count.
            state.stirred();
            state.sessions.push(Session {
                id: id.clone(),
                title: start.title,
                cwd: start.cwd,
                process,
                generation: 0,
                launch: start.launch,
                questions: Vec::new(),
                running: false,
                agent_running: false,
                unanswered: Default::default(),
                lost_accounting: false,
                background: Default::default(),
                ended: None,
                closing: false,
                closed: None,
                activity: Activity::Idle,
                since: now_ms(),
                session_file: start.resume,
                restored: start.restored,
                interrupted: start.interrupted,
            });
            state.persist(&self.saved_path());
            state.announce();
        }
        self.follow_later(&id, 0, incoming)?;
        self.watch_later(&id, 0, records)?;
        self.remember_file_later(&id);
        Ok(())
    }

    /// Follow generation `generation` of session `id`'s agent on a thread.
    fn follow_later(
        self: &Arc<Self>,
        id: &str,
        generation: u64,
        incoming: async_channel::Receiver<Incoming>,
    ) -> Result<(), String> {
        let server = self.clone();
        let session = id.to_string();
        std::thread::Builder::new()
            .name(format!("session-{id}"))
            .spawn(move || server.follow(&session, generation, &incoming))
            .map(|_| ())
            .map_err(|err| err.to_string())
    }

    /// Stop session `id`'s agent and start it again in `cwd`, by `launch`
    /// (else as it was started), resuming `resume`, under the same id.
    /// Every client attached is told `detached` once the new agent runs, so
    /// it attaches again to it; one that failed to start leaves the session
    /// listed as `error`, with why.
    fn restart(
        self: &Arc<Self>,
        id: &str,
        cwd: &str,
        launch: Option<Launch>,
        resume: Option<String>,
    ) -> Result<(), String> {
        // Admitted under the lock the retire is decided in, before its old
        // agent is stopped and a new one resolved: once the retire is
        // decided this starts nothing (`Starting`).
        let _admitted = Starting::start(self)?;
        let cwd = folder(cwd)?;
        // Out of the way first: the attachments end quietly, and the old
        // agent's exit is no failure.
        let (old, launch, attached) = {
            let mut state = self.state.lock().unwrap();
            // Its session, before anything changes: a restart of one that
            // isn't there answers that, and leaves the quiet window alone.
            if state.session(id).is_none() {
                return Err(NO_SESSION.into());
            }
            // Restarted: its silence, and the one from before it, are over.
            state.stirred();
            let session = state.session(id).ok_or(NO_SESSION)?;
            session.closing = true;
            // Restarted: a close waiting to stop it is undone.
            session.closed = None;
            session.generation += 1;
            let launch = launch.or_else(|| session.launch.clone());
            let old = session.process.clone();
            let mut attached = Vec::new();
            for client in &mut state.clients {
                client.attached.retain(|attachment| {
                    if attachment.session != id {
                        return true;
                    }
                    attachment.gate.close();
                    attached.push(client.connection.clone());
                    false
                });
            }
            (old, launch, attached)
        };
        // The conversation file is written by one agent at a time.
        old.shutdown(STOP_GRACE);
        for _ in 0..(STOP_GRACE.as_millis() / 50 + 20) {
            if old.ended() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let spawned = Self::spawn_agent(&cwd, launch.as_ref(), resume.as_deref());
        let mut state = self.state.lock().unwrap();
        let Some(session) = state.session(id) else {
            // Closed meanwhile.
            if let Ok((process, _)) = spawned {
                process.shutdown(STOP_GRACE);
            }
            return Err(NO_SESSION.into());
        };
        session.closing = false;
        session.questions.clear();
        session.running = false;
        // Everything the agent that just stopped left behind went with it:
        // its commands and their answers, its run, the work it left running,
        // and what the watcher could no longer account for.
        session.unanswered.clear();
        session.agent_running = false;
        session.lost_accounting = false;
        session.background.clear();
        session.restored = false;
        session.cwd = cwd;
        session.launch = launch;
        let generation = session.generation;
        let started = match spawned {
            Ok((process, incoming)) => {
                // Tapped before it is the session's: no answer is missed.
                let records = tapped(&process);
                session.process = process;
                session.ended = None;
                session.session_file = resume;
                Some((records, incoming))
            }
            Err(why) => {
                session.ended = Some(format!("could not start the agent again: {why}"));
                None
            }
        };
        state.refresh(id);
        state.persist(&self.saved_path());
        state.announce();
        for connection in attached {
            let _ = connection.send(&wire::detached(id, "the session's agent restarted"));
        }
        drop(state);
        self.apply_retire();
        eprintln!("session {id}: restarted");
        if let Some((records, incoming)) = started {
            self.follow_later(id, generation, incoming)?;
            self.watch_later(id, generation, records)?;
            self.remember_file_later(id);
        }
        Ok(())
    }

    /// Read session `id`'s agent stream until it exits: its dialogs, its
    /// stderr to the log, and its end.
    fn follow(
        self: &Arc<Self>,
        id: &str,
        generation: u64,
        incoming: &async_channel::Receiver<Incoming>,
    ) {
        let mut exit = None;
        while let Ok(item) = incoming.recv_blocking() {
            match item {
                Incoming::Ui(request) if request.method.is_dialog() => {
                    if let Some(timeout) = request.timeout {
                        self.expire_later(id, request.id.clone(), timeout);
                    }
                    let mut state = self.state.lock().unwrap();
                    if let Some(session) = state.live(id, generation) {
                        session.questions.push(request);
                        state.touched(id);
                    }
                }
                Incoming::Event(event) => {
                    let mut state = self.state.lock().unwrap();
                    if let Some(session) = state.live(id, generation) {
                        match event["type"].as_str() {
                            Some("agent_start") => {
                                session.running = true;
                                // It runs again: no longer just restored.
                                // The list goes out below, as it starts
                                // working.
                                session.restored = false;
                            }
                            // A subagent or job it started, or one ending:
                            // its tool's result, then its notice.
                            Some("tool_execution_end")
                                if note_background(
                                    &mut session.background,
                                    &event["result"]["details"],
                                ) => {}
                            Some("message_end")
                                if event["message"]["role"] == "custom"
                                    && note_background(
                                        &mut session.background,
                                        &event["message"]["details"],
                                    ) => {}
                            Some("agent_settled") => {
                                session.running = false;
                                // An aborted run ends its dialogs, as the
                                // taps take it (`PiProcess::tap`).
                                if event["aborted"] == true {
                                    session.questions.clear();
                                }
                                // A run may have started its conversation
                                // file, or another one (`/new`, `/resume`).
                                self.remember_file_later(id);
                            }
                            _ => continue,
                        }
                        state.touched(id);
                    }
                }
                Incoming::Stderr(line) => eprintln!("session {id}: {line}"),
                Incoming::Exited(code) => {
                    eprintln!("session {id}: agent exited ({code:?})");
                    exit = Some(code);
                    break;
                }
                Incoming::Ui(_) => {}
            }
        }
        let mut state = self.state.lock().unwrap();
        let stopping = state.stopping;
        // Gone already when the server stops.
        let Some(session) = state.live(id, generation) else {
            return;
        };
        match ended_by(exit, session.closing || stopping) {
            None => {
                state.sessions.retain(|session| session.id != id);
                state.persist(&self.saved_path());
            }
            Some(why) => {
                session.ended = Some(why);
                session.running = false;
                session.agent_running = false;
                // Its agent is gone: so are its commands, their answers and
                // whatever its watcher could no longer account for.
                session.unanswered.clear();
                session.lost_accounting = false;
                session.background.clear();
                session.questions.clear();
                state.refresh(id);
            }
        }
        state.announce();
        drop(state);
        self.apply_retire();
    }

    /// Client `number` stops following `session`, which runs on.
    fn detach(&self, number: u64, session: &str) -> Result<Option<Value>, String> {
        let mut state = self.state.lock().unwrap();
        let client = state.client(number).ok_or(NOT_ATTACHED)?;
        let at = client
            .attached
            .iter()
            .position(|attachment| attachment.session == session)
            .ok_or(NOT_ATTACHED)?;
        client.attached.remove(at);
        Ok(Some(wire::detached(session, "the client detached")))
    }

    /// Stop session `id`'s agent once `after` passes, unless its close was
    /// undone meanwhile (an attach, a restart), replaced, or overtaken by a
    /// close without undo. Undone or replaced, the close's sender is
    /// dropped, which wakes this timer to end at once.
    fn close_later(self: &Arc<Self>, id: &str, cancelled: mpsc::Receiver<()>, after: Duration) {
        let server = Arc::downgrade(self);
        let id = id.to_string();
        std::thread::spawn(move || {
            if !matches!(
                cancelled.recv_timeout(after),
                Err(mpsc::RecvTimeoutError::Timeout)
            ) {
                return;
            }
            let Some(server) = server.upgrade() else {
                return;
            };
            let mut state = server.state.lock().unwrap();
            // Still its close: undone or replaced since, the sender is gone.
            let current = matches!(cancelled.try_recv(), Err(mpsc::TryRecvError::Empty));
            let pending = state.session(&id).filter(|s| current && !s.closing);
            let Some(session) = pending else {
                return;
            };
            eprintln!("session {id}: closed");
            if session.ended.is_some() {
                // Its agent stopped on its own meanwhile.
                state.sessions.retain(|s| s.id != id);
                state.announce();
            } else {
                session.closing = true;
                session.process.shutdown(STOP_GRACE);
            }
        });
    }

    /// Resolve the dialog `question` of session `id` as unanswered once its
    /// `timeout` (ms) passes, as the agent itself does then.
    fn expire_later(self: &Arc<Self>, id: &str, question: String, timeout: u64) {
        let server = Arc::downgrade(self);
        let id = id.to_string();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(timeout));
            let Some(server) = server.upgrade() else {
                return;
            };
            let mut state = server.state.lock().unwrap();
            if let Some(session) = state.session(&id) {
                let open = session.questions.len();
                session.questions.retain(|q| q.id != question);
                if session.questions.len() < open {
                    session.process.expire_ui(&question);
                    state.touched(&id);
                }
            }
            drop(state);
            server.apply_retire();
        });
    }

    /// Attach client `number` to `session`: a tap on its agent, and the
    /// requests whose answers make the snapshot, before any record goes.
    fn attach(self: &Arc<Self>, number: u64, session: String) -> Result<(), String> {
        let mut state = self.state.lock().unwrap();
        let (process, interrupted) = match state.session(&session) {
            None => return Err(NO_SESSION.into()),
            Some(found) => match &found.ended {
                Some(why) => return Err(format!("that session's agent stopped: {why}")),
                None => (found.process.clone(), found.interrupted),
            },
        };
        let client = state.client(number).ok_or(NOT_ATTACHED)?;
        if client.attached.iter().any(|a| a.session == session) {
            return Err("this client is already attached to that session".into());
        }
        let (sink, records) = async_channel::bounded(BACKLOG);
        process.tap(sink);
        let asked = (|| {
            let messages = process.relay(json!({"type": "get_messages"}))?;
            anyhow::Ok((messages, process.relay(json!({"type": "get_state"}))?))
        })();
        let (messages, state_id) = asked.map_err(|err| format!("{err:#}"))?;
        let serial = self.next();
        let pending = Pending::default();
        let gate = Gate::default();
        let forwarder = Forwarder {
            session: session.clone(),
            interrupted,
            tag: serial,
            connection: client.connection.clone(),
            records: records.clone(),
            pending: pending.clone(),
            gate: gate.clone(),
            process: Arc::downgrade(&process),
        };
        client.attached.push(Attachment {
            session: session.clone(),
            number: serial,
            pending,
            gate,
            process: Arc::downgrade(&process),
            records,
        });
        // Attached again: a close waiting to stop it is undone.
        if let Some(found) = state.session(&session)
            && found.closed.take().is_some()
        {
            eprintln!("session {session}: close undone");
            state.persist(&self.saved_path());
            state.announce();
        }
        drop(state);
        let server = self.clone();
        std::thread::Builder::new()
            .name("forward".into())
            .spawn(move || {
                let end = forwarder.run(&messages, &state_id);
                server.ended(number, serial, end);
            })
            .map(|_| ())
            .map_err(|err| err.to_string())
    }

    /// Attachment `serial` of client `number` stopped forwarding: a client
    /// that fell behind is dropped, one whose agent stopped is told.
    fn ended(&self, number: u64, serial: u64, end: End) {
        let mut state = self.state.lock().unwrap();
        let Some(client) = state.client(number) else {
            return;
        };
        let Some(at) = client.attached.iter().position(|a| a.number == serial) else {
            return;
        };
        let attachment = client.attached.remove(at);
        match end {
            End::Stopped => {
                let detached = wire::detached(&attachment.session, "the session's agent stopped");
                let _ = client.connection.send(&detached);
            }
            End::Behind => state.clients.retain(|client| client.number != number),
            End::Detached => {}
        }
    }
}

/// `cwd` as typed, `~` expanded, if it is a folder.
pub(super) fn folder(cwd: &str) -> Result<PathBuf, String> {
    wire::resolve_folder(cwd, paths::home().as_deref())
}

/// How many records a session's watcher may have waiting: the tap drops a
/// sink it can't fill (`PiProcess::tap`), and the watcher then counts the
/// session busy until its agent exits or restarts ([`Session::busy`]).
const WATCH_BACKLOG: usize = 4096;

/// `process`, tapped before it can be asked anything: what its agent writes
/// from now on goes to the taps in one order (`PiProcess::tap`), the order
/// its relayed commands' bookkeeping needs.
fn tapped(process: &PiProcess) -> async_channel::Receiver<Value> {
    let (sink, records) = async_channel::bounded(WATCH_BACKLOG);
    process.tap(sink);
    records
}

/// What `browse` answers for `path` (empty is the home).
fn browse(path: &str) -> Result<(String, Vec<wire::FolderEntry>), String> {
    wire::read_folder(path, paths::home().as_deref())
}

/// Why an agent that stopped failed, or `None` when its end is no failure:
/// a client closed it, the server is stopping, or it exited with 0.
fn ended_by(exit: Option<Option<i32>>, asked: bool) -> Option<String> {
    match exit {
        _ if asked => None,
        Some(Some(0)) => None,
        Some(Some(code)) => Some(format!("the agent exited with code {code}")),
        Some(None) => Some("the agent was stopped by a signal".into()),
        None => Some("the agent's output ended".into()),
    }
}
/// Answer `session`'s open question `id`, when `answer` fits it.
fn answer_question(session: &mut Session, id: &str, answer: UiAnswer) -> Result<(), String> {
    let index = session
        .questions
        .iter()
        .position(|question| question.id == id)
        .ok_or("that question was already answered, or it expired")?;
    if !session.questions[index].method.accepts(&answer) {
        return Err("that answer does not fit the question".into());
    }
    session.questions.remove(index);
    session
        .process
        .respond_ui(id, answer)
        .map_err(|err| format!("{err:#}"))
}

/// Moves one session's records to one client, on a thread of its own.
struct Forwarder {
    session: String,
    /// The session's turn was cut and nobody has resumed it: its snapshot
    /// says so, so the tab offers to.
    interrupted: bool,
    /// The attachment's number: its Desktop requests' tag.
    tag: u64,
    connection: Arc<Connection>,
    records: async_channel::Receiver<Value>,
    pending: Pending,
    gate: Gate,
    process: Weak<PiProcess>,
}

impl Forwarder {
    /// Send the snapshot, then every record, until the client falls behind
    /// or the agent stops. `messages` and `state` are the ids of the
    /// `get_messages` and `get_state` requests sent after the tap began.
    fn run(self, messages: &str, state: &str) -> End {
        if let Err(end) = self.join(messages, state) {
            return end;
        }
        loop {
            let sent = match self.next() {
                Ok(record) => self.forward(record),
                Err(end) => Err(end),
            };
            if let Err(end) = sent {
                return end;
            }
        }
    }

    /// Records before the `get_messages` answer are in it, except the
    /// questions, which go in the snapshot; those after it wait until the
    /// `get_state` answer completes the snapshot, then follow it.
    fn join(&self, messages: &str, state: &str) -> Result<(), End> {
        let mut questions: Vec<Value> = Vec::new();
        let mut conversation = None;
        let mut held = Vec::new();
        loop {
            let record = self.next()?;
            let answers = |id: &str| record["type"] == "response" && record["id"] == id;
            match &conversation {
                None if answers(messages) => {
                    conversation = Some(record["data"]["messages"].clone());
                }
                None if is_question(&record) => questions.push(record),
                None if record["type"] == "extension_ui_response" => {
                    questions.retain(|question| question["id"] != record["id"]);
                }
                None if record["type"] != "response" => {}
                Some(conversation) if answers(state) => {
                    let snapshot = if self.interrupted {
                        wire::interrupted_snapshot(
                            &self.session,
                            conversation.clone(),
                            record["data"].clone(),
                            questions,
                        )
                    } else {
                        wire::snapshot(
                            &self.session,
                            conversation.clone(),
                            record["data"].clone(),
                            questions,
                        )
                    };
                    self.send(&snapshot)?;
                    for record in held {
                        self.forward(record)?;
                    }
                    return Ok(());
                }
                _ if held.len() == BACKLOG => return Err(End::Behind),
                _ => held.push(record),
            }
        }
    }

    /// The next record, or why there is none: a tap closed while its agent
    /// runs was full.
    fn next(&self) -> Result<Value, End> {
        if self.records.is_closed() && !self.stopped() {
            return Err(End::Behind);
        }
        self.records.recv_blocking().map_err(|_| {
            if self.stopped() {
                End::Stopped
            } else {
                End::Behind
            }
        })
    }

    fn stopped(&self) -> bool {
        self.process.upgrade().is_none_or(|process| process.ended())
    }

    /// Send `record` as the relay message it makes: a response to one of
    /// this client's requests with its id back, an answer as `resolved`,
    /// anything else as an event. Other clients' responses are not sent.
    fn forward(&self, record: Value) -> Result<(), End> {
        let message = match record["type"].as_str() {
            Some("response") => {
                let ours = record["id"].as_str().unwrap_or_default();
                let Some(id) = self.pending.lock().unwrap().remove(ours) else {
                    return Ok(());
                };
                wire::response(&self.session, &id, record)
            }
            Some("extension_ui_response") => {
                wire::resolved(&self.session, record["id"].as_str().unwrap_or_default())
            }
            // A Desktop answer, or an Agent UI event's outcome, reaches only
            // the attachment that asked.
            Some("extension_ui_request") => match wire::desktop_record(record, self.tag)
                .and_then(|record| wire::ui_outcome_record(record, self.tag))
            {
                Some(record) => wire::event(&self.session, record),
                None => return Ok(()),
            },
            _ => wire::event(&self.session, record),
        };
        self.send(&message)
    }

    /// Send `message` once the client has caught up to [`WINDOW`], unless
    /// its backlog overflows or its connection closes first.
    fn send(&self, message: &Value) -> Result<(), End> {
        while self.connection.unsent() > WINDOW {
            if self.connection.incoming().is_closed()
                || (self.records.is_closed() && !self.stopped())
            {
                return Err(End::Behind);
            }
            std::thread::sleep(WAIT_STEP);
        }
        self.gate.send(&self.connection, message)
    }
}

/// Whether `record` is a question the agent waits on: a dialog request.
fn is_question(record: &Value) -> bool {
    record["type"] == "extension_ui_request"
        && serde_json::from_value::<UiRequest>(record.clone())
            .is_ok_and(|request| request.method.is_dialog())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A session of `server`, run in `dir`, whose agent is a shell that stays
    /// up until it is stopped: its record stream is `incoming`.
    #[cfg(unix)]
    fn test_session(
        server: &Arc<Server>,
        id: &str,
        dir: &std::path::Path,
    ) -> (Arc<PiProcess>, async_channel::Receiver<Incoming>) {
        let spec = pi_rpc::LaunchSpec {
            program: "/bin/sh".into(),
            args: vec!["-c".into(), "exec cat > /dev/null".into()],
            cwd: dir.to_path_buf(),
            env: Vec::new(),
            launcher: "/bin/sh".into(),
            bundled: None,
        };
        let (process, incoming) = PiProcess::spawn(&spec).unwrap();
        server.state.lock().unwrap().sessions.push(Session {
            id: id.to_string(),
            title: "test".into(),
            cwd: dir.to_path_buf(),
            process: process.clone(),
            generation: 0,
            launch: None,
            questions: Vec::new(),
            running: false,
            agent_running: false,
            unanswered: Default::default(),
            lost_accounting: false,
            background: Default::default(),
            ended: None,
            closing: false,
            closed: None,
            activity: Activity::Idle,
            since: now_ms(),
            session_file: None,
            restored: false,
            interrupted: false,
        });
        (process, incoming)
    }

    /// A watcher whose tap was dropped, as `PiProcess::tap` drops a full
    /// sink, loses its accounting: the session counts as busy, so a retire
    /// waits, until its agent exits.
    #[cfg(unix)]
    #[test]
    fn a_dropped_tap_keeps_the_session_busy_until_its_agent_exits() {
        let dir = std::env::temp_dir().join(format!("gs-watch-{}", std::process::id()));
        let _folders = TestFolders(vec![dir.clone(), server_folder("watch")]);
        std::fs::create_dir_all(&dir).unwrap();
        let server = test_server("watch", None);
        let (process, _incoming) = test_session(&server, "s1", &dir);

        // What `Taps::publish` does with a sink that can't take a record.
        let (sink, records) = async_channel::bounded(1);
        assert!(sink.try_send(json!({"type": "agent_start"})).is_ok());
        assert!(sink.try_send(json!({"type": "agent_settled"})).is_err());
        sink.close();
        server.watch("s1", 0, &records);

        // Nothing can be known of it: no retire takes effect on it.
        let mut state = server.state.lock().unwrap();
        state.retiring = true;
        assert!(state.session("s1").unwrap().busy());
        assert!(matches!(state.retire_step(QUIET, false), Retire::Nothing));
        drop(state);

        // Its agent exits: there is nothing left of it to account for.
        let (sent, incoming) = async_channel::unbounded();
        sent.send_blocking(Incoming::Exited(Some(0))).unwrap();
        drop(sent);
        server.follow("s1", 0, &incoming);
        // Out of the way: only the quiet window stands between it and the
        // retire now.
        assert!(matches!(
            server.state.lock().unwrap().retire_step(QUIET, false),
            Retire::Wait(_)
        ));

        process.shutdown(Duration::from_secs(1));
    }

    #[test]
    fn a_session_works_while_a_subagent_or_job_it_started_runs() {
        let mut background = std::collections::BTreeSet::new();
        let agent = |status: &str| json!({"gentleAgents": {"taskId": "t1", "agent": "gentle-ai-worker", "status": status, "mode": "background"}});
        let job = |status: &str| json!({"gentleJobs": {"jobId": "job-1", "kind": "command", "status": status, "exitCode": null}});
        assert!(note_background(&mut background, &agent("running")));
        assert!(note_background(&mut background, &job("running")));
        assert!(
            !note_background(&mut background, &job("running")),
            "no change"
        );
        assert_eq!(background.len(), 2);
        assert!(note_background(&mut background, &agent("completed")));
        assert!(note_background(&mut background, &job("exited")));
        assert!(background.is_empty());
        // A subagent run to its end in the turn is never counted.
        assert!(!note_background(&mut background, &agent("failed")));
        assert!(!note_background(&mut background, &json!({"other": 1})));
    }

    #[test]
    fn only_idle_says_when_the_server_retires() {
        let stop = |fields: Value| {
            let mut message = json!({"type": "stop_server"});
            if let Some(fields) = fields.as_object() {
                message.as_object_mut().unwrap().extend(fields.clone());
            }
            stop_when(&message)
        };
        assert!(matches!(stop(json!({})), Ok(When::Now)));
        assert!(matches!(stop(json!({"when": "idle"})), Ok(When::Idle)));
        // A `when` that is there says `idle`, or the server says why not.
        for wrong in [
            json!({"when": null}),
            json!({"when": "now"}),
            json!({"when": ""}),
            json!({"when": "Idle"}),
            json!({"when": " idle"}),
            json!({"when": true}),
            json!({"when": 1}),
            json!({"when": ["idle"]}),
        ] {
            assert_eq!(
                stop(wrong.clone()).unwrap_err(),
                "when must be \"idle\"",
                "{wrong}"
            );
        }
    }

    #[test]
    fn a_folder_is_absolute_existing_and_may_start_at_home() {
        let temp = std::env::temp_dir();
        assert_eq!(
            folder(temp.to_str().unwrap()),
            Ok(dunce::canonicalize(&temp).unwrap())
        );
        assert!(folder("relative/dir").is_err());
        assert!(folder("/definitely/not/here/gentle").is_err());
        if let Some(home) = paths::home() {
            let home = dunce::canonicalize(home).unwrap();
            assert_eq!(folder("~"), Ok(home.clone()));
            assert_eq!(folder(" ~/ "), Ok(home));
        }
        // `~user` is not expanded.
        assert!(folder("~root-nobody-here").is_err());
    }

    /// The retire already decided: nothing that runs a program here starts,
    /// and each of them says why, as the paths that reach an agent do.
    /// Decided at the state level: a client's own input is what stirs the
    /// window (`State::stirred`), so no message can carry a wait on its own
    /// past it, and the decision is taken while its loop goes on serving.
    #[cfg(unix)]
    #[test]
    fn nothing_starts_after_the_retire_is_decided() {
        let _folders = TestFolders(vec![server_folder("decided")]);
        let server = test_server(
            "decided",
            Some(crate::terminal::Terminals::start().unwrap()),
        );
        std::fs::create_dir_all(&server.paths.dir).unwrap();
        server.state.lock().unwrap().stopping = true;
        let (client, _hello, _task) = join(&server, Via::Local);
        let dir = &server.paths.dir;
        let stopped =
            |id: &str| json!({"type":"error", "id":id, "message":"the server is stopping"});
        for (message, id) in [
            (
                json!({"type":"terminal_open","id":"t","cwd":dir,"rows":24,"cols":80}),
                "t",
            ),
            (
                json!({"type":"exec","id":"e","cwd":dir,"argv":["sh","-c","touch ran"]}),
                "e",
            ),
            (json!({"type":"login_open","id":"l"}), "l"),
        ] {
            client.send(&message).unwrap();
            assert_eq!(
                plain::first_message(&client, HELLO_DEADLINE).unwrap(),
                stopped(id),
                "{message}"
            );
        }
        // Nothing started: no shell, no program, no helper.
        client
            .send(&json!({"type":"terminal_list", "id":"tl"}))
            .unwrap();
        assert_eq!(
            plain::first_message(&client, HELLO_DEADLINE).unwrap(),
            json!({"type":"terminals", "id":"tl", "terminals":[]})
        );
        assert!(!server.paths.dir.join("ran").exists());
        client.send(&wire::login_close("l")).unwrap();
        assert_eq!(
            plain::first_message(&client, HELLO_DEADLINE).unwrap(),
            json!({"type":"error", "id":"l", "message":"there is no such sign-in helper"})
        );
    }

    /// Where a test's server for `name` keeps its state: `gss-<name>-<pid>`,
    /// under the temp directory.
    #[cfg(unix)]
    fn server_folder(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("gss-{name}-{}", std::process::id()))
    }

    /// The folders a test made under the temp directory, removed when it
    /// ends, assertions included: a test deletes its folder (docs/development.md).
    #[cfg(unix)]
    struct TestFolders(Vec<PathBuf>);

    #[cfg(unix)]
    impl Drop for TestFolders {
        fn drop(&mut self) {
            for folder in &self.0 {
                let _ = std::fs::remove_dir_all(folder);
            }
        }
    }

    /// A server for tests in `gss-<name>-<pid>`, with `terminals`.
    #[cfg(unix)]
    fn test_server(name: &str, terminals: Option<crate::terminal::Terminals>) -> Arc<Server> {
        let paths = Paths::in_dir(&server_folder(name));
        Arc::new(Server {
            state: Mutex::default(),
            quiet: QUIET,
            counter: AtomicU64::default(),
            pairing: Mutex::new(Pairing::load(&paths.dir, hello(terminals.is_some()))),
            tailnet: Mutex::new(Tailnet {
                switch: tailnet::Switch::load(&paths.dir),
                allow_identified: true,
                listening: None,
                error: None,
            }),
            role: Mutex::new(Role::load(&paths.dir)),
            instance: "test".into(),
            hub: Mutex::default(),
            terminals,
            logins: Arc::default(),
            web: Mutex::new(Web {
                switch: tailnet::Switch::read(&paths.dir.join("web.json"), web::DEFAULT_PORT),
                local: false,
                running: None,
                error: None,
                retry: None,
            }),
            paths,
        })
    }

    /// A client admitted to `server` as `via`: its connection, the `hello`
    /// it got and the task serving it.
    #[cfg(unix)]
    fn join(server: &Arc<Server>, via: Via) -> (Connection, Value, std::thread::JoinHandle<()>) {
        let (peer, accepted) = std::os::unix::net::UnixStream::pair().unwrap();
        let client = Connection::plain(Stream::Unix(peer), "test".into()).unwrap();
        let accepted = Connection::plain(Stream::Unix(accepted), "test".into()).unwrap();
        let server = server.clone();
        let task = std::thread::spawn(move || server.admit(accepted, via, None));
        let hello = plain::greet(&client, HELLO_DEADLINE).unwrap().unwrap();
        (client, hello, task)
    }

    /// Every terminal request, for a terminal nobody has.
    #[cfg(unix)]
    fn terminal_requests() -> [Value; 6] {
        [
            json!({"type":"terminal_list", "id":"list"}),
            json!({"type":"terminal_open", "id":"open", "cwd":"/", "rows":24, "cols":80}),
            json!({"type":"terminal_attach", "id":"attach", "terminal":"missing"}),
            json!({"type":"terminal_input", "id":"input", "terminal":"missing", "data":"Cg=="}),
            json!({"type":"terminal_resize", "id":"resize", "terminal":"missing", "rows":30, "cols":90}),
            json!({"type":"terminal_close", "id":"close", "terminal":"missing"}),
        ]
    }

    /// Terminals are for whoever may run a program here (`exec`): this
    /// machine's programs, a paired device, the owner over the tailnet;
    /// someone let in only by `--tailnet-allow-identified` is refused as
    /// `exec` refuses them. Every client's `hello` says the server has them.
    #[cfg(unix)]
    #[test]
    fn terminal_sessions_are_for_whoever_may_run_a_program_here() {
        let server = test_server(
            "terminal-via",
            Some(crate::terminal::Terminals::start().unwrap()),
        );

        {
            let (client, hello, task) = join(&server, Via::Tailnet { owner: false });
            assert_eq!(hello["terminalSessions"], true, "as `exec`: {hello}");
            for message in terminal_requests() {
                client.send(&message).unwrap();
                assert_eq!(
                    plain::first_message(&client, HELLO_DEADLINE).unwrap(),
                    json!({"type":"error", "id":message["id"], "message":NOT_OWNER_EXEC})
                );
            }
            drop(client);
            task.join().unwrap();
        }

        for via in [Via::Local, Via::Paired, Via::Tailnet { owner: true }] {
            let (owner, hello, task) = join(&server, via);
            assert_eq!(hello["terminalSessions"], true);
            owner
                .send(&json!({"type":"terminal_list", "id":"list"}))
                .unwrap();
            assert_eq!(
                plain::first_message(&owner, HELLO_DEADLINE).unwrap(),
                json!({"type":"terminals", "id":"list", "terminals":[]}),
                "{via:?}"
            );
            drop(owner);
            task.join().unwrap();
        }
    }

    /// Reading this machine's Engram is for whoever may run a program here:
    /// someone let in only by `--tailnet-allow-identified` is refused before
    /// anything is read. Every client's `hello` says the server reads it.
    #[cfg(unix)]
    #[test]
    fn engram_reads_are_for_whoever_may_run_a_program_here() {
        let server = test_server("engram-via", None);
        let (client, hello, task) = join(&server, Via::Tailnet { owner: false });
        assert_eq!(hello["engram"], true, "{hello}");
        let read = json!({"type":"engram", "id":"m1", "read":{"kind":"recent", "limit":5}});
        client.send(&read).unwrap();
        assert_eq!(
            plain::first_message(&client, HELLO_DEADLINE).unwrap(),
            json!({"type":"error", "id":"m1",
                "message":"only this machine's owner may read its memory"})
        );
        drop(client);
        task.join().unwrap();
    }

    /// Reading this machine's files is for whoever may run a program here:
    /// someone let in only by `--tailnet-allow-identified` is refused before
    /// anything is read. Every client's `hello` says the server reads them.
    #[cfg(unix)]
    #[test]
    fn file_reads_are_for_whoever_may_run_a_program_here() {
        let server = test_server("files-via", None);
        let (client, hello, task) = join(&server, Via::Tailnet { owner: false });
        assert_eq!(hello["files"], true, "{hello}");
        for read in [
            wire::fs_list("l1", "/", true),
            wire::fs_read("r1", "/etc/hosts", 10),
        ] {
            client.send(&read).unwrap();
            assert_eq!(
                plain::first_message(&client, HELLO_DEADLINE).unwrap(),
                json!({"type":"error", "id":read["id"],
                    "message":"only this machine's owner may read its files"})
            );
        }
        drop(client);
        task.join().unwrap();
        for via in [Via::Local, Via::Paired, Via::Tailnet { owner: true }] {
            let (owner, _, task) = join(&server, via);
            owner.send(&wire::fs_read("r1", "/", 10)).unwrap();
            let answer = plain::first_message(&owner, HELLO_DEADLINE).unwrap();
            assert_eq!(
                (&answer["type"], &answer["id"]),
                (&json!("error"), &json!("r1")),
                "{via:?}: a folder isn't read, but it was asked: {answer}"
            );
            assert_ne!(
                answer["message"],
                "only this machine's owner may read its files"
            );
            drop(owner);
            task.join().unwrap();
        }
    }

    /// Signing in to providers on this machine is for whoever may run a
    /// program here: someone let in only by `--tailnet-allow-identified` is
    /// refused every sign-in message before any helper starts. Every
    /// client's `hello` says the server signs in.
    #[cfg(unix)]
    #[test]
    fn sign_ins_are_for_whoever_may_run_a_program_here() {
        let server = test_server("login-via", None);
        let requests = [
            wire::login_open("s1"),
            wire::login_input("s1", &pi_rpc::LoginRequest::List),
            wire::login_close("s1"),
        ];
        let (client, hello, task) = join(&server, Via::Tailnet { owner: false });
        assert_eq!(hello["login"], true, "{hello}");
        for message in &requests {
            client.send(message).unwrap();
            assert_eq!(
                plain::first_message(&client, HELLO_DEADLINE).unwrap(),
                json!({"type":"error", "id":"s1",
                    "message":"only this machine's owner may sign in to its providers"})
            );
        }
        drop(client);
        task.join().unwrap();
        // The owner is past the gate: no helper is open by that name.
        for via in [Via::Local, Via::Paired, Via::Tailnet { owner: true }] {
            let (owner, hello, task) = join(&server, via);
            assert_eq!(hello["login"], true, "{via:?}");
            for message in &requests[1..] {
                owner.send(message).unwrap();
                assert_eq!(
                    plain::first_message(&owner, HELLO_DEADLINE).unwrap(),
                    json!({"type":"error", "id":"s1", "message":"there is no such sign-in helper"}),
                    "{via:?}"
                );
            }
            drop(owner);
            task.join().unwrap();
        }
    }

    /// A Unix server whose terminals couldn't start serves without them:
    /// its `hello` doesn't say it has them, and every terminal request is
    /// refused as on Windows.
    #[cfg(unix)]
    #[test]
    fn a_server_whose_terminals_could_not_start_serves_without_them() {
        assert!(hello(false).get("terminalSessions").is_none());
        let server = test_server("terminal-none", None);
        let (client, hello, task) = join(&server, Via::Local);
        assert!(hello.get("terminalSessions").is_none(), "{hello}");
        assert_eq!(hello["exec"], true, "{hello}");
        for message in terminal_requests() {
            client.send(&message).unwrap();
            assert_eq!(
                plain::first_message(&client, HELLO_DEADLINE).unwrap(),
                json!({"type":"error", "id":message["id"], "message":"terminal sessions are unavailable"})
            );
        }
        drop(client);
        task.join().unwrap();
    }

    #[test]
    fn tailnet_options_parse_and_give_back_the_same_arguments() {
        let args = |list: &[&str]| list.iter().map(|arg| arg.to_string()).collect::<Vec<_>>();
        assert_eq!(Options::parse(&[]).unwrap(), Options::default());
        let default = Options::parse(&args(&["--tailnet"])).unwrap();
        assert_eq!(default.tailnet, Some(pi_rpc::remote::tailnet::DEFAULT_PORT));
        let open =
            Options::parse(&args(&["--tailnet-allow-identified", "--tailnet=7297"])).unwrap();
        assert_eq!(Options::parse(&open.args()).unwrap(), open);
        assert_eq!(
            Options::parse(&args(&["--web"])).unwrap().web,
            Some(web::DEFAULT_PORT)
        );
        let phone = Options::parse(&args(&["--web-local", "--web=8080", "--tailnet"])).unwrap();
        assert_eq!((phone.web, phone.web_local), (Some(8080), true));
        assert_eq!(Options::parse(&phone.args()).unwrap(), phone);
        for wrong in [
            &["--web=0"][..],
            &["--tailnet=0"],
            &["--tailnet=x"],
            &["--tailnet-allow-identified"],
            &["--listen"],
        ] {
            assert!(Options::parse(&args(wrong)).is_err(), "{wrong:?}");
        }
    }
}
