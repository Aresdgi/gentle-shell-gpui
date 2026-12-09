//! Reaching this machine's own server, the one that runs this account's
//! agents, local tabs included: the app runs the `gentle-shell-server` it
//! ships with as `stdio`, which joins the server (starting it when none
//! runs) and passes bytes both ways, as over SSH but without it. A server
//! older than the app goes once nothing in it is running, never mid-work:
//! it retires itself when its `hello` says it can (`stops_when_idle`), else
//! it is watched from a connection of its own and stopped once it has been
//! idle for the quiet window. Its sessions come back with their
//! conversations in the server this app ships, which the next connection
//! starts.

use super::connection::Stream;
use super::plain::{
    check_hello, first_message, hello, stops_when_idle, supports_terminal_sessions,
};
use super::{Connection, Unreachable};
use anyhow::{Result, anyhow};
use serde_json::{Value, json};
use std::ffi::OsString;
use std::io::Read as _;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long starting the server and its `hello` may take.
const HELLO_DEADLINE: Duration = Duration::from_secs(30);

/// How long an older server has to say it will retire when idle
/// (`stop_server` with `"when":"idle"`).
const RETIRE_DEADLINE: Duration = Duration::from_secs(30);

/// How long an older server watched until it is idle has to answer a
/// request, and to stop once it was asked to.
const WATCH_DEADLINE: Duration = Duration::from_secs(10);
const STOP_DEADLINE: Duration = Duration::from_secs(60);

/// How long every agent of an older server without the capability must
/// have been quiet, as its sessions list them, before it is stopped
/// (`quiet_window`).
const QUIET: Duration = Duration::from_secs(60);

/// The most of the bridge's stderr kept to say why it failed.
const STDERR_LIMIT: usize = 8 * 1024;

/// What reaching this machine's server got: the connection past its
/// `hello`, the server's `hello`, and whether an update of this machine's
/// server is pending. An older server still runs this machine's agents: it
/// was asked to retire once it is idle (or is watched until it is seen so),
/// and the next connection starts the version this app ships.
pub struct Reached {
    pub connection: Connection,
    pub hello: Value,
    /// The server running here is older than the app and goes once it is
    /// idle: an update of this machine's server is pending for the app to
    /// show, until a server that isn't older answers.
    pub update_pending: bool,
}

/// Connect to this machine's server through `program stdio`, with `env`
/// added to its environment (its state folder, for an isolated app), with
/// the server's `hello`. A server older than `version` goes once it is
/// idle, never mid-work.
pub fn connect(program: &Path, env: &[(String, OsString)], version: &str) -> Result<Reached> {
    connect_with(program, env, version, quiet_window())
}

/// [`connect`], with `quiet` the time an older server without the
/// capability must be seen idle for (a test shortens it).
pub(super) fn connect_with(
    program: &Path,
    env: &[(String, OsString)],
    version: &str,
    quiet: Duration,
) -> Result<Reached> {
    let (connection, hello) = attempt(program, env)?;
    let running = hello["server"].as_str().unwrap_or_default();
    if !older(running, version) {
        return Ok(Reached {
            connection,
            hello,
            update_pending: false,
        });
    }
    // It decides when it is done, under the lock that admits commands; one
    // from before that is watched until it is seen quiet instead. Either
    // way it keeps serving this connection, and the next one starts the
    // server this app ships.
    if !(stops_when_idle(&hello) && asked_to_retire(&connection)) {
        stop_once_idle(program, env, quiet);
    }
    Ok(Reached {
        connection,
        hello,
        update_pending: true,
    })
}

/// Ask `connection`'s server to retire once it is idle; whether it said it
/// will (`{"type":"retiring"}`).
fn asked_to_retire(connection: &Connection) -> bool {
    connection
        .send(&json!({"type": "stop_server", "when": "idle"}))
        .is_ok()
        && first_message(connection, RETIRE_DEADLINE)
            .is_some_and(|message| message["type"] == "retiring")
}

/// Watch an older server from a connection of its own and stop it once it
/// has listed as having nothing going for `quiet`; anything seen busy
/// starts that wait over. Read-only requests only, so the watching never
/// stirs the retire it waits for.
fn stop_once_idle(program: &Path, env: &[(String, OsString)], quiet: Duration) {
    let (program, env) = (program.to_path_buf(), env.to_vec());
    // Why the watch could not start doesn't hold the connection: the next
    // connect watches again.
    let _ = std::thread::Builder::new()
        .name("local-idle".into())
        .spawn(move || watch_until_idle(&program, &env, quiet));
}

/// [`stop_once_idle`]'s watch, until the server is stopped or goes.
fn watch_until_idle(program: &Path, env: &[(String, OsString)], quiet: Duration) {
    let Ok((connection, hello)) = attempt(program, env) else {
        return;
    };
    let terminals = supports_terminal_sessions(&hello);
    let mut idle_since: Option<Instant> = None;
    loop {
        let Some(list) = ask(&connection, &json!({"type": "list"}), "sessions") else {
            return;
        };
        let no_terminal_open = if terminals {
            let request = json!({"type": "terminal_list", "id": "watch"});
            match ask(&connection, &request, "terminals") {
                Some(answer) => answer["terminals"]
                    .as_array()
                    .is_some_and(|open| open.is_empty()),
                None => return,
            }
        } else {
            true
        };
        if sessions_idle(&list) && no_terminal_open {
            let since = *idle_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= quiet {
                // At once: its sessions are saved and come back, restored,
                // in the server the next connection starts. The connection
                // stays until the server closes it, so the stop goes out
                // and the rest of it isn't cut short.
                let _ = connection.send(&json!({"type": "stop_server"}));
                while first_message(&connection, STOP_DEADLINE).is_some() {}
                return;
            }
        } else {
            idle_since = None;
        }
        std::thread::sleep(list_interval(quiet));
    }
}

/// Send `request` on `connection` and wait for its `reply` message,
/// dropping the announcements that come before it; `None` when the
/// connection closes or the wait ends first.
fn ask(connection: &Connection, request: &Value, reply: &str) -> Option<Value> {
    let until = Instant::now() + WATCH_DEADLINE;
    connection.send(request).ok()?;
    loop {
        let left = until.checked_duration_since(Instant::now())?;
        let message = first_message(connection, left)?;
        if message["type"] == reply {
            return Some(message);
        }
    }
}

/// Whether every session an older server listed has nothing going: none
/// running or waiting on a question, none with work it left in the
/// background. A session that doesn't say (`state` missing, a server from
/// before it said) counts as working, so its retire waits.
fn sessions_idle(list: &Value) -> bool {
    list["sessions"].as_array().is_some_and(|sessions| {
        sessions
            .iter()
            .all(|session| matches!(session["state"].as_str(), Some("idle" | "error")))
    })
}

/// How often the watch above lists what an older server has going: a
/// quarter of `quiet`, at most 5 s and at least 50 ms.
fn list_interval(quiet: Duration) -> Duration {
    (quiet / 4).clamp(Duration::from_millis(50), Duration::from_secs(5))
}

/// How long an older server without the capability must be seen idle for
/// before it is stopped: `GENTLE_SHELL_SERVER_QUIET_SECS` seconds when it
/// is set, as the server reads it, 60 s otherwise.
fn quiet_window() -> Duration {
    let seconds = std::env::var("GENTLE_SHELL_SERVER_QUIET_SECS")
        .ok()
        .and_then(|value| value.trim().parse().ok())
        .filter(|seconds: &u64| *seconds > 0);
    seconds.map_or(QUIET, Duration::from_secs)
}

/// Whether version `running` comes before `ours` (dotted numbers; one that
/// isn't is never older, so two apps don't replace each other's server).
fn older(running: &str, ours: &str) -> bool {
    let parse = |version: &str| -> Option<Vec<u64>> {
        version
            .split(['.', '-', '+'])
            .take(3)
            .map(|part| part.parse().ok())
            .collect()
    };
    match (parse(running), parse(ours)) {
        (Some(running), Some(ours)) => running < ours,
        _ => false,
    }
}

/// Run `program stdio`: the connection past `hello` and the server's
/// `hello`, or why not.
fn attempt(program: &Path, env: &[(String, OsString)]) -> Result<(Connection, Value)> {
    let mut command = crate::command(program);
    command
        .arg("stdio")
        .envs(env.iter().map(|(key, value)| (key, value)))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Out of the terminal's process group: Ctrl+C in a terminal that
    // started the app doesn't reach it.
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    let mut child = command.spawn().map_err(|error| {
        anyhow!(Unreachable(format!(
            "could not start {}: {error}",
            program.display()
        )))
    })?;
    let said = Arc::new(Mutex::new(String::new()));
    let stderr = child.stderr.take().map(|mut stderr| {
        let said = said.clone();
        std::thread::spawn(move || {
            let mut chunk = [0u8; 1024];
            while let Ok(read) = stderr.read(&mut chunk) {
                if read == 0 {
                    break;
                }
                let mut said = said.lock().unwrap();
                if said.len() < STDERR_LIMIT {
                    said.push_str(&String::from_utf8_lossy(&chunk[..read]));
                }
            }
        })
    });
    let connection = Connection::plain(Stream::Child(child), "this machine".into())?;
    let reply = connection
        .send(&hello())
        .ok()
        .and_then(|()| first_message(&connection, HELLO_DEADLINE));
    match reply {
        Some(reply) => {
            check_hello(&reply)?;
            Ok((connection, reply))
        }
        None => {
            drop(connection);
            if let Some(stderr) = stderr {
                let _ = stderr.join();
            }
            let said = said.lock().unwrap().trim().to_string();
            let last = said.lines().last().unwrap_or("it said nothing");
            Err(anyhow!(Unreachable(format!(
                "this machine's gentle-shell-server did not answer: {last}"
            ))))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_older_dotted_version_is_replaced() {
        assert!(older("0.1.29", "0.1.30"));
        assert!(older("0.1.30", "0.2.0"));
        assert!(!older("0.1.30", "0.1.30"));
        assert!(!older("0.2.0", "0.1.30"));
        // One that can't be read is left alone.
        assert!(!older("", "0.1.30"));
        assert!(!older("dev", "0.1.30"));
        assert!(older("0.1.30-rc.1", "0.1.31"));
    }

    #[test]
    fn only_sessions_with_nothing_going_are_idle() {
        let list = |sessions: Value| json!({"type": "sessions", "sessions": sessions});
        let session = |state: Value| json!({"id": "s1", "title": "agent", "state": state});
        assert!(sessions_idle(&list(json!([]))));
        assert!(sessions_idle(&list(json!([session(json!("idle"))]))));
        assert!(sessions_idle(&list(json!([
            session(json!("idle")),
            session(json!("error")),
        ]))));
        // A turn going or a question waiting is not.
        assert!(!sessions_idle(&list(json!([
            session(json!("idle")),
            session(json!("working")),
        ]))));
        assert!(!sessions_idle(&list(json!([session(json!("waiting"))]))));
        // A session that doesn't say counts as working, and so does a list
        // that isn't one.
        assert!(!sessions_idle(&list(json!([session(Value::Null)]))));
        assert!(!sessions_idle(&json!({"type": "sessions"})));
    }

    #[test]
    fn the_idle_watch_lists_often_enough_and_not_too_often() {
        assert_eq!(
            list_interval(Duration::from_secs(60)),
            Duration::from_secs(5)
        );
        assert_eq!(
            list_interval(Duration::from_millis(200)),
            Duration::from_millis(50)
        );
        assert_eq!(
            list_interval(Duration::from_millis(1200)),
            Duration::from_millis(300)
        );
    }
}
