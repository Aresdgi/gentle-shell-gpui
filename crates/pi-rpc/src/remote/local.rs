//! Reaching this machine's own server, the one that runs this account's
//! agents, local tabs included: the app runs the `gentle-shell-server` it
//! ships with as `stdio`, which joins the server (starting it when none
//! runs) and passes bytes both ways, as over SSH but without it. A server
//! older than the app is asked to retire itself when it can
//! (`stops_when_idle`, from its `hello`) and keeps serving this connection
//! meanwhile; one from before that is never stopped by the app, which says
//! the update of this machine's server is pending instead. Its sessions
//! come back with their conversations in the server this app ships, which
//! the next connection starts once none runs.

use super::connection::Stream;
use super::plain::{check_hello, first_message, hello, stops_when_idle};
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

/// The most of the bridge's stderr kept to say why it failed.
const STDERR_LIMIT: usize = 8 * 1024;

/// What reaching this machine's server got: the connection past its
/// `hello`, the server's `hello`, and whether an update of this machine's
/// server is pending. An older server still runs this machine's agents and
/// is never stopped by the app: it was asked to retire once it is idle
/// when it can retire itself, and the update goes through when it goes,
/// the next connection starting the version this app ships.
pub struct Reached {
    pub connection: Connection,
    pub hello: Value,
    /// The server running here is older than the app and this app doesn't
    /// stop it: an update of this machine's server is pending for its owner
    /// to make, until a server that isn't older answers.
    pub update_pending: bool,
}

/// Connect to this machine's server through `program stdio`, with `env`
/// added to its environment (its state folder, for an isolated app), with
/// the server's `hello`. A server older than `version` is asked to retire
/// itself when it can, and is never stopped by the app.
pub fn connect(program: &Path, env: &[(String, OsString)], version: &str) -> Result<Reached> {
    connect_with(program, env, version, RETIRE_DEADLINE)
}

/// [`connect`], with `retire` the time an older server has to say it will
/// retire when idle (a test shortens it).
pub(super) fn connect_with(
    program: &Path,
    env: &[(String, OsString)],
    version: &str,
    retire: Duration,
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
    // It decides when it is done, under the lock that admits commands. One
    // from before that is left as it is, running: no `stop_server` of this
    // app's own ever reaches it. Either way it keeps serving this
    // connection, and the update is its owner's to make.
    if stops_when_idle(&hello) && !ask_to_retire(&connection, retire) {
        // That wait ended with a reader still on this connection, which
        // would take the next message the app waits for: drop it and reach
        // the server again, asking it nothing, for one the app owns alone.
        drop(connection);
        let (connection, hello) = attempt(program, env)?;
        // The old server may have exited while the answer was awaited, and
        // this one be the version the app ships: whether an update is still
        // pending is the fresh `hello`'s to say.
        let update_pending = older(hello["server"].as_str().unwrap_or_default(), version);
        return Ok(Reached {
            connection,
            hello,
            update_pending,
        });
    }
    Ok(Reached {
        connection,
        hello,
        update_pending: true,
    })
}

/// Ask `connection`'s server to retire once it is idle and wait up to
/// `retire` for it to say it will (`{"type":"retiring"}`); whether it
/// did. Anything that comes first is dropped: the server announces what
/// changes there to every client, so a session list can arrive before that
/// answer.
fn ask_to_retire(connection: &Connection, retire: Duration) -> bool {
    if connection
        .send(&json!({"type": "stop_server", "when": "idle"}))
        .is_err()
    {
        return false;
    }
    let until = Instant::now() + retire;
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        match first_message(connection, left) {
            Some(message) if message["type"] == "retiring" => return true,
            Some(_) => {}
            None => return false,
        }
    }
    false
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
}
