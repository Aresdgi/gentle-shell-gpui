//! A relay terminal owns a connection separate from the machine's agent follower.

use std::cell::Cell;
use std::future::Future;
use std::time::Duration;

use anyhow::{Context as _, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use pi_rpc::remote::{Connection, Identity, plain};
use serde::Deserialize;
use serde_json::{Value, json};

use super::SavedMachine;
use super::machines::{on_own_thread, reach};
use crate::shared::language;

#[cfg(test)]
#[derive(Default)]
pub(crate) struct TestTerminalConnections(pub std::collections::VecDeque<(Connection, Value)>);

#[cfg(test)]
impl gpui_kit::Global for TestTerminalConnections {}

const MAX_ID: usize = 256;
const MAX_CWD: usize = 4096;
const MAX_OUTPUT: usize = 4096;
const MAX_INPUT: usize = 16 * 1024;
/// How long a request (open, attach, list, close) waits for the relay's
/// answer before it fails with why: a relay that stays silent never leaves
/// a pane waiting for good ("Ending terminal…"). Ending a shell takes the
/// relay about a second. An open that fails this way still closes the
/// shell the relay opens later ([`close_late_shell`]).
const REPLY: Duration = Duration::from_secs(10);
/// How long a timed-out open is still watched, to close the shell it
/// opened if the relay answers late.
const LATE: Duration = Duration::from_secs(120);

#[derive(Clone, Debug, Deserialize)]
pub(crate) struct TerminalInfo {
    pub terminal: String,
    pub cwd: String,
}

pub(crate) enum StartTerminal {
    /// A new shell in `cwd` there (`~`: the account's home).
    Open {
        cwd: String,
        rows: u16,
        cols: u16,
    },
    Attach(String),
}

/// The machine a terminal opens on, and this computer's key for a paired one.
pub(crate) type Target = (SavedMachine, Option<Identity>);

#[derive(Debug)]
pub(crate) enum TerminalRecord {
    Output(Vec<u8>),
    Ended,
    Refused(String),
}

pub(crate) struct RelayTerminal {
    connection: Connection,
    id: String,
    serial: Cell<u64>,
    close: Cell<Option<u64>>,
    size: Cell<Option<(u16, u16)>>,
}

impl RelayTerminal {
    #[cfg(test)]
    pub(crate) fn for_test(connection: Connection, id: &str) -> Self {
        Self {
            connection,
            id: id.into(),
            serial: Cell::new(0),
            close: Cell::new(None),
            size: Cell::new(None),
        }
    }

    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    pub(crate) fn incoming(&self) -> async_channel::Receiver<Value> {
        self.connection.incoming()
    }

    pub(crate) fn closing(&self) -> bool {
        self.close.get().is_some()
    }

    fn send(&self, mut message: Value) -> Result<u64> {
        let serial = self.serial.get() + 1;
        message["id"] = json!(serial.to_string());
        message["terminal"] = json!(self.id);
        self.connection.send(&message)?;
        self.serial.set(serial);
        Ok(serial)
    }

    pub(crate) fn input(&self, bytes: &[u8]) -> Result<()> {
        if !self.closing() {
            for chunk in bytes.chunks(MAX_INPUT) {
                self.send(json!({"type": "terminal_input", "data": STANDARD.encode(chunk)}))?;
            }
        }
        Ok(())
    }

    pub(crate) fn resize(&self, rows: u16, cols: u16) -> Result<()> {
        if !self.closing() && self.size.get() != Some((rows, cols)) {
            self.send(json!({"type": "terminal_resize", "rows": rows, "cols": cols}))?;
            self.size.set(Some((rows, cols)));
        }
        Ok(())
    }

    pub(crate) fn end(&self) -> Result<()> {
        if !self.closing() {
            self.close
                .set(Some(self.send(json!({"type": "terminal_close"}))?));
        }
        Ok(())
    }

    pub(crate) fn record(&self, message: &Value) -> Result<Option<TerminalRecord>> {
        let for_terminal = message["terminal"].as_str() == Some(&self.id);
        let id = message["id"].as_str().and_then(|id| {
            let serial: u64 = id.parse().ok()?;
            (serial != 0 && serial <= self.serial.get() && id == serial.to_string())
                .then_some(serial)
        });
        Ok(match message["type"].as_str() {
            Some("terminal_output") if for_terminal && message.get("id").is_none() => {
                let encoded = message["data"]
                    .as_str()
                    .context("missing terminal output")?;
                ensure!(
                    encoded.len() <= MAX_OUTPUT.div_ceil(3) * 4,
                    "terminal output record too large"
                );
                let bytes = STANDARD.decode(encoded)?;
                ensure!(
                    bytes.len() <= MAX_OUTPUT,
                    "terminal output record too large"
                );
                Some(TerminalRecord::Output(bytes))
            }
            Some("terminal_exit") if for_terminal && message.get("id").is_none() => {
                Some(TerminalRecord::Ended)
            }
            Some("terminal_closed") if for_terminal && id.is_some() && id == self.close.get() => {
                Some(TerminalRecord::Ended)
            }
            Some("error")
                if id.is_some() && (for_terminal || message.get("terminal").is_none()) =>
            {
                if id == self.close.get() {
                    self.close.set(None);
                }
                Some(TerminalRecord::Refused(error(message)?))
            }
            _ => None,
        })
    }
}

/// Reached as the machine was added (SSH, the tailnet, paired); the new
/// connection must also advertise the capability before receiving *any*
/// terminal request.
async fn connect((target, identity): Target, unavailable: String) -> Result<Connection> {
    // Its `hello` is all this needs: an older server's pending update is `reach`'s.
    let (connection, hello, _) = on_own_thread(move || reach(&target, identity.as_ref())).await?;
    eligible(connection, &hello, &unavailable)
}

fn eligible(connection: Connection, hello: &Value, unavailable: &str) -> Result<Connection> {
    plain::check_hello(hello)?;
    ensure!(plain::supports_terminal_sessions(hello), "{unavailable}");
    Ok(connection)
}

// One-shot requests own their receiver; they never read
// from the machine follower or an attached pane's connection.
async fn connect_for_request(
    target: Target,
    unavailable: String,
    _cx: &mut gpui_kit::AsyncApp,
) -> Result<Connection> {
    #[cfg(test)]
    if let Some((connection, hello)) = _cx.update(|cx| {
        if cx.has_global::<TestTerminalConnections>() {
            cx.global_mut::<TestTerminalConnections>().0.pop_front()
        } else {
            None
        }
    }) {
        return eligible(connection, &hello, &unavailable);
    }
    connect(target, unavailable).await
}

pub(super) async fn list_terminals(
    target: Target,
    unavailable: String,
    cx: &mut gpui_kit::AsyncApp,
) -> Result<Vec<TerminalInfo>> {
    let connection = connect_for_request(target, unavailable, cx).await?;
    let (deadline, silent) = reply_deadline(cx);
    let reply = request(
        &connection,
        json!({"type": "terminal_list", "id": "list"}),
        "terminals",
        deadline,
        &silent,
    )
    .await?;
    let terminals: Vec<TerminalInfo> =
        serde_json::from_value(reply["terminals"].clone()).context("invalid terminal listing")?;
    for terminal in &terminals {
        ensure!(
            valid_id(&terminal.terminal) && terminal.cwd.len() <= MAX_CWD,
            "invalid terminal listing"
        );
    }
    Ok(terminals)
}

pub(super) async fn close_terminal(
    target: Target,
    id: &str,
    unavailable: String,
    cx: &mut gpui_kit::AsyncApp,
) -> Result<()> {
    ensure!(valid_id(id), "invalid terminal id");
    let connection = connect_for_request(target, unavailable, cx).await?;
    let (deadline, silent) = reply_deadline(cx);
    let reply = request(
        &connection,
        json!({"type": "terminal_close", "id": "close", "terminal": id}),
        "terminal_closed",
        deadline,
        &silent,
    )
    .await?;
    ensure!(
        reply["terminal"] == id,
        "the relay closed a different terminal"
    );
    Ok(())
}

pub(crate) async fn start_terminal(
    target: Target,
    start: StartTerminal,
    unavailable: String,
    cx: &mut gpui_kit::AsyncApp,
) -> Result<RelayTerminal> {
    let connection = connect_for_request(target, unavailable, cx).await?;
    let (deadline, silent) = reply_deadline(cx);
    start_on(connection, start, deadline, &silent).await
}

async fn start_on(
    connection: Connection,
    start: StartTerminal,
    deadline: impl Future<Output = ()>,
    silent: &str,
) -> Result<RelayTerminal> {
    let (message, answer, size) = match &start {
        StartTerminal::Open { cwd, rows, cols } => (
            json!({"type": "terminal_open", "id": "open", "cwd": cwd, "rows": rows, "cols": cols}),
            "terminal_opened",
            Some((*rows, *cols)),
        ),
        StartTerminal::Attach(terminal) => {
            ensure!(valid_id(terminal), "invalid terminal id");
            (
                json!({"type": "terminal_attach", "id": "attach", "terminal": terminal}),
                "terminal_attached",
                None,
            )
        }
    };
    connection.send(&message)?;
    let Ok(reply) = reply(&connection, &message["id"], deadline).await else {
        if matches!(start, StartTerminal::Open { .. }) {
            close_late_shell(connection, message["id"].clone());
        }
        bail!("{silent}");
    };
    let reply = answered(reply, answer)?;
    let id = reply["terminal"]
        .as_str()
        .filter(|id| valid_id(id))
        .context("invalid terminal id")?;
    if let StartTerminal::Attach(terminal) = &start {
        ensure!(terminal == id, "the relay attached a different terminal");
    }
    Ok(RelayTerminal {
        connection,
        id: id.into(),
        serial: Cell::new(0),
        close: Cell::new(None),
        size: Cell::new(size),
    })
}

/// [`REPLY`] from now on the app's clock, and what a request says when it
/// passes.
fn reply_deadline(cx: &mut gpui_kit::AsyncApp) -> (gpui_kit::Task<()>, String) {
    let silent = cx.update(|cx| language::text(cx, "workspace.machines.terminal_silent"));
    (cx.background_executor().timer(REPLY), silent)
}

/// Send `message` and read through the correlated reply. Once `deadline`
/// passes without it, fails with `silent`.
async fn request(
    connection: &Connection,
    message: Value,
    answer: &str,
    deadline: impl Future<Output = ()>,
    silent: &str,
) -> Result<Value> {
    connection.send(&message)?;
    let Ok(reply) = reply(connection, &message["id"], deadline).await else {
        bail!("{silent}")
    };
    answered(reply, answer)
}

/// The reply to request `id`, read through and leaving all subsequent
/// output in the same queue for the terminal's reader; `None` when the
/// connection ends first. Unrelated machine records are ignored. `Err`
/// once `deadline` passes without it.
async fn reply(
    connection: &Connection,
    id: &Value,
    deadline: impl Future<Output = ()>,
) -> Result<Option<Value>, ()> {
    let incoming = connection.incoming();
    let correlated = async {
        while let Ok(reply) = incoming.recv().await {
            if reply["id"] == *id {
                return Some(reply);
            }
        }
        None
    };
    smol::future::or(async { Ok(correlated.await) }, async {
        deadline.await;
        Err(())
    })
    .await
}

/// `reply` when it is the `answer` expected; else why not.
fn answered(reply: Option<Value>, answer: &str) -> Result<Value> {
    let Some(reply) = reply else {
        bail!("the terminal connection ended before the relay replied")
    };
    if reply["type"] == "error" {
        bail!("{}", error(&reply)?);
    }
    ensure!(reply["type"] == answer, "unexpected terminal response");
    Ok(reply)
}

/// An open that failed at its deadline may still start a shell there,
/// which no pane would ever show or end (and which counts toward the
/// relay's limit): keep `connection`, on a thread of its own, until the
/// relay answers the open, and close the shell it opened. Ends with the
/// connection, or once that shell is closed or the open refused.
fn close_late_shell(connection: Connection, open: Value) {
    let spawned = std::thread::Builder::new()
        .name("remote-late-shell".into())
        .spawn(move || {
            smol::block_on(async {
                // One bound for the whole cleanup, so a relay that never
                // answers doesn't keep this thread and its connection.
                let until = std::time::Instant::now() + LATE;
                let left = || async move {
                    smol::Timer::at(until).await;
                };
                let opened = match reply(&connection, &open, left()).await {
                    Ok(Some(opened)) => opened,
                    Ok(None) => return,
                    Err(()) => {
                        eprintln!(
                            "remote terminal: no answer to a late open; a shell may be left there"
                        );
                        return;
                    }
                };
                let Some(id) = opened["terminal"]
                    .as_str()
                    .filter(|id| opened["type"] == "terminal_opened" && valid_id(id))
                else {
                    return;
                };
                let close = json!({"type": "terminal_close", "id": "close", "terminal": id});
                let closed = connection.send(&close).is_ok()
                    && matches!(reply(&connection, &close["id"], left()).await, Ok(Some(_)));
                if !closed {
                    eprintln!("remote terminal: couldn't close the late shell {id}");
                }
            })
        });
    if let Err(why) = spawned {
        eprintln!("remote terminal: couldn't watch a late open: {why}");
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID
}

fn error(message: &Value) -> Result<String> {
    Ok(message["message"]
        .as_str()
        .context("missing terminal error message")?
        .into())
}

#[cfg(test)]
mod tests {
    use std::future::Future;
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    use pi_rpc::remote::Stream;

    use super::*;

    fn pair() -> (Connection, Connection) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let desktop = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (relay, _) = listener.accept().unwrap();
        (
            Connection::plain(Stream::Tcp(desktop), "relay".into()).unwrap(),
            Connection::plain(Stream::Tcp(relay), "desktop".into()).unwrap(),
        )
    }

    fn run<T>(future: impl Future<Output = T>) -> T {
        smol::block_on(smol::future::or(future, async {
            smol::Timer::after(Duration::from_secs(5)).await;
            panic!("the terminal exchange did not complete")
        }))
    }

    #[test]
    fn relay_terminal_fresh_hello_must_explicitly_allow_terminals() {
        for capability in [
            None,
            Some(json!(false)),
            Some(json!("true")),
            Some(json!(1)),
        ] {
            let (desktop, relay) = pair();
            let mut hello = plain::hello();
            if let Some(capability) = capability {
                hello["terminalSessions"] = capability;
            }
            assert_eq!(
                eligible(desktop, &hello, "unavailable")
                    .err()
                    .unwrap()
                    .to_string(),
                "unavailable"
            );
            // Refusing the fresh connection means it gets EOF without a shell request.
            assert!(run(relay.incoming().recv()).is_err());
        }
        let (desktop, _relay) = pair();
        assert!(
            eligible(
                desktop,
                &json!({"type":"hello", "version":1, "terminalSessions":true}),
                "unavailable"
            )
            .is_ok()
        );
    }

    #[test]
    fn relay_terminal_correlates_home_open_output_and_explicit_close() {
        let (desktop, relay) = pair();
        let incoming = relay.incoming();
        let (terminal, ()) = run(smol::future::zip(
            start_on(
                desktop,
                StartTerminal::Open {
                    cwd: "~".into(),
                    rows: 24,
                    cols: 80,
                },
                std::future::pending(),
                "silent",
            ),
            async {
                assert_eq!(
                    incoming.recv().await.unwrap(),
                    json!({
                        "type":"terminal_open", "id":"open", "cwd":"~", "rows":24, "cols":80
                    })
                );
                relay
                    .send(&json!({"type":"terminal_opened", "id":"other", "terminal":"wrong"}))
                    .unwrap();
                relay
                    .send(&json!({"type":"terminal_opened", "id":"open", "terminal":"shell"}))
                    .unwrap();
                relay
                    .send(&json!({"type":"terminal_output", "terminal":"shell", "data":"AGH/"}))
                    .unwrap();
            },
        ));
        let terminal = terminal.unwrap();
        let output = run(terminal.incoming().recv()).unwrap();
        assert!(
            matches!(terminal.record(&output).unwrap(), Some(TerminalRecord::Output(data)) if data == [0, b'a', 255])
        );
        assert!(
            terminal
                .record(&json!({"type":"terminal_output", "terminal":"other", "data":"AGH/"}))
                .unwrap()
                .is_none()
        );
        assert!(
            terminal
                .record(&json!({"type":"terminal_output", "terminal":"shell", "data":"?"}))
                .is_err()
        );
        assert!(terminal.record(&json!({"type":"terminal_output", "terminal":"shell", "data":STANDARD.encode(vec![0; MAX_OUTPUT + 1])})).is_err());
        terminal.resize(32, 90).unwrap();
        assert_eq!(
            run(incoming.recv()).unwrap(),
            json!({"type":"terminal_resize", "terminal":"shell", "id":"1", "rows":32, "cols":90})
        );
        terminal.input(b"abc\x03").unwrap();
        assert_eq!(
            run(incoming.recv()).unwrap(),
            json!({"type":"terminal_input", "terminal":"shell", "id":"2", "data":"YWJjAw=="})
        );
        terminal.end().unwrap();
        assert_eq!(
            run(incoming.recv()).unwrap(),
            json!({"type":"terminal_close", "terminal":"shell", "id":"3"})
        );
        for (id, shell) in [("2", "shell"), ("3", "other")] {
            assert!(
                terminal
                    .record(&json!({"type":"terminal_closed", "terminal":shell, "id":id}))
                    .unwrap()
                    .is_none()
            );
            assert!(terminal.closing());
        }
        relay
            .send(&json!({"type":"terminal_closed", "terminal":"shell", "id":"3"}))
            .unwrap();
        let closed = run(terminal.incoming().recv()).unwrap();
        assert!(matches!(
            terminal.record(&closed).unwrap(),
            Some(TerminalRecord::Ended)
        ));
    }

    /// A relay that never answers a request fails it, with why, once its
    /// deadline passes; one that answers first is unaffected.
    #[test]
    fn a_request_the_relay_never_answers_fails_at_its_deadline() {
        let (desktop, relay) = pair();
        let list = json!({"type":"terminal_list", "id":"list"});
        let silent = run(request(
            &desktop,
            list.clone(),
            "terminals",
            async {
                smol::Timer::after(Duration::from_millis(50)).await;
            },
            "no answer in time",
        ));
        assert_eq!(silent.unwrap_err().to_string(), "no answer in time");
        assert_eq!(run(relay.incoming().recv()).unwrap(), list);

        let answered = run(smol::future::zip(
            request(
                &desktop,
                list.clone(),
                "terminals",
                async {
                    smol::Timer::after(Duration::from_secs(2)).await;
                },
                "no answer in time",
            ),
            async {
                assert_eq!(relay.incoming().recv().await.unwrap(), list);
                relay
                    .send(&json!({"type":"terminals", "id":"list", "terminals":[]}))
                    .unwrap();
            },
        ));
        assert_eq!(answered.0.unwrap()["type"], "terminals");
    }

    /// An open the relay answers only after its deadline never leaves a
    /// shell running there: the late shell gets a `terminal_close`, and the
    /// connection ends once it is closed.
    #[test]
    fn a_shell_opened_after_its_deadline_is_closed() {
        let (desktop, relay) = pair();
        let incoming = relay.incoming();
        let open = StartTerminal::Open {
            cwd: "~".into(),
            rows: 24,
            cols: 80,
        };
        let late = run(start_on(
            desktop,
            open,
            async {
                smol::Timer::after(Duration::from_millis(50)).await;
            },
            "no answer in time",
        ));
        assert_eq!(late.err().unwrap().to_string(), "no answer in time");
        assert_eq!(run(incoming.recv()).unwrap()["type"], "terminal_open");
        relay
            .send(&json!({"type":"terminal_opened", "id":"open", "terminal":"late"}))
            .unwrap();
        assert_eq!(
            run(incoming.recv()).unwrap(),
            json!({"type":"terminal_close", "id":"close", "terminal":"late"})
        );
        relay
            .send(&json!({"type":"terminal_closed", "id":"close", "terminal":"late"}))
            .unwrap();
        assert!(run(incoming.recv()).is_err());
    }

    #[test]
    fn relay_terminal_attach_and_drop_only_detaches() {
        let (desktop, relay) = pair();
        let incoming = relay.incoming();
        let (terminal, ()) = run(smol::future::zip(
            start_on(
                desktop,
                StartTerminal::Attach("existing".into()),
                std::future::pending(),
                "silent",
            ),
            async {
                assert_eq!(
                    incoming.recv().await.unwrap(),
                    json!({"type":"terminal_attach", "id":"attach", "terminal":"existing"})
                );
                relay
                    .send(
                        &json!({"type":"terminal_attached", "id":"attach", "terminal":"existing"}),
                    )
                    .unwrap();
            },
        ));
        let terminal = terminal.unwrap();
        assert_eq!(terminal.id(), "existing");
        drop(terminal);
        assert!(
            run(incoming.recv()).is_err(),
            "dropping a pane must not send terminal_close"
        );
    }
}
