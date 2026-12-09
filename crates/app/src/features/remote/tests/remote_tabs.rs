//! Another machine's sessions as tabs. The other machine is a host in this
//! test process, over 127.0.0.1, whose server the test plays: it answers
//! `list` and `attach`, and hands everything else the app sends to the
//! test, which answers as a server would.

use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui_kit::{AppContext as _, Entity, IntoElement, Render, TestAppContext, VisualTestContext};
use pi_rpc::UiAnswer;
use pi_rpc::remote::Connection;
use pi_rpc::remote::relay::{self as wire, SessionInfo};
use serde_json::{Value, json};

use super::super::{SessionRef, add_machine, get};
use super::Scratch;
use super::machines::Other;
use crate::features::session::SessionView;

const SESSION: &str = "s1";

/// The other machine's server, as the test plays it.
struct Server {
    connection: Arc<Connection>,
    /// What the app sent besides `list` and `attach`.
    heard: async_channel::Receiver<Value>,
}

impl Server {
    /// Serve `connection`: `list` gets `sessions`, `attach` a snapshot of
    /// a conversation of one prompt, "hello".
    fn serve(connection: Connection, sessions: Vec<SessionInfo>) -> Self {
        let connection = Arc::new(connection);
        let (tell, heard) = async_channel::unbounded();
        let incoming = connection.incoming();
        let answering = connection.clone();
        std::thread::spawn(move || {
            while let Ok(message) = incoming.recv_blocking() {
                let reply = match message["type"].as_str() {
                    Some("list") => wire::sessions(&sessions),
                    Some("attach") => wire::snapshot(
                        message["session"].as_str().unwrap_or_default(),
                        json!([{"role": "user", "content": "hello"}]),
                        json!({"isStreaming": false}),
                        Vec::new(),
                    ),
                    _ => {
                        let _ = tell.send_blocking(message);
                        continue;
                    }
                };
                let _ = answering.send(&reply);
            }
        });
        Self { connection, heard }
    }

    fn send(&self, message: Value) {
        self.connection.send(&message).unwrap();
    }

    /// The next message the app sent of `kind`.
    fn next(&self, kind: &str, cx: &mut VisualTestContext) -> Value {
        let mut found = None;
        until(cx, kind, |_| {
            while let Ok(message) = self.heard.try_recv() {
                if message["type"] == kind {
                    found = Some(message);
                    return true;
                }
            }
            false
        });
        found.unwrap()
    }
}

fn session(id: &str, title: &str) -> SessionInfo {
    SessionInfo::named(id, title)
}

/// Run the app until `done` holds, while the network's threads work.
fn until(
    cx: &mut VisualTestContext,
    what: &str,
    mut done: impl FnMut(&mut VisualTestContext) -> bool,
) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done(cx) {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        cx.executor().advance_clock(Duration::from_millis(20));
        cx.run_until_parked();
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// The sessions the app lists for the other machine.
fn listed(cx: &mut VisualTestContext) -> Vec<(String, String)> {
    cx.update(|_, cx| {
        get(cx)
            .unwrap()
            .machines()
            .first()
            .map(|machine| {
                machine
                    .sessions
                    .iter()
                    .map(|info| (info.id.clone(), info.title.clone()))
                    .collect()
            })
            .unwrap_or_default()
    })
}

/// A window with nothing in it but the app's root, which a tab's toasts
/// need; the tabs live outside it, so dropping one releases it.
struct Blank;

impl Render for Blank {
    fn render(
        &mut self,
        _: &mut gpui_kit::Window,
        _: &mut gpui_kit::Context<Self>,
    ) -> impl IntoElement {
        gpui_kit::div()
    }
}

/// The app paired with another machine whose server lists `sessions`; its
/// key, the machine, its server, and a window.
fn paired<'a>(
    scratch: &Scratch,
    sessions: Vec<SessionInfo>,
    cx: &'a mut TestAppContext,
) -> (String, Other, Server, &'a mut VisualTestContext) {
    cx.executor().allow_parking();
    cx.update(|cx| {
        gpui_kit::init(cx);
        cx.set_reduce_motion(true);
    });
    scratch.start(cx);
    let other = Other::new(scratch, "studio");
    let link = other.link();
    cx.update(|cx| add_machine(&link, "laptop", cx));
    let server = Server::serve(other.admitted(cx), sessions);
    let (_root, cx) = cx.add_window_view(|window, cx| {
        let blank = cx.new(|_| Blank);
        gpui_kit::base::Root::new(blank, window, cx)
    });
    until(cx, "the machine to list", |cx| !listed(cx).is_empty());
    let machine = other.host.identity().fingerprint();
    (machine, other, server, cx)
}

/// A tab following the other machine's session [`SESSION`].
fn remote_tab(scratch: &Scratch, machine: &str, cx: &mut VisualTestContext) -> Entity<SessionView> {
    let at = SessionRef {
        machine: machine.to_string(),
        machine_name: "studio".into(),
        session: SESSION.into(),
        title: "agent".into(),
    };
    let dir = scratch.0.clone();
    cx.update(|window, cx| {
        cx.new(|cx| {
            let mut tab = SessionView::new_remote(dir, at, window, cx);
            tab.ensure_started(window, cx);
            tab
        })
    })
}

fn named(tab: &Entity<SessionView>, cx: &mut VisualTestContext) -> Option<String> {
    tab.read_with(cx, |tab, _| tab.named_title())
}

fn needs_you(tab: &Entity<SessionView>, cx: &mut VisualTestContext) -> bool {
    tab.read_with(cx, |tab, _| tab.needs_you())
}

fn renamed(name: &str) -> Value {
    wire::event(
        SESSION,
        json!({"type": "session_info_changed", "name": name}),
    )
}

#[gpui_kit::test]
fn a_machines_session_list_follows_its_host(cx: &mut TestAppContext) {
    let scratch = Scratch::new("tabs-list");
    let (_, _other, server, cx) = paired(&scratch, vec![session(SESSION, "agent")], cx);
    assert_eq!(listed(cx), [(SESSION.to_string(), "agent".to_string())]);

    let both = vec![session(SESSION, "Renamed"), session("s2", "second")];
    server.send(wire::sessions(&both));
    until(cx, "the new list", |cx| {
        listed(cx)
            == [
                (SESSION.to_string(), "Renamed".to_string()),
                ("s2".to_string(), "second".to_string()),
            ]
    });
    server.send(wire::sessions(&both[1..]));
    until(cx, "the closed session to go", |cx| listed(cx).len() == 1);
}

#[gpui_kit::test]
fn opening_a_session_shows_its_snapshot_then_its_events(cx: &mut TestAppContext) {
    let scratch = Scratch::new("tabs-open");
    let (machine, _other, server, cx) = paired(&scratch, vec![session(SESSION, "agent")], cx);
    let tab = remote_tab(&scratch, &machine, cx);
    assert_eq!(tab.read_with(cx, |tab, _| tab.title()), "agent · studio");

    until(cx, "the snapshot", |cx| {
        named(&tab, cx).as_deref() == Some("hello")
    });
    server.send(renamed("Renamed"));
    until(cx, "the event", |cx| {
        named(&tab, cx).as_deref() == Some("Renamed")
    });
}

#[gpui_kit::test]
fn a_prompt_from_a_remote_tab_reaches_the_host_and_its_answer_comes_back(cx: &mut TestAppContext) {
    let scratch = Scratch::new("tabs-prompt");
    let (machine, _other, server, cx) = paired(&scratch, vec![session(SESSION, "agent")], cx);
    let tab = remote_tab(&scratch, &machine, cx);
    until(cx, "the snapshot", |cx| named(&tab, cx).is_some());

    let answer = std::rc::Rc::new(std::cell::RefCell::new(None));
    tab.update(cx, |tab, cx| {
        let answer = answer.clone();
        tab.run_extension_command("handled".into(), cx, move |result, _| {
            *answer.borrow_mut() = Some(result);
        });
    });
    // Past the tab's own requests (models, commands, state).
    let request = loop {
        let request = server.next("request", cx);
        if request["command"]["type"] == "prompt" {
            break request;
        }
    };
    assert_eq!(request["session"], SESSION);
    assert_eq!(request["command"]["message"], "handled");
    server.send(wire::response(
        SESSION,
        request["id"].as_str().unwrap(),
        json!({"type": "response", "command": "prompt", "success": true,
               "data": {"disposition": "handled"}}),
    ));
    until(cx, "the answer", |_| answer.borrow().is_some());
    assert_eq!(answer.borrow_mut().take(), Some(Ok(())));
}

#[gpui_kit::test]
fn a_question_is_answered_from_a_remote_tab_and_resolved_by_its_host(cx: &mut TestAppContext) {
    let scratch = Scratch::new("tabs-answer");
    let (machine, _other, server, cx) = paired(&scratch, vec![session(SESSION, "agent")], cx);
    let tab = remote_tab(&scratch, &machine, cx);
    until(cx, "the snapshot", |cx| named(&tab, cx).is_some());
    let ask = |id: &str| {
        wire::event(
            SESSION,
            json!({"type": "extension_ui_request", "id": id, "method": "confirm",
                   "title": "Go?", "message": "Sure?"}),
        )
    };

    server.send(ask("q1"));
    until(cx, "the question", |cx| needs_you(&tab, cx));
    tab.update_in(cx, |tab, window, cx| {
        tab.answer_dialog(UiAnswer::Confirmed(true), window, cx)
    });
    let answer = server.next("answer", cx);
    assert_eq!(
        answer,
        json!({"type": "answer", "session": SESSION, "id": "q1", "confirmed": true})
    );
    assert!(!needs_you(&tab, cx));

    // Answered elsewhere (on the host, or another device): the tab's copy
    // goes.
    server.send(ask("q2"));
    until(cx, "the second question", |cx| needs_you(&tab, cx));
    server.send(wire::resolved(SESSION, "q2"));
    until(cx, "the tab to drop it", |cx| !needs_you(&tab, cx));
}

#[gpui_kit::test]
fn closing_a_remote_tab_detaches_it(cx: &mut TestAppContext) {
    let scratch = Scratch::new("tabs-close");
    let (machine, _other, server, cx) = paired(&scratch, vec![session(SESSION, "agent")], cx);
    let tab = remote_tab(&scratch, &machine, cx);
    until(cx, "the snapshot", |cx| named(&tab, cx).is_some());
    drop(tab);
    cx.update(|_, _| {});
    assert_eq!(
        server.next("detach", cx),
        json!({"type": "detach", "session": SESSION})
    );
}

#[gpui_kit::test]
fn a_lost_connection_shows_reconnecting_and_reattaches_with_a_fresh_snapshot(
    cx: &mut TestAppContext,
) {
    let scratch = Scratch::new("tabs-reconnect");
    let (machine, mut other, server, cx) = paired(&scratch, vec![session(SESSION, "agent")], cx);
    let tab = remote_tab(&scratch, &machine, cx);
    until(cx, "the snapshot", |cx| {
        named(&tab, cx).as_deref() == Some("hello")
    });
    server.send(renamed("Renamed"));
    until(cx, "the event", |cx| {
        named(&tab, cx).as_deref() == Some("Renamed")
    });

    // The machine goes away.
    other.stop();
    server.connection.finish();
    let reconnecting = |tab: &Entity<SessionView>, cx: &mut VisualTestContext| {
        tab.read_with(cx, |tab, _| tab.reconnecting())
    };
    until(cx, "reconnecting", |cx| reconnecting(&tab, cx));

    // Back: the tab attaches again and shows the conversation as the host
    // has it, without the name the event gave before.
    other.listen();
    let _server = Server::serve(other.admitted(cx), vec![session(SESSION, "agent")]);
    until(cx, "the reattach", |cx| !reconnecting(&tab, cx));
    assert_eq!(named(&tab, cx).as_deref(), Some("hello"));
}

#[gpui_kit::test]
fn connecting_to_another_machine_never_asks_its_server_to_stop(cx: &mut TestAppContext) {
    let scratch = Scratch::new("tabs-no-stop");
    let (machine, _other, server, cx) = paired(&scratch, vec![session(SESSION, "agent")], cx);
    let tab = remote_tab(&scratch, &machine, cx);
    until(cx, "the snapshot", |cx| named(&tab, cx).is_some());

    // Whatever the app tells another machine's server as it follows a
    // session there: replacing a server is this machine's business alone.
    let mut heard = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        while let Ok(message) = server.heard.try_recv() {
            heard.push(message);
        }
        cx.executor().advance_clock(Duration::from_millis(100));
        cx.run_until_parked();
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(
        heard.iter().all(|message| message["type"] != "stop_server"),
        "{heard:?}"
    );
}
