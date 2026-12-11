//! A tab of another machine and `/resume`: that machine's past
//! conversations, listed and resumed by its Gentle Shell over the relay, in
//! the same tab, and never this computer's session files. Also the turn a
//! server cut, which comes back as a notice with «Resume».

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gpui_kit::{AppContext as _, Entity, Modifiers, TestAppContext, VisualTestContext};
use pi_rpc::Incoming;
use pi_rpc::desktop_rpc::{DesktopMethod, PROMPT_COMMAND, SCHEMA, WIDGET_KEY};
use pi_rpc::remote::relay;
use pi_rpc::remote::{Connection, RemoteSession, Stream};
use serde_json::{Value, json};

use super::super::SessionView;
use super::super::state::{BackendStatus, Link};
use super::{click, drawn, press_enter, type_text};
use crate::features::session::ReadSupport;
use crate::features::sessions::{Scope, SessionsEvent, SessionsView};

/// The attachment number the played host tags the tab's Desktop requests
/// with.
const TAG: u64 = 3;

/// The machine the tab follows, as its tab names it.
const MACHINE: &str = "studio";

/// The session's folder on [`MACHINE`].
const FOLDER: &str = "/srv/gentle-shell";

/// How long a played exchange may take before the test fails.
const PLAY_DEADLINE: Duration = Duration::from_secs(10);

/// A tab following session "7" of [`MACHINE`]. Its own folder is this
/// computer's (the workspace root): the screen browses [`FOLDER`].
fn remote_tab(cx: &mut TestAppContext) -> (Entity<SessionView>, &mut VisualTestContext) {
    cx.update(|cx| {
        gpui_kit::init(cx);
        cx.set_reduce_motion(true);
    });
    cx.add_window_view(|window, cx| {
        let at = crate::features::remote::SessionRef {
            machine: "ssh://me@studio".into(),
            machine_name: MACHINE.into(),
            session: "7".into(),
            title: "agent".into(),
        };
        let mut view = SessionView::new_remote(std::env::temp_dir(), at, window, cx);
        view.backend.started = true;
        view
    })
}

/// [`MACHINE`]'s server as the tab reaches it: what the tab sends arrives
/// on `host`, and what the host sends is handed to `session`, whose items
/// the tab applies.
struct Played {
    session: Arc<RemoteSession>,
    items: async_channel::Receiver<Incoming>,
    host: async_channel::Receiver<Value>,
    _host: Connection,
    /// Every message the tab sent, in order.
    sent: Vec<Value>,
}

impl Played {
    /// Follow session "7" through a loopback connection, attached.
    fn attach(view: &Entity<SessionView>, cx: &mut VisualTestContext) -> Self {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let tab = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        let (host, _) = listener.accept().unwrap();
        let tab = Connection::plain(Stream::Tcp(tab), MACHINE.into()).unwrap();
        let host = Connection::plain(Stream::Tcp(host), "tab".into()).unwrap();
        let (session, items) = RemoteSession::new("7");
        session.attach(Arc::new(tab));
        view.update(cx, |view, _| {
            view.backend.status = BackendStatus::Ready(Link::Remote(session.clone()));
        });
        Self {
            session,
            items,
            host: host.incoming(),
            _host: host,
            sent: Vec::new(),
        }
    }

    /// Answer what the tab asks, as `answer` says, and hand it what comes
    /// back, until `done` holds once everything that arrived on either side
    /// was handled; a condition that doesn't come within [`PLAY_DEADLINE`]
    /// fails the test.
    fn play(
        &mut self,
        view: &Entity<SessionView>,
        cx: &mut VisualTestContext,
        answer: &dyn Fn(&Value) -> Vec<Value>,
        done: impl Fn(&mut VisualTestContext) -> bool,
    ) {
        let deadline = Instant::now() + PLAY_DEADLINE;
        loop {
            cx.run_until_parked();
            let mut moved = false;
            while let Ok(message) = self.host.try_recv() {
                moved = true;
                for reply in answer(&message) {
                    self.session.deliver(&reply);
                }
                self.sent.push(message);
            }
            let items: Vec<Incoming> = std::iter::from_fn(|| self.items.try_recv().ok()).collect();
            if !items.is_empty() {
                moved = true;
                view.update_in(cx, |view, window, cx| view.handle_batch(items, window, cx));
            }
            if !moved && done(cx) {
                return;
            }
            assert!(Instant::now() < deadline, "the played exchange never ended");
            if !moved {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    /// The Desktop requests the tab sent, as their documents.
    fn desktop(&self) -> Vec<Value> {
        self.sent
            .iter()
            .filter(|message| message["type"] == "desktop")
            .map(|message| serde_json::from_str(message["payload"].as_str().unwrap()).unwrap())
            .collect()
    }

    /// The params of every Desktop `method` request the tab sent.
    fn asked(&self, method: &str) -> Vec<Value> {
        self.desktop()
            .into_iter()
            .filter(|document| document["method"] == method)
            .map(|document| document["params"].clone())
            .collect()
    }
}

/// One of [`MACHINE`]'s saved sessions, as its Gentle Shell lists it.
fn listed(id: &str, project: &str, current: bool) -> Value {
    json!({"id": id, "name": null, "modified": 1_793_577_600_000u64, "messageCount": 3,
        "firstMessage": format!("Question in {project}"), "project": project, "current": current})
}

/// [`MACHINE`]'s session: a Gentle Shell with the Desktop extension that
/// lists its sessions (two of this folder, one of another) and switches by
/// id, when `sessions`.
fn studio_with(sessions: bool, message: &Value) -> Vec<Value> {
    let id = message["id"].as_str().unwrap_or_default();
    match message["type"].as_str() {
        Some("attach") => vec![relay::snapshot("7", json!([]), json!({}), vec![])],
        Some("request") => {
            let data = match message["command"]["type"].as_str() {
                Some("get_commands") => json!({"commands": [
                    {"name": "gentle:desktop", "description": "Handle a versioned Gentle Desktop RPC request", "source": "extension"},
                ]}),
                _ => json!({}),
            };
            vec![relay::response(
                "7",
                id,
                json!({"type": "response", "command": "x", "success": true, "data": data}),
            )]
        }
        Some("desktop") => {
            let payload = message["payload"].as_str().unwrap();
            let tagged = relay::desktop_command(payload, TAG).unwrap();
            let document: Value = serde_json::from_str(
                tagged["message"]
                    .as_str()
                    .unwrap()
                    .strip_prefix(&format!("{PROMPT_COMMAND} "))
                    .unwrap(),
            )
            .unwrap();
            let mut methods = vec!["capabilities", "get_snapshot"];
            if sessions {
                methods.extend(["list_sessions", "switch_session"]);
            }
            let params = &document["params"];
            let data = match document["method"].as_str() {
                Some("capabilities") => json!({
                    "schema": SCHEMA, "command": PROMPT_COMMAND, "widget": WIDGET_KEY,
                    "methods": methods, "events": [],
                }),
                Some("get_snapshot") => json!({"schema": SCHEMA, "sequence": 1, "state": {}}),
                Some("list_sessions") if sessions => {
                    let mut listed = vec![
                        listed("a", "gentle-shell", true),
                        listed("b", "gentle-shell", false),
                    ];
                    if params["scope"] == "all" {
                        listed.push(listed_other());
                    }
                    json!({"sessions": listed, "nextCursor": null})
                }
                Some("switch_session") if sessions => {
                    json!({"id": params["id"], "changed": true, "cancelled": false})
                }
                _ => return vec![handled(id)],
            };
            let line = json!({"schema": SCHEMA, "kind": "response",
                "requestId": document["requestId"], "ok": true, "data": data});
            let widget = json!({"type": "extension_ui_request", "id": "w", "method": "setWidget",
                "widgetKey": WIDGET_KEY, "widgetLines": [line.to_string()]});
            let record = relay::desktop_record(widget, TAG).expect("the tab's own answer");
            vec![handled(id), relay::event("7", record)]
        }
        _ => Vec::new(),
    }
}

/// Another project's session on [`MACHINE`], listed in "All".
fn listed_other() -> Value {
    listed("c", "other", false)
}

fn studio(message: &Value) -> Vec<Value> {
    studio_with(true, message)
}

/// The host's answer to a Desktop prompt it accepted.
fn handled(id: &str) -> Value {
    relay::response(
        "7",
        id,
        json!({"type": "response", "command": "prompt", "success": true,
            "data": {"disposition": "handled"}}),
    )
}

/// What the screen asked its window for, in order.
type Asked = Rc<RefCell<Vec<&'static str>>>;

/// `/resume` on `session`, as the workspace opens it for a remote tab: the
/// session's folder on its machine, no conversation file of this computer.
fn resume(
    session: &Entity<SessionView>,
    cx: &mut VisualTestContext,
) -> (Entity<SessionsView>, Asked) {
    let session = session.clone();
    let asked: Asked = Rc::default();
    let screen = cx.update(|window, cx| {
        let screen = cx.new(|cx| {
            SessionsView::new(
                PathBuf::from(FOLDER),
                None,
                Some(session),
                Vec::new(),
                window,
                cx,
            )
        });
        let log = asked.clone();
        cx.subscribe(&screen, move |_, event: &SessionsEvent, _| {
            log.borrow_mut().push(match event {
                SessionsEvent::Open { .. } => "open",
                SessionsEvent::NewSession => "new",
                SessionsEvent::Renamed { .. } => "renamed",
                SessionsEvent::Close => "close",
            });
        })
        .detach();
        screen
    });
    cx.run_until_parked();
    (screen, asked)
}

/// Whether `view`'s Shell has said whether it lists and switches sessions.
fn probed(view: &Entity<SessionView>, cx: &mut VisualTestContext) -> bool {
    view.read_with(cx, |view, _| {
        [DesktopMethod::ListSessions, DesktopMethod::SwitchSession]
            .into_iter()
            .all(|method| view.read_support(method) != ReadSupport::NotReady)
    })
}

/// Whether `screen` lists `count` sessions.
fn lists(screen: &Entity<SessionsView>, count: usize, cx: &mut VisualTestContext) -> bool {
    screen.read_with(cx, |screen, _| screen.listed_ids().len() == count)
}

/// `/resume` on a tab of another machine lists that machine's sessions of
/// the session's folder there (and of every project in "All") through its
/// Gentle Shell, and resumes the chosen one there, in the same tab: a
/// `switch_session` by id over the relay. Another project's conversation
/// there says it can't open here, naming the machine, and nothing opens a
/// tab of this computer or reads its session files.
#[gpui::test]
fn resume_on_a_remote_tab_lists_and_switches_on_its_machine(cx: &mut TestAppContext) {
    let (view, cx) = remote_tab(cx);
    let mut played = Played::attach(&view, cx);
    played.play(&view, cx, &studio, |cx| probed(&view, cx));

    let (screen, asked) = resume(&view, cx);
    played.play(&view, cx, &studio, |cx| lists(&screen, 2, cx));
    screen.read_with(cx, |screen, _| {
        assert!(!screen.on_this_computers_files());
        assert_eq!(screen.listed_ids(), ["a", "b"]);
    });
    assert_eq!(
        played.asked("list_sessions"),
        [json!({"scope": "project", "limit": 50})]
    );

    // Another project's conversation on that machine: not here, and not
    // in a new tab of this computer either.
    screen.update(cx, |screen, cx| screen.press_scope(Scope::All, cx));
    played.play(&view, cx, &studio, |cx| lists(&screen, 3, cx));
    screen.update(cx, |screen, cx| {
        assert_eq!(screen.listed_ids(), ["a", "b", "c"]);
        screen.press_open("c", cx);
    });
    cx.run_until_parked();
    screen.read_with(cx, |screen, _| {
        let error = screen.error_text().expect("a reason");
        assert!(error.contains(MACHINE), "{error}");
        assert!(!screen.on_this_computers_files());
    });
    assert!(played.asked("switch_session").is_empty());
    assert!(asked.borrow().is_empty(), "{:?}", asked.borrow());

    // This folder's: switched there by id, and the screen closes.
    screen.update(cx, |screen, cx| screen.press_open("b", cx));
    played.play(&view, cx, &studio, |_| !asked.borrow().is_empty());
    assert_eq!(
        played.asked("switch_session"),
        [json!({"id": "b", "scope": "project"})]
    );
    assert_eq!(*asked.borrow(), ["close"]);
}

/// `/resume` on `view` says why it lists nothing, naming [`MACHINE`], and
/// never reads this computer's session files instead.
fn names_the_machine(view: &Entity<SessionView>, cx: &mut VisualTestContext) {
    let (screen, asked) = resume(view, cx);
    // Past the wait for a tab still probing: nothing changes its mind.
    cx.executor()
        .advance_clock(crate::features::session::READ_DECIDE_WAIT * 2);
    cx.run_until_parked();
    screen.read_with(cx, |screen, _| {
        assert!(!screen.on_this_computers_files());
        assert!(screen.listed_ids().is_empty());
        let error = screen.error_text().expect("a reason");
        assert!(error.contains(MACHINE), "{error}");
    });
    // A session id typed into the filter never opens a file of this
    // computer either.
    screen.update(cx, |screen, cx| screen.press_open("a", cx));
    cx.run_until_parked();
    assert!(asked.borrow().is_empty(), "{:?}", asked.borrow());
}

/// A machine whose Gentle Shell doesn't list its sessions (a gentle-pi
/// from before `list_sessions`): the screen says so, naming the machine.
#[gpui::test]
fn resume_on_a_remote_shell_without_sessions_names_the_machine(cx: &mut TestAppContext) {
    let (view, cx) = remote_tab(cx);
    let mut played = Played::attach(&view, cx);
    let studio = |message: &Value| studio_with(false, message);
    played.play(&view, cx, &studio, |cx| probed(&view, cx));
    names_the_machine(&view, cx);
    assert!(played.asked("list_sessions").is_empty());
}

/// A remote session that is gone: the same, never this computer's files.
#[gpui::test]
fn resume_on_a_remote_session_that_ended_names_the_machine(cx: &mut TestAppContext) {
    let (view, cx) = remote_tab(cx);
    view.update(cx, |view, _| {
        view.backend.status = BackendStatus::Exited(None)
    });
    names_the_machine(&view, cx);
}

/// A remote tab still connecting (its Shell hasn't said what it offers):
/// past the wait the screen says so, naming the machine, instead of reading
/// this computer's files.
#[gpui::test]
fn resume_on_a_remote_tab_still_connecting_names_the_machine(cx: &mut TestAppContext) {
    let (view, cx) = remote_tab(cx);
    names_the_machine(&view, cx);
}

/// The snapshot of a session whose last turn the server cut: its
/// conversation is there and nothing runs.
fn interrupted_snapshot() -> Value {
    let mut snapshot = relay::snapshot(
        "7",
        json!([{"role": "user", "content": "hello"}]),
        json!({"isStreaming": false}),
        Vec::new(),
    );
    snapshot["interrupted"] = json!(true);
    snapshot
}

/// [`studio`], its attach answering [`interrupted_snapshot`].
fn cut_studio(message: &Value) -> Vec<Value> {
    match message["type"].as_str() {
        Some("attach") => vec![interrupted_snapshot()],
        _ => studio(message),
    }
}

/// The prompts the tab sent [`MACHINE`], as their messages.
fn prompts(played: &Played) -> Vec<Value> {
    played
        .sent
        .iter()
        .filter(|message| message["type"] == "request" && message["command"]["type"] == "prompt")
        .map(|message| message["command"]["message"].clone())
        .collect()
}

/// A turn the server cut comes back as a notice with «Resume»: nothing goes
/// on by itself, and the click sends the continuation once, after which
/// there is nothing left to click.
#[gpui::test]
fn an_interrupted_turn_waits_for_resume_and_sends_one_continuation(cx: &mut TestAppContext) {
    let (view, cx) = remote_tab(cx);
    let mut played = Played::attach(&view, cx);
    played.play(&view, cx, &cut_studio, |cx| drawn(cx, "interrupted-notice"));
    assert_eq!(
        prompts(&played),
        Vec::<Value>::new(),
        "nothing ran by itself"
    );

    let button = cx
        .debug_bounds("resume-interrupted")
        .expect("the notice's button")
        .center();
    click(cx, "resume-interrupted");
    let sent = Rc::new(std::cell::Cell::new(0));
    let counting = sent.clone();
    let answer = move |message: &Value| {
        if message["type"] == "request" && message["command"]["type"] == "prompt" {
            counting.set(counting.get() + 1);
        }
        cut_studio(message)
    };
    played.play(&view, cx, &answer, |_| sent.get() > 0);
    assert_eq!(prompts(&played), [json!("Continue.")]);
    assert!(
        !drawn(cx, "interrupted-notice"),
        "the notice goes with the resume"
    );

    // Pressing where the button was sends nothing more: it is gone.
    cx.simulate_click(button, Modifiers::none());
    played.play(&view, cx, &answer, |cx| !drawn(cx, "interrupted-notice"));
    assert_eq!(prompts(&played), [json!("Continue.")], "sent once");
    assert_eq!(sent.get(), 1);
}

/// Sending anything else in a session whose turn was cut answers it the same
/// way: the notice goes with the message, and that is what reaches the host.
#[gpui::test]
fn sending_something_else_clears_the_interrupted_notice(cx: &mut TestAppContext) {
    let (view, cx) = remote_tab(cx);
    let mut played = Played::attach(&view, cx);
    played.play(&view, cx, &cut_studio, |cx| drawn(cx, "interrupted-notice"));

    type_text(&view, cx, "keep going from the tests");
    press_enter(&view, cx);
    played.play(&view, cx, &cut_studio, |cx| {
        !drawn(cx, "interrupted-notice")
    });
    assert_eq!(prompts(&played), [json!("keep going from the tests")]);
    assert!(!drawn(cx, "interrupted-notice"));
}

/// A turn another client started is the answer too: the notice belongs to
/// the session, so it goes for every tab following it.
#[gpui::test]
fn a_turn_started_elsewhere_clears_the_interrupted_notice(cx: &mut TestAppContext) {
    let (view, cx) = remote_tab(cx);
    let mut played = Played::attach(&view, cx);
    played.play(&view, cx, &cut_studio, |cx| drawn(cx, "interrupted-notice"));

    played
        .session
        .deliver(&relay::event("7", json!({"type": "agent_start"})));
    played.play(&view, cx, &cut_studio, |cx| {
        !drawn(cx, "interrupted-notice")
    });
    assert!(!drawn(cx, "interrupted-notice"));
    assert_eq!(prompts(&played), Vec::<Value>::new(), "still nothing sent");
}
