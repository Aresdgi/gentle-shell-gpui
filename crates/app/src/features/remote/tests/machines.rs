//! Machines this computer reaches: added from Add a machine's one field (a
//! pairing link or a server's address), saved, kept connected, renamed and
//! removed. The other machine is a host in this test
//! process, over 127.0.0.1.

use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use gentle_core::remote_machines::{self, Machine as Saved};
use gpui_kit::TestAppContext;
use pi_rpc::remote::{CODE_LIFETIME, Connection, Host, Identity, Listener, PairingLink};
use serde_json::json;

use super::super::{
    MachineState, Remote, add_machine, ask_restart_server, cancel_restart_server, get,
    remove_machine, rename_machine, restart_server,
};
use super::{Scratch, free_port};

/// Another machine hosting, with its own identity and devices.
pub(super) struct Other {
    pub(super) host: Arc<Host>,
    port: u16,
    listener: Option<Listener>,
    /// Its owner confirms every device that asks to pair.
    confirms: bool,
}

impl Other {
    pub(super) fn new(scratch: &Scratch, name: &str) -> Self {
        Self::owned(scratch, name, true)
    }

    /// One whose owner answers by hand ([`Host::decide`]).
    fn asking(scratch: &Scratch, name: &str) -> Self {
        Self::owned(scratch, name, false)
    }

    fn owned(scratch: &Scratch, name: &str, confirms: bool) -> Self {
        let host = Host::open(&scratch.0.join(name)).unwrap();
        let port = free_port();
        let mut other = Self {
            host,
            port,
            listener: None,
            confirms,
        };
        other.listen();
        other
    }

    pub(super) fn listen(&mut self) {
        let address = (Ipv4Addr::LOCALHOST, self.port).into();
        let listener = self.host.listen(address).unwrap();
        if self.confirms {
            let (owner, requests) = (self.host.clone(), listener.requests());
            std::thread::spawn(move || {
                while requests.recv_blocking().is_ok() {
                    if let Some(request) = owner.request() {
                        owner.decide(&request.key, true);
                    }
                }
            });
        }
        self.listener = Some(listener);
    }

    /// Stop hosting: the listener goes, and connections it had not handed
    /// over with it.
    pub(super) fn stop(&mut self) {
        self.listener = None;
    }

    fn link_issued(&self, issued: SystemTime) -> String {
        self.host
            .pairing_link("127.0.0.1", self.port, issued)
            .unwrap()
            .to_string()
    }

    pub(super) fn link(&self) -> String {
        self.link_issued(SystemTime::now())
    }

    /// The next connection this machine admits.
    pub(super) fn admitted(&self, cx: &mut TestAppContext) -> Connection {
        let connections = self.listener.as_ref().unwrap().connections();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(connection) = connections.try_recv() {
                return connection;
            }
            assert!(Instant::now() < deadline, "nothing connected");
            tick(cx);
        }
    }
}

/// Run the app a little, past its reconnect timers too, while the
/// network's threads work.
fn tick(cx: &mut TestAppContext) {
    cx.executor().advance_clock(Duration::from_millis(250));
    cx.run_until_parked();
    std::thread::sleep(Duration::from_millis(5));
}

fn wait_for(cx: &mut TestAppContext, what: &str, done: impl Fn(&Remote) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        tick(cx);
        if cx.update(|cx| done(get(cx).unwrap())) {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
    }
}

fn start(scratch: &Scratch, cx: &mut TestAppContext) {
    cx.executor().allow_parking();
    scratch.start(cx);
}

fn states(cx: &mut TestAppContext) -> Vec<MachineState> {
    cx.update(|cx| {
        get(cx)
            .unwrap()
            .machines()
            .iter()
            .map(|machine| machine.state.clone())
            .collect()
    })
}

fn saved(scratch: &Scratch) -> Vec<Saved> {
    std::fs::read_to_string(scratch.0.join("remote/machines.json"))
        .map(|text| remote_machines::parse(&text).unwrap())
        .unwrap_or_default()
}

fn add_error(cx: &mut TestAppContext) -> Option<String> {
    cx.update(|cx| get(cx).unwrap().add_machine_error().map(str::to_string))
}

/// Add `link` and wait for the attempt to end; its error, if any.
fn add(link: &str, cx: &mut TestAppContext) -> Option<String> {
    cx.update(|cx| add_machine(link, "laptop", cx));
    wait_for(cx, "the pairing", |remote| !remote.adding_machine());
    add_error(cx)
}

fn connected(cx: &mut TestAppContext) {
    wait_for(cx, "connected", |remote| {
        remote
            .machines()
            .iter()
            .all(|machine| machine.state == MachineState::Connected)
    });
}

#[gpui_kit::test]
fn adding_a_machine_pairs_saves_it_and_reconnects_at_the_next_start(cx: &mut TestAppContext) {
    let scratch = Scratch::new("machines-add");
    start(&scratch, cx);
    let other = Other::new(&scratch, "studio");

    assert_eq!(add(&other.link(), cx), None);
    connected(cx);
    let fingerprint = other.host.identity().fingerprint();
    let expected = Saved {
        name: "127.0.0.1".into(),
        host: "127.0.0.1".into(),
        port: other.port,
        fingerprint: fingerprint.clone(),
    };
    assert_eq!(saved(&scratch), std::slice::from_ref(&expected));
    // The other machine knows this computer by the name given and by the
    // identity next to the machine list.
    let me = Identity::load_or_create(&scratch.0.join("remote")).unwrap();
    let devices = other.host.devices().unwrap();
    assert_eq!(devices.len(), 1);
    assert_eq!(
        (devices[0].name.as_str(), devices[0].key.as_str()),
        ("laptop", me.public_key().as_str())
    );

    // The next start reads the list and connects without pairing again.
    scratch.start(cx);
    cx.update(|cx| {
        let machines = get(cx).unwrap().machines();
        assert_eq!(machines.len(), 1);
        assert_eq!(machines[0].saved, expected);
    });
    connected(cx);
}

/// The other machine's owner sees this computer ask, with the code it shows
/// here, and confirms it; or declines it, and nothing is saved.
#[gpui_kit::test]
fn this_computer_shows_the_code_the_other_machines_owner_confirms(cx: &mut TestAppContext) {
    let scratch = Scratch::new("machines-confirm");
    start(&scratch, cx);
    let other = Other::asking(&scratch, "studio");
    cx.update(|cx| add_machine(&other.link(), "laptop", cx));
    wait_for(cx, "the code", |remote| remote.confirming().is_some());
    let request = other.host.request().unwrap();
    let shown = cx.update(|cx| get(cx).unwrap().confirming().map(str::to_string));
    assert_eq!(shown.as_deref(), Some(request.code.as_str()));
    assert_eq!(request.name, "laptop");
    assert!(cx.update(|cx| get(cx).unwrap().adding_machine()));
    assert!(saved(&scratch).is_empty());

    assert!(other.host.decide(&request.key, true));
    wait_for(cx, "the pairing", |remote| !remote.adding_machine());
    cx.update(|cx| {
        let remote = get(cx).unwrap();
        assert_eq!(remote.add_machine_error(), None);
        assert_eq!(remote.confirming(), None);
    });
    assert_eq!(saved(&scratch).len(), 1);

    // Declined: nothing saved, and why.
    let declining = Other::asking(&scratch, "attic");
    cx.update(|cx| add_machine(&declining.link(), "laptop", cx));
    wait_for(cx, "the code", |remote| remote.confirming().is_some());
    let request = declining.host.request().unwrap();
    assert!(declining.host.decide(&request.key, false));
    wait_for(cx, "the refusal", |remote| !remote.adding_machine());
    let error = add_error(cx).unwrap();
    assert!(error.contains("declined"), "{error}");
    cx.update(|cx| assert_eq!(get(cx).unwrap().confirming(), None));
    assert_eq!(saved(&scratch).len(), 1);
}

#[gpui_kit::test]
fn a_bad_link_is_refused_in_plain_words_and_nothing_is_saved(cx: &mut TestAppContext) {
    let scratch = Scratch::new("machines-bad-link");
    start(&scratch, cx);
    cx.update(|cx| add_machine("gentle-shell://pair?code=x", "laptop", cx));
    assert_eq!(
        add_error(cx).as_deref(),
        Some(
            "That isn't a pairing link. Copy the whole link the other machine shows, \
             starting with gentle-shell://pair."
        )
    );
    cx.update(|cx| assert!(get(cx).unwrap().machines().is_empty()));
    assert!(saved(&scratch).is_empty());
}

#[gpui_kit::test]
fn an_expired_code_is_refused_in_plain_words(cx: &mut TestAppContext) {
    let scratch = Scratch::new("machines-expired");
    start(&scratch, cx);
    let other = Other::new(&scratch, "studio");
    let stale = other.link_issued(SystemTime::now() - CODE_LIFETIME - Duration::from_secs(1));
    assert_eq!(
        add(&stale, cx).as_deref(),
        Some(
            "The pairing code is wrong, expired or already used. Create a new code on \
             the other machine and paste its link."
        )
    );
    assert!(saved(&scratch).is_empty());
    assert!(other.host.devices().unwrap().is_empty());
}

#[gpui_kit::test]
fn an_unreachable_machine_is_refused_in_plain_words(cx: &mut TestAppContext) {
    let scratch = Scratch::new("machines-unreachable");
    start(&scratch, cx);
    let mut other = Other::new(&scratch, "studio");
    let link = other.link();
    other.stop();
    let error = add(&link, cx).expect("an error");
    assert!(
        error.starts_with(&format!(
            "Couldn't reach 127.0.0.1:{}. Check that the other machine is on, hosting \
             and reachable from this network.",
            other.port
        )),
        "{error}"
    );
    assert!(saved(&scratch).is_empty());
}

#[test]
fn a_protocol_error_reports_the_reply_not_an_unreachable_machine() {
    let target = Saved {
        name: "Studio".into(),
        host: "studio.test".into(),
        port: 4321,
        fingerprint: String::new(),
    };
    for (pairing, reason) in [
        (false, "the host speaks protocol version 2"),
        (true, "the host sent an unexpected reply"),
    ] {
        let error = anyhow::anyhow!(reason);
        assert_eq!(
            super::super::machines::failure(&error, &target, pairing),
            MachineState::Refused(format!("Couldn't connect to studio.test:4321: {reason}."))
        );
    }
}

#[gpui_kit::test]
fn another_key_than_the_links_is_refused_in_plain_words(cx: &mut TestAppContext) {
    let scratch = Scratch::new("machines-wrong-key");
    start(&scratch, cx);
    let other = Other::new(&scratch, "studio");
    let impostor = Identity::load_or_create(&scratch.0.join("impostor")).unwrap();
    let mut link = PairingLink::parse(&other.link()).unwrap();
    link.fingerprint = impostor.fingerprint();
    assert_eq!(
        add(&link.to_string(), cx).as_deref(),
        Some(
            "The machine that answered isn't the one that made this link: its key doesn't \
             match. Nothing was saved."
        )
    );
    assert!(saved(&scratch).is_empty());
    assert!(other.host.devices().unwrap().is_empty());
}

#[gpui_kit::test]
fn a_machine_that_no_longer_knows_this_computer_shows_refused(cx: &mut TestAppContext) {
    let scratch = Scratch::new("machines-revoked");
    start(&scratch, cx);
    let other = Other::new(&scratch, "studio");
    assert_eq!(add(&other.link(), cx), None);
    connected(cx);

    let me = Identity::load_or_create(&scratch.0.join("remote")).unwrap();
    other.host.revoke(&me.public_key()).unwrap();
    wait_for(cx, "refused", |remote| {
        matches!(remote.machines()[0].state, MachineState::Refused(_))
    });
    assert_eq!(
        states(cx),
        [MachineState::Refused(
            "The other machine refused: this device is not paired with this host.".into()
        )]
    );
}

#[gpui_kit::test]
fn a_refused_admission_shows_its_reason_and_is_tried_again(cx: &mut TestAppContext) {
    let scratch = Scratch::new("machines-refused");
    start(&scratch, cx);
    let other = Other::new(&scratch, "studio");
    cx.update(|cx| add_machine(&other.link(), "laptop", cx));
    // As the relay does when it can't read its device list.
    let first = other.admitted(cx);
    first
        .send(&json!({"type": "refused", "reason": "try again"}))
        .unwrap();
    first.finish();
    wait_for(cx, "refused", |remote| {
        remote.machines().first().map(|machine| &machine.state)
            == Some(&MachineState::Refused(
                "The other machine refused: try again.".into(),
            ))
    });
    // Retryable: it connects again by itself.
    let _second = other.admitted(cx);
    connected(cx);
}

#[gpui_kit::test]
fn a_machine_follows_its_host_going_away_and_coming_back(cx: &mut TestAppContext) {
    let scratch = Scratch::new("machines-live");
    start(&scratch, cx);
    let mut other = Other::new(&scratch, "studio");
    cx.update(|cx| add_machine(&other.link(), "laptop", cx));
    let connection = other.admitted(cx);
    connected(cx);

    other.stop();
    drop(connection);
    wait_for(cx, "unreachable", |remote| {
        matches!(remote.machines()[0].state, MachineState::Unreachable(_))
    });

    other.listen();
    connected(cx);
}

#[gpui_kit::test]
fn removing_a_machine_forgets_it_and_closes_its_connection(cx: &mut TestAppContext) {
    let scratch = Scratch::new("machines-remove");
    start(&scratch, cx);
    let other = Other::new(&scratch, "studio");
    cx.update(|cx| add_machine(&other.link(), "laptop", cx));
    let connection = other.admitted(cx);
    connected(cx);

    let fingerprint = other.host.identity().fingerprint();
    cx.update(|cx| remove_machine(&fingerprint, cx));
    cx.update(|cx| {
        let remote = get(cx).unwrap();
        assert!(remote.machines().is_empty());
        assert_eq!(remote.machines_error(), None);
    });
    assert!(saved(&scratch).is_empty());
    let incoming = connection.incoming();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !incoming.is_closed() {
        let _ = incoming.try_recv();
        assert!(Instant::now() < deadline, "the connection stayed open");
        tick(cx);
    }
    // Gone after a restart too.
    scratch.start(cx);
    cx.update(|cx| assert!(get(cx).unwrap().machines().is_empty()));
}

#[gpui_kit::test]
fn renaming_a_machine_saves_its_new_name(cx: &mut TestAppContext) {
    let scratch = Scratch::new("machines-rename");
    start(&scratch, cx);
    let other = Other::new(&scratch, "studio");
    assert_eq!(add(&other.link(), cx), None);
    let fingerprint = other.host.identity().fingerprint();

    cx.update(|cx| rename_machine(&fingerprint, "  Studio  ", cx))
        .unwrap();
    assert_eq!(
        cx.update(|cx| rename_machine(&fingerprint, " ", cx)),
        Err("Enter a name.")
    );
    cx.update(|cx| assert_eq!(get(cx).unwrap().machines()[0].saved.name, "Studio"));
    assert_eq!(saved(&scratch)[0].name, "Studio");
}

#[gpui_kit::test]
fn adding_a_server_already_listed_says_so_and_keeps_one(cx: &mut TestAppContext) {
    let scratch = Scratch::new("machines-server-again");
    let listed = gentle_core::remote_machines::ServerAddress::parse("tailscale://build-box")
        .unwrap()
        .machine();
    std::fs::create_dir_all(scratch.0.join("remote")).unwrap();
    std::fs::write(
        scratch.0.join("remote/machines.json"),
        remote_machines::to_text(std::slice::from_ref(&listed)),
    )
    .unwrap();
    start(&scratch, cx);
    let before = cx.update(|cx| get(cx).unwrap().adds());

    // The same server, its default port spelled out this time, in the
    // field a pairing link also goes in.
    cx.update(|cx| add_machine("tailscale://build-box:47471", "laptop", cx));
    cx.update(|cx| {
        let remote = get(cx).unwrap();
        assert!(!remote.adding_machine());
        assert_eq!(remote.add_machine_error(), None);
        assert_eq!(
            remote.added_machine(),
            Some("build-box is already in your machines.")
        );
        assert_eq!(remote.adds(), before + 1);
        assert_eq!(remote.machines().len(), 1);
    });
    assert_eq!(saved(&scratch), vec![listed]);
}

const ENTER: &str = "Paste a machine's pairing link, or enter its SSH address (user@host) \
                     or tailnet address (tailscale://host).";

#[gpui_kit::test]
fn the_add_field_refuses_empty_or_garbage_text_and_saves_nothing(cx: &mut TestAppContext) {
    let scratch = Scratch::new("machines-garbage");
    start(&scratch, cx);
    let before = cx.update(|cx| get(cx).unwrap().adds());
    for text in ["", "  ", "hello world", "https://example.com/pair?code=x"] {
        cx.update(|cx| add_machine(text, "laptop", cx));
        cx.update(|cx| {
            let remote = get(cx).unwrap();
            assert!(!remote.adding_machine(), "{text:?}");
            assert_eq!(remote.add_machine_error(), Some(ENTER), "{text:?}");
            assert_eq!(remote.added_machine(), None, "{text:?}");
            assert_eq!(remote.adds(), before, "{text:?}");
            assert!(remote.machines().is_empty(), "{text:?}");
        });
    }
    assert!(saved(&scratch).is_empty());
}

/// The field has one outcome line: the last add's, whichever kind it was.
#[gpui_kit::test]
fn the_last_add_replaces_the_outcome_before_it(cx: &mut TestAppContext) {
    let scratch = Scratch::new("machines-one-outcome");
    let listed = gentle_core::remote_machines::ServerAddress::parse("tailscale://build-box")
        .unwrap()
        .machine();
    std::fs::create_dir_all(scratch.0.join("remote")).unwrap();
    std::fs::write(
        scratch.0.join("remote/machines.json"),
        remote_machines::to_text(std::slice::from_ref(&listed)),
    )
    .unwrap();
    start(&scratch, cx);
    let outcome = |cx: &mut TestAppContext| {
        cx.update(|cx| {
            let remote = get(cx).unwrap();
            (
                remote.add_machine_error().map(str::to_string),
                remote.added_machine().map(str::to_string),
            )
        })
    };

    cx.update(|cx| add_machine("ts://build-box", "laptop", cx));
    let added = Some("build-box is already in your machines.".to_string());
    assert_eq!(outcome(cx), (None, added.clone()));
    cx.update(|cx| add_machine("gentle-shell://pair?code=x", "laptop", cx));
    assert_eq!(
        outcome(cx),
        (
            Some(
                "That isn't a pairing link. Copy the whole link the other machine shows, \
                 starting with gentle-shell://pair."
                    .to_string()
            ),
            None
        )
    );
    cx.update(|cx| add_machine("tailscale://build-box:47471", "laptop", cx));
    assert_eq!(outcome(cx), (None, added));
    cx.update(|cx| add_machine("", "laptop", cx));
    assert_eq!(outcome(cx), (Some(ENTER.to_string()), None));
}

/// A server's connection whose other end records what the app sends.
#[cfg(unix)]
fn recorded() -> (Connection, std::sync::mpsc::Receiver<serde_json::Value>) {
    use std::io::BufRead as _;

    let (ours, theirs) = std::os::unix::net::UnixStream::pair().unwrap();
    let connection = Connection::plain(pi_rpc::remote::Stream::Unix(ours), "here".into()).unwrap();
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(theirs).lines() {
            let Ok(line) = line else { break };
            if let Ok(message) = serde_json::from_str(&line) {
                let _ = sent.send(message);
            }
        }
    });
    (connection, received)
}

/// The messages `heard` holds until none comes for a moment, in order.
#[cfg(unix)]
fn hearing(heard: &std::sync::mpsc::Receiver<serde_json::Value>) -> Vec<serde_json::Value> {
    let mut messages = Vec::new();
    while let Ok(message) = heard.recv_timeout(Duration::from_millis(500)) {
        messages.push(message);
    }
    messages
}

/// Whether an update of this machine's server is pending, as
/// Configuration › App reads it.
#[cfg(unix)]
fn pending(cx: &mut TestAppContext) -> bool {
    cx.update(|cx| get(cx).unwrap().server_update_pending())
}

/// Whether Configuration › App is asking to confirm restarting this
/// machine's server.
#[cfg(unix)]
fn asking(cx: &mut TestAppContext) -> bool {
    cx.update(|cx| get(cx).unwrap().restart_server_asking())
}

/// Whether the older server running here updates by itself once nothing
/// runs, as Configuration › App says.
#[cfg(unix)]
fn retires_by_itself(cx: &mut TestAppContext) -> bool {
    cx.update(|cx| get(cx).unwrap().server_retires_when_idle())
}

/// This machine's server, older than the app, is reported as an update
/// pending (Configuration › App says so), and a server that isn't older
/// clears it.
#[cfg(unix)]
#[gpui_kit::test]
fn an_older_servers_update_is_pending_until_a_server_that_isnt_older_answers(
    cx: &mut TestAppContext,
) {
    let scratch = Scratch::new("machines-pending");
    start(&scratch, cx);
    cx.update(|cx| super::super::set_this_machine(MachineState::Connecting, cx));
    assert!(!pending(cx), "nothing reached yet");
    let this_machine = Saved::this_machine();
    // Older, and it retires itself when idle: it still runs this machine's
    // agents, so the update is pending.
    let older = json!({"type": "hello", "version": 1, "server": "0.1.29", "stopWhenIdle": true});
    let (connection, _heard) = recorded();
    cx.update(|cx| {
        super::super::reconnect_pending(&this_machine.fingerprint, connection, &older, cx)
    });
    assert!(pending(cx));

    // The server the app ships, once the older one has gone.
    let newer = json!({"type": "hello", "version": 1, "server": "0.1.30"});
    let (connection, _heard) = recorded();
    cx.update(|cx| {
        super::super::reconnect(&this_machine.fingerprint, Some(connection), &newer, cx)
    });
    assert!(!pending(cx));
}

/// Configuration › App offers the restart only while this machine's server
/// update is pending, and a server that isn't older takes the status and
/// the question away with it.
#[cfg(unix)]
#[gpui_kit::test]
fn the_server_restart_appears_only_while_the_update_is_pending(cx: &mut TestAppContext) {
    let scratch = Scratch::new("machines-restart-offer");
    start(&scratch, cx);
    cx.update(|cx| super::super::set_this_machine(MachineState::Connecting, cx));
    assert!(!pending(cx), "nothing reached yet");
    cx.update(ask_restart_server);
    assert!(
        !asking(cx),
        "no update is pending, so there is nothing to restart"
    );

    let this_machine = Saved::this_machine();
    let older = json!({"type": "hello", "version": 1, "server": "0.1.29"});
    let (connection, _heard) = recorded();
    cx.update(|cx| {
        super::super::reconnect_pending(&this_machine.fingerprint, connection, &older, cx)
    });
    assert!(pending(cx), "the older server is noted");
    assert!(!asking(cx), "the status shows before any question");
    cx.update(ask_restart_server);
    assert!(asking(cx), "the action asks for its confirmation");

    // The server the app ships answers once the older one has gone: no
    // update is pending any more, so the status and the question go.
    let newer = json!({"type": "hello", "version": 1, "server": "0.1.30"});
    let (connection, _heard) = recorded();
    cx.update(|cx| {
        super::super::reconnect(&this_machine.fingerprint, Some(connection), &newer, cx)
    });
    assert!(!pending(cx), "a server that isn't older answers");
    assert!(!asking(cx), "the question goes with the status");
}

/// Confirming sends exactly one plain `stop_server` to this machine's
/// server; cancelling sends nothing.
#[cfg(unix)]
#[gpui_kit::test]
fn confirming_restarts_this_machines_server_once_and_cancelling_stops_nothing(
    cx: &mut TestAppContext,
) {
    let scratch = Scratch::new("machines-restart-confirm");
    start(&scratch, cx);
    cx.update(|cx| super::super::set_this_machine(MachineState::Connecting, cx));
    let this_machine = Saved::this_machine();
    let older = json!({"type": "hello", "version": 1, "server": "0.1.29", "stopWhenIdle": true});
    let (connection, heard) = recorded();
    cx.update(|cx| {
        super::super::reconnect_pending(&this_machine.fingerprint, connection, &older, cx)
    });
    // What reaching its server asked for, before anything about a restart.
    let opening = hearing(&heard);
    assert!(
        opening
            .iter()
            .all(|message| message["type"] != "stop_server"),
        "{opening:?}"
    );

    cx.update(ask_restart_server);
    cx.update(cancel_restart_server);
    assert!(!asking(cx), "the question is answered");
    let cancelled = hearing(&heard);
    assert!(
        cancelled.is_empty(),
        "cancelling stops nothing: {cancelled:?}"
    );

    cx.update(|cx| {
        ask_restart_server(cx);
        restart_server(cx);
    });
    assert!(!asking(cx), "the question is answered");
    assert_eq!(
        hearing(&heard),
        [json!({"type": "stop_server"})],
        "one plain stop_server, which the server takes at once"
    );

    // Answering again asks the person again: nothing without the question.
    cx.update(restart_server);
    assert!(
        hearing(&heard).is_empty(),
        "no second stop_server without the confirmation"
    );
}

/// The restart is this machine's own: another machine's server never
/// receives a `stop_server` from it.
#[cfg(unix)]
#[gpui_kit::test]
fn another_machines_server_never_receives_the_restart(cx: &mut TestAppContext) {
    let scratch = Scratch::new("machines-restart-other");
    start(&scratch, cx);
    cx.update(|cx| super::super::set_this_machine(MachineState::Connecting, cx));
    let (other, other_heard) = recorded();
    let elsewhere = Saved {
        name: "studio".into(),
        host: "127.0.0.1".into(),
        port: free_port(),
        fingerprint: "SHA256:studio".into(),
    };
    let hello = json!({"type": "hello", "version": 1, "server": "0.1.30"});
    cx.update(|cx| super::super::serve_machine(elsewhere, other, &hello, Vec::new(), cx));

    let this_machine = Saved::this_machine();
    let older = json!({"type": "hello", "version": 1, "server": "0.1.29"});
    let (mine, mine_heard) = recorded();
    cx.update(|cx| super::super::reconnect_pending(&this_machine.fingerprint, mine, &older, cx));
    hearing(&mine_heard);
    cx.update(|cx| {
        ask_restart_server(cx);
        restart_server(cx);
    });
    assert_eq!(
        hearing(&mine_heard),
        [json!({"type": "stop_server"})],
        "this machine's server is the one restarted"
    );
    assert!(
        hearing(&other_heard).is_empty(),
        "another machine's server is never stopped from here"
    );
}

/// Which kind of older server runs here reaches the screen: one that
/// retires itself when idle, or one from before that only goes when it is
/// restarted.
#[cfg(unix)]
#[gpui_kit::test]
fn an_older_servers_retiring_capability_reaches_the_screen(cx: &mut TestAppContext) {
    let scratch = Scratch::new("machines-retires-idle");
    start(&scratch, cx);
    cx.update(|cx| super::super::set_this_machine(MachineState::Connecting, cx));
    let this_machine = Saved::this_machine();

    // One that says it retires itself when idle: its update goes by itself
    // once nothing runs.
    let retires = json!({"type": "hello", "version": 1, "server": "0.1.29", "stopWhenIdle": true});
    let (connection, _heard) = recorded();
    cx.update(|cx| {
        super::super::reconnect_pending(&this_machine.fingerprint, connection, &retires, cx)
    });
    assert!(pending(cx));
    assert!(
        retires_by_itself(cx),
        "it updates by itself once nothing runs"
    );

    // One from before that capability: it keeps running the previous
    // version until it is restarted.
    let never = json!({"type": "hello", "version": 1, "server": "0.1.29"});
    let (connection, _heard) = recorded();
    cx.update(|cx| {
        super::super::reconnect_pending(&this_machine.fingerprint, connection, &never, cx)
    });
    assert!(pending(cx));
    assert!(
        !retires_by_itself(cx),
        "one from before that never retires itself"
    );
}

/// Make host: the machine list kept by one machine, read and changed
/// through it. Its servers are played by the test over socket pairs.
#[cfg(unix)]
mod host_role {
    use super::super::super::make_host;
    use super::*;

    /// The next message of `kind` the app sent; `None` when none comes soon.
    fn sent(
        received: &std::sync::mpsc::Receiver<serde_json::Value>,
        kind: &str,
    ) -> Option<serde_json::Value> {
        let deadline = Instant::now() + Duration::from_secs(5);
        while let Some(left) = deadline.checked_duration_since(Instant::now()) {
            match received.recv_timeout(left) {
                Ok(message) if message["type"] == kind => return Some(message),
                Ok(_) => {}
                Err(_) => break,
            }
        }
        None
    }

    /// The server at ssh://me@`name`, connected, its `hello` saying it runs on
    /// `os`; what the app sends it comes on the receiver.
    fn server(
        name: &str,
        os: &str,
        cx: &mut TestAppContext,
    ) -> (Saved, std::sync::mpsc::Receiver<serde_json::Value>) {
        let address = remote_machines::SshAddress::parse(&format!("me@{name}")).unwrap();
        let saved = Saved::over_ssh(&address);
        let (connection, received) = recorded();
        let hello = json!({"type": "hello", "version": 1, "os": os});
        cx.update(|cx| {
            super::super::super::serve_machine(saved.clone(), connection, &hello, Vec::new(), cx)
        });
        (saved, received)
    }

    /// Save `list` as this computer's machines, as an add would have.
    fn save_machines(scratch: &Scratch, list: &[Saved]) {
        std::fs::create_dir_all(scratch.0.join("remote")).unwrap();
        std::fs::write(
            scratch.0.join("remote/machines.json"),
            remote_machines::to_text(list),
        )
        .unwrap();
    }

    fn host(cx: &mut TestAppContext) -> Option<String> {
        cx.update(|cx| get(cx).unwrap().host().map(str::to_string))
    }

    /// `saved`'s server says `answer` to the app.
    fn answer(saved: &Saved, answer: serde_json::Value, cx: &mut TestAppContext) {
        cx.update(|cx| super::super::super::machines::route(&saved.fingerprint, &answer, cx));
    }

    #[gpui_kit::test]
    fn making_a_machine_host_gives_it_the_list_and_the_previous_host_steps_down(
        cx: &mut TestAppContext,
    ) {
        let scratch = Scratch::new("machines-make-host");
        start(&scratch, cx);
        let (alpha, from_alpha) = server("alpha", "linux", cx);
        let (beta, from_beta) = server("beta", "macos", cx);
        save_machines(&scratch, &[alpha.clone(), beta.clone()]);
        let list = serde_json::to_value([&alpha, &beta]).unwrap();

        cx.update(|cx| make_host(&beta.fingerprint, cx)).unwrap();
        let made = sent(&from_beta, "make_host").expect("make_host to beta");
        assert_eq!(made["machines"], list);
        // The host once its server says it keeps the list.
        assert_eq!(host(cx), None);
        let kept = json!({"type": "machines", "host": true, "machines": list});
        answer(&beta, kept.clone(), cx);
        assert_eq!(host(cx), Some(beta.fingerprint.clone()));

        // Another one made host: beta steps down, pointing to it.
        cx.update(|cx| make_host(&alpha.fingerprint, cx)).unwrap();
        assert_eq!(
            sent(&from_alpha, "make_host").expect("make_host to alpha")["machines"],
            list
        );
        answer(&alpha, kept, cx);
        let step_down = sent(&from_beta, "step_down").expect("step_down to beta");
        assert_eq!(step_down["host"], "ssh://me@alpha");
        assert_eq!(host(cx), Some(alpha.fingerprint.clone()));

        // Beta refusing to step down is said, not dropped.
        let why = "unknown message type \"step_down\"";
        answer(
            &beta,
            json!({"type": "error", "id": step_down["id"], "message": why}),
            cx,
        );
        let error = cx.update(|cx| get(cx).unwrap().machines_error().map(str::to_string));
        assert_eq!(
            error,
            Some(format!("beta didn't step down as the host: {why}"))
        );
    }

    /// This machine made host while it has no address the other computers
    /// reach (not on the tailnet): the previous host isn't sent a bare
    /// host name to step down to, and the person is told why.
    #[gpui_kit::test]
    fn this_machine_made_host_off_the_tailnet_says_the_previous_host_stays(
        cx: &mut TestAppContext,
    ) {
        let scratch = Scratch::new("machines-host-here");
        start(&scratch, cx);
        let (here, from_here) = recorded();
        cx.update(|cx| super::super::super::serve_this_machine(here, Vec::new(), cx));
        let (beta, from_beta) = server("beta", "linux", cx);
        save_machines(&scratch, std::slice::from_ref(&beta));
        cx.update(|cx| make_host(&beta.fingerprint, cx)).unwrap();
        let made = sent(&from_beta, "make_host").expect("make_host to beta");
        let kept = json!({"type": "machines", "host": true, "machines": made["machines"]});
        answer(&beta, kept.clone(), cx);

        let here = remote_machines::THIS_MACHINE;
        cx.update(|cx| make_host(here, cx)).unwrap();
        sent(&from_here, "make_host").expect("make_host to this machine");
        cx.update(|cx| super::super::super::machines::route(here, &kept, cx));
        assert_eq!(host(cx).as_deref(), Some(here));
        assert_eq!(sent(&from_beta, "step_down"), None);
        let error = cx.update(|cx| get(cx).unwrap().machines_error().map(str::to_string));
        assert_eq!(
            error,
            Some(
                "beta wasn't told to step down: this machine has no tailnet address your \
                 other computers reach it at. Switch on Reachable from the tailnet, then \
                 Make host again."
                    .to_string()
            )
        );
    }

    /// A computer with its own machines takes a host another computer made
    /// (its `hello` says so): its machines stay, and the host gets the
    /// union.
    #[gpui_kit::test]
    fn a_computer_that_takes_a_host_keeps_its_machines_and_the_host_gets_them(
        cx: &mut TestAppContext,
    ) {
        let scratch = Scratch::new("machines-take-host");
        start(&scratch, cx);
        let (home, _) = server("home", "linux", cx);
        let mine = Saved {
            name: "mine".into(),
            host: "127.0.0.1".into(),
            port: free_port(),
            fingerprint: "SHA256:mine".into(),
        };
        save_machines(&scratch, &[home.clone(), mine.clone()]);
        assert_eq!(host(cx), None);

        let (connection, from_home) = recorded();
        let hello = json!({"type": "hello", "version": 1, "os": "linux", "host": true});
        cx.update(|cx| {
            super::super::super::machines::reconnect(
                &home.fingerprint,
                Some(connection),
                &hello,
                cx,
            )
        });
        assert_eq!(host(cx), Some(home.fingerprint.clone()));
        sent(&from_home, "machines").expect("the host asked for its list");
        let far = Saved {
            name: "far".into(),
            host: "127.0.0.1".into(),
            port: free_port(),
            fingerprint: "SHA256:far".into(),
        };
        let theirs = serde_json::to_value([&home, &far]).unwrap();
        answer(
            &home,
            json!({"type": "machines", "host": true, "machines": theirs}),
            cx,
        );
        let union = [home.clone(), far.clone(), mine.clone()];
        assert_eq!(saved(&scratch), union);
        let put = sent(&from_home, "put_machines").expect("the union to the host");
        assert_eq!(put["machines"], serde_json::to_value(&union).unwrap());
    }

    /// A machine added while the host is unreachable reaches the host once
    /// it is back, instead of being dropped by the list it sends.
    #[gpui_kit::test]
    fn an_add_made_while_the_host_is_unreachable_reaches_it_on_reconnect(cx: &mut TestAppContext) {
        let scratch = Scratch::new("machines-add-offline");
        start(&scratch, cx);
        let (home, from_home) = server("home", "linux", cx);
        save_machines(&scratch, std::slice::from_ref(&home));
        cx.update(|cx| make_host(&home.fingerprint, cx)).unwrap();
        let made = sent(&from_home, "make_host").expect("make_host");
        let theirs = json!({"type": "machines", "host": true, "machines": made["machines"]});
        answer(&home, theirs.clone(), cx);
        assert_eq!(host(cx), Some(home.fingerprint.clone()));

        // The host is unreachable while a machine is added here.
        let hello = json!({"type": "hello", "version": 1, "os": "linux", "host": true});
        cx.update(|cx| {
            super::super::super::machines::reconnect(&home.fingerprint, None, &hello, cx)
        });
        let other = Other::new(&scratch, "studio");
        assert_eq!(add(&other.link(), cx), None);
        let studio = saved(&scratch)[1].clone();
        assert_eq!(studio.fingerprint, other.host.identity().fingerprint());

        // Back: its list lacks the new machine, which stays and is sent.
        let (connection, from_home) = recorded();
        cx.update(|cx| {
            super::super::super::machines::reconnect(
                &home.fingerprint,
                Some(connection),
                &hello,
                cx,
            )
        });
        sent(&from_home, "machines").expect("the host asked for its list");
        answer(&home, theirs, cx);
        assert_eq!(saved(&scratch), [home.clone(), studio.clone()]);
        let put = sent(&from_home, "put_machines").expect("the add to the host");
        assert_eq!(
            put["machines"],
            serde_json::to_value([&home, &studio]).unwrap()
        );
    }

    #[gpui_kit::test]
    fn a_server_that_refuses_make_host_leaves_the_host_and_says_why(cx: &mut TestAppContext) {
        let scratch = Scratch::new("machines-host-refused");
        start(&scratch, cx);
        let (alpha, from_alpha) = server("alpha", "linux", cx);
        let (beta, from_beta) = server("beta", "macos", cx);
        save_machines(&scratch, &[alpha.clone(), beta.clone()]);
        cx.update(|cx| make_host(&alpha.fingerprint, cx)).unwrap();
        let made = sent(&from_alpha, "make_host").expect("make_host to alpha");
        let kept = json!({"type": "machines", "host": true, "machines": made["machines"]});
        answer(&alpha, kept, cx);
        assert_eq!(host(cx), Some(alpha.fingerprint.clone()));

        // An older server doesn't know Make host.
        cx.update(|cx| make_host(&beta.fingerprint, cx)).unwrap();
        let made = sent(&from_beta, "make_host").expect("make_host to beta");
        let why = "unknown message type \"make_host\"";
        answer(
            &beta,
            json!({"type": "error", "id": made["id"], "message": why}),
            cx,
        );
        assert_eq!(host(cx), Some(alpha.fingerprint.clone()));
        assert_eq!(sent(&from_alpha, "step_down"), None);
        let error = cx.update(|cx| get(cx).unwrap().machines_error().map(str::to_string));
        assert_eq!(error, Some(format!("beta couldn't become the host: {why}")));
    }

    #[gpui_kit::test]
    fn once_a_machine_is_host_the_list_is_read_and_written_through_it(cx: &mut TestAppContext) {
        use pi_rpc::remote::relay::{self as wire, MachineList};

        let scratch = Scratch::new("machines-through-host");
        start(&scratch, cx);
        let (home, from_home) = server("home", "linux", cx);
        save_machines(&scratch, std::slice::from_ref(&home));
        cx.update(|cx| make_host(&home.fingerprint, cx)).unwrap();
        sent(&from_home, "make_host").expect("make_host");

        // Another computer added a machine there: it shows and is kept here.
        let far = Saved {
            name: "far".into(),
            host: "127.0.0.1".into(),
            port: free_port(),
            fingerprint: "SHA256:far".into(),
        };
        let listed = |machines: &[&Saved]| {
            wire::machine_list(&MachineList {
                host: true,
                moved: None,
                machines: machines
                    .iter()
                    .map(|saved| serde_json::to_value(saved).unwrap())
                    .collect(),
            })
        };
        cx.update(|cx| {
            super::super::super::machines::route(&home.fingerprint, &listed(&[&home, &far]), cx)
        });
        let names = |cx: &mut TestAppContext| {
            cx.update(|cx| {
                let machines = get(cx).unwrap().machines();
                machines
                    .iter()
                    .map(|m| m.saved.name.clone())
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(names(cx), ["home", "far"]);
        assert_eq!(saved(&scratch), [home.clone(), far.clone()]);

        // A change here goes to the host.
        cx.update(|cx| rename_machine(&far.fingerprint, "Far", cx))
            .unwrap();
        let put = sent(&from_home, "put_machines").expect("put_machines to the host");
        assert_eq!(put["machines"][1]["name"], "Far");

        // Gone from the host's list: gone here too.
        cx.update(|cx| {
            super::super::super::machines::route(&home.fingerprint, &listed(&[&home]), cx)
        });
        assert_eq!(names(cx), ["home"]);
        assert_eq!(saved(&scratch), [home]);
    }

    #[gpui_kit::test]
    fn a_windows_machine_is_not_offered_as_host(cx: &mut TestAppContext) {
        let scratch = Scratch::new("machines-windows-host");
        start(&scratch, cx);
        let (pc, from_pc) = server("pc", "windows", cx);
        save_machines(&scratch, std::slice::from_ref(&pc));
        cx.update(|cx| {
            assert_eq!(
                get(cx).unwrap().machines()[0].host_offer(),
                remote_machines::HostOffer::Windows
            )
        });
        assert!(cx.update(|cx| make_host(&pc.fingerprint, cx)).is_err());
        assert_eq!(sent(&from_pc, "make_host"), None);
        assert_eq!(host(cx), None);
    }
}

/// Where a remote tab's Git runs: on its machine, in its session's folder
/// there, only when that machine's server says it runs exec and listed the
/// folder; an older server keeps the tab conversation-only.
#[cfg(unix)]
#[gpui_kit::test]
fn a_remote_tabs_git_runs_on_its_machine_only_when_its_server_runs_exec(cx: &mut TestAppContext) {
    use super::super::{SessionRef, serve_machine, session_folder};
    use pi_rpc::remote::relay::SessionInfo;

    let scratch = Scratch::new("machines-exec");
    start(&scratch, cx);
    let mut app = SessionInfo::named("s1", "app");
    app.cwd = Some("/home/me/app".into());
    let unlisted = SessionInfo::named("s2", "new");
    let served = |host: &str, hello: serde_json::Value, cx: &mut TestAppContext| {
        let address = remote_machines::SshAddress::parse(&format!("me@{host}")).unwrap();
        let saved = Saved::over_ssh(&address);
        let (ours, _theirs) = std::os::unix::net::UnixStream::pair().unwrap();
        let connection = Connection::plain(pi_rpc::remote::Stream::Unix(ours), "here".into());
        let sessions = vec![app.clone(), unlisted.clone()];
        let kept = saved.clone();
        cx.update(|cx| serve_machine(kept, connection.unwrap(), &hello, sessions, cx));
        saved
    };
    let new = served(
        "new",
        json!({"type": "hello", "version": 1, "exec": true}),
        cx,
    );
    let old = served("old", json!({"type": "hello", "version": 1}), cx);
    let at = |saved: &Saved, session: &str| SessionRef {
        machine: saved.fingerprint.clone(),
        machine_name: saved.name.clone(),
        session: session.into(),
        title: session.into(),
    };
    cx.update(|cx| {
        let there = session_folder(&at(&new, "s1"), cx).expect("its machine runs it");
        assert_eq!(there.path(), std::path::Path::new("/home/me/app"));
        let machine = there.machine().unwrap();
        assert_eq!(machine.fingerprint(), new.fingerprint);
        assert_eq!(machine.name(), new.name);
        assert_eq!(
            session_folder(&at(&new, "s2"), cx),
            None,
            "no folder listed"
        );
        assert_eq!(
            session_folder(&at(&old, "s1"), cx),
            None,
            "a server without exec"
        );
    });
}

/// A remote tab's git after its machine reconnects goes over the new
/// connection and gets its answer; when that connection drops too, a git
/// still waiting fails at once saying so, never waiting out its time.
#[cfg(unix)]
#[gpui_kit::test]
fn a_remote_tabs_git_after_a_reconnect_is_answered_and_fails_at_once_when_it_drops(
    cx: &mut TestAppContext,
) {
    use super::super::machines::reconnect;
    use super::super::{SessionRef, serve_machine, session_folder};
    use pi_rpc::remote::Stream;
    use pi_rpc::remote::relay::{self as wire, ExecOutput, SessionInfo};
    use std::os::unix::net::UnixStream;

    let scratch = Scratch::new("machines-exec-reconnect");
    start(&scratch, cx);
    let saved = Saved::over_ssh(&remote_machines::SshAddress::parse("me@studio").unwrap());
    let mut app = SessionInfo::named("s1", "app");
    app.cwd = Some("/home/me/app".into());
    let hello = json!({"type": "hello", "version": 1, "exec": true});
    let (ours, _theirs) = UnixStream::pair().unwrap();
    let first = Connection::plain(Stream::Unix(ours), "here".into()).unwrap();
    cx.update(|cx| serve_machine(saved.clone(), first, &hello, vec![app], cx));

    // Its connection drops, and it is back over another one.
    let (ours, theirs) = UnixStream::pair().unwrap();
    let again = Connection::plain(Stream::Unix(ours), "studio".into()).unwrap();
    let far = Connection::plain(Stream::Unix(theirs), "app".into()).unwrap();
    cx.update(|cx| reconnect(&saved.fingerprint, Some(again), &hello, cx));
    let at = SessionRef {
        machine: saved.fingerprint.clone(),
        machine_name: saved.name.clone(),
        session: "s1".into(),
        title: "app".into(),
    };
    let there = cx
        .update(|cx| session_folder(&at, cx))
        .expect("its machine runs git");
    let git = |there: &crate::features::backend::Folder| {
        let there = there.clone();
        std::thread::spawn(move || crate::features::git::run(&there, &["status"]))
    };
    let incoming = far.incoming();
    let exec_sent = || {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(message) = incoming.try_recv()
                && message["type"] == "exec"
            {
                return message["id"].as_str().unwrap().to_string();
            }
            assert!(Instant::now() < deadline, "no exec reached the machine");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    let ended = |running: std::thread::JoinHandle<Result<String, String>>,
                 cx: &mut TestAppContext| {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !running.is_finished() {
            assert!(Instant::now() < deadline, "git got no answer in 5 s");
            tick(cx);
        }
        running.join().unwrap()
    };

    let running = git(&there);
    let id = exec_sent();
    let clean = ExecOutput {
        code: Some(0),
        stdout: "clean\n".into(),
        stderr: String::new(),
        truncated: false,
    };
    far.send(&wire::exec_result(&id, &clean)).unwrap();
    assert_eq!(ended(running, cx), Ok("clean\n".to_string()));

    // The exec reached the machine; then this connection drops too.
    let running = git(&there);
    exec_sent();
    drop(incoming);
    drop(far);
    assert_eq!(
        ended(running, cx),
        Err(format!(
            "{}: the connection to the machine was lost",
            saved.name
        ))
    );
}
