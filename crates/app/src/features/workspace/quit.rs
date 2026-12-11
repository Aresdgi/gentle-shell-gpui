//! Quitting (⌘Q / Ctrl+Q, the menu, the window's close button) asks first
//! when it would interrupt work ([`Running`]): agents at work or waiting
//! for an answer, subagents, background jobs, commands running in
//! terminals, unsaved files. An agent at work or waiting in this machine's
//! server keeps running without the app: the question says so, and where
//! to stop it. Otherwise the app quits at once, as before.
//!
//! "Restart now" in Configuration → App asks the same way, about what a
//! restart would lose only: the agents that run inside the app and the
//! commands in its terminals. The agents in this machine's server go on
//! through the restart, so they are not part of the question.

use crate::features::terminal::TerminalView;
use gentle_core::quit::{Leaving, Running};

use super::*;
use crate::features::app_update;
use crate::shared::language;

/// The question is up: another ⌘Q doesn't stack a second one.
struct Asking(bool);

impl Global for Asking {}

impl Workspace {
    /// What leaving now would interrupt or lose, in every workspace.
    fn running_work(&self, cx: &App) -> Running {
        let mut running = Running::default();
        if self
            .floating_terminal
            .as_ref()
            .is_some_and(|float| float.view.read(cx).running_command())
        {
            running.terminals += 1;
        }
        for (id, pane) in &self.panes {
            if pane
                .item
                .unsaved
                .as_ref()
                .is_some_and(|unsaved| unsaved(cx))
            {
                running.unsaved += 1;
            }
            if let Ok(terminal) = pane.item.view.clone().downcast::<TerminalView>()
                && terminal.read(cx).running_command()
            {
                running.terminals += 1;
            }
            // A canvas's agent floats in it instead of being the pane's.
            let agent = pane.session.clone().or_else(|| {
                self.canvas_view(*id)
                    .and_then(|canvas| canvas.read(cx).agent_session())
            });
            if let Some(agent) = agent {
                let agent = agent.read(cx);
                let busy = agent.needs_you() || agent.is_running() || agent.is_running_shell();
                if agent.served().is_some() {
                    // It goes on in the server.
                    running.continuing += usize::from(busy);
                } else {
                    if agent.needs_you() {
                        running.agents_waiting += 1;
                    } else if busy {
                        running.agents_working += 1;
                    }
                    let resources = agent.resources();
                    running.subagents += resources.agents_running;
                    running.jobs += resources.jobs_running;
                }
            }
        }
        running
    }

    /// Quit now, or ask first when that would interrupt work.
    pub fn request_quit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.may_close(window, cx) {
            cx.quit();
        }
    }

    /// "Restart now" in Configuration → App: come back on the installed
    /// update. It asks first when that would interrupt work; cancelling
    /// leaves the update installed and ready, and starts nothing.
    pub(super) fn request_restart(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.may_restart_to_update(window, cx) {
            app_update::restart(cx);
        }
    }

    /// Configuration → App's "Restart now", dispatched with the window that
    /// clicked it: the workspace it shows knows what a restart would stop.
    pub(super) fn on_restart_to_update(
        &mut self,
        _: &RestartToUpdate,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.request_restart(window, cx);
    }

    /// The window's close button: whether it may close now (and the app
    /// quit). When work would stop it asks instead, and quits on
    /// "Quit anyway"; when only agents in the server go on, it says so and
    /// quits on "Quit".
    pub fn may_close(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        self.may_leave(Leaving::Quit, window, cx)
    }

    /// The update's "Restart now": whether the app may restart now. It asks
    /// instead when the restart would stop something.
    fn may_restart_to_update(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        self.may_leave(Leaving::Restart, window, cx)
    }

    /// Leaving now, or the question it needs first.
    fn may_leave(&mut self, leaving: Leaving, window: &mut Window, cx: &mut Context<Self>) -> bool {
        let running = self.running_work(cx);
        let Some(description) = running.warning_leaving(leaving) else {
            return true;
        };
        let (title, ok, variant) = match leaving {
            // Only agents that go on in the server: it says so and quits.
            Leaving::Quit if !running.interrupts() => (
                "workspace.quit.title",
                "workspace.quit.ok_continuing",
                ButtonVariant::Primary,
            ),
            Leaving::Quit => (
                "workspace.quit.title",
                "workspace.quit.ok",
                ButtonVariant::Danger,
            ),
            Leaving::Restart => (
                "workspace.quit.title_restart",
                "workspace.quit.ok_restart",
                ButtonVariant::Danger,
            ),
        };
        let asking = cx.try_global::<Asking>().is_some_and(|asking| asking.0);
        // A question closed by something other than its buttons left the
        // flag set: no dialog up means it isn't asking any more.
        if asking && window.has_active_dialog(cx) {
            return false;
        }
        cx.set_global(Asking(true));
        window.open_alert_dialog(cx, move |alert, _, cx| {
            alert
                .title(language::text(cx, title))
                .description(description.clone())
                .ok_text(language::text(cx, ok))
                .ok_variant(variant)
                .show_cancel(true)
                .on_ok(move |_, _, cx| {
                    match leaving {
                        Leaving::Quit => cx.quit(),
                        Leaving::Restart => app_update::restart(cx),
                    }
                    true
                })
                .on_close(|_, _, cx| cx.set_global(Asking(false)))
        });
        false
    }
}

#[cfg(test)]
mod tests {
    use gentle_core::quit::Leaving;
    use gpui_kit::TestAppContext;
    use gpui_kit::component::WindowExt as _;

    use crate::features::app_update;
    use crate::features::workspace::RestartToUpdate;

    use super::super::view::tests::{isolated_with_shell, wait_for_shell_output, workspace_window};

    /// Configuration → App's "Restart now", dispatched as its button does.
    fn restart_now(window: &mut gpui_kit::Window, cx: &mut gpui_kit::App) {
        window.dispatch_action(Box::new(RestartToUpdate), cx);
    }

    /// With nothing to lose the update restarts at once, no question asked.
    /// The agents in this machine's server go on through the restart, so
    /// alone they are nothing to lose (`gentle_core::quit` says why).
    #[gpui::test]
    fn the_update_restart_goes_at_once_when_nothing_would_be_lost(cx: &mut TestAppContext) {
        let (ws, mut cx) = workspace_window(cx);
        let restarts = cx.update(|_, cx| app_update::installed_for_test(cx));
        cx.update(|window, cx| {
            ws.update(cx, |ws, cx| ws.focus_active(window, cx));
            let _ = window.draw(cx);
            restart_now(window, cx);
            assert!(
                !window.has_active_dialog(cx),
                "nothing would be lost: no question"
            );
        });
        assert_eq!(restarts.get(), 1, "the relaunch was requested at once");
    }

    /// A command running in a local terminal — the floating one included —
    /// is what the update's restart would stop: it asks, says so, and starts
    /// nothing unless the person agrees. Cancelling leaves the update
    /// installed and ready; confirming requests the relaunch once.
    #[cfg(unix)]
    #[gpui::test]
    fn the_update_restart_asks_about_a_command_in_a_local_terminal(cx: &mut TestAppContext) {
        if isolated_with_shell(
            "features::workspace::quit::tests::the_update_restart_asks_about_a_command_in_a_local_terminal",
            true,
        ) {
            return;
        }
        cx.executor().allow_parking();
        let (ws, mut cx) = workspace_window(cx);
        let restarts = cx.update(|_, cx| app_update::installed_for_test(cx));
        cx.update(|window, cx| {
            crate::app::bind_keys(cx);
            ws.update(cx, |ws, cx| ws.focus_active(window, cx));
            let _ = window.draw(cx);
        });
        // The floating terminal, with a command of its own at the prompt.
        cx.simulate_keystrokes("ctrl-`");
        cx.update(|window, cx| {
            let _ = window.draw(cx);
        });
        cx.run_until_parked();
        cx.simulate_input("/bin/sh -c 'printf busy > \"$TMPDIR/job-ready\"; read answer'");
        cx.simulate_keystrokes("enter");
        wait_for_shell_output("job-ready", "busy");
        let warning = cx.update(|_, cx| {
            ws.read(cx)
                .running_work(cx)
                .warning_leaving(Leaving::Restart)
        });
        assert_eq!(
            warning.as_deref(),
            Some("Restarting stops 1 command running in a terminal."),
            "the question names the command it would stop"
        );
        // It asks first, and starts nothing until the answer.
        cx.update(|window, cx| {
            ws.update(cx, |ws, cx| ws.request_restart(window, cx));
            assert!(window.has_active_dialog(cx), "a running command: ask");
        });
        draw_dialog(&mut cx);
        assert_eq!(restarts.get(), 0, "nothing starts before the answer");
        // Cancel (Escape): the update stays installed and ready, and
        // nothing starts.
        cx.simulate_keystrokes("escape");
        assert!(!dialog_up(&mut cx), "the question closed");
        assert_eq!(restarts.get(), 0, "cancelling starts nothing");
        assert!(
            cx.update(|_, cx| matches!(app_update::status(cx), app_update::Status::Ready { .. })),
            "the update is still installed and waiting"
        );
        // Ask again and agree: the relaunch is requested once.
        cx.update(|window, cx| {
            ws.update(cx, |ws, cx| ws.request_restart(window, cx));
        });
        draw_dialog(&mut cx);
        cx.simulate_keystrokes("enter");
        assert_eq!(restarts.get(), 1, "confirming requests the relaunch once");
        assert!(!dialog_up(&mut cx), "the question closes on its answer");
    }

    /// Settles a question just opened: it is mounted and holds the keyboard,
    /// so Enter and Escape reach it.
    fn draw_dialog(cx: &mut gpui_kit::VisualTestContext) {
        cx.run_until_parked();
        for _ in 0..2 {
            cx.update(|window, cx| {
                let _ = window.draw(cx);
            });
        }
    }

    /// Whether a question is up, once the dialog above caught up.
    fn dialog_up(cx: &mut gpui_kit::VisualTestContext) -> bool {
        cx.run_until_parked();
        cx.update(|window, cx| {
            let _ = window.draw(cx);
            window.has_active_dialog(cx)
        })
    }
}
