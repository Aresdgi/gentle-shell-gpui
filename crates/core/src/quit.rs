//! Quitting while work is running: what would stop, and how the question
//! before quitting says it. Quitting stops every agent tab's backend that
//! runs in the app with its subagents and background jobs (SIGTERM, then
//! its process group; on Windows its process tree and the job object) and
//! closes every terminal's shell with what runs in it. An agent that runs
//! in this machine's server keeps running: the question says so.
//!
//! Restarting onto an installed update asks the same question about what it
//! would lose only: it never stops the agents in this machine's server, so
//! they are not part of it.

/// What ends the app: quitting it, or restarting it onto an update that
/// waits. A restart keeps this machine's server running, so the agents in it
/// go on and are not part of the question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Leaving {
    Quit,
    Restart,
}

impl Leaving {
    /// How the question says what is about to happen.
    fn ing(self) -> &'static str {
        match self {
            Leaving::Quit => "Quitting",
            Leaving::Restart => "Restarting",
        }
    }
}

/// What quitting, or restarting onto an update, would interrupt or lose,
/// across every workspace.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Running {
    /// Agents in the middle of a turn (a `!command` included).
    pub agents_working: usize,
    /// Agents waiting for an answer to one of their questions.
    pub agents_waiting: usize,
    /// Subagents still running.
    pub subagents: usize,
    /// Background jobs still running.
    pub jobs: usize,
    /// Terminals with a command running at their prompt.
    pub terminals: usize,
    /// Files with edits not saved.
    pub unsaved: usize,
    /// Agents at work or waiting in this machine's server: they go on.
    pub continuing: usize,
}

impl Running {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Whether quitting stops or loses anything (not only agents that go
    /// on in the server).
    pub fn interrupts(&self) -> bool {
        Self {
            continuing: 0,
            ..*self
        } != Self::default()
    }

    /// The question's text; none when quitting interrupts nothing and no
    /// agent goes on working.
    pub fn warning(&self) -> Option<String> {
        self.warning_leaving(Leaving::Quit)
    }

    /// The question's text for `leaving`; none when it would lose nothing.
    /// A restart drops the agents that go on in this machine's server: it
    /// does not stop them, so it never asks about them, and alone they are
    /// no reason to ask at all.
    pub fn warning_leaving(&self, leaving: Leaving) -> Option<String> {
        let running = match leaving {
            Leaving::Quit => *self,
            Leaving::Restart => Self {
                continuing: 0,
                ..*self
            },
        };
        if running.is_empty() {
            return None;
        }
        let stops: Vec<String> = [
            (running.agents_working, "agent at work", "agents at work"),
            (
                running.agents_waiting,
                "agent waiting for your answer",
                "agents waiting for your answer",
            ),
            (running.subagents, "subagent", "subagents"),
            (running.jobs, "background job", "background jobs"),
            (
                running.terminals,
                "command running in a terminal",
                "commands running in terminals",
            ),
        ]
        .into_iter()
        .filter(|(n, ..)| *n > 0)
        .map(|(n, one, many)| format!("{n} {}", if n == 1 { one } else { many }))
        .collect();
        let mut sentences = Vec::new();
        if !stops.is_empty() {
            sentences.push(format!("{} stops {}.", leaving.ing(), join(&stops)));
        }
        if running.unsaved > 0 {
            let files = if running.unsaved == 1 {
                "file"
            } else {
                "files"
            };
            sentences.push(format!(
                "Unsaved edits in {} {files} are lost.",
                running.unsaved
            ));
        }
        if running.agents_working + running.agents_waiting + running.subagents + running.jobs > 0 {
            sentences.push("Conversations stay on disk.".to_string());
        }
        if running.continuing > 0 {
            // Closing a tab ends its agent: its server keeps it a few
            // minutes first, so reopening the tab brings it back. Only a
            // quit gets here: a restart drops them above.
            sentences.push(if running.continuing == 1 {
                "1 agent keeps working on this computer after you quit. To stop it, close its \
                 tab."
                    .to_string()
            } else {
                format!(
                    "{} agents keep working on this computer after you quit. To stop them, \
                     close their tabs.",
                    running.continuing
                )
            });
        }
        Some(sentences.join(" "))
    }
}

/// "a", "a and b", "a, b and c".
fn join(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_running_asks_nothing() {
        assert_eq!(Running::default().warning(), None);
    }

    /// A restart leaves this machine's server running: the agents in it go
    /// on, so alone they never raise the question. Quitting still says so.
    #[test]
    fn a_restart_asks_nothing_for_the_agents_that_go_on_in_the_server() {
        let going_on = Running {
            continuing: 2,
            ..Running::default()
        };
        assert_eq!(going_on.warning_leaving(Leaving::Restart), None);
        assert_eq!(
            going_on.warning_leaving(Leaving::Quit).as_deref(),
            Some(
                "2 agents keep working on this computer after you quit. To stop them, close \
                 their tabs."
            )
        );
    }

    /// A restart asks about what it would stop — agents and commands that
    /// run inside the app — and never about the ones that go on.
    #[test]
    fn a_restart_names_what_it_would_stop_and_not_the_agents_that_go_on() {
        let running = Running {
            agents_working: 2,
            agents_waiting: 1,
            subagents: 3,
            jobs: 1,
            terminals: 1,
            unsaved: 1,
            continuing: 2,
        };
        assert_eq!(
            running.warning_leaving(Leaving::Restart).as_deref(),
            Some(
                "Restarting stops 2 agents at work, 1 agent waiting for your answer, 3 \
                 subagents, 1 background job and 1 command running in a terminal. Unsaved edits \
                 in 1 file are lost. Conversations stay on disk."
            )
        );
    }

    #[test]
    fn the_warning_names_everything_that_stops() {
        let running = Running {
            agents_working: 2,
            agents_waiting: 1,
            subagents: 3,
            jobs: 1,
            terminals: 1,
            unsaved: 0,
            continuing: 0,
        };
        assert_eq!(
            running.warning().as_deref(),
            Some(
                "Quitting stops 2 agents at work, 1 agent waiting for your answer, 3 subagents, \
                 1 background job and 1 command running in a terminal. Conversations stay on disk."
            )
        );
    }

    #[test]
    fn terminals_and_unsaved_files_alone_say_nothing_of_conversations() {
        let running = Running {
            terminals: 2,
            unsaved: 1,
            ..Running::default()
        };
        assert_eq!(
            running.warning().as_deref(),
            Some(
                "Quitting stops 2 commands running in terminals. Unsaved edits in 1 file are lost."
            )
        );
        let unsaved = Running {
            unsaved: 3,
            ..Running::default()
        };
        assert_eq!(
            unsaved.warning().as_deref(),
            Some("Unsaved edits in 3 files are lost.")
        );
    }

    #[test]
    fn agents_in_the_server_are_said_to_go_on_and_interrupt_nothing() {
        let going_on = Running {
            continuing: 2,
            ..Running::default()
        };
        assert!(!going_on.interrupts());
        assert_eq!(
            going_on.warning().as_deref(),
            Some(
                "2 agents keep working on this computer after you quit. To stop them, close \
                 their tabs."
            )
        );
        let both = Running {
            terminals: 1,
            continuing: 1,
            ..Running::default()
        };
        assert!(both.interrupts());
        assert_eq!(
            both.warning().as_deref(),
            Some(
                "Quitting stops 1 command running in a terminal. 1 agent keeps working on \
                 this computer after you quit. To stop it, close its tab."
            )
        );
    }
}
