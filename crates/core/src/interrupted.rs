//! The turn a server cut: the notice a tab shows about it, and what makes it
//! go. The mark belongs to the session's server, which knows a turn was
//! running when it was saved and whether anyone has resumed it since; a tab
//! only remembers what it heard and what it did about it.

/// A tab's view of its session's interrupted turn: shown until this tab
/// resumed it, or something else answered it, or another turn started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Interrupted {
    /// The session's server holds a turn that was cut and nobody has resumed
    /// it (its snapshot's `interrupted`).
    marked: bool,
    /// Something answered that turn since: the tab's resume, a message sent
    /// from here, or a turn started anywhere.
    answered: bool,
}

impl Interrupted {
    /// What the session's server says. A session that holds no cut turn
    /// forgets what answered the last one, so a turn cut later shows again.
    pub fn marked(&mut self, marked: bool) {
        self.marked = marked;
        if !marked {
            self.answered = false;
        }
    }

    /// Whether the notice shows: a cut turn nothing has answered yet.
    pub fn showing(&self) -> bool {
        self.marked && !self.answered
    }

    /// The cut turn was answered: resumed from here, or someone said
    /// something else, or a turn started. The notice goes, and a snapshot of
    /// the same turn doesn't bring it back.
    pub fn answered(&mut self) {
        self.answered = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cut_turn_shows_until_it_is_answered() {
        let mut interrupted = Interrupted::default();
        assert!(!interrupted.showing(), "nothing was cut");
        interrupted.marked(true);
        assert!(interrupted.showing());
        interrupted.answered();
        assert!(!interrupted.showing(), "answered, so it is no news");
        // The server still holds the turn (another client may not have
        // answered it): this tab doesn't repeat itself.
        interrupted.marked(true);
        assert!(!interrupted.showing());
    }

    #[test]
    fn a_turn_cut_later_shows_again() {
        let mut interrupted = Interrupted::default();
        interrupted.marked(true);
        interrupted.answered();
        // Resumed: the session holds no cut turn until another is cut.
        interrupted.marked(false);
        assert!(!interrupted.showing());
        interrupted.marked(true);
        assert!(interrupted.showing(), "a new cut is news again");
    }

    #[test]
    fn answered_before_marked_is_remembered() {
        // A message sent while the snapshot was on its way: the mark that
        // arrives after it is about a turn that is being answered.
        let mut interrupted = Interrupted::default();
        interrupted.answered();
        interrupted.marked(true);
        assert!(!interrupted.showing());
    }
}
