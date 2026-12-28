//! The log as a test reads it. `server/tests/agent_service/` has the JSON of the real program.

use std::io;
use std::sync::{Arc, Mutex, Once};

use tracing::subscriber::{DefaultGuard, set_default};
use tracing_subscriber::fmt;

use super::super::Agent;
use super::*;

/// A text that no log must have.
pub const MARK: &str = "do-not-log-me";

/// NOTE: `tracing` keeps for the whole program if somebody wants a line. Without this, a test that does not follow its log can
/// switch a line off for all other tests of the same program.
pub fn keep_each_line() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| set_global_default(fmt().with_writer(io::sink).finish()).unwrap());
}

/// Keeps the log of this thread. NOTE: only the messages count, because `log.rs` alone makes the JSON.
#[derive(Clone, Default)]
pub struct Lines(Arc<Mutex<Vec<u8>>>);

impl Lines {
    pub fn follow(&self) -> DefaultGuard {
        keep_each_line();
        let lines = self.clone();
        let subscriber = fmt().with_ansi(false).with_writer(move || lines.clone());
        set_default(subscriber.finish())
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    /// How many lines have this text.
    pub fn count(&self, text: &str) -> usize {
        let lines = self.text();
        lines.lines().filter(|line| line.contains(text)).count()
    }

    /// The message does not show the text, because CodeQL refuses a secret in the output of a test too.
    pub fn assert_has_no_secret(&self, agent: &Agent) {
        let log = self.text();
        assert!(!log.is_empty(), "no log");
        assert!(!log.contains(MARK), "the log has the text of an answer");
        for (name, pem) in [
            ("key", &agent.identity.private_key),
            ("certificate", &agent.identity.certificate),
        ] {
            let lines: Vec<_> = pem.lines().filter(|line| line.len() == 64).collect();
            assert!(!lines.is_empty(), "no whole line of the {name}");
            let has_one = lines.iter().any(|line| log.contains(line));
            assert!(!has_one, "the log has the {name}");
        }
    }
}

impl io::Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// NOTE: not in a process of its own. Until it runs, such a process also has the locks of the folders of all other tests.
#[test]
fn a_panic_gives_its_place_and_not_its_text() {
    let lines = Lines::default();
    let _follows = lines.follow();
    let before = panic::take_hook();
    // This program has a log already, so only the hook is new.
    assert!(start("the ID of a Machine").is_err());
    let ended = panic::catch_unwind(|| panic!("{MARK}"));
    panic::set_hook(before);
    assert!(ended.is_err());
    assert_eq!(lines.count("a part of the Agent failed"), 1);
    assert_eq!(lines.count(file!()), 1, "the place");
    assert_eq!(lines.count(MARK), 0, "the text");
}
