use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// How many recent tool calls the loop detector remembers.
pub const LOOP_WINDOW: usize = 20;
/// How many identical calls (or failures of one test) make a loop.
pub const LOOP_REPEATS: usize = 3;
/// How many failing test ids of one gate run are tracked; gate output is shaped by the agent's
/// code, so the list is capped.
pub const MAX_TRACKED_FAILURES: usize = 10_000;

/// What the loop detector found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopHit {
    /// The same tool with the same input digest, `count` times in the last [`LOOP_WINDOW`] calls.
    RepeatedCall { tool: String, count: usize },
    /// The same gate test failed [`LOOP_REPEATS`] times, with the agent editing files between
    /// each failure.
    RepeatedFailingTest { test: String },
}

/// Loop: the agent repeating itself (design §6.5).
///
/// Two signals. The first, from the event stream: the same `(tool, input digest)`
/// [`LOOP_REPEATS`] times within the last [`LOOP_WINDOW`] calls. The second needs gate results,
/// which only exist once verify (RUN-9) runs a gate: [`LoopDetector::observe_gate_failures`] is
/// the hook it feeds, counting, per test, failing gate runs separated by at least one edit.
#[derive(Debug, Clone, Default)]
pub struct LoopDetector {
    window: VecDeque<(String, [u8; 32])>,
    /// Per failing test: failures counted so far, and whether an edit happened since the last.
    failing: BTreeMap<String, (usize, bool)>,
}

impl LoopDetector {
    pub fn new() -> Self {
        Self::default()
    }

    /// One tool call. Fires when this call makes [`LOOP_REPEATS`] identical ones in the window.
    pub fn observe_call(&mut self, tool: &str, digest: [u8; 32]) -> Option<LoopHit> {
        if self.window.len() == LOOP_WINDOW {
            self.window.pop_front();
        }
        self.window.push_back((tool.to_owned(), digest));
        let count = self
            .window
            .iter()
            .filter(|(t, d)| t == tool && *d == digest)
            .count();
        (count >= LOOP_REPEATS).then(|| LoopHit::RepeatedCall {
            tool: tool.to_owned(),
            count,
        })
    }

    /// Forgets the tool calls seen so far (a retry starts a fresh session); gate failures are
    /// kept.
    pub fn clear_calls(&mut self) {
        self.window.clear();
    }

    /// The worktree changed: what separates one gate failure from the next.
    pub fn observe_edit(&mut self) {
        for (_, edited) in self.failing.values_mut() {
            *edited = true;
        }
    }

    /// The failing test ids of one gate run. A test that failed before, and has seen an edit
    /// since, counts once more; a test no longer failing is forgotten. Fires for the first test
    /// (in id order) that reaches [`LOOP_REPEATS`].
    pub fn observe_gate_failures(&mut self, failing: &[String]) -> Option<LoopHit> {
        let failing: BTreeSet<&String> = failing.iter().take(MAX_TRACKED_FAILURES).collect();
        self.failing.retain(|test, _| failing.contains(test));
        for test in failing {
            let (count, edited) = self.failing.entry(test.clone()).or_insert((0, true));
            if *edited {
                *count += 1;
                *edited = false;
            }
        }
        // BTreeMap iterates in id order.
        self.failing
            .iter()
            .find(|(_, (count, _))| *count >= LOOP_REPEATS)
            .map(|(test, _)| LoopHit::RepeatedFailingTest { test: test.clone() })
    }
}
