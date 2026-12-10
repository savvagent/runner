//! Where the supervisor reads agent events from.

use std::collections::VecDeque;
use std::sync::mpsc::RecvTimeoutError;
use std::time::Duration;

use savvagent_runner_agent::{AgentEvent, AgentRun};

use crate::clock::ManualClock;

/// The result of waiting for one event.
#[derive(Debug, Clone, PartialEq)]
pub enum Next {
    Event(AgentEvent),
    /// Nothing arrived within the wait.
    Timeout,
    /// No more events will come.
    Closed,
}

/// Waits for the agent's next event. The agent is passed on every call, so the supervisor can
/// hold it mutably between calls (to stop or resume it) while the receiver stays the agent's.
pub trait EventSource {
    fn next(&mut self, agent: &dyn AgentRun, timeout: Duration) -> Next;
}

/// The production source: the agent's own channel, waited on in real time. Use it with
/// [`SystemClock`](crate::SystemClock).
#[derive(Debug, Clone, Copy, Default)]
pub struct ChannelSource;

impl EventSource for ChannelSource {
    fn next(&mut self, agent: &dyn AgentRun, timeout: Duration) -> Next {
        match agent.events().recv_timeout(timeout) {
            Ok(event) => Next::Event(event),
            Err(RecvTimeoutError::Timeout) => Next::Timeout,
            Err(RecvTimeoutError::Disconnected) => Next::Closed,
        }
    }
}

/// One step of a [`ScriptedSource`].
#[derive(Debug, Clone, PartialEq)]
pub enum Step {
    /// Nothing happens for this long.
    Wait(Duration),
    /// The agent emits this event.
    Event(AgentEvent),
}

/// A scripted stream on virtual time, for tests: a `Wait` advances the shared [`ManualClock`] by
/// as much of itself as the supervisor is willing to wait and returns [`Next::Timeout`], keeping
/// the rest for the next call; an `Event` is returned at once; past the end the source is
/// [`Next::Closed`]. Nothing sleeps.
#[derive(Debug, Clone)]
pub struct ScriptedSource {
    clock: ManualClock,
    steps: VecDeque<Step>,
}

impl ScriptedSource {
    pub fn new(clock: ManualClock, steps: impl IntoIterator<Item = Step>) -> Self {
        Self {
            clock,
            steps: steps.into_iter().collect(),
        }
    }

    /// Steps not consumed yet.
    pub fn remaining(&self) -> usize {
        self.steps.len()
    }
}

impl EventSource for ScriptedSource {
    fn next(&mut self, _agent: &dyn AgentRun, timeout: Duration) -> Next {
        match self.steps.pop_front() {
            None => Next::Closed,
            Some(Step::Event(event)) => Next::Event(event),
            Some(Step::Wait(left)) => {
                let waited = left.min(timeout);
                self.clock.advance(waited);
                let rest = left - waited;
                if !rest.is_zero() {
                    self.steps.push_front(Step::Wait(rest));
                }
                Next::Timeout
            }
        }
    }
}
