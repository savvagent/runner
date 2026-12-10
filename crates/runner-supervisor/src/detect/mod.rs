//! The four detectors of design §6.5. Each is pure state fed by the supervisor: no I/O, no clock
//! of its own.

mod budget;
mod repeat;
mod scope;
mod stall;

pub use budget::{BudgetDetector, BudgetHit};
pub use repeat::{LOOP_REPEATS, LOOP_WINDOW, LoopDetector, LoopHit, MAX_TRACKED_FAILURES};
pub use scope::{Rule, ScopeError, ScopePolicy, Violation};
pub use stall::StallDetector;
