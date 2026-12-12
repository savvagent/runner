//! The runner's heartbeat (RUN-44): every [`BEAT_EVERY`], one `runner_heartbeat` for the whole
//! runner, with its host, version and each slot's job and phase, so the Tower console can show
//! which runners are alive and what each slot is doing.
//!
//! The runner beats as its own identity, `<prefix>@<host>` ([`runner_identity_name`]), apart
//! from the slots' `<prefix>@<host>.<slot>`: the console attributes a job to the runner whose
//! name its claim label starts with, followed by `/`, so each claim is labelled
//! `<prefix>@<host>/<slot>` ([`claim_label`]).
//!
//! A slot's job comes from the [`SlotBoard`], which the dispatcher fills when it claims and the
//! slot clears when its job task ends; its phase from the job's run record. A slot with a job but
//! no run record yet is `claimed`; an empty one is `idle`.
//!
//! Best effort by design: a beat that fails (unreachable, refused, slow) is logged and the next
//! one comes on time. It never touches a claim or a job. The first failure after a success is a
//! warning, later ones are debug, so an outage does not fill the log. An `invalid_agent_token`
//! (another process resumed the identity) registers it again before the next beat.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use savvagent_run_store::RunStore;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use crate::dispatch::sanitize;
use crate::tower::{Beat, BeatSlot, TowerApi};
use crate::{McpError, Secret};

/// How often the runner beats. Tower calls it stale after two missed beats and offline after 10
/// minutes without one.
pub const BEAT_EVERY: Duration = Duration::from_secs(30);
/// How long one call (a beat, or the registration before it) may take before it is given up.
pub const BEAT_TIMEOUT: Duration = Duration::from_secs(15);
/// Tower's identity-name, host and version limit.
const MAX_FIELD_LEN: usize = 64;
/// The phase of a slot without a job.
pub const IDLE: &str = "idle";
/// The phase of a slot whose job has no run record yet.
const CLAIMED: &str = "claimed";

/// Each slot's job, by slot number (1-based). Shared between the dispatcher, the slots and the
/// heartbeat.
#[derive(Debug)]
pub struct SlotBoard {
    jobs: Mutex<Vec<Option<String>>>,
}

impl SlotBoard {
    /// A board of `slots` idle slots.
    pub fn new(slots: u32) -> Self {
        let slots = usize::try_from(slots).unwrap_or(0);
        Self {
            jobs: Mutex::new(vec![None; slots]),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Option<String>>> {
        self.jobs.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn set(&self, slot: u32, job: Option<String>) {
        let Some(index) = usize::try_from(slot).ok().and_then(|s| s.checked_sub(1)) else {
            return;
        };
        if let Some(entry) = self.lock().get_mut(index) {
            *entry = job;
        }
    }

    /// Slot `slot` holds `job` now. An unknown slot is ignored.
    pub fn occupy(&self, slot: u32, job: &str) {
        self.set(slot, Some(job.to_owned()));
    }

    /// Slot `slot` holds nothing now. An unknown slot is ignored.
    pub fn vacate(&self, slot: u32) {
        self.set(slot, None);
    }

    /// Each slot's job, slot 1 first.
    pub fn jobs(&self) -> Vec<Option<String>> {
        self.lock().clone()
    }
}

/// The runner's own identity name: `<prefix>@<host>` in Tower's alphabet, at most 64
/// characters, the host shortened to fit, with every `.` of the host spelled `-`. So nothing
/// after the `@` has a `.`, and the name is never a slot's (`<prefix>@<host>.<slot>`) of this
/// or any other runner: taking it over (as the heartbeat does) can't knock a slot off its claims.
pub fn runner_identity_name(prefix: &str, host: &str) -> String {
    let prefix: String = sanitize(prefix, "runner").chars().take(32).collect();
    let room = MAX_FIELD_LEN.saturating_sub(prefix.len() + 1);
    let host: String = sanitize(host, "host")
        .replace('.', "-")
        .chars()
        .take(room.max(1))
        .collect();
    format!("{prefix}@{host}")
        .chars()
        .take(MAX_FIELD_LEN)
        .collect()
}

/// The label a claim of slot `slot` carries: `<runner name>/<slot>`, so the console attributes the
/// job to the runner that beats as `runner_name`.
pub fn claim_label(runner_name: &str, slot: u32) -> String {
    format!("{runner_name}/{slot}")
}

/// `value` in `runner_heartbeat`'s version alphabet (`A-Z a-z 0-9 . _ + ~ -`), at most 64
/// characters; `unknown` when nothing is left.
fn version_field(value: &str) -> String {
    let mapped: String = value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '~' | '-') {
                c
            } else {
                '-'
            }
        })
        .take(MAX_FIELD_LEN)
        .collect();
    if mapped.is_empty() {
        "unknown".to_owned()
    } else {
        mapped
    }
}

/// What the heartbeat says about the runner, besides its slots.
#[derive(Debug, Clone)]
pub struct HeartbeatConfig {
    /// The runner identity's name ([`runner_identity_name`]).
    pub name: String,
    /// This machine's name, in Tower's host alphabet.
    pub host: String,
    /// The runner's version.
    pub version: String,
    /// Time between beats.
    pub every: Duration,
}

/// The heartbeat task. Dropping it stops the task; so does [`Heartbeat::shutdown`], which also
/// waits for it.
#[derive(Debug)]
pub struct Heartbeat {
    task: Option<JoinHandle<()>>,
}

impl Drop for Heartbeat {
    fn drop(&mut self) {
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

impl Heartbeat {
    /// Starts beating at once, then every `config.every`. The runner identity's token is
    /// registered with `store`'s redactor.
    pub fn spawn(
        api: Arc<TowerApi>,
        board: Arc<SlotBoard>,
        store: RunStore,
        config: HeartbeatConfig,
    ) -> Self {
        let config = HeartbeatConfig {
            host: sanitize(&config.host, "host")
                .chars()
                .take(MAX_FIELD_LEN)
                .collect(),
            version: version_field(&config.version),
            ..config
        };
        let task = tokio::spawn(beat_loop(api, board, store, config));
        Self { task: Some(task) }
    }

    /// Stops beating and waits for the task to end.
    pub async fn shutdown(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            // An aborted task's JoinError is the expected outcome.
            let _ = task.await;
        }
    }
}

/// Whether beats are failing, so only the first failure of a run of them is a warning.
#[derive(Default)]
struct Health {
    failing: bool,
}

impl Health {
    fn failed(&mut self, what: &'static str, err: &McpError) {
        let kind = err.kind().unwrap_or("transport");
        if self.failing {
            tracing::debug!(what, kind, "heartbeat still failing");
        } else {
            tracing::warn!(what, kind, "heartbeat failed; the runner keeps working");
            self.failing = true;
        }
    }

    fn ok(&mut self) {
        if self.failing {
            tracing::info!("heartbeat recovered");
            self.failing = false;
        }
    }
}

async fn beat_loop(
    api: Arc<TowerApi>,
    board: Arc<SlotBoard>,
    store: RunStore,
    config: HeartbeatConfig,
) {
    let mut ticks = tokio::time::interval(config.every);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let interval_secs = u32::try_from(config.every.as_secs())
        .unwrap_or(u32::MAX)
        .clamp(5, 300);
    let mut token: Option<Secret> = None;
    let mut health = Health::default();
    loop {
        ticks.tick().await;
        // A refused token is replaced and the beat sent again at once, so it costs no beat.
        for retry in [false, true] {
            if token.is_none() {
                token = register(&api, &store, &config, &mut health).await;
            }
            let Some(agent_token) = &token else { break };
            let beat = Beat {
                host: config.host.clone(),
                version: config.version.clone(),
                interval_secs,
                slots: slots(&board, &store),
            };
            match bounded(api.runner_heartbeat(agent_token, &beat)).await {
                Ok(()) => {
                    health.ok();
                    break;
                }
                Err(err) if err.kind() == Some("invalid_agent_token") && !retry => {
                    // Another process resumed the identity: take it back now.
                    token = None;
                }
                Err(err) => {
                    health.failed("beat", &err);
                    break;
                }
            }
        }
    }
}

/// Registers (or resumes, with takeover) the runner identity; `None` when that failed.
async fn register(
    api: &TowerApi,
    store: &RunStore,
    config: &HeartbeatConfig,
    health: &mut Health,
) -> Option<Secret> {
    match bounded(api.register_agent(&config.name, &config.host, true)).await {
        Ok(registration) => {
            if !store.register_secret(registration.agent_token.expose()) {
                tracing::warn!("runner agent token too short to be redacted from run files");
            }
            Some(registration.agent_token)
        }
        Err(err) => {
            health.failed("register", &err);
            None
        }
    }
}

/// `call`, given up after [`BEAT_TIMEOUT`].
async fn bounded<T>(
    call: impl std::future::Future<Output = Result<T, McpError>>,
) -> Result<T, McpError> {
    match tokio::time::timeout(BEAT_TIMEOUT, call).await {
        Ok(result) => result,
        Err(_) => Err(McpError::Protocol("timed out".to_owned())),
    }
}

/// Each slot's job and phase now.
fn slots(board: &SlotBoard, store: &RunStore) -> Vec<BeatSlot> {
    board
        .jobs()
        .into_iter()
        .map(|job| {
            let phase = match &job {
                None => IDLE.to_owned(),
                Some(job) => store
                    .run(job)
                    .and_then(|run| run.summary())
                    .map_or_else(|_| CLAIMED.to_owned(), |s| s.current.label()),
            };
            BeatSlot { job, phase }
        })
        .collect()
}

#[cfg(all(test, feature = "testkit"))]
#[allow(clippy::unwrap_used)]
mod tests {
    use savvagent_run_store::Phase;
    use serde_json::json;
    use time::macros::datetime;

    use super::*;
    use crate::McpClient;
    use crate::testkit::FakeTower;

    fn config() -> HeartbeatConfig {
        HeartbeatConfig {
            name: runner_identity_name("runner", "host-a"),
            host: "host-a".to_owned(),
            version: "0.3.0".to_owned(),
            every: BEAT_EVERY,
        }
    }

    #[test]
    fn names_and_labels_fit_tower_and_the_console() {
        assert_eq!(runner_identity_name("runner", "spad"), "runner@spad");
        assert_eq!(runner_identity_name("runner", "my host"), "runner@my-host");
        // A dotted host can't make it another runner's slot (`runner@ci.2`).
        assert_eq!(runner_identity_name("runner", "ci.2"), "runner@ci-2");
        for host in [
            "a.1",
            &format!("{}.12", "h".repeat(70)),
            "build.example.com",
        ] {
            let name = runner_identity_name("runner", host);
            let after_at = name.split_once('@').unwrap().1;
            assert!(!after_at.contains('.'), "{name}");
        }
        assert_eq!(claim_label("runner@spad", 2), "runner@spad/2");
        let long = runner_identity_name("runner", &"h".repeat(200));
        assert_eq!(long.len(), 64);
        assert_eq!(version_field("1.2.3+dirty"), "1.2.3+dirty");
        // RUN-58: the stamped version reaches Tower whole, build commit included.
        assert_eq!(version_field("0.1.0+g54a6570d1c83"), "0.1.0+g54a6570d1c83");
        assert_eq!(version_field(crate::VERSION), crate::VERSION);
        assert_eq!(version_field("1 2/3"), "1-2-3");
        assert_eq!(version_field(""), "unknown");
    }

    #[test]
    fn the_board_tracks_jobs_by_slot_and_ignores_unknown_slots() {
        let board = SlotBoard::new(2);
        board.occupy(2, "job-7");
        board.occupy(0, "job-x");
        board.occupy(3, "job-y");
        assert_eq!(board.jobs(), [None, Some("job-7".to_owned())]);
        board.vacate(2);
        assert_eq!(board.jobs(), [None, None]);
    }

    #[tokio::test(start_paused = true)]
    async fn beats_every_30_seconds_with_each_slots_job_and_phase() {
        let fake = FakeTower::new();
        let api = Arc::new(TowerApi::new(McpClient::new(fake.transport())));
        let tmp = tempfile::tempdir().unwrap();
        let store = RunStore::open(tmp.path());
        let board = Arc::new(SlotBoard::new(3));
        board.occupy(1, "job-1");
        board.occupy(3, "job-3");
        let run = store
            .create_run("job-1", "RUN-1", datetime!(2026-12-11 12:00 UTC))
            .unwrap();
        run.set_phase(Phase::Preparing, datetime!(2026-12-11 12:00 UTC))
            .unwrap();
        let heartbeat = Heartbeat::spawn(api, Arc::clone(&board), store, config());

        tokio::time::sleep(Duration::from_secs(1)).await;
        board.vacate(3);
        tokio::time::sleep(Duration::from_secs(60)).await;
        let beats = fake.beats();
        assert_eq!(beats.len(), 3, "at 0 s, 30 s and 60 s: {beats:?}");
        assert!(beats.iter().all(|(name, _)| name == "runner@host-a"));
        assert_eq!(
            beats[0].1,
            json!({
                "kind": "runner", "host": "host-a", "version": "0.3.0", "intervalSeconds": 30,
                "slots": [
                    {"job": "job-1", "phase": "preparing"},
                    {"job": null, "phase": "idle"},
                    {"job": "job-3", "phase": "claimed"},
                ],
            })
        );
        assert_eq!(
            beats[1].1["slots"][2],
            json!({"job": null, "phase": "idle"})
        );
        let gaps: Vec<_> = fake
            .calls_named("runner_heartbeat")
            .windows(2)
            .map(|w| w[1].at - w[0].at)
            .collect();
        assert_eq!(gaps, [BEAT_EVERY, BEAT_EVERY]);
        heartbeat.shutdown().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_failing_endpoint_is_survived_and_a_replaced_token_registered_again() {
        let fake = FakeTower::new();
        let api = Arc::new(TowerApi::new(McpClient::new(fake.transport())));
        let tmp = tempfile::tempdir().unwrap();
        let store = RunStore::open(tmp.path());
        let board = Arc::new(SlotBoard::new(1));
        fake.set_reachable(false);
        let heartbeat = Heartbeat::spawn(Arc::clone(&api), board, store.clone(), config());
        tokio::time::sleep(Duration::from_secs(61)).await;
        assert!(fake.beats().is_empty());

        fake.set_reachable(true);
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(fake.beats().len(), 1);
        // Another process resumes the identity: the old token is refused, so the next beat
        // registers again first.
        api.register_agent("runner@host-a", "host-a", true)
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
        assert_eq!(
            fake.beats().len(),
            2,
            "the refused beat is sent again at once"
        );
        assert_eq!(fake.calls_named("register_agent").len(), 3);
        let beats = fake.calls_named("runner_heartbeat");
        assert_eq!(beats.len(), 3, "one refused, two taken");
        assert_eq!(beats[1].at, beats[2].at, "no tick is lost to the refusal");
        assert!(
            fake.calls_named("register_agent")
                .iter()
                .all(|c| c.args["takeover"] == true)
        );
        heartbeat.shutdown().await;
    }
}
