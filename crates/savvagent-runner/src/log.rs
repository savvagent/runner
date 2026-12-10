//! The log of `savvagent-runner run` (RUN-27): the library crates' `tracing` events, one line each
//! on stderr, with every registered secret and token shape redacted.
//!
//! Each event is formatted whole (level, target, span fields, message and fields) into a buffer,
//! and only that finished line goes through the run store's redactor, so a secret is caught
//! wherever in the line it lands, and never split across two writes. Control and bidi characters
//! are then escaped, so text from a job (an error carrying agent or forge output) stays on one
//! line and cannot forge another log line or drive the terminal.
//!
//! The level filter is `SAVVAGENT_RUNNER_LOG`, in the `tracing` targets syntax
//! (`warn,savvagent_runner_mcp=debug`); unset or blank it is `info`.

use std::io::{self, Write};
use std::str::FromStr as _;

use savvagent_run_store::RunStore;
use tracing::Subscriber;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::{Layer as _, fmt};

use crate::run::RunError;

/// The environment variable holding the level filter.
pub const FILTER_VAR: &str = "SAVVAGENT_RUNNER_LOG";

/// The filter when [`FILTER_VAR`] is unset or blank.
const DEFAULT_FILTER: &str = "info";

/// Installs the log as the process-wide subscriber, writing to stderr through `store`'s
/// redactor. Call it once the secrets are registered with `store`: every event from then on is
/// redacted of them (and of any registered later, since the redactor is shared).
pub fn install(store: &RunStore) -> Result<(), RunError> {
    let filter = filter(std::env::var(FILTER_VAR).ok().as_deref())?;
    tracing::subscriber::set_global_default(subscriber(store, filter, io::stderr))
        .map_err(|err| RunError::new(format!("cannot install the log: {err}")))
}

/// The filter `value` (the [`FILTER_VAR`] value, if set) describes.
pub fn filter(value: Option<&str>) -> Result<Targets, RunError> {
    let value = value
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or(DEFAULT_FILTER);
    Targets::from_str(value).map_err(|err| {
        RunError::new(format!(
            "{FILTER_VAR} is not a valid filter (for example `warn,savvagent_runner_mcp=debug`): {err}"
        ))
    })
}

/// The log's subscriber: `filter`, then the fmt layer writing each event, redacted by `store`, to
/// a writer from `sink`.
pub fn subscriber<M>(store: &RunStore, filter: Targets, sink: M) -> impl Subscriber + Send + Sync
where
    M: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let writer = Redacting {
        store: store.clone(),
        sink,
    };
    tracing_subscriber::registry().with(fmt::layer().with_writer(writer).with_filter(filter))
}

/// A [`MakeWriter`] whose writers hold an event's bytes until they are dropped, then write them
/// redacted and escaped, in one write, to the writer `sink` makes.
struct Redacting<M> {
    store: RunStore,
    sink: M,
}

impl<'a, M: MakeWriter<'a>> MakeWriter<'a> for Redacting<M> {
    type Writer = EventWriter<'a, M::Writer>;

    fn make_writer(&'a self) -> Self::Writer {
        EventWriter {
            store: &self.store,
            sink: self.sink.make_writer(),
            buf: Vec::new(),
        }
    }
}

/// One event's writer. Nothing reaches `sink` until it is dropped.
struct EventWriter<'a, W: Write> {
    store: &'a RunStore,
    sink: W,
    buf: Vec<u8>,
}

impl<W: Write> Write for EventWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    /// Writes nothing: a partial event could end in the middle of a secret.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<W: Write> Drop for EventWriter<'_, W> {
    fn drop(&mut self) {
        if self.buf.is_empty() {
            return;
        }
        let line = render(self.store, &self.buf);
        // Nowhere left to report a failed log write; the event is lost either way.
        let _ = self
            .sink
            .write_all(line.as_bytes())
            .and_then(|()| self.sink.flush());
    }
}

/// `event` redacted, then with control and bidi characters escaped, ending in one newline.
fn render(store: &RunStore, event: &[u8]) -> String {
    let redacted = store.redact_text(&String::from_utf8_lossy(event));
    let body = redacted.strip_suffix('\n').unwrap_or(&redacted);
    let mut line = crate::commands::printable(body);
    line.push('\n');
    line
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex, PoisonError};

    use super::*;

    const SECRET: &str = "fake-registered-secret-0042";

    /// A sink collecting everything written to it.
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl Captured {
        fn text(&self) -> String {
            let bytes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            String::from_utf8(bytes.clone()).expect("the log is UTF-8")
        }
    }

    impl Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Captured {
        type Writer = Captured;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// What the log writes for `events`, with [`SECRET`] registered and the filter `filter_value`.
    fn logged(filter_value: Option<&str>, events: impl FnOnce()) -> String {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = RunStore::open(tmp.path().join("runs"));
        assert!(store.register_secret(SECRET));
        let sink = Captured::default();
        let filter = filter(filter_value).expect("filter");
        tracing::subscriber::with_default(subscriber(&store, filter, sink.clone()), events);
        sink.text()
    }

    #[test]
    fn a_registered_secret_is_redacted_from_fields_message_and_spans() {
        let text = logged(None, || {
            let span = tracing::info_span!("slot", token = SECRET);
            let _entered = span.enter();
            tracing::warn!(
                target: "savvagent_runner_mcp::keeper",
                job = "job-7",
                error = %format!("401 for Bearer {SECRET}"),
                debug = ?SECRET,
                "renewal refused for {SECRET}"
            );
            tracing::error!(target: "savvagent_runner_slot::pipeline", "gave up on {SECRET}");
        });
        assert!(!text.contains(SECRET), "{text}");
        assert!(!text.contains("fake-registered"), "{text}");
        // Field, message, span field, debug field: four redactions in the warn line.
        let warn = text
            .lines()
            .find(|l| l.contains("WARN"))
            .expect("warn line");
        assert_eq!(warn.matches("[REDACTED]").count(), 4, "{warn}");
        assert!(warn.contains("savvagent_runner_mcp::keeper"), "{warn}");
        assert!(warn.contains("job=\"job-7\""), "{warn}");
        assert!(warn.contains("renewal refused for [REDACTED]"), "{warn}");
        assert!(warn.contains("slot{token=\"[REDACTED]\"}"), "{warn}");
        let error = text
            .lines()
            .find(|l| l.contains("ERROR"))
            .expect("error line");
        assert!(error.contains("gave up on [REDACTED]"), "{error}");
        assert_eq!(text.lines().count(), 2, "{text}");
    }

    #[test]
    fn token_shapes_never_registered_are_redacted_too() {
        let text = logged(None, || {
            tracing::warn!(
                error = "gh said ghp_abcdefghijklmnopqrstuvwxyz",
                "push failed"
            );
        });
        assert!(!text.contains("ghp_abc"), "{text}");
        assert!(text.contains("[REDACTED]"), "{text}");
    }

    #[test]
    fn a_secret_registered_after_install_is_redacted() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = RunStore::open(tmp.path().join("runs"));
        let sink = Captured::default();
        let filter = filter(None).expect("filter");
        tracing::subscriber::with_default(subscriber(&store, filter, sink.clone()), || {
            assert!(store.register_secret("renewed-claim-token-0099"));
            tracing::warn!(token = "renewed-claim-token-0099", "renewed");
        });
        let text = sink.text();
        assert!(!text.contains("renewed-claim-token-0099"), "{text}");
        assert!(text.contains("token=\"[REDACTED]\""), "{text}");
    }

    #[test]
    fn an_event_stays_on_one_line() {
        let text = logged(None, || {
            tracing::warn!(
                error = "line one\nERROR forged line\u{1b}[2J\u{202e}",
                "bad output"
            );
        });
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(text.ends_with('\n'), "{text:?}");
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(!text.contains('\u{202e}'), "{text:?}");
    }

    #[test]
    fn the_default_filter_is_info() {
        let text = logged(None, || {
            tracing::debug!("hidden");
            tracing::info!("shown info");
            tracing::warn!("shown warn");
        });
        assert!(!text.contains("hidden"), "{text}");
        assert!(text.contains("shown info"), "{text}");
        assert!(text.contains("shown warn"), "{text}");
        assert_eq!(logged(Some("  "), || tracing::debug!("hidden")), "");
    }

    #[test]
    fn the_filter_takes_targets() {
        let text = logged(Some("warn,savvagent_runner_mcp=debug"), || {
            tracing::debug!(target: "savvagent_runner_mcp::keeper", "claim renewed");
            tracing::info!(target: "savvagent_runner_slot::notes", "not shown");
            tracing::warn!(target: "savvagent_runner_slot::notes", "a note failed");
        });
        assert!(text.contains("claim renewed"), "{text}");
        assert!(!text.contains("not shown"), "{text}");
        assert!(text.contains("a note failed"), "{text}");
    }

    #[test]
    fn a_bad_filter_is_refused_naming_the_variable() {
        let err = filter(Some("warn,=[")).expect_err("bad filter");
        assert!(err.to_string().contains(FILTER_VAR), "{err}");
    }
}
