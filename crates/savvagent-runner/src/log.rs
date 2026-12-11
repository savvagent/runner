//! The log of `savvagent-runner run` (RUN-27): the library crates' `tracing` events, one line each
//! on stderr, with every registered secret and token shape redacted.
//!
//! Each event is formatted whole (level, target, span fields, message and fields) into a buffer,
//! and only that finished line goes through the run store's redactor, so a secret is caught
//! wherever in the line it lands, and never split across two writes. Control and bidi characters
//! are then escaped, so text from a job (an error carrying agent or forge output) stays on one
//! line and cannot forge another log line or drive the terminal.
//!
//! A panic message goes through the same redaction: [`install`] replaces the default panic hook,
//! which would print the payload (an `expect` message, an error's `Debug`) to stderr as is.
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

use crate::run::{RunError, ctx};

/// The environment variable holding the level filter.
pub const FILTER_VAR: &str = "SAVVAGENT_RUNNER_LOG";

/// The filter when [`FILTER_VAR`] is unset or blank.
const DEFAULT_FILTER: &str = "info";

/// Installs the log as the process-wide subscriber, and a panic hook, both writing to stderr
/// through `store`'s redactor. Call it once the secrets are registered with `store`: every event
/// and panic message from then on is redacted of them (and of any registered later, since the
/// redactor is shared).
pub(crate) fn install(store: &RunStore) -> Result<(), RunError> {
    let targets = filter(std::env::var(FILTER_VAR).ok().as_deref())?;
    tracing::subscriber::set_global_default(subscriber(store, targets, io::stderr))
        .map_err(ctx("cannot install the log"))?;
    let store = store.clone();
    std::panic::set_hook(Box::new(move |info| {
        let line = render(&store, format!("savvagent-runner: {info}").as_bytes());
        // As in `EventWriter`: nowhere left to report a failed write.
        let _ = io::stderr().write_all(line.as_bytes());
    }));
    Ok(())
}

/// The filter `value` (the [`FILTER_VAR`] value, if set) describes. The error never echoes the
/// value: `Targets`' parse errors are fixed texts.
pub(crate) fn filter(value: Option<&str>) -> Result<Targets, RunError> {
    let value = value
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .unwrap_or(DEFAULT_FILTER);
    Targets::from_str(value).map_err(ctx(format!(
        "{FILTER_VAR} is not a valid filter (for example `warn,savvagent_runner_mcp=debug`)"
    )))
}

/// The log's subscriber: `targets`, then the fmt layer writing each event, redacted by `store`, to
/// a writer from `sink`.
pub(crate) fn subscriber<M>(
    store: &RunStore,
    targets: Targets,
    sink: M,
) -> impl Subscriber + Send + Sync
where
    M: for<'w> MakeWriter<'w> + Send + Sync + 'static,
{
    let writer = Redacting {
        store: store.clone(),
        sink,
    };
    tracing_subscriber::registry().with(fmt::layer().with_writer(writer).with_filter(targets))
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

    /// A sink keeping every `write` call's bytes apart, to show an event is written whole.
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<Vec<u8>>>>);

    impl Captured {
        fn writes(&self) -> Vec<String> {
            let writes = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            writes
                .iter()
                .map(|w| String::from_utf8(w.clone()).expect("the log is UTF-8"))
                .collect()
        }

        fn text(&self) -> String {
            self.writes().concat()
        }
    }

    impl Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(bytes.to_vec());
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

    /// The sink holding what the log wrote for `events`, run with [`SECRET`] registered with the
    /// store they get and the filter `filter_value`.
    fn logged_to(filter_value: Option<&str>, events: impl FnOnce(&RunStore)) -> Captured {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = RunStore::open(tmp.path().join("runs"));
        assert!(store.register_secret(SECRET));
        let sink = Captured::default();
        let targets = filter(filter_value).expect("filter");
        tracing::subscriber::with_default(subscriber(&store, targets, sink.clone()), || {
            events(&store);
        });
        sink
    }

    /// What the log wrote for `events`.
    fn logged(filter_value: Option<&str>, events: impl FnOnce()) -> String {
        logged_to(filter_value, |_| events()).text()
    }

    #[test]
    fn a_registered_secret_is_redacted_from_fields_message_and_spans() {
        let sink = logged_to(None, |_| {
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
        let text = sink.text();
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
        // One write per event, each a whole line: a secret is never split across writes.
        let writes = sink.writes();
        assert_eq!(writes.len(), 2, "{writes:?}");
        for write in &writes {
            assert_eq!(write.matches('\n').count(), 1, "{write:?}");
            assert!(write.ends_with('\n'), "{write:?}");
        }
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
        let text = logged_to(None, |store| {
            assert!(store.register_secret("renewed-claim-token-0099"));
            tracing::warn!(token = "renewed-claim-token-0099", "renewed");
        })
        .text();
        assert!(!text.contains("renewed-claim-token-0099"), "{text}");
        assert!(text.contains("token=\"[REDACTED]\""), "{text}");
    }

    #[test]
    fn an_event_stays_on_one_line() {
        // `%` fields and the message are written raw by the formatter (a `&str` field would be
        // `Debug`-escaped already), so these exercise the escaping.
        let text = logged(None, || {
            tracing::warn!(
                error = %"line one\nERROR forged line\u{1b}[2J\u{202e}",
                "bad output\nERROR forged message"
            );
        });
        assert_eq!(text.lines().count(), 1, "{text}");
        assert!(text.ends_with('\n'), "{text:?}");
        assert!(!text.contains('\u{1b}'), "{text:?}");
        assert!(!text.contains('\u{202e}'), "{text:?}");
        assert!(text.contains("line one\\nERROR forged line"), "{text}");
        assert!(text.contains("bad output\\nERROR forged message"), "{text}");
    }

    #[test]
    fn a_secret_is_redacted_before_escaping() {
        let text = logged(None, || tracing::warn!("{SECRET}\n{SECRET}"));
        assert!(!text.contains("fake-registered"), "{text}");
        assert!(text.contains("[REDACTED]\\n[REDACTED]"), "{text}");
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

    #[test]
    fn a_panic_message_is_rendered_redacted_on_one_line() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let store = RunStore::open(tmp.path().join("runs"));
        assert!(store.register_secret(SECRET));
        let line = render(
            &store,
            format!("panicked at x.rs:1:1:\nbad {SECRET}").as_bytes(),
        );
        assert_eq!(line, "panicked at x.rs:1:1:\\nbad [REDACTED]\n");
    }
}
