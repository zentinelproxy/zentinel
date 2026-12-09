//! Reads the warnings a piece of code logs, for tests.
//!
//! The parsers report what they load through `tracing`, so a test that wants
//! to know "was this said when the file was loaded" has to listen. The config
//! crate has no subscriber of its own, so this one is small: it keeps the text
//! of every `WARN` event emitted on the calling thread.

use std::sync::{Arc, LazyLock, Mutex};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::subscriber::NoSubscriber;
use tracing::{Dispatch, Event, Level, Metadata, Subscriber};

/// A dispatcher that does nothing and is never dropped.
///
/// While only one dispatcher exists, `tracing` decides whether a call site is
/// wanted by asking the default subscriber of the thread that reaches it
/// first. A test on another thread, with no subscriber, then marks a warning
/// as never wanted, and the collector of this module misses it when it logs
/// the same warning. With this one, a collector is never the only dispatcher,
/// and `tracing` asks every dispatcher instead.
static SECOND_DISPATCHER: LazyLock<Dispatch> =
    LazyLock::new(|| Dispatch::new(NoSubscriber::default()));

#[derive(Default)]
struct MessageOf(String);

impl Visit for MessageOf {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

struct Collector(Arc<Mutex<Vec<String>>>);

impl Subscriber for Collector {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= Level::WARN
    }

    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }

    fn record(&self, _: &Id, _: &Record<'_>) {}

    fn record_follows_from(&self, _: &Id, _: &Id) {}

    fn event(&self, event: &Event<'_>) {
        if *event.metadata().level() == Level::WARN {
            let mut message = MessageOf::default();
            event.record(&mut message);
            self.0
                .lock()
                .expect("the warning list is only locked to push")
                .push(message.0);
        }
    }

    fn enter(&self, _: &Id) {}

    fn exit(&self, _: &Id) {}
}

/// Runs `run` and returns what it produced with the text of every warning it
/// logged on this thread.
pub(crate) fn warnings_logged_by<T>(run: impl FnOnce() -> T) -> (T, Vec<String>) {
    LazyLock::force(&SECOND_DISPATCHER);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let result = tracing::subscriber::with_default(Collector(Arc::clone(&seen)), run);
    let warnings = seen
        .lock()
        .expect("the warning list is only locked to push")
        .clone();
    (result, warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    /// A warning that another thread, with no subscriber, logs first while a
    /// collector is the only other dispatcher is still collected.
    #[test]
    fn a_warning_reached_first_on_another_thread_is_collected() {
        fn warning() {
            tracing::warn!("reached first on another thread");
        }
        let inside = Arc::new(Barrier::new(2));
        let logged_there = Arc::new(Barrier::new(2));
        let other = {
            let (inside, logged_there) = (Arc::clone(&inside), Arc::clone(&logged_there));
            std::thread::spawn(move || {
                inside.wait();
                warning();
                logged_there.wait();
            })
        };
        let ((), warnings) = warnings_logged_by(|| {
            inside.wait();
            logged_there.wait();
            warning();
        });
        other.join().expect("the other thread logs and returns");
        assert_eq!(warnings, ["reached first on another thread"]);
    }
}
