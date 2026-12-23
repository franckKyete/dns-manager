//! Logging to stderr, which systemd captures into the journal.
//!
//! Code that works on one subsystem, Zone, or Route puts it in a field named `subsystem`, `zone`,
//! or `route`, on the event or on a surrounding span. Span fields are repeated on every line, so
//! each line can be understood and filtered alone.

use std::fmt::{self, Write as _};
use std::io;
use std::os::unix::ffi::OsStrExt;

use dns_manager_core::config::LogLevel;
use tracing::subscriber::Interest;
use tracing::{Event, Level, Metadata, Subscriber, level_filters::LevelFilter};
use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::{FormatTime, SystemTime};
use tracing_subscriber::fmt::{FmtContext, FormatEvent, FormatFields, FormattedFields};
use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::{SubscriberInitExt, TryInitError};
use tracing_subscriber::{Registry, fmt as fmt_layer, reload};

/// Changes the level of the running daemon.
#[derive(Debug, Clone)]
pub struct LogHandle(reload::Handle<Filter, Registry>);

impl LogHandle {
    /// Takes effect for the next record. Fails only if logging has been torn down.
    pub fn set_level(&self, level: LogLevel) -> Result<(), reload::Error> {
        self.0.reload(Filter::new(level))
    }
}

/// Installs the global logger. Fails if one is already installed.
pub fn init(level: LogLevel) -> Result<LogHandle, TryInitError> {
    let (filter, handle) = reload::Layer::new(Filter::new(level));
    let output = fmt_layer::layer()
        .with_writer(io::stderr)
        .with_ansi(false)
        .event_format(LineFormat {
            journal: stderr_is_journal(),
        });
    tracing_subscriber::registry()
        .with(filter)
        .with(output)
        .try_init()?;
    Ok(LogHandle(handle))
}

/// Which records and spans exist at the configured level.
#[derive(Debug, Clone, Copy)]
struct Filter {
    level: LevelFilter,
}

impl Filter {
    fn new(level: LogLevel) -> Self {
        let level = match level {
            LogLevel::Error => LevelFilter::ERROR,
            LogLevel::Warn => LevelFilter::WARN,
            LogLevel::Info => LevelFilter::INFO,
            LogLevel::Debug => LevelFilter::DEBUG,
            LogLevel::Trace => LevelFilter::TRACE,
        };
        Self { level }
    }

    fn allows(&self, metadata: &Metadata<'_>) -> bool {
        // The prefix covers `dns_manager_core` too.
        if metadata.target().starts_with("dns_manager") {
            // Spans print nothing by themselves. Without them, an error would lose the fields that
            // say what it is about.
            metadata.is_span() || *metadata.level() <= self.level
        } else {
            // The lower levels of dependencies describe internals such as every D-Bus message.
            *metadata.level() <= self.level.min(LevelFilter::WARN)
        }
    }
}

impl<S: Subscriber> Layer<S> for Filter {
    fn register_callsite(&self, metadata: &'static Metadata<'static>) -> Interest {
        if self.allows(metadata) {
            Interest::always()
        } else {
            Interest::never()
        }
    }

    fn enabled(&self, metadata: &Metadata<'_>, _: Context<'_, S>) -> bool {
        self.allows(metadata)
    }
}

/// Whether stderr is the journal stream that systemd announces in `JOURNAL_STREAM`.
///
/// The variable alone is not enough: it is inherited by processes whose stderr is redirected.
fn stderr_is_journal() -> bool {
    let Some(announced) = std::env::var_os("JOURNAL_STREAM") else {
        return false;
    };
    rustix::fs::fstat(io::stderr()).is_ok_and(|stat| {
        announced.as_bytes() == format!("{}:{}", stat.st_dev, stat.st_ino).as_bytes()
    })
}

/// Writes one line per record: `target: message key=value ...`.
///
/// The journal stores its own time and reads the level from a syslog prefix such as `<6>`. Any
/// other output gets both as text.
struct LineFormat {
    journal: bool,
}

impl<S, N> FormatEvent<S, N> for LineFormat
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        context: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        let metadata = event.metadata();
        if self.journal {
            write!(writer, "<{}>", syslog_priority(*metadata.level()))?;
        } else {
            SystemTime.format_time(&mut writer)?;
            write!(writer, " {:>5} ", metadata.level())?;
        }

        let mut line = String::new();
        write!(line, "{}: ", metadata.target())?;
        context.format_fields(Writer::new(&mut line), event)?;
        for span in context.event_scope().into_iter().flatten() {
            let extensions = span.extensions();
            if let Some(fields) = extensions.get::<FormattedFields<N>>()
                && !fields.is_empty()
            {
                write!(line, " {fields}")?;
            }
        }
        write_escaped(&mut writer, &line)?;
        writeln!(writer)
    }
}

fn syslog_priority(level: Level) -> u8 {
    match level {
        Level::ERROR => 3,
        Level::WARN => 4,
        Level::INFO => 6,
        Level::DEBUG | Level::TRACE => 7,
    }
}

/// Escapes control characters. A newline would start a second record, and the others make
/// `journalctl` hide the whole message as binary data.
fn write_escaped(writer: &mut Writer<'_>, line: &str) -> fmt::Result {
    for character in line.chars() {
        if character.is_control() && character != '\t' {
            write!(writer, "{}", character.escape_default())?;
        } else {
            writer.write_char(character)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs::{self, File};
    use std::os::unix::fs::MetadataExt;
    use std::process::{Command, Stdio};

    use dns_manager_core::error::{DaemonError, ErrorCode};
    use dns_manager_core::events::{Event as DaemonEvent, EventBus, SubsystemId};
    use tracing::{debug, error, info, info_span, trace, warn};

    use super::*;

    /// Runs in a child process, because the logger is global and writes to the real stderr.
    #[test]
    #[ignore = "started by the other tests"]
    fn child() {
        let handle = init(LogLevel::Info).unwrap();
        assert!(init(LogLevel::Info).is_err());

        {
            let _outer = info_span!("apply", subsystem = "dns").entered();
            let _inner = info_span!("verify", zone = "myapp.test").entered();
            info!(revision = 3, "one\ntwo\r\u{1b}[31m\tthree");
        }
        error!(error = %"line 1\nline 2", "failed");
        warn!("careful");
        debug!("hidden");
        info!(target: "zbus", "hidden");
        warn!(target: "zbus", "dependency");

        handle.set_level(LogLevel::Debug).unwrap();
        debug!("shown");
        trace!("hidden");
        debug!(target: "zbus", "hidden");
        let bus = EventBus::default();
        bus.publish(DaemonEvent::AddressChanged {
            old: None,
            new: "192.168.1.20".parse().unwrap(),
            reason: "configured override".into(),
        });
        bus.publish(DaemonEvent::ApplyFailed {
            subsystem: SubsystemId::Dns,
            revision: 3,
            error: DaemonError::new(ErrorCode::ApplyFailed, "bad option"),
        });

        handle.set_level(LogLevel::Error).unwrap();
        warn!("hidden");
        warn!(target: "zbus", "hidden");
        let _span = info_span!("apply", subsystem = "dns").entered();
        let _dependency = info_span!(target: "zbus", "call", serial = 7).entered();
        error!("last");

        handle.set_level(LogLevel::Warn).unwrap();
        info_span!("verify", zone = "myapp.test").in_scope(|| warn!("in zone"));
    }

    /// The child's stderr, after checking that it logged nothing to stdout.
    fn run_child(announce_journal: bool) -> String {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("stderr");
        let stderr = File::create(&path).unwrap();
        let metadata = stderr.metadata().unwrap();
        let stream = if announce_journal {
            format!("{}:{}", metadata.dev(), metadata.ino())
        } else {
            "1:1".into()
        };
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "daemon::logging::tests::child"])
            .args(["--ignored", "--nocapture"])
            .env("JOURNAL_STREAM", stream)
            .stderr(Stdio::from(stderr))
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(output.status.success(), "{stdout}");
        // Only the test harness itself writes there.
        for line in stdout.lines().filter(|line| !line.is_empty()) {
            assert!(
                line.starts_with("running 1 test") || line.starts_with("test "),
                "unexpected on stdout: {line}"
            );
        }
        fs::read_to_string(path).unwrap()
    }

    #[test]
    fn journal_records_are_single_lines_with_a_priority_and_no_time() {
        let target = "dns_manager::daemon::logging::tests";
        let expected = [
            format!(
                "<6>{target}: one\\ntwo\\r\\x1b[31m\tthree revision=3 \
                 zone=\"myapp.test\" subsystem=\"dns\""
            ),
            format!("<3>{target}: failed error=line 1\\nline 2"),
            format!("<4>{target}: careful"),
            "<4>zbus: dependency".into(),
            format!("<7>{target}: shown"),
            "<6>dns_manager_core::events::bus: advertised address changed \
             new=192.168.1.20 reason=\"configured override\""
                .into(),
            "<3>dns_manager_core::events::bus: apply failed \
             subsystem=dns revision=3 code=apply-failed error=bad option"
                .into(),
            format!("<3>{target}: last subsystem=\"dns\""),
            format!("<4>{target}: in zone zone=\"myapp.test\" subsystem=\"dns\""),
        ];
        let stderr = run_child(true);
        assert_eq!(stderr.lines().collect::<Vec<_>>(), expected);
    }

    #[test]
    fn other_outputs_get_the_time_and_the_level() {
        let stderr = run_child(false);
        assert_eq!(stderr.lines().count(), 9);
        for line in stderr.lines() {
            let (time, rest) = line.split_once(' ').unwrap();
            assert!(time.starts_with("20") && time.ends_with('Z'), "{line}");
            let level = rest.trim_start().split(' ').next().unwrap();
            assert!(
                ["ERROR", "WARN", "INFO", "DEBUG"].contains(&level),
                "{line}"
            );
        }
    }
}
