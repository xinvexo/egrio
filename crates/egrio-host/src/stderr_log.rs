//! Minimal zero-dependency `stderr` logger for headless binaries (`egrio-server`,
//! `egrio-node`, `egrio-service`).

use std::io::Write;

use log::{LevelFilter, Log, Metadata, Record};

struct StderrLogger {
    level: LevelFilter,
}

impl Log for StderrLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= self.level
    }

    fn log(&self, record: &Record<'_>) {
        if self.enabled(record.metadata()) {
            let line = format_record(record);
            let _ = writeln!(std::io::stderr(), "{line}");
        }
    }

    fn flush(&self) {
        let _ = std::io::stderr().flush();
    }
}

fn format_record(record: &Record<'_>) -> String {
    format!("[{} {}] {}", record.level(), record.target(), record.args())
}

fn parse_level_filter(raw: Option<&str>, default_level: LevelFilter) -> LevelFilter {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return default_level;
    };
    if raw.eq_ignore_ascii_case("off") {
        LevelFilter::Off
    } else if raw.eq_ignore_ascii_case("error") {
        LevelFilter::Error
    } else if raw.eq_ignore_ascii_case("warn") || raw.eq_ignore_ascii_case("warning") {
        LevelFilter::Warn
    } else if raw.eq_ignore_ascii_case("info") {
        LevelFilter::Info
    } else if raw.eq_ignore_ascii_case("debug") {
        LevelFilter::Debug
    } else if raw.eq_ignore_ascii_case("trace") {
        LevelFilter::Trace
    } else {
        default_level
    }
}

/// Installs the minimal `stderr` logger once per process, respecting `RUST_LOG`
/// when set to a simple level name (`off|error|warn|info|debug|trace`) and
/// otherwise using `default_level`. Silently ignores `AlreadySet` so tests or
/// hosts that already installed a logger never panic.
pub fn init_stderr_logger(default_level: LevelFilter) {
    let env_value = std::env::var("RUST_LOG").ok();
    let level = parse_level_filter(env_value.as_deref(), default_level);
    if log::set_boxed_logger(Box::new(StderrLogger { level })).is_ok() {
        log::set_max_level(level);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simple_rust_log_levels_and_falls_back_cleanly() {
        assert_eq!(
            parse_level_filter(Some("off"), LevelFilter::Info),
            LevelFilter::Off
        );
        assert_eq!(
            parse_level_filter(Some("ERROR"), LevelFilter::Info),
            LevelFilter::Error
        );
        assert_eq!(
            parse_level_filter(Some(" warn "), LevelFilter::Info),
            LevelFilter::Warn
        );
        assert_eq!(
            parse_level_filter(Some("info"), LevelFilter::Warn),
            LevelFilter::Info
        );
        assert_eq!(
            parse_level_filter(Some("Debug"), LevelFilter::Info),
            LevelFilter::Debug
        );
        assert_eq!(
            parse_level_filter(Some("TRACE"), LevelFilter::Info),
            LevelFilter::Trace
        );
        assert_eq!(
            parse_level_filter(None, LevelFilter::Info),
            LevelFilter::Info
        );
        assert_eq!(
            parse_level_filter(Some(""), LevelFilter::Warn),
            LevelFilter::Warn
        );
        assert_eq!(
            parse_level_filter(Some("unknown"), LevelFilter::Error),
            LevelFilter::Error
        );
    }

    #[test]
    fn formats_level_target_and_message() {
        assert_eq!(
            format_record(
                &Record::builder()
                    .args(format_args!("hello {}", 42))
                    .level(log::Level::Warn)
                    .target("egrio_core::dns")
                    .build(),
            ),
            "[WARN egrio_core::dns] hello 42"
        );
    }

    #[test]
    fn repeated_init_is_idempotent() {
        init_stderr_logger(LevelFilter::Info);
        init_stderr_logger(LevelFilter::Debug);
    }
}
