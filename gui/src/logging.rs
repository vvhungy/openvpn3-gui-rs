//! What the app logs, and how much
//!
//! Messages go to standard output, which is the system journal when the desktop
//! starts the app. The default level must therefore show what happened to a
//! session, and nothing that repeats on a timer or that others shouldn't read.
//!
//! The level comes from `RUST_LOG`, else the command line, else Preferences. The
//! first two hold for the whole run; the setting can change while it runs.

use std::io::IsTerminal;
use std::sync::OnceLock;

use tracing::{Level, info, warn};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

use crate::settings::Settings;

/// The levels offered in Preferences, least talkative first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LogLevel {
    Errors,
    Warnings,
    Events,
    Debug,
}

impl LogLevel {
    pub(crate) const ALL: [Self; 4] = [Self::Errors, Self::Warnings, Self::Events, Self::Debug];

    /// The value stored in GSettings; must match the choices in the schema.
    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::Errors => "error",
            Self::Warnings => "warning",
            Self::Events => "info",
            Self::Debug => "debug",
        }
    }

    /// The name shown in Preferences.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Errors => "Errors only",
            Self::Warnings => "Warnings",
            Self::Events => "Session events",
            Self::Debug => "Debug",
        }
    }

    /// The level stored as `id`; the default if there is none.
    pub(crate) fn from_id(id: &str) -> Self {
        Self::ALL
            .into_iter()
            .find(|level| level.id() == id)
            .unwrap_or(Self::Events)
    }

    /// The level the command line asks for, if it does. Pure (I6).
    pub(crate) fn from_flags(debug: bool, silent: bool) -> Option<Self> {
        if debug {
            Some(Self::Debug)
        } else {
            silent.then_some(Self::Errors)
        }
    }

    fn filter(self, rust_log: &str) -> EnvFilter {
        let level = match self {
            Self::Errors => Level::ERROR,
            Self::Warnings => Level::WARN,
            Self::Events => Level::INFO,
            Self::Debug => Level::DEBUG,
        };
        // Suppress noisy zbus internals (e.g. GTK4's ProvideXdgActivationToken on
        // unsupported compositors)
        let zbus = format!("zbus={}", level.min(Level::WARN));
        let filter = EnvFilter::builder()
            .with_default_directive(level.into())
            .parse_lossy(rust_log);
        match zbus.parse() {
            Ok(directive) => filter.add_directive(directive),
            Err(_) => filter,
        }
    }
}

type SetFilter = Box<dyn Fn(EnvFilter) + Send + Sync>;

/// Replaces the filter of the running logger. Set only if Preferences decide the
/// level, i.e. neither `RUST_LOG` nor the command line does.
static SET_FILTER: OnceLock<SetFilter> = OnceLock::new();

/// A logger writing to `writer`, and the way to change its filter later.
fn build<W>(
    filter: EnvFilter,
    writer: W,
    colours: bool,
) -> (impl tracing::Subscriber + Send + Sync, SetFilter)
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(colours)
        .with_writer(writer)
        .with_filter_reloading();
    let handle = builder.reload_handle();
    let set_filter = Box::new(move |filter| {
        if let Err(e) = handle.reload(filter) {
            warn!("Could not change the log level: {}", e);
        }
    });
    (builder.finish(), set_filter)
}

/// Start logging. `forced` is the level from the command line. Call once.
pub(crate) fn init(forced: Option<LogLevel>) {
    let rust_log = std::env::var("RUST_LOG").unwrap_or_default();
    let level = forced.unwrap_or_else(|| LogLevel::from_id(&Settings::new().log_level()));
    // The journal stores lines with colour codes as binary data.
    let colours = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let (logger, set_filter) = build(level.filter(&rust_log), std::io::stdout, colours);
    if let Err(e) = tracing::subscriber::set_global_default(logger) {
        // There is no logger to tell.
        let _ = std::io::Write::write_fmt(
            &mut std::io::stderr(),
            format_args!("Could not start logging: {e}\n"),
        );
    }
    if forced.is_none() && rust_log.is_empty() {
        // Can't be set already: called once.
        let _ = SET_FILTER.set(set_filter);
    }
}

/// Whether the level in Preferences is the one in use.
pub(crate) fn follows_settings() -> bool {
    SET_FILTER.get().is_some()
}

/// Apply the level in Preferences whenever it changes, for as long as `settings`
/// or a clone of it exists.
pub(crate) fn follow(settings: &Settings) {
    settings.connect_log_level_changed(|id| {
        if let Some(set_filter) = SET_FILTER.get() {
            let level = LogLevel::from_id(id);
            set_filter(level.filter(""));
            info!("Log level is now '{}'", level.label());
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    const SCHEMA: &str = include_str!("../../data/net.openvpn.openvpn3_gui_rs.gschema.xml");

    #[test]
    fn every_level_survives_being_stored() {
        for level in LogLevel::ALL {
            assert_eq!(LogLevel::from_id(level.id()), level);
        }
    }

    #[test]
    fn unknown_or_missing_level_is_the_default() {
        assert_eq!(LogLevel::from_id(""), LogLevel::Events);
        assert_eq!(LogLevel::from_id("loud"), LogLevel::Events);
    }

    #[test]
    fn the_schema_offers_exactly_these_levels() {
        let key = SCHEMA.split("<key name=\"log-level\"").nth(1).unwrap();
        let key = key.split("</key>").next().unwrap();
        assert_eq!(
            key.matches("<choice value=").count(),
            LogLevel::ALL.len(),
            "{key}"
        );
        for level in LogLevel::ALL {
            let choice = format!("<choice value='{}'/>", level.id());
            assert!(key.contains(&choice), "{choice}");
        }
        let default = format!("<default>'{}'</default>", LogLevel::from_id("").id());
        assert!(key.contains(&default), "{default}");
    }

    #[test]
    fn flags_decide_only_if_given() {
        assert_eq!(LogLevel::from_flags(false, false), None);
        assert_eq!(LogLevel::from_flags(false, true), Some(LogLevel::Errors));
        assert_eq!(LogLevel::from_flags(true, false), Some(LogLevel::Debug));
        assert_eq!(LogLevel::from_flags(true, true), Some(LogLevel::Debug));
    }

    #[derive(Clone, Default)]
    struct Output(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Output {
        fn write(&mut self, text: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(text);
            Ok(text.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    fn logger(
        filter: EnvFilter,
        colours: bool,
    ) -> (Output, impl tracing::Subscriber + Send + Sync, SetFilter) {
        let out = Output::default();
        let writer = out.clone();
        let (logger, set_filter) = build(filter, move || writer.clone(), colours);
        (out, logger, set_filter)
    }

    /// Log one message per level and return what was written of them.
    fn written(out: &Output) -> String {
        out.0.lock().unwrap().clear();
        tracing::error!("an-error");
        tracing::warn!("a-warning");
        tracing::info!("an-event");
        tracing::debug!("a-detail");
        String::from_utf8(out.0.lock().unwrap().clone()).unwrap()
    }

    #[test]
    fn level_changes_apply_to_the_running_logger_both_ways() {
        let (out, logger, set_filter) = logger(LogLevel::Events.filter(""), false);
        tracing::subscriber::with_default(logger, || {
            // Out from the default to each level and back again.
            for (level, lines) in [
                (LogLevel::Errors, 1),
                (LogLevel::Events, 3),
                (LogLevel::Warnings, 2),
                (LogLevel::Debug, 4),
                (LogLevel::Events, 3),
            ] {
                set_filter(level.filter(""));
                assert_eq!(written(&out).lines().count(), lines, "{level:?}");
            }
        });
    }

    #[test]
    fn rust_log_wins_over_the_level() {
        let (out, logger, _) = logger(LogLevel::Debug.filter("error"), false);
        tracing::subscriber::with_default(logger, || {
            assert_eq!(written(&out).lines().count(), 1);
        });
    }

    #[test]
    fn no_colour_codes_unless_asked_for() {
        for colours in [false, true] {
            let (out, logger, _) = logger(LogLevel::Events.filter(""), colours);
            tracing::subscriber::with_default(logger, || {
                assert_eq!(written(&out).contains('\x1b'), colours);
            });
        }
    }
}
