//! OpenVPN3 Indicator - A system tray application for managing OpenVPN3 tunnels
//!
//! This is a Rust/GTK4 rewrite of the original Python/GTK3 implementation.
//!
//! Messages go to standard output, which is the system journal when the desktop
//! starts the app. The default level must therefore show what happened to a
//! session, and nothing that repeats on a timer or that others shouldn't read.

mod app;
mod autostart;
mod config;
mod credentials;
mod dbus;
mod dialogs;
mod settings;
mod status;
mod tray;

use std::io::IsTerminal;

use clap::Parser;
use glib::ExitCode;
use tracing::{Level, debug, error, info};
use tracing_subscriber::EnvFilter;

use crate::app::{AppArgs, Application};
use crate::config::{APPLICATION_NAME, APPLICATION_VERSION};

/// Command-line arguments
#[derive(Parser, Debug)]
#[command(name = APPLICATION_NAME)]
#[command(version = APPLICATION_VERSION)]
#[command(about = "Simple indicator application for OpenVPN3")]
struct Args {
    /// Show debug info, same as --debug
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,

    /// Show debug info
    #[arg(short, long)]
    debug: bool,

    /// Only show errors
    #[arg(short, long)]
    silent: bool,

    /// Remove all data stored in secret storage
    #[arg(short, long)]
    clear_secret_storage: bool,

    /// VPN profiles to import
    #[arg(value_name = "FILE")]
    files: Vec<String>,
}

/// Arguments to hand to GTK: the program name plus files to open. GApplication
/// exits on options it doesn't know, so our own flags must not reach it.
fn gtk_argv(program: &str, files: &[String]) -> Vec<String> {
    std::iter::once(program.to_string())
        .chain(files.iter().cloned())
        .collect()
}

/// The log level the flags ask for. Pure (I6).
fn log_level(args: &Args) -> Level {
    if args.debug || args.verbose > 0 {
        Level::DEBUG
    } else if args.silent {
        Level::ERROR
    } else {
        Level::INFO
    }
}

fn setup_logging(args: &Args) {
    let filter = EnvFilter::builder()
        .with_default_directive(log_level(args).into())
        .from_env_lossy()
        // Suppress noisy zbus internals (e.g. GTK4's ProvideXdgActivationToken on unsupported compositors)
        .add_directive("zbus=warn".parse().unwrap());

    let log = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false);
    if std::io::stdout().is_terminal() {
        log.init();
    } else {
        // The journal stores lines with colour codes as binary data.
        log.with_ansi(false).init();
    }
}

fn main() -> ExitCode {
    let args = match Args::try_parse() {
        Ok(args) => args,
        Err(e) => {
            // Also covers --help and --version, which clap reports as errors.
            let _ = e.print();
            return if e.use_stderr() {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            };
        }
    };

    setup_logging(&args);

    info!("Starting {APPLICATION_NAME} {APPLICATION_VERSION}");
    debug!("Arguments: {:?}", args);

    // Create tokio runtime for async operations
    let rt = tokio::runtime::Runtime::new().expect("Failed to create tokio runtime");
    let _guard = rt.enter();

    // Convert args to AppArgs
    let app_args = AppArgs {
        clear_secret_storage: args.clear_secret_storage,
        gtk_argv: gtk_argv(env!("CARGO_BIN_NAME"), &args.files),
    };

    // Run the GTK application
    match Application::run(app_args) {
        Ok(code) => code,
        Err(e) => {
            error!("Application error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_parse_alongside_files() {
        let args = Args::try_parse_from(["gui", "--debug", "a.ovpn", "-c"]).unwrap();
        assert!(args.debug && args.clear_secret_storage);
        assert_eq!(args.files, ["a.ovpn"]);
    }

    #[test]
    fn session_events_are_logged_unless_silenced() {
        let level = |flags: &[&str]| {
            let args = std::iter::once("gui").chain(flags.iter().copied());
            log_level(&Args::try_parse_from(args).unwrap())
        };
        assert_eq!(level(&[]), Level::INFO);
        assert_eq!(level(&["--silent"]), Level::ERROR);
        for flag in ["-v", "-vv", "--verbose", "--debug"] {
            assert_eq!(level(&[flag]), Level::DEBUG, "{flag}");
        }
    }

    #[test]
    fn gtk_receives_files_but_no_flags() {
        let args = Args::try_parse_from(["gui", "--debug", "-c", "a.ovpn", "b.ovpn"]).unwrap();
        assert_eq!(gtk_argv("gui", &args.files), ["gui", "a.ovpn", "b.ovpn"]);
    }
}
