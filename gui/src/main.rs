//! OpenVPN3 Indicator - A system tray application for managing OpenVPN3 tunnels
//!
//! This is a Rust/GTK4 rewrite of the original Python/GTK3 implementation.
//!
//! Command-line parsing and start-up; the pure parts are tested below.

mod app;
mod autostart;
mod config;
mod credentials;
mod dbus;
mod dialogs;
mod logging;
mod settings;
mod status;
mod tray;

use clap::Parser;
use glib::ExitCode;
use tracing::{debug, error, info};

use crate::app::{AppArgs, Application};
use crate::config::{APPLICATION_NAME, APPLICATION_VERSION};
use crate::logging::LogLevel;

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

impl Args {
    fn log_level(&self) -> Option<LogLevel> {
        LogLevel::from_flags(self.debug || self.verbose > 0, self.silent)
    }
}

/// Arguments to hand to GTK: the program name plus files to open. GApplication
/// exits on options it doesn't know, so our own flags must not reach it.
fn gtk_argv(program: &str, files: &[String]) -> Vec<String> {
    std::iter::once(program.to_string())
        .chain(files.iter().cloned())
        .collect()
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

    logging::init(args.log_level());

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
    fn verbose_means_debug_however_often_it_is_given() {
        for (flags, level) in [
            (&[][..], None),
            (&["--silent"], Some(LogLevel::Errors)),
            (&["-v"], Some(LogLevel::Debug)),
            (&["-vv"], Some(LogLevel::Debug)),
            (&["--debug"], Some(LogLevel::Debug)),
        ] {
            let args = std::iter::once(&"gui").chain(flags);
            assert_eq!(Args::try_parse_from(args).unwrap().log_level(), level);
        }
    }

    #[test]
    fn gtk_receives_files_but_no_flags() {
        let args = Args::try_parse_from(["gui", "--debug", "-c", "a.ovpn", "b.ovpn"]).unwrap();
        assert_eq!(gtk_argv("gui", &args.files), ["gui", "a.ovpn", "b.ovpn"]);
    }
}
