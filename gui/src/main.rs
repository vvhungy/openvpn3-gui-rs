//! OpenVPN3 Indicator - A system tray application for managing OpenVPN3 tunnels
//!
//! This is a Rust/GTK4 rewrite of the original Python/GTK3 implementation.
//!
//! No testable pure surface — CLI parsing + GTK application bootstrap.
//! Log-level selector is a 4-branch if/else embedded in entry-point glue;
//! extracting it would be more code than it saves.

mod app;
mod autostart;
mod config;
mod credentials;
mod dbus;
mod dialogs;
mod settings;
mod status;
mod tray;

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
    /// Show more info (lower log level)
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,

    /// Show debug info
    #[arg(short, long)]
    debug: bool,

    /// Show less info (higher log level)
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

fn setup_logging(args: &Args) {
    let level = if args.debug {
        Level::DEBUG
    } else if args.silent {
        Level::ERROR
    } else if args.verbose > 0 {
        Level::INFO
    } else {
        Level::WARN
    };

    let filter = EnvFilter::builder()
        .with_default_directive(level.into())
        .from_env_lossy()
        // Suppress noisy zbus internals (e.g. GTK4's ProvideXdgActivationToken on unsupported compositors)
        .add_directive("zbus=warn".parse().unwrap());

    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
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
    fn gtk_receives_files_but_no_flags() {
        let args = Args::try_parse_from(["gui", "--debug", "-c", "a.ovpn", "b.ovpn"]).unwrap();
        assert_eq!(gtk_argv("gui", &args.files), ["gui", "a.ovpn", "b.ovpn"]);
    }
}
