//! Log-export file-chooser dialog.
//!
//! Extracted from `super` so the GTK viewer builder stays focused on tab
//! construction. Self-contained: depends only on the pure `format_export`
//! formatter in `format` and `crate::app::log_buffer::LogEntry`.

use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

use gtk4::prelude::*;
use gtk4::{FileChooserAction, FileChooserDialog, ResponseType};

use super::format::format_export;
use crate::app::log_buffer;

/// Open a Save file chooser and write the given (already filtered) entries
/// to the chosen path as plain text via `format_export`. One line per entry
/// with a header/footer. Errors are surfaced as a notification, not a panic.
pub(super) fn show_export_dialog(
    parent: Option<&gtk4::Window>,
    config_name: String,
    entries: Vec<log_buffer::LogEntry>,
) {
    let dialog = FileChooserDialog::builder()
        .title("Export Logs")
        .action(FileChooserAction::Save)
        .modal(true)
        .build();
    dialog.add_button("Cancel", ResponseType::Cancel);
    dialog.add_button("Save", ResponseType::Accept);

    let default_name = format!(
        "openvpn3-gui-{}-{}.log",
        sanitize_filename(&config_name),
        chrono::Local::now().format("%Y%m%d-%H%M%S"),
    );
    dialog.set_current_name(&default_name);

    if let Some(p) = parent {
        dialog.set_transient_for(Some(p));
    }

    dialog.connect_response(move |dlg, resp| {
        if resp == ResponseType::Accept
            && let Some(file) = dlg.file()
            && let Some(path) = file.path()
        {
            let text = format_export(&entries, &config_name, chrono::Local::now());
            // #10: write 0600, not umask (~0644). Exported logs carry VPN
            // metadata (server names, timestamps, connection errors); on a
            // shared host a world-readable file leaks that to other users.
            match write_private(&path, &text) {
                Ok(()) => tracing::debug!("Exported logs to {:?}", path),
                Err(e) => {
                    tracing::warn!("Log export to {:?} failed: {}", path, e);
                    crate::dialogs::show_error_notification(
                        "Log Export Failed",
                        &format!("Could not write to {}: {}", path.display(), e),
                    );
                }
            }
        }
        dlg.close();
    });

    dialog.show();
}

/// Write `text` to `path`, readable by the owner only.
fn write_private(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    // `mode` only applies to a new file. Best effort: a FAT drive has no
    // permissions to set, and that shouldn't block the export.
    if let Err(e) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
        tracing::warn!("Could not restrict permissions of {:?}: {}", path, e);
    }
    std::io::Write::write_all(&mut file, text.as_bytes())
}

/// Strip filesystem-unfriendly characters from a config name for use in a
/// default export filename. Keeps alphanumerics, dash, underscore; replaces
/// anything else with `_`.
fn sanitize_filename(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}
#[cfg(test)]
mod tests {
    use super::{sanitize_filename, write_private};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn export_over_an_existing_file_makes_it_private() {
        let path =
            std::env::temp_dir().join(format!("ovpn3-gui-export-test-{}", std::process::id()));
        std::fs::write(&path, "old and longer content").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_private(&path, "new").unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_eq!((mode, text.as_str()), (0o600, "new"));
    }

    #[test]
    fn empty_is_empty() {
        assert_eq!(sanitize_filename(""), "");
    }

    #[test]
    fn alnum_underscore_dash_pass_through() {
        assert_eq!(sanitize_filename("VPN_Log-1"), "VPN_Log-1");
    }

    #[test]
    fn dot_is_replaced() {
        // A dot in a filename lets a crafted name masquerade as a different
        // extension or as a hidden file — collapse it to a safe char.
        assert_eq!(sanitize_filename("my.log"), "my_log");
        assert_eq!(sanitize_filename(".hidden"), "_hidden");
    }

    #[test]
    fn path_separators_are_replaced() {
        assert_eq!(sanitize_filename("a/b"), "a_b");
        assert_eq!(sanitize_filename("a\\b"), "a_b");
    }

    #[test]
    fn path_traversal_collapses() {
        // "../" → three unsafe chars → three underscores (no traversal survives).
        assert_eq!(sanitize_filename("../"), "___");
        assert_eq!(sanitize_filename("../../etc"), "______etc");
    }

    #[test]
    fn space_and_shell_metachars_are_replaced() {
        assert_eq!(sanitize_filename("my log"), "my_log");
        assert_eq!(sanitize_filename(";|&"), "___");
    }

    #[test]
    fn non_ascii_is_replaced() {
        assert_eq!(sanitize_filename("café"), "caf_");
    }
}
