//! Dialogs module

mod about;
mod configuration;
mod credentials;
mod drop;
pub(crate) mod layout;
mod logs;
mod notification;
mod preferences;
mod singleton;
mod stats;

pub use about::show_about_dialog;
pub use configuration::{
    show_config_forget_dialog, show_config_import_dialog, show_config_remove_dialog,
    show_config_select_dialog, show_import_result_dialog, show_quit_confirmation_dialog,
};
pub use credentials::{CredentialField, close_credentials_dialog, show_credentials_dialog};
pub use drop::{close_all_drop_prompts, close_drop_prompts, show_drop_dialog};
pub use logs::show_log_viewer;
#[cfg(test)]
pub(crate) use notification::{KillSwitchToast, to_show};
pub use notification::{
    Restored, close_all_notifications, is_broken_killswitch_unsaid,
    show_bypass_active_notification, show_bypass_drift_notification,
    show_bypass_failed_notification, show_bypass_partial_notification,
    show_bypass_recovered_notification, show_connection_error_notification,
    show_connection_notification, show_error_notification, show_first_run_help_notification,
    show_helper_missing_notification, show_info_notification, show_killswitch_active_notification,
    show_killswitch_broken_notification, show_killswitch_failed_notification,
    show_killswitch_inactive_notification, show_killswitch_restored_notification,
    show_reconnect_notification, withdraw_bypass_notification,
    withdraw_first_run_help_notification, withdraw_killswitch_notification,
};
pub use preferences::show_preferences_dialog;
pub use stats::show_stats_dialog;
