//! Desktop notifications
//!
//! Sends notifications via org.freedesktop.Notifications D-Bus interface,
//! which works without a .desktop file installed.

mod bypass;
mod core;
mod dedup;
mod interactive;
mod killswitch;

pub use bypass::{
    show_bypass_active_notification, show_bypass_drift_notification,
    show_bypass_failed_notification, show_bypass_partial_notification,
    show_bypass_recovered_notification, withdraw_bypass_notification,
};
pub use core::{
    close_all_notifications, show_connection_error_notification, show_connection_notification,
    show_error_notification, show_info_notification,
};
pub use interactive::{
    show_first_run_help_notification, show_reconnect_notification,
    withdraw_all_reconnect_notifications, withdraw_first_run_help_notification,
    withdraw_reconnect_notification,
};
#[cfg(test)]
pub(crate) use killswitch::{KillSwitchToast, to_show};
pub use killswitch::{
    Restored, is_broken_killswitch_unsaid, show_helper_missing_notification,
    show_killswitch_active_notification, show_killswitch_broken_notification,
    show_killswitch_failed_notification, show_killswitch_inactive_notification,
    show_killswitch_restored_notification, withdraw_killswitch_notification,
};
