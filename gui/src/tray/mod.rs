//! System tray module

mod indicator;
mod lookup;
mod menu;
mod pixmaps;
mod protection;
mod shared_state;

pub(crate) use lookup::{
    FALLBACK_NAME, can_unblock, config_exists, is_blocking, resolve_config_name,
    resolve_config_name_or, session_config_identity, session_config_name,
};

pub(crate) use protection::{Endpoint, Returning, Survivors, is_returning};

pub use indicator::{
    ActionSender, BypassState, ConfigInfo, FirewallProblem, NoVpn, SessionInfo, TrayAction, VpnTray,
};
