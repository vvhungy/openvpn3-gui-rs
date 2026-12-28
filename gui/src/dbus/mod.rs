//! D-Bus communication module

pub mod configuration;
pub mod killswitch;
pub mod session;
pub mod session_status;
#[cfg(test)]
pub(crate) mod stand_in;
pub mod types;
