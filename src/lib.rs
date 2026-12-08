//! SSHLift: shows whether SSH servers use post-quantum key exchange, and
//! turns it on with an automatic undo.

#[cfg(target_os = "linux")]
pub mod change;
pub mod demo;
pub mod kex;
pub mod plan;
pub mod probe;
pub mod report;
#[cfg(target_os = "linux")]
pub mod server;
pub mod target;
