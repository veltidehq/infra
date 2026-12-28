//! What is installed on this Machine, and which updates its package system offers.

mod apt;
mod snap;

pub use apt::installed;
pub use snap::snaps;
