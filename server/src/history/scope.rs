//! The Machines that a person can reach (AD-17). It is here because `machines` and `history` may not call `access`.

/// NOTE: only `access::Session` makes one. A test reads the sources and fails when another module does.
#[derive(Clone, Copy, Debug)]
pub struct Scope(());

impl Scope {
    /// Now the only scope, so no question to the database needs a filter yet.
    pub const fn all_machines() -> Self {
        Self(())
    }
}
