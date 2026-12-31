//! Which installed kernels can have an open Finding: the next one always, the running one only without the fix, and no other one.

use super::fix::{Known, has};
use crate::inventory::Kernel;

impl Known<'_> {
    fn is_clean(&self, id: &str) -> bool {
        self.vulnerabilities.is_some_and(|list| !has(list, id))
    }

    /// Whether a vulnerability of this package makes its Finding open. `known` are all packages of its source.
    pub fn counts(&self, known: &[&Known], id: &str) -> bool {
        match self.installed.kernel {
            None | Some(Kernel::Next) => true,
            Some(Kernel::Old | Kernel::Running) => !self.is_fixed_by_reboot(known, id),
            Some(Kernel::Unused | Kernel::Candidate) => false,
        }
    }

    /// Whether an answer says that the kernel after a reboot does not have the vulnerability.
    pub fn is_fixed_by_reboot(&self, known: &[&Known], id: &str) -> bool {
        let images = known.iter().filter(|one| one.source.is_kernel);
        let mut images = images.map(|one| (one.installed.kernel, one.is_clean(id)));
        if self.installed.kernel == Some(Kernel::Running) {
            // Nobody knows the next one, so one of the other ones is sufficient.
            images.any(|one| one == (Some(Kernel::Candidate), true))
        } else {
            // The next one can also come from another source, and then the kernels of this one do not run any more.
            self.is_next_answered
                && images.all(|(kernel, is_clean)| kernel != Some(Kernel::Next) || is_clean)
        }
    }

    /// The same for a kernel that still runs, while this package has its place.
    pub fn is_fixed_for_replaced(&self, known: &[&Known], id: &str) -> bool {
        let is_own = self.installed.kernel == Some(Kernel::Running) && self.is_clean(id);
        is_own || self.is_fixed_by_reboot(known, id)
    }
}
