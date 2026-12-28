//! The installed snaps.

use infra_protocol::{Fact, Reason, Snap, clean};

use crate::program::{Error, read_from};

const SNAP: &str = "/usr/bin/snap";
const LIST: [&str; 3] = ["list", "--unicode=never", "--color=never"];

pub async fn snaps() -> Fact<Vec<Snap>> {
    match read_from(SNAP, &LIST).await {
        Ok(said) => Fact::of_list(list(&said)),
        Err(Error::Absent) => Fact::Known(Vec::new()),
        Err(Error::Failed) => Fact::Unknown(Reason::Failed),
    }
}

/// The first line has the names of the columns. Without a snap, `snap` says nothing on its standard output.
fn list(said: &str) -> Vec<Snap> {
    let snap = |line: &str| {
        let mut columns = line.split_whitespace();
        Some(Snap {
            name: clean(columns.next()?),
            version: clean(columns.next()?),
        })
    };
    said.lines().skip(1).filter_map(snap).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_snap_has_its_name_and_version() {
        let said = "Name    Version          Rev    Tracking       Publisher    Notes\n\
                    core22  20250730         2045   latest/stable  canonical**  base\n\
                    lxd     5.21.4-8caf727   36558  5.21/stable    canonical**  -\n";
        let snap = |name: &str, version: &str| Snap {
            name: name.to_owned(),
            version: version.to_owned(),
        };
        let expected = [snap("core22", "20250730"), snap("lxd", "5.21.4-8caf727")];
        assert_eq!(list(said), expected);
        assert_eq!(list(""), []);
    }
}
