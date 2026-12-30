//! Tests with answers as the real `dnf` prints them.

use super::*;

const NEWEST: &str = "bash\tx86_64\t5.1.8-10.el9\tbash-5.1.8-10.el9.src.rpm\tRocky
nginx-core\tx86_64\t2:1.20.1-33.el9\tnginx-1.20.1-33.el9.src.rpm\tRocky
docs\tnoarch\t2-1\t\t
";

fn said(visible: Option<&str>, updates: Option<&str>) -> Said {
    Said::with(NEWEST, visible, updates)
}

#[test]
fn an_exclude_hides_only_its_newest_version() {
    let visible = "bash\tx86_64\t5.1.8-10.el9\t\t\nnginx-core\tx86_64\t2:1.20.1-32.el9\t\t\n";
    let said = said(Some(visible), Some(""));
    let offers = said.offers();
    assert!(offers.is_complete());
    assert!(!offers.is_hidden("bash", "x86_64"));
    // An older version is still there.
    assert!(offers.is_hidden("nginx-core", "x86_64"));
    assert!(offers.is_hidden("docs", "noarch"));
    // Nobody offers this package, so nobody hides it.
    assert!(!offers.is_hidden("local", "x86_64"));
    let newest = Newest {
        version: "2:1.20.1-33.el9",
        source: Some("nginx-1.20.1-33.el9.src.rpm"),
        vendor: Some("Rocky"),
    };
    assert_eq!(
        offers.newest("nginx-core", "x86_64"),
        Some(("x86_64", newest))
    );
    let (_, docs) = offers.newest("docs", "noarch").unwrap();
    assert_eq!((docs.source, docs.vendor), (None, None));
}

#[test]
fn without_each_answer_no_exclude_is_known() {
    for said in [
        said(None, Some("")),
        said(Some("bash\tx86_64\t1-1\t\t\n"), None),
    ] {
        let offers = said.offers();
        assert!(!offers.is_complete());
        assert!(!offers.is_hidden("bash", "x86_64"));
        assert!(!offers.is_hidden("docs", "noarch"));
        assert_eq!(offers.update("bash", "x86_64"), None);
        // A line of the version lock still needs this.
        assert!(offers.newest("bash", "x86_64").is_some());
    }
}

#[test]
fn an_update_can_have_another_architecture() {
    let own = std::env::consts::ARCH;
    let updates = format!(
        "\na.i686  2-1  base\na.{own}  3-1  base\nb.noarch\n    4-1  base\nc.i686  5-1  base\n"
    );
    let said = said(Some(NEWEST), Some(&updates));
    let offers = said.offers();
    assert_eq!(offers.update("a", "noarch"), Some("3-1"));
    assert_eq!(offers.update("a", "i686"), Some("2-1"));
    assert_eq!(offers.update("b", own), Some("4-1"));
    assert_eq!(offers.update("c", own), None);
    assert_eq!(offers.update("d", own), None);
}

#[test]
fn an_answer_can_have_more_than_updates() {
    let said = "\nkernel-core.x86_64   5.14.0-2.el9   baseos\njava-1.8.0-openjdk.x86_64\n    1:1.8.0-2.el9   appstream\n\
        Obsoleting Packages\nnew.noarch   9-1   base\n    old.noarch   1-1   @System\n";
    let notice = "Security: kernel-core-5.14.0-2.el9.x86_64 is an installed security update\n\
        Security: kernel-core-5.14.0-1.el9.x86_64 is the currently running version\n";
    let expected = [
        (("java-1.8.0-openjdk", "x86_64"), "1:1.8.0-2.el9"),
        (("kernel-core", "x86_64"), "5.14.0-2.el9"),
    ];
    assert_eq!(versions_of_updates(said), BTreeMap::from(expected));
    assert_eq!(versions_of_updates(notice), BTreeMap::new());
    assert_eq!(versions_of_updates(""), BTreeMap::new());
}

/// The repository still has the older version for each architecture, and somebody excluded the newer one for only one.
#[test]
fn an_exclude_can_hide_the_first_version_of_another_architecture() {
    let own = std::env::consts::ARCH;
    let older = "p\tnoarch\t1-1\t\t\n";
    let newest = format!("{older}p\t{own}\t2-1\t\t\n");
    let updates = format!("p.{own}  2-1  base\n");
    let said = Said::with(&newest, Some(older), Some(&updates));
    let offers = said.offers();
    assert_eq!(offers.update("p", "noarch"), Some("2-1"));
    let (architecture, found) = offers.newest("p", "noarch").unwrap();
    assert_eq!((architecture, found.version), (own, "2-1"));
    assert!(offers.is_hidden("p", "noarch"));
    let said = Said::with(&newest, Some(&newest), Some(&updates));
    assert!(!said.offers().is_hidden("p", "noarch"));
}
