//! The pages of the changes, and what a change says about its Machine and its data.

use serde_json::{Value, json};

use super::*;

const DATA: Uuid = Uuid::from_u128(7);
const PUBLISHED: &str = "2026-12-30T06:20:26.000000Z";

fn saved(cause: &str) -> Saved {
    Saved {
        id: Uuid::now_v7(),
        machine_id: Uuid::from_u128(1),
        source_package: "openssl".to_owned(),
        old_state: None,
        new_state: Some("open".to_owned()),
        old_fix: None,
        new_fix: None,
        old_severity: None,
        new_severity: None,
        old_is_exploited: None,
        new_is_exploited: None,
        cause: cause.to_owned(),
        data_version_id: Some(DATA),
        changed_at: "2026-12-30T07:00:00.000000Z".to_owned(),
    }
}

fn page(mut all: Vec<Saved>, is_removed: bool) -> Page {
    let name = NameOfAny {
        name: "web-01".to_owned(),
        is_removed,
    };
    let names = HashMap::from([(Uuid::from_u128(1), name)]);
    let published = HashMap::from([(DATA, PUBLISHED.to_owned())]);
    Page {
        next_cursor: cut(&mut all),
        changes: shown(all, &names, &published).unwrap(),
    }
}

pub fn answer_examples() -> Vec<(&'static str, Value)> {
    let mut gone = saved(NEW_DATA);
    (gone.old_state, gone.new_state) = (gone.new_state, None);
    let mut waiting = saved("outside_infra");
    waiting.old_state = waiting.new_state.replace("restart_needed".to_owned());
    let mut closed = saved("machine_removed");
    (closed.old_state, closed.new_state) = (Some("fixed".to_owned()), Some("closed".to_owned()));
    // The same state on both sides, with other values.
    let mut worse = saved(NEW_DATA);
    worse.old_state.clone_from(&worse.new_state);
    (worse.old_fix, worse.new_fix) = (Some("held".to_owned()), Some("available".to_owned()));
    (worse.old_severity, worse.new_severity) = (Some("high".to_owned()), Some("low".to_owned()));
    (worse.old_is_exploited, worse.new_is_exploited) = (Some(false), Some(true));
    let few = page(
        vec![worse, closed, gone, waiting, saved("outside_infra")],
        true,
    );
    let many = page(vec![saved(NEW_DATA); PAGE_SIZE + 1], false);
    [few, many, page(Vec::new(), false)]
        .map(|page| ("VulnerabilityChanges", json!(page)))
        .to_vec()
}

#[test]
fn a_page_has_25_changes_and_a_cursor_only_when_more_follow() {
    for (found, on_page, has_cursor) in [(0, 0, false), (25, 25, false), (26, 25, true)] {
        let all: Vec<_> = (0..found).map(|_| saved(NEW_DATA)).collect();
        let ids: Vec<_> = all.iter().map(|one| one.id).collect();
        let page = page(all, false);
        let shown: Vec<_> = page.changes.iter().map(|one| one.id).collect();
        assert_eq!(shown, ids[..on_page], "{found}");
        let expected = has_cursor.then(|| ids[on_page - 1]);
        assert_eq!(page.next_cursor, expected, "{found}");
    }
}

#[test]
fn only_new_data_has_a_time_of_publication() {
    let page = page(vec![saved(NEW_DATA), saved("outside_infra")], false);
    let times = page
        .changes
        .iter()
        .map(|one| one.data_published_at.as_deref());
    // The other change names the version of its data too.
    assert_eq!(times.collect::<Vec<_>>(), [Some(PUBLISHED), None]);
}

#[test]
fn a_removed_machine_keeps_its_name() {
    for is_removed in [true, false] {
        let page = page(vec![saved(NEW_DATA)], is_removed);
        let one = &page.changes[0];
        assert_eq!(
            (&*one.machine_name, one.is_machine_removed),
            ("web-01", is_removed)
        );
    }
}
