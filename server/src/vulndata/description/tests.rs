//! Which text describes a vulnerability, how long it can be, which ID Grype gets, and which answers stay in memory.

use serde_json::json;

use super::*;

const ID: &str = "CVE-2024-1";

fn entry(provider: &str, id: &str, description: &str) -> Entry {
    Entry {
        id: id.to_owned(),
        provider: provider.to_owned(),
        description: description.to_owned(),
    }
}

fn found(text: &str) -> Found {
    Some(Description {
        text: text.to_owned(),
        source: Source::Nvd,
        is_shortened: false,
    })
}

#[test]
fn the_nvd_is_first_and_then_the_vendors_of_infra() {
    let entries = ["ubuntu", "amazon", "oracle", "debian", "rhel", "nvd"];
    let mut entries = Vec::from(entries.map(|provider| entry(provider, ID, provider)));
    let mut order = Vec::new();
    while let Some(one) = choose(&entries, ID) {
        entries.retain(|entry| entry.provider != one.text);
        order.push(json!(one.source));
    }
    let expected = ["nvd", "red_hat", "debian", "oracle", "amazon", "ubuntu"];
    assert_eq!(order, expected);
}

#[test]
fn only_a_text_about_this_id_from_a_known_source_counts() {
    let entries = [
        entry("nvd", ID, " \n"),
        entry("rhel", "CVE-2024-11", "another one"),
        entry("sles", ID, "a vendor without a Machine"),
        entry("debian", ID, ""),
        entry("debian", ID, "\nLine one.\nLine two. "),
    ];
    let one = choose(&entries, ID).unwrap();
    let expected = ("Line one.\nLine two.", Source::Debian);
    assert_eq!((&*one.text, one.source), expected);
    assert_eq!(choose(&entries[..4], ID), None);
}

#[test]
fn grype_can_leave_the_description_out() {
    let said = json!([{"id": ID, "provider": "ubuntu", "refs": []}]).to_string();
    assert_eq!(read(said.as_bytes(), ID), Ok(None));
    assert_eq!(read(b"[]\n", ID), Ok(None));
    for wrong in ["", "{}", "[{}]"] {
        let answer = read(wrong.as_bytes(), ID);
        assert!(matches!(answer, Err(Error::Failed(_))), "{wrong}");
    }
}

#[test]
fn a_long_text_ends_after_4000_signs() {
    for (length, shown, is_shortened) in [(4_000, 4_000, false), (4_001, 4_000, true)] {
        // Two bytes for each sign.
        let one = choose(&[entry("oracle", ID, &"é".repeat(length))], ID).unwrap();
        assert_eq!(one.text.chars().count(), shown);
        assert_eq!(one.is_shortened, is_shortened, "{length}");
    }
}

#[test]
fn an_id_is_never_an_option_or_a_path() {
    let longest = "A".repeat(LONGEST_ID);
    for id in [ID, "ALAS2023-2023-181", "RHSA-2024:1234", &longest] {
        assert!(is_id(id), "{id}");
    }
    let longer = "A".repeat(LONGEST_ID + 1);
    for text in [
        "", "--config", "-", "../a", "CVE 1", "CVE/1", "CVE%", "CVÉ-1", "a\0", "a\n", &longer,
    ] {
        assert!(!is_id(text), "{text}");
    }
}

#[test]
fn an_answer_stays_for_its_data_only() {
    let mut kept = Kept::default();
    kept.keep("first", ID.to_owned(), found("old"));
    kept.keep("first", "CVE-2".to_owned(), None);
    assert_eq!(kept.get("first", ID), Some(found("old")));
    // "No description" is an answer too.
    assert_eq!(kept.get("first", "CVE-2"), Some(None));
    assert_eq!(kept.get("first", "CVE-3"), None);
    assert_eq!(kept.get("second", ID), None);
    kept.keep("second", ID.to_owned(), found("new"));
    assert_eq!(kept.get("second", ID), Some(found("new")));
    assert_eq!(kept.get("second", "CVE-2"), None);
}

#[test]
fn the_memory_for_the_answers_has_a_limit() {
    let mut kept = Kept::default();
    for number in 0..=MOST_KEPT {
        kept.keep("one", format!("CVE-{number}"), None);
        assert!(kept.answers.len() <= MOST_KEPT);
    }
    let last = format!("CVE-{MOST_KEPT}");
    assert_eq!(kept.get("one", &last), Some(None));
}
