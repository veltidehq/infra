//! Tests of a proof to join: its end date, its form, its hash and its secret.

use super::*;

#[test]
fn an_end_date_is_one_instant_or_no_request() {
    for (text, expected) in [
        ("1970-01-01T00:00:01Z", 1_000_000),
        ("1970-01-01T13:00:00.000001+13:00", 1),
        ("1969-12-31T19:00:00-05:00", 0),
        // Far away, so the database refuses it as a number and never reads it as a time.
        ("-009999-06-01T00:00:00Z", -377_692_070_400_000_000),
    ] {
        assert_eq!(read_end(text).ok(), Some(expected), "{text}");
    }
    for text in ["9999-12-31T23:59:59Z", "-009999-01-01T00:00:00+23:59"] {
        let end = read_end(text);
        assert!(matches!(end, Err(Error::EndNotPermitted)), "{text}");
    }
    for text in [
        "",
        "tomorrow",
        "2026-03-10",
        "2026-03-10T09:12:00",
        "2026-02-30T09:12:00Z",
        "2026-03-10T09:12:00Z and more",
    ] {
        let end = read_end(text);
        assert!(matches!(end, Err(Error::InvalidRequest)), "{text}");
    }
}

#[test]
fn the_database_gets_the_sha_256_of_a_secret() {
    // The first example of FIPS 180-4.
    let expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let hash: String = hash("abc").iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hash, expected);
}

#[test]
fn a_proof_is_the_kind_then_the_fingerprint_then_the_secret() {
    let token = token("the-fingerprint", "the-secret");
    assert_eq!(token, "infra-agent.the-fingerprint.the-secret");
}

#[test]
fn only_the_form_of_a_proof_is_read() {
    let part = "A".repeat(43);
    let good = token(&part, &part);
    assert_eq!(read(&good), Some(hash(&part)));
    // The message gives only the position, because CodeQL refuses a secret in the output of a test too.
    let wrong = [
        String::new(),
        part.clone(),
        format!("{good}A"),
        format!("{good}."),
        format!("{good}\n"),
        format!("{good}="),
        good.replace("infra-agent", "infra-reader"),
        format!("infra-agent.{part}"),
        format!("infra-agent..{part}"),
        // Its last sign has bits that no secret of 256 bits has.
        format!("infra-agent.{part}.{}B", &part[1..]),
    ];
    for (position, bad) in wrong.iter().enumerate() {
        assert!(read(bad).is_none(), "wrong proof {position}");
    }
}

#[test]
fn a_secret_has_256_random_bits() {
    // Each bit that was 1 one time, and each bit that was 0 one time.
    let (mut ones, mut zeros) = ([0_u8; 32], [0_u8; 32]);
    for _ in 0..100 {
        let secret = URL_SAFE_NO_PAD.decode(new_secret().unwrap()).unwrap();
        assert_eq!(secret.len(), 32);
        for (place, byte) in secret.into_iter().enumerate() {
            ones[place] |= byte;
            zeros[place] |= !byte;
        }
    }
    assert_eq!((ones, zeros), ([0xff; 32], [0xff; 32]));
}
