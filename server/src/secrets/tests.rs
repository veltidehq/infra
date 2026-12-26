//! Tests of the encryption and of the master key, without a database.

use super::*;

const ROW: &[u8] = b"the-row-of-the-value";
const VALUE: &[u8] = b"\0do-not-show-this-value\xff";

/// Made at run time, because CodeQL refuses a secret in the code of a test too.
fn random_bytes<const LENGTH: usize>() -> [u8; LENGTH] {
    let mut bytes = [0; LENGTH];
    aws_lc_rs::rand::fill(&mut bytes).unwrap();
    bytes
}

fn key(bytes: &[u8; KEY_LEN]) -> MasterKey {
    let text = STANDARD.encode(bytes);
    MasterKey::read(|name| (name == KEY).then(|| text.clone())).unwrap()
}

fn seal(key: &MasterKey) -> Vec<u8> {
    key.seal(Purpose::AuthorityKey, ROW, VALUE).unwrap()
}

fn open(key: &MasterKey, row: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    key.open(Purpose::AuthorityKey, row, sealed)
}

#[test]
fn a_value_opens_only_with_its_key_and_its_row() {
    let own = random_bytes();
    let sealed = seal(&key(&own));
    // A second start with the same setting opens it too, and another key does not.
    assert_eq!(open(&key(&own), ROW, &sealed).as_deref(), Some(VALUE));
    assert_eq!(open(&key(&random_bytes()), ROW, &sealed), None);
    let longer = [ROW, b"\0"].concat();
    for other in [&ROW[1..], &ROW[..ROW.len() - 1], &longer, b""] {
        assert_eq!(open(&key(&own), other, &sealed), None, "{other:?}");
    }
}

/// This story has one purpose, so the test plants a value with the bytes of another name.
#[test]
fn a_value_of_another_purpose_does_not_open() {
    let bytes = random_bytes();
    let planted = |name: &str| {
        let key = RandomizedNonceKey::new(&AES_256_GCM, &bytes).unwrap();
        let place = Aad::from([name.as_bytes(), b"\n", ROW].concat());
        let mut value = VALUE.to_vec();
        let nonce = key.seal_in_place_append_tag(place, &mut value).unwrap();
        [nonce.as_ref().as_slice(), &value].concat()
    };
    let own = open(&key(&bytes), ROW, &planted("authority_key"));
    assert_eq!(own.as_deref(), Some(VALUE));
    assert_eq!(open(&key(&bytes), ROW, &planted("another_purpose")), None);
}

#[test]
fn a_changed_or_cut_value_does_not_open() {
    let key = key(&random_bytes());
    let sealed = seal(&key);
    for position in 0..sealed.len() {
        let mut changed = sealed.clone();
        changed[position] ^= 1;
        assert_eq!(open(&key, ROW, &changed), None, "{position}");
        assert_eq!(open(&key, ROW, &sealed[..position]), None);
    }
}

/// With the same nonce, AES-GCM gives the same bytes for the same value.
#[test]
fn two_seals_of_one_value_are_different_and_have_no_part_of_it() {
    let key = key(&random_bytes());
    let (one, other) = (seal(&key), seal(&key));
    assert_ne!(one[..12], other[..12], "the nonce");
    assert_ne!(one[12..], other[12..]);
    for sealed in [one, other] {
        // The nonce has 12 bytes and the tag has 16.
        assert_eq!(sealed.len(), 12 + VALUE.len() + 16);
        let mut parts = VALUE.windows(4);
        let has_a_part = parts.any(|part| sealed.windows(4).any(|own| own == part));
        assert!(!has_a_part);
    }
}

#[test]
fn a_setting_that_is_not_usable_is_named_without_its_value() {
    let good = STANDARD.encode(random_bytes::<32>());
    let short = STANDARD.encode(random_bytes::<31>());
    // The whole start of each message, because the name of one setting is the start of the other name.
    for (value, file, expected) in [
        (None, None, "INFRA_MASTER_KEY is missing"),
        (Some(" \n"), Some(""), "INFRA_MASTER_KEY is missing"),
        (
            Some(&*short),
            None,
            "INFRA_MASTER_KEY does not have 32 bytes",
        ),
        (
            None,
            Some("/no/such/file"),
            "INFRA_MASTER_KEY_FILE names a file that Infra cannot read",
        ),
        (
            Some(&*good),
            Some("/no/such/file"),
            "INFRA_MASTER_KEY and INFRA_MASTER_KEY_FILE are both set",
        ),
    ] {
        let read = MasterKey::read(|name| {
            let value = if name == KEY { value } else { file };
            value.map(str::to_owned)
        });
        let message = read.err().unwrap().to_string();
        assert!(message.starts_with(expected), "{message}");
        for hidden in [&good, &short, "/no/such/file"] {
            assert!(!message.contains(hidden), "{message}");
        }
    }
    let around = format!(" {good}\r\n");
    assert!(MasterKey::read(|name| (name == KEY).then(|| around.clone())).is_ok());
}

/// `openssl rand 32` without base64 is a likely mistake, and the file is readable.
#[test]
fn a_file_with_the_bytes_themselves_is_named_as_no_base64() {
    let file = std::env::temp_dir().join(format!("infra-key-{}", uuid::Uuid::now_v7()));
    std::fs::write(&file, [0xff; 32]).unwrap();
    let path = file.to_str().unwrap().to_owned();
    let read = MasterKey::read(|name| (name == KEY_FILE).then(|| path.clone()));
    std::fs::remove_file(&file).unwrap();
    let message = read.err().unwrap().to_string();
    let expected = "INFRA_MASTER_KEY_FILE does not have 32 bytes in base64";
    assert_eq!(message, expected);
}
