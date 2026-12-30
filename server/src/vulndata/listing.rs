//! What the source says about its newest data, and if Infra takes it. Nothing here asks the network.

use jiff::Timestamp;
use serde::Deserialize;

use super::Error;

/// The kinds of archive that Grype reads. It takes the kind from the end of the name.
const KINDS: [&str; 4] = [".tar.zst", ".tar.gz", ".tar.xz", ".tar"];
const LONGEST_NAME: usize = 255;

#[derive(Debug, PartialEq)]
pub struct Listing {
    pub published_at: Timestamp,
    /// One name in the folder of the listing.
    pub file: String,
    /// One of `KINDS`.
    pub kind: &'static str,
    pub checksum: String,
}

/// As the source writes it. NOTE: it has more fields, and later versions can add some.
#[derive(Deserialize)]
struct Written {
    built: Option<String>,
    path: Option<String>,
    checksum: Option<String>,
}

pub fn read(text: &[u8]) -> Result<Listing, Error> {
    let written: Written =
        serde_json::from_slice(text).map_err(|_| Error::Incomplete("no listing"))?;
    let published_at = written.built.and_then(|time| time.parse().ok());
    let file = written.path.unwrap_or_default();
    let kind = kind_of(&file).ok_or(Error::Incomplete("no file name"))?;
    let checksum = written.checksum.as_deref().and_then(read_checksum);
    Ok(Listing {
        published_at: published_at.ok_or(Error::Incomplete("no time"))?,
        file,
        kind,
        checksum: checksum.ok_or(Error::Incomplete("no checksum"))?,
    })
}

/// `None` for a name that is a path or no archive.
fn kind_of(name: &str) -> Option<&'static str> {
    let is_plain = |sign: char| sign.is_ascii_graphic() && !"/\\%?#".contains(sign);
    let is_name =
        name.len() <= LONGEST_NAME && !name.starts_with('.') && name.chars().all(is_plain);
    let kind = KINDS.into_iter().find(|kind| name.ends_with(kind));
    kind.filter(|_| is_name)
}

/// The 64 digits after `sha256:`. NOTE: they become the name of a folder, so nothing else may pass.
fn read_checksum(written: &str) -> Option<String> {
    let digits = written.strip_prefix("sha256:")?;
    let is_checksum = digits.len() == 64 && digits.bytes().all(|sign| sign.is_ascii_hexdigit());
    is_checksum.then(|| digits.to_ascii_lowercase())
}

/// The time decides before anything else of the source is loaded.
pub fn judge(listing: &Listing, now: Timestamp, active: Option<Timestamp>) -> Result<(), Error> {
    if listing.published_at > now {
        return Err(Error::FromTheFuture);
    }
    if active.is_some_and(|active| listing.published_at < active) {
        return Err(Error::Older);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const DIGITS: &str = "6e65f39f5f7d065759e0740004276fe2db30208feae749baeb7a422c10e191df";

    /// As https://grype.anchore.io/databases/v6/latest.json had it on 2026-12-30.
    fn written() -> Value {
        json!({
            "status": "active",
            "schemaVersion": "v6.1.11",
            "built": "2026-12-30T06:20:26Z",
            "path": "vulnerability-db_v6.1.11_2026-12-30T00:19:51Z_1798611626.tar.zst",
            "checksum": format!("sha256:{DIGITS}"),
        })
    }

    fn read_with(field: &str, value: Value) -> Result<Listing, Error> {
        let mut listing = written();
        listing[field] = value;
        read(listing.to_string().as_bytes())
    }

    fn time(text: &str) -> Timestamp {
        text.parse().unwrap()
    }

    #[test]
    fn the_listing_of_the_source_is_readable() {
        let listing = read(written().to_string().as_bytes()).unwrap();
        assert_eq!(listing.published_at, time("2026-12-30T06:20:26Z"));
        assert_eq!(listing.file, written()["path"].as_str().unwrap());
        assert_eq!((listing.kind, &*listing.checksum), (".tar.zst", DIGITS));
        let capitals = format!("sha256:{}", DIGITS.to_uppercase());
        let listing = read_with("checksum", json!(capitals)).unwrap();
        assert_eq!(listing.checksum, DIGITS);
    }

    #[test]
    fn a_listing_without_a_usable_part_is_incomplete() {
        for (field, values) in [
            ("built", vec![json!("yesterday"), json!("2026-12-30")]),
            (
                "path",
                vec![
                    json!("../data.tar.zst"),
                    json!("/data.tar.zst"),
                    json!("a/data.tar.zst"),
                    json!("a\\data.tar.zst"),
                    json!("..%2Fdata.tar.zst"),
                    json!("https://other.example/data.tar.zst"),
                    json!("data.tar.zst?a.tar"),
                    json!(".tar"),
                    json!("data one.tar"),
                    json!("data.zip"),
                    json!("data"),
                    json!(format!("{}.tar", "a".repeat(LONGEST_NAME))),
                ],
            ),
            (
                "checksum",
                vec![
                    json!(DIGITS),
                    json!(format!("sha256:{}", &DIGITS[1..])),
                    json!(format!("sha256:{DIGITS}0")),
                    json!(format!("sha256:../{}", &DIGITS[3..])),
                    json!(format!("md5:{DIGITS}")),
                ],
            ),
        ] {
            for value in values.into_iter().chain([json!(null), json!(""), json!(1)]) {
                let listing = read_with(field, value.clone());
                let is_incomplete = matches!(listing, Err(Error::Incomplete(_)));
                assert!(is_incomplete, "{field} {value}: {listing:?}");
            }
        }
        for text in ["", "{}", "[]", "<html>", "null"] {
            let listing = read(text.as_bytes());
            assert!(matches!(listing, Err(Error::Incomplete(_))), "{text}");
        }
    }

    #[test]
    fn only_data_from_the_future_or_from_before_the_active_one_is_refused() {
        let listing = read(written().to_string().as_bytes()).unwrap();
        let [before, same, after] = [25, 26, 27].map(|s| time(&format!("2026-12-30T06:20:{s}Z")));
        assert_eq!(judge(&listing, before, None), Err(Error::FromTheFuture));
        assert_eq!(judge(&listing, same, None), Ok(()));
        for active in [before, same] {
            assert_eq!(judge(&listing, after, Some(active)), Ok(()), "{active}");
        }
        assert_eq!(judge(&listing, after, Some(after)), Err(Error::Older));
        // Old data is no reason to refuse it.
        assert_eq!(judge(&listing, time("2036-01-01T00:00:00Z"), None), Ok(()));
    }
}
