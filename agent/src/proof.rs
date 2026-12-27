//! The proof to join: `infra-agent.<fingerprint>.<secret>`, as a person copies it from Infra.

use std::io::BufRead;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

const WORD: &str = "infra-agent";
/// Longer than each proof, so that a wrong input cannot fill the memory.
const LONGEST_LINE: u64 = 1024;

/// The SHA-256 of the certificate of the authority that made the proof.
pub type Fingerprint = [u8; 32];

/// NOTE: no `Debug`, so that no message can have the secret.
pub struct Proof {
    pub text: String,
    pub fingerprint: Fingerprint,
}

impl Proof {
    /// Reads the first line. `None` when it is no proof.
    pub fn read(input: impl BufRead) -> Option<Self> {
        let mut line = String::new();
        input.take(LONGEST_LINE).read_line(&mut line).ok()?;
        let text = line.trim();
        let parts: Vec<_> = text.split('.').collect();
        let &[WORD, fingerprint, secret] = parts.as_slice() else {
            return None;
        };
        let bytes = |part| -> Option<[u8; 32]> {
            let bytes = URL_SAFE_NO_PAD.decode(part).ok()?;
            bytes.try_into().ok()
        };
        bytes(secret)?;
        Some(Self {
            text: text.to_owned(),
            fingerprint: bytes(fingerprint)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_proof_is_one_line_with_three_parts() {
        let [fingerprint, secret] = [[7; 32], [8; 32]].map(|part| URL_SAFE_NO_PAD.encode(part));
        let good = format!("{WORD}.{fingerprint}.{secret}");
        for input in [good.clone(), format!("{good}\n"), format!(" {good}\r\n")] {
            let proof = Proof::read(input.as_bytes()).unwrap();
            assert!(proof.text == good && proof.fingerprint == [7; 32]);
        }
        for bad in [
            String::new(),
            "\n".to_owned(),
            format!("\n{good}"),
            secret.clone(),
            format!("infra-reader.{fingerprint}.{secret}"),
            format!("{WORD}.{fingerprint}"),
            format!("{WORD}..{secret}"),
            format!("{good}A"),
            format!("{good}.{secret}"),
            "a".repeat(5000),
        ] {
            assert!(Proof::read(bad.as_bytes()).is_none(), "{}", bad.len());
        }
        assert!(Proof::read(&[0xff, b'\n'][..]).is_none());
        // A stream without the end of a line must not fill the memory.
        let mut endless = &[b'a'; 5000][..];
        assert!(Proof::read(&mut endless).is_none());
        assert_eq!(endless.len(), 5000 - 1024);
    }
}
