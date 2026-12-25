//! The random password of the local account, and the hash that the database keeps of it.

use std::num::NonZeroU32;

use aws_lc_rs::{pbkdf2, rand};
use tokio::task::spawn_blocking;

use super::Error;

const ROUNDS: NonZeroU32 = match NonZeroU32::new(600_000) {
    Some(rounds) => rounds,
    None => panic!("PBKDF2 needs rounds"),
};
const LENGTH: usize = 26;
/// 32 signs, so each one has 5 random bits. Without `i`, `l`, `o` and `u`, which a person can misread.
const SIGNS: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

pub struct Hash {
    pub salt: Vec<u8>,
    pub hash: Vec<u8>,
}

pub fn random() -> Result<String, Error> {
    let mut bytes = [0; LENGTH];
    rand::fill(&mut bytes).map_err(|_| Error::Random)?;
    let sign = |byte: u8| char::from(SIGNS[usize::from(byte) % SIGNS.len()]);
    Ok(bytes.into_iter().map(sign).collect())
}

pub async fn hash(password: String) -> Result<Hash, Error> {
    let mut salt = vec![0; 16];
    rand::fill(&mut salt).map_err(|_| Error::Random)?;
    // The rounds need some tenths of a second, in which this thread could serve other requests.
    let hashing = spawn_blocking(move || {
        let mut hash = vec![0; 32];
        let algorithm = pbkdf2::PBKDF2_HMAC_SHA256;
        pbkdf2::derive(algorithm, ROUNDS, &salt, password.as_bytes(), &mut hash);
        Hash { salt, hash }
    });
    hashing.await.map_err(|_| Error::Hashing)
}

/// Says whether the password is correct, and gives the hash back.
pub async fn check(password: String, stored: Hash) -> Result<(bool, Hash), Error> {
    let checking = spawn_blocking(move || {
        let Hash { salt, hash } = &stored;
        let algorithm = pbkdf2::PBKDF2_HMAC_SHA256;
        let is_correct = pbkdf2::verify(algorithm, ROUNDS, salt, password.as_bytes(), hash).is_ok();
        (is_correct, stored)
    });
    checking.await.map_err(|_| Error::Hashing)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn a_password_has_130_random_bits() {
        assert_eq!(SIGNS.iter().collect::<BTreeSet<_>>().len(), 32);
        assert!(SIGNS.iter().all(u8::is_ascii_alphanumeric));
        let mut seen = BTreeSet::new();
        for _ in 0..200 {
            let password = random().unwrap();
            assert_eq!(password.len(), 26);
            seen.extend(password.into_bytes());
        }
        // Each sign is missing in 5200 random ones with a chance of 1 to 10^71.
        assert_eq!(seen, SIGNS.iter().copied().collect());
    }

    #[tokio::test]
    async fn only_the_same_password_passes() {
        let password = random().unwrap();
        let stored = hash(password.clone()).await.unwrap();
        let (is_correct, stored) = check(password.clone(), stored).await.unwrap();
        assert!(is_correct);
        for wrong in [String::new(), password.to_uppercase(), password + " "] {
            let again = Hash {
                salt: stored.salt.clone(),
                hash: stored.hash.clone(),
            };
            assert!(!check(wrong, again).await.unwrap().0);
        }
    }
}
