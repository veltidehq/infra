//! The session cookie. The prefix `__Host-` makes the browser refuse one that another host sets.

use axum::http::HeaderMap;
use axum::http::header::COOKIE;

const SESSION: &str = "__Host-infra-session";
/// As long as the row in `access.sessions`.
const SESSION_SECONDS: u32 = 12 * 60 * 60;

pub fn session(secret: &str) -> String {
    cookie(secret, SESSION_SECONDS)
}

/// A browser refuses a `__Host-` cookie without `Secure` and `Path=/`, also one that clears.
pub fn clear_session() -> String {
    cookie("", 0)
}

fn cookie(value: &str, seconds: u32) -> String {
    format!("{SESSION}={value}; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age={seconds}")
}

pub fn session_value(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(COOKIE)
        .iter()
        // Pair by pair, because a cookie of another program can have bytes that are not text.
        .flat_map(|header| header.as_bytes().split(|byte| *byte == b';'))
        .filter_map(|pair| std::str::from_utf8(pair).ok())
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(cookie, value)| (cookie == SESSION).then_some(value))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn the_cookie_has_the_attributes_that_protect_it() {
        for (cookie, expected) in [
            (
                session("s"),
                "__Host-infra-session=s; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=43200",
            ),
            (
                clear_session(),
                "__Host-infra-session=; Secure; HttpOnly; SameSite=Strict; Path=/; Max-Age=0",
            ),
        ] {
            assert_eq!(cookie, expected);
        }
    }

    #[test]
    fn a_cookie_of_another_program_does_not_hide_the_session() {
        let header = b"name=Zo\xc3\xab; __Host-infra-session=a-value; old=caf\xe9";
        let header = HeaderValue::from_bytes(header).unwrap();
        let headers = HeaderMap::from_iter([(COOKIE, header)]);
        assert_eq!(session_value(&headers), Some("a-value"));
        let other = HeaderValue::from_static("__host-infra-session=a; infra-session=b");
        let headers = HeaderMap::from_iter([(COOKIE, other)]);
        assert_eq!(session_value(&headers), None);
    }

    /// HTTP/2 permits a browser to send its cookies in more than one header.
    #[test]
    fn the_session_can_be_in_the_second_cookie_header() {
        let mut headers = HeaderMap::new();
        headers.append(COOKIE, HeaderValue::from_static("theme=dark"));
        let second = HeaderValue::from_static("__Host-infra-session=a-value");
        headers.append(COOKIE, second);
        assert_eq!(session_value(&headers), Some("a-value"));
    }
}
