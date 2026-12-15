//! Joining split `Cookie` header fields for HTTP/1.1 upstreams (#1016).
//!
//! HTTP/2 lets a client send each cookie as a separate `cookie` field, and
//! browsers do (it compresses better in HPACK). RFC 9113 §8.2.3 says that
//! these fields must be joined into one, separated by `"; "`, before the
//! request is passed to anything that is not HTTP/2. RFC 6265 §5.4 likewise
//! says an HTTP/1.1 request carries at most one `Cookie` header.
//!
//! Pingora does not do this when it turns an HTTP/2 request into an HTTP/1.1
//! one (cloudflare/pingora#892), so an HTTP/1.1 backend received several
//! `Cookie:` lines. Many backends read only the first, which loses session
//! cookies: authentik, for one, sends the user back to the login page after
//! every successful login.
//!
//! [`join_cookie_headers`] runs at the end of `upstream_request_filter`, after
//! the route's header policies and header filters, so it also joins a cookie
//! they added. An HTTP/2 upstream is left alone: there, separate fields are
//! allowed and are what the client sent.

use http::header::COOKIE;
use http::{HeaderValue, Version};
use pingora::http::RequestHeader;

/// The separator RFC 9113 §8.2.3 and RFC 6265 §5.4 give for joined cookies.
const COOKIE_SEPARATOR: &[u8] = b"; ";

/// Joins every `Cookie` field of `upstream_request` into one when the request
/// goes to an HTTP/1.x upstream. Returns how many fields were joined, or 0
/// when nothing changed (no cookie, a single one, or an HTTP/2 upstream).
///
/// Values are joined as bytes, in the order the client sent them, so a cookie
/// that is not valid UTF-8 is passed on unchanged. Allocates only when there
/// is more than one field.
pub(crate) fn join_cookie_headers(upstream_request: &mut RequestHeader) -> usize {
    if upstream_request.version >= Version::HTTP_2 {
        return 0;
    }

    let mut values = upstream_request.headers.get_all(COOKIE).iter();
    let Some(first) = values.next() else {
        return 0;
    };
    let Some(second) = values.next() else {
        return 0;
    };

    let mut joined = Vec::with_capacity(first.len() + COOKIE_SEPARATOR.len() + second.len());
    joined.extend_from_slice(first.as_bytes());
    let mut count = 1;
    for value in std::iter::once(second).chain(values) {
        joined.extend_from_slice(COOKIE_SEPARATOR);
        joined.extend_from_slice(value.as_bytes());
        count += 1;
    }

    // Every part is a valid header value, and "; " adds no forbidden byte,
    // so this cannot fail. If it somehow did, the fields are left as they are.
    let Ok(joined) = HeaderValue::from_bytes(&joined) else {
        return 0;
    };
    upstream_request.remove_header(&COOKIE);
    if upstream_request.insert_header("Cookie", joined).is_err() {
        return 0;
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(version: Version, cookies: &[&str]) -> RequestHeader {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.set_version(version);
        req.insert_header("Host", "example.com").unwrap();
        for cookie in cookies {
            req.append_header("cookie", *cookie).unwrap();
        }
        req
    }

    fn cookies(req: &RequestHeader) -> Vec<&[u8]> {
        req.headers
            .get_all(COOKIE)
            .iter()
            .map(|v| v.as_bytes())
            .collect()
    }

    #[test]
    fn split_cookies_are_joined_for_an_http11_upstream() {
        let mut req = request(Version::HTTP_11, &["a=1", "b=2", "c=3"]);

        assert_eq!(join_cookie_headers(&mut req), 3);
        assert_eq!(cookies(&req), vec![b"a=1; b=2; c=3".as_slice()]);
        // Other headers are untouched.
        assert_eq!(req.headers.get("host").unwrap(), "example.com");
    }

    #[test]
    fn joined_cookie_is_written_once_on_the_h1_wire() {
        let mut req = request(Version::HTTP_11, &["a=1", "b=2"]);
        join_cookie_headers(&mut req);

        let mut wire = Vec::new();
        req.header_to_h1_wire(&mut wire);
        let wire = String::from_utf8(wire).unwrap();
        assert_eq!(wire.to_ascii_lowercase().matches("cookie:").count(), 1);
        assert!(wire.contains("Cookie: a=1; b=2\r\n"), "{wire}");
    }

    #[test]
    fn an_http2_upstream_keeps_separate_fields() {
        let mut req = request(Version::HTTP_2, &["a=1", "b=2"]);

        assert_eq!(join_cookie_headers(&mut req), 0);
        assert_eq!(cookies(&req), vec![b"a=1".as_slice(), b"b=2".as_slice()]);
    }

    #[test]
    fn a_single_cookie_or_none_is_left_alone() {
        let mut one = request(Version::HTTP_11, &["a=1; b=2"]);
        assert_eq!(join_cookie_headers(&mut one), 0);
        assert_eq!(cookies(&one), vec![b"a=1; b=2".as_slice()]);

        let mut none = request(Version::HTTP_11, &[]);
        assert_eq!(join_cookie_headers(&mut none), 0);
        assert!(cookies(&none).is_empty());
    }

    #[test]
    fn non_utf8_cookie_bytes_are_kept() {
        let mut req = request(Version::HTTP_11, &["a=1"]);
        req.append_header("cookie", HeaderValue::from_bytes(b"b=\xe9").unwrap())
            .unwrap();

        assert_eq!(join_cookie_headers(&mut req), 2);
        assert_eq!(cookies(&req), vec![b"a=1; b=\xe9".as_slice()]);
    }

    #[test]
    fn http10_upstream_is_joined_too() {
        let mut req = request(Version::HTTP_10, &["a=1", "b=2"]);
        assert_eq!(join_cookie_headers(&mut req), 2);
        assert_eq!(cookies(&req), vec![b"a=1; b=2".as_slice()]);
    }
}
