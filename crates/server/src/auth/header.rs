//! `MediaBrowser`/`Emby` authorization-header parsing, ported from Jellyfin's
//! `AuthorizationContext.GetAuthorization` + `GetParts` (10.11.11).
//!
//! The header looks like:
//! ```text
//! Authorization: MediaBrowser Token="abc123", Client="Findroid", Device="Pixel 7",
//!                DeviceId="d34db33f", Version="0.7.0"
//! ```
//! `GetParts` is a small hand-rolled tokenizer: `"` toggles an in-quotes flag, a
//! `,` outside quotes ends a value, a `=` outside quotes ends a key. Values are
//! `"`-trimmed then URL-decoded; keys are whitespace-trimmed. This is reproduced
//! faithfully so every real client's header parses identically.

use std::collections::HashMap;

/// Parse a full `Authorization` (or `X-Emby-Authorization`) header value.
/// Returns the key/value map iff the scheme is `MediaBrowser` or `Emby`
/// (case-insensitive), mirroring Jellyfin which only accepts those schemes.
pub fn parse_authorization(header_value: &str) -> Option<HashMap<String, String>> {
    let first_space = header_value.find(' ')?;
    let scheme = &header_value[..first_space];
    if !scheme.eq_ignore_ascii_case("MediaBrowser") && !scheme.eq_ignore_ascii_case("Emby") {
        return None;
    }
    Some(get_parts(&header_value[first_space + 1..]))
}

/// Port of `AuthorizationContext.GetParts`. All delimiters (`"`, `,`, `=`) are
/// ASCII, so the byte offsets from `char_indices` always land on char boundaries.
pub fn get_parts(s: &str) -> HashMap<String, String> {
    let mut result = HashMap::new();
    let mut escaped = false;
    let mut start = 0usize;
    let mut key = String::new();
    let len = s.len();

    for (i, ch) in s.char_indices() {
        if ch == '"' || ch == ',' {
            // XOR logic from upstream `(!escaped) == (token == '"')`: '"' toggles
            // `escaped`, ',' leaves it. `escaped != x` is the equivalent minimal form.
            escaped = escaped != (ch == '"');
            if ch == ',' && !escaped {
                if start < i {
                    let value = s[start..i].trim_matches('"');
                    result.insert(std::mem::take(&mut key), url_decode(value));
                }
                start = i + 1; // ',' is one ASCII byte
            }
        } else if !escaped && ch == '=' {
            key = s[start..i].trim().to_string();
            start = i + 1; // '=' is one ASCII byte
        }
    }

    if start < len {
        let value = s[start..len].trim_matches('"');
        result.insert(key, url_decode(value));
    }

    result
}

/// `System.Net.WebUtility.UrlDecode` equivalent: `%XX` → byte, `+` → space.
fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                match (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                    (Some(h), Some(l)) => {
                        out.push((h << 4) | l);
                        i += 3;
                    }
                    _ => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_findroid_style_header() {
        let h = parse_authorization(
            r#"MediaBrowser Token="abc123", Client="Findroid", Device="Pixel 7", DeviceId="d34db33f", Version="0.7.0""#,
        )
        .unwrap();
        assert_eq!(h.get("Token").unwrap(), "abc123");
        assert_eq!(h.get("Client").unwrap(), "Findroid");
        assert_eq!(h.get("Device").unwrap(), "Pixel 7");
        assert_eq!(h.get("DeviceId").unwrap(), "d34db33f");
        assert_eq!(h.get("Version").unwrap(), "0.7.0");
    }

    #[test]
    fn accepts_emby_scheme_and_is_case_insensitive() {
        assert!(parse_authorization(r#"Emby Token="x""#).is_some());
        assert!(parse_authorization(r#"mediabrowser Token="x""#).is_some());
    }

    #[test]
    fn rejects_unknown_scheme_or_no_space() {
        assert!(parse_authorization(r#"Bearer abc"#).is_none());
        assert!(parse_authorization("MediaBrowser").is_none());
    }

    #[test]
    fn url_decodes_values_and_handles_commas_in_quotes() {
        // A device name with an encoded comma+space inside quotes must not split.
        let h = get_parts(r#"Token="t", Device="My%2C Device", Client="A%20B""#);
        assert_eq!(h.get("Device").unwrap(), "My, Device");
        assert_eq!(h.get("Client").unwrap(), "A B");
        assert_eq!(h.get("Token").unwrap(), "t");
    }

    #[test]
    fn handles_unquoted_values() {
        let h = get_parts("Token=abc, Client=Kodi");
        assert_eq!(h.get("Token").unwrap(), "abc");
        assert_eq!(h.get("Client").unwrap(), "Kodi");
    }

    #[test]
    fn plus_decodes_to_space() {
        let h = get_parts(r#"Device="A+B""#);
        assert_eq!(h.get("Device").unwrap(), "A B");
    }
}
