//! Case-insensitive query-string parsing.
//!
//! Jellyfin's ASP.NET model binding is case-insensitive, and clients are
//! inconsistent (the SDK sends camelCase `parentId`, web/older clients send
//! PascalCase `ParentId`). Matching on exact case the way `serde_urlencoded`
//! would silently drops a param the client did send → wrong results. So we parse
//! the raw query ourselves, match keys case-insensitively, and split Jellyfin's
//! comma-delimited array params.

/// A parsed query string. Keys/values are percent-decoded once at construction.
#[derive(Debug, Default)]
pub struct Query {
    pairs: Vec<(String, String)>,
}

impl Query {
    /// Parse a raw query string (the part after `?`, or empty/None).
    pub fn parse(raw: Option<&str>) -> Self {
        let mut pairs = Vec::new();
        if let Some(raw) = raw {
            for pair in raw.split('&') {
                if pair.is_empty() {
                    continue;
                }
                let (k, v) = match pair.split_once('=') {
                    Some((k, v)) => (k, v),
                    None => (pair, ""),
                };
                pairs.push((decode(k), decode(v)));
            }
        }
        Query { pairs }
    }

    /// First value for `key` (case-insensitive), non-empty.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|(k, v)| k.eq_ignore_ascii_case(key) && !v.is_empty())
            .map(|(_, v)| v.as_str())
    }

    /// Comma-delimited list for `key`, flattening repeated keys too (so both
    /// `IncludeItemTypes=Movie,Series` and `…=Movie&…=Series` work). Empty
    /// elements are dropped.
    pub fn csv(&self, key: &str) -> Vec<String> {
        let mut out = Vec::new();
        for (k, v) in &self.pairs {
            if k.eq_ignore_ascii_case(key) {
                // Jellyfin accepts both comma and pipe as array delimiters; older
                // clients pipe-delimit. None of the enum-list values we read with
                // csv() legitimately contain a comma or pipe, so splitting on both
                // is safe and strictly more compatible.
                for part in v.split([',', '|']) {
                    let part = part.trim();
                    if !part.is_empty() {
                        out.push(part.to_string());
                    }
                }
            }
        }
        out
    }

    /// Boolean param ("true"/"1" => true), case-insensitive.
    pub fn bool(&self, key: &str) -> Option<bool> {
        self.get(key).map(|v| {
            let v = v.trim();
            v.eq_ignore_ascii_case("true") || v == "1"
        })
    }

    /// Integer param (clamped to i64).
    pub fn int(&self, key: &str) -> Option<i64> {
        self.get(key).and_then(|v| v.trim().parse::<i64>().ok())
    }
}

/// Percent-decode a query component (`+` => space, `%XX` => byte), lossily
/// re-interpreted as UTF-8. Invalid escapes are left verbatim.
fn decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => match (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push((h << 4) | l);
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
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
    fn case_insensitive_keys() {
        let q = Query::parse(Some("ParentId=abc&recursive=true"));
        assert_eq!(q.get("parentId"), Some("abc"));
        assert_eq!(q.get("PARENTID"), Some("abc"));
        assert_eq!(q.bool("Recursive"), Some(true));
    }

    #[test]
    fn csv_flattens_comma_and_repeats() {
        let q = Query::parse(Some(
            "IncludeItemTypes=Movie,Series&includeItemTypes=Episode",
        ));
        assert_eq!(
            q.csv("includeItemTypes"),
            vec!["Movie", "Series", "Episode"]
        );
    }

    #[test]
    fn csv_splits_pipe_delimiter() {
        // Older clients pipe-delimit array params (%7C = `|`); must not collapse
        // to one token (which would silently match no item types → empty library).
        let q = Query::parse(Some("IncludeItemTypes=Movie%7CSeries"));
        assert_eq!(q.csv("includeItemTypes"), vec!["Movie", "Series"]);
    }

    #[test]
    fn percent_decode_search_term() {
        let q = Query::parse(Some("searchTerm=blade%20runner&x=a+b"));
        assert_eq!(q.get("searchTerm"), Some("blade runner"));
        assert_eq!(q.get("x"), Some("a b"));
    }

    #[test]
    fn empty_and_missing() {
        let q = Query::parse(None);
        assert_eq!(q.get("anything"), None);
        let q = Query::parse(Some("a=&b=2"));
        assert_eq!(q.get("a"), None, "empty value treated as absent");
        assert_eq!(q.int("b"), Some(2));
    }

    #[test]
    fn malformed_percent_left_verbatim() {
        let q = Query::parse(Some("k=100%"));
        assert_eq!(q.get("k"), Some("100%"));
    }
}
