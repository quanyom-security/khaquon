//! Bounded JSON pre-check that runs BEFORE `serde_json` builds a dynamic tree.
//!
//! Enforces a byte limit, bracket/brace depth and duplicate object keys with a
//! small stack of key sets. It is a guard, not a parser: after it passes, the
//! strict serde struct validator still decides whether the document is valid.

use crate::{ReceiptError, Result};
use std::collections::HashSet;

struct Frame {
    object: bool,
    expect_key: bool,
    keys: HashSet<String>,
}

/// Reject oversize, badly nested, unbalanced or duplicate-key JSON early.
pub fn precheck_json_bounded(input: &str, max_bytes: usize, max_depth: usize) -> Result<()> {
    let b = input.as_bytes();
    if b.len() > max_bytes {
        return Err(ReceiptError::Verify("json exceeds byte limit".into()));
    }
    if max_depth == 0 {
        return Err(ReceiptError::Verify("invalid depth limit".into()));
    }
    let mut stack: Vec<Frame> = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        match b[i] {
            b'"' => {
                let (key, next) = scan_string(b, i)?;
                i = next;
                let expect_key = stack.last().is_some_and(|f| f.object && f.expect_key);
                if expect_key {
                    let frame = stack
                        .last_mut()
                        .ok_or_else(|| ReceiptError::Verify("json key outside object".into()))?;
                    if !frame.keys.insert(key) {
                        return Err(ReceiptError::Verify("duplicate json key".into()));
                    }
                    frame.expect_key = false;
                }
            }
            b'{' | b'[' => {
                if stack.len() >= max_depth {
                    return Err(ReceiptError::Verify("json nesting too deep".into()));
                }
                if let Some(parent) = stack.last_mut() {
                    parent.expect_key = false;
                }
                stack.push(Frame {
                    object: b[i] == b'{',
                    expect_key: b[i] == b'{',
                    keys: HashSet::new(),
                });
                i += 1;
            }
            b'}' | b']' => {
                let frame = stack
                    .pop()
                    .ok_or_else(|| ReceiptError::Verify("unbalanced json".into()))?;
                if (b[i] == b'}' && !frame.object) || (b[i] == b']' && frame.object) {
                    return Err(ReceiptError::Verify("mismatched json bracket".into()));
                }
                i += 1;
            }
            b',' => {
                if let Some(frame) = stack.last_mut() {
                    if frame.object {
                        frame.expect_key = true;
                    }
                }
                i += 1;
            }
            c if c.is_ascii_whitespace() || c == b':' => i += 1,
            _ => i += 1, // literals/numbers are validated later by serde
        }
    }
    if !stack.is_empty() {
        return Err(ReceiptError::Verify("unbalanced json".into()));
    }
    Ok(())
}

/// Scan one JSON string starting at the opening quote; return decoded content
/// and the index just past the closing quote. Escape decoding is sufficient to
/// make common alias encodings of the same key collide in the duplicate check.
fn scan_string(b: &[u8], start: usize) -> Result<(String, usize)> {
    let mut out = String::new();
    let mut i = start + 1;
    while let Some(&c) = b.get(i) {
        match c {
            b'"' => return Ok((out, i + 1)),
            b'\\' => {
                let e = *b
                    .get(i + 1)
                    .ok_or_else(|| ReceiptError::Verify("bad json escape".into()))?;
                i += 2;
                match e {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000C}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let cp = hex4(b, i)?;
                        i += 4;
                        if (0xD800..=0xDBFF).contains(&cp) {
                            // High surrogate: require a following low surrogate escape.
                            if b.get(i) != Some(&b'\\') || b.get(i + 1) != Some(&b'u') {
                                return Err(ReceiptError::Verify(
                                    "lone high surrogate escape".into(),
                                ));
                            }
                            let low = hex4(b, i + 2)?;
                            i += 6;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(ReceiptError::Verify(
                                    "invalid low surrogate escape".into(),
                                ));
                            }
                            let combined =
                                0x10000 + (((cp as u32) - 0xD800) << 10) + ((low as u32) - 0xDC00);
                            let ch = char::from_u32(combined).ok_or_else(|| {
                                ReceiptError::Verify("invalid unicode escape".into())
                            })?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&cp) {
                            return Err(ReceiptError::Verify("lone low surrogate escape".into()));
                        } else if let Some(ch) = char::from_u32(cp as u32) {
                            out.push(ch);
                        } else {
                            return Err(ReceiptError::Verify("invalid unicode escape".into()));
                        }
                    }
                    _ => return Err(ReceiptError::Verify("bad json escape".into())),
                }
            }
            0x00..=0x1F => return Err(ReceiptError::Verify("control char in json string".into())),
            0x20..=0x7E => {
                out.push(c as char);
                i += 1;
            }
            _ => {
                let width = match c {
                    0xC2..=0xDF => 2,
                    0xE0..=0xEF => 3,
                    0xF0..=0xF4 => 4,
                    _ => return Err(ReceiptError::Verify("invalid utf-8".into())),
                };
                let s = std::str::from_utf8(
                    b.get(i..i + width)
                        .ok_or_else(|| ReceiptError::Verify("invalid utf-8".into()))?,
                )
                .map_err(|_| ReceiptError::Verify("invalid utf-8".into()))?;
                out.push(
                    s.chars()
                        .next()
                        .ok_or_else(|| ReceiptError::Verify("invalid utf-8".into()))?,
                );
                i += width;
            }
        }
    }
    Err(ReceiptError::Verify("unterminated json string".into()))
}

fn hex4(b: &[u8], i: usize) -> Result<u16> {
    let mut v = 0u16;
    for k in 0..4 {
        let c = *b
            .get(i + k)
            .ok_or_else(|| ReceiptError::Verify("short unicode escape".into()))?;
        let d = match c {
            b'0'..=b'9' => (c - b'0') as u16,
            b'a'..=b'f' => (c - b'a' + 10) as u16,
            b'A'..=b'F' => (c - b'A' + 10) as u16,
            _ => return Err(ReceiptError::Verify("bad unicode escape".into())),
        };
        v = (v << 4) | d;
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_flat_object() {
        precheck_json_bounded(r#"{"a":1,"b":[1,2]}"#, 1024, 8).unwrap();
    }

    #[test]
    fn rejects_oversize_before_allocation() {
        let big = format!("{{\"a\":\"{}\"}}", "x".repeat(2048));
        assert!(precheck_json_bounded(&big, 1024, 8).is_err());
    }

    #[test]
    fn rejects_deep_nesting() {
        let deep = format!("{}{}", "[".repeat(20), "]".repeat(20));
        assert!(precheck_json_bounded(&deep, 1024, 8).is_err());
    }

    #[test]
    fn rejects_duplicate_keys_and_escape_alias() {
        assert!(precheck_json_bounded(r#"{"a":1,"a":2}"#, 1024, 8).is_err());
        assert!(precheck_json_bounded(r#"{"a":1,"\u0061":2}"#, 1024, 8).is_err());
    }

    #[test]
    fn rejects_unbalanced() {
        assert!(precheck_json_bounded("{\"a\":1", 1024, 8).is_err());
        assert!(precheck_json_bounded("[}", 1024, 8).is_err());
    }

    #[test]
    fn surrogate_pairs_accepted_and_lone_surrogates_rejected() {
        assert!(precheck_json_bounded(r#"{"a":"\uD83D\uDE00"}"#, 1024, 8).is_ok());
        assert!(precheck_json_bounded(r#"{"a":"\uD83D"}"#, 1024, 8).is_err());
        assert!(precheck_json_bounded(r#"{"a":"\uDE00"}"#, 1024, 8).is_err());
        assert!(precheck_json_bounded(r#"{"a":"\uD83D\u0041"}"#, 1024, 8).is_err());
    }
}
