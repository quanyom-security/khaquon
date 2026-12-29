use crate::error::{CaplaneError, Result};
use std::collections::BTreeMap;
use std::fmt;
use unicode_normalization::UnicodeNormalization;

const MAX_DEPTH: usize = 64;
const MAX_STRING_BYTES: usize = 64 * 1024;
const MAX_NUMBER_BYTES: usize = 64;
const MAX_CONTAINER_ITEMS: usize = 10_000;

pub enum CanonicalValue {
    Null,
    Bool(bool),
    Number(NumberValue),
    String(String),
    Array(Vec<CanonicalValue>),
    Object(BTreeMap<String, CanonicalValue>),
}

impl Clone for CanonicalValue {
    fn clone(&self) -> Self {
        enum Task<'a> {
            Visit(&'a CanonicalValue),
            BuildArray(usize),
            BuildObject(Vec<String>),
        }
        let mut tasks: Vec<Task<'_>> = vec![Task::Visit(self)];
        let mut values: Vec<CanonicalValue> = Vec::new();
        while let Some(task) = tasks.pop() {
            match task {
                Task::Visit(v) => match v {
                    CanonicalValue::Null => values.push(CanonicalValue::Null),
                    CanonicalValue::Bool(b) => values.push(CanonicalValue::Bool(*b)),
                    CanonicalValue::Number(n) => {
                        values.push(CanonicalValue::Number(n.clone()));
                    }
                    CanonicalValue::String(s) => {
                        values.push(CanonicalValue::String(s.clone()));
                    }
                    CanonicalValue::Array(items) => {
                        tasks.push(Task::BuildArray(items.len()));
                        for item in items.iter().rev() {
                            tasks.push(Task::Visit(item));
                        }
                    }
                    CanonicalValue::Object(map) => {
                        let keys: Vec<String> = map.keys().cloned().collect();
                        tasks.push(Task::BuildObject(keys));
                        for (_, item) in map.iter().rev() {
                            tasks.push(Task::Visit(item));
                        }
                    }
                },
                Task::BuildArray(count) => {
                    let Some(start) = values.len().checked_sub(count) else {
                        return CanonicalValue::Null;
                    };
                    let items = values.split_off(start);
                    values.push(CanonicalValue::Array(items));
                }
                Task::BuildObject(keys) => {
                    let Some(start) = values.len().checked_sub(keys.len()) else {
                        return CanonicalValue::Null;
                    };
                    let items = values.split_off(start);
                    let mut map = BTreeMap::new();
                    for (key, value) in keys.into_iter().zip(items) {
                        map.insert(key, value);
                    }
                    values.push(CanonicalValue::Object(map));
                }
            }
        }
        values.pop().unwrap_or(CanonicalValue::Null)
    }
}

impl PartialEq for CanonicalValue {
    fn eq(&self, other: &Self) -> bool {
        let mut stack: Vec<(&CanonicalValue, &CanonicalValue)> = vec![(self, other)];
        while let Some((left, right)) = stack.pop() {
            match (left, right) {
                (CanonicalValue::Null, CanonicalValue::Null) => {}
                (CanonicalValue::Bool(a), CanonicalValue::Bool(b)) if a == b => {}
                (CanonicalValue::Number(a), CanonicalValue::Number(b)) if a == b => {}
                (CanonicalValue::String(a), CanonicalValue::String(b)) if a == b => {}
                (CanonicalValue::Array(a), CanonicalValue::Array(b)) if a.len() == b.len() => {
                    for (x, y) in a.iter().zip(b.iter()) {
                        stack.push((x, y));
                    }
                }
                (CanonicalValue::Object(a), CanonicalValue::Object(b))
                    if a.len() == b.len() && a.keys().eq(b.keys()) =>
                {
                    for ((_, x), (_, y)) in a.iter().zip(b.iter()) {
                        stack.push((x, y));
                    }
                }
                _ => return false,
            }
        }
        true
    }
}

impl Eq for CanonicalValue {}

impl fmt::Debug for CanonicalValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        enum Item<'a> {
            Value(&'a CanonicalValue),
            Text(&'static str),
            Key(&'a str),
        }
        let mut out = String::new();
        let mut stack: Vec<Item<'_>> = vec![Item::Value(self)];
        while let Some(item) = stack.pop() {
            match item {
                Item::Text(t) => out.push_str(t),
                Item::Key(k) => {
                    let _ = fmt::write(&mut out, format_args!("{k:?}: "));
                }
                Item::Value(v) => match v {
                    CanonicalValue::Null => out.push_str("Null"),
                    CanonicalValue::Bool(true) => out.push_str("Bool(true)"),
                    CanonicalValue::Bool(false) => out.push_str("Bool(false)"),
                    CanonicalValue::Number(n) => {
                        let _ = fmt::write(&mut out, format_args!("Number({n:?})"));
                    }
                    CanonicalValue::String(s) => {
                        let _ = fmt::write(&mut out, format_args!("String({s:?})"));
                    }
                    CanonicalValue::Array(items) => {
                        out.push_str("Array([");
                        stack.push(Item::Text("])"));
                        for (idx, x) in items.iter().enumerate().rev() {
                            stack.push(Item::Value(x));
                            if idx > 0 {
                                stack.push(Item::Text(", "));
                            }
                        }
                    }
                    CanonicalValue::Object(map) => {
                        out.push_str("Object({");
                        stack.push(Item::Text("})"));
                        for (idx, (k, x)) in map.iter().enumerate().rev() {
                            stack.push(Item::Value(x));
                            stack.push(Item::Key(k));
                            if idx > 0 {
                                stack.push(Item::Text(", "));
                            }
                        }
                    }
                },
            }
        }
        f.write_str(&out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NumberValue(String);

impl NumberValue {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for CanonicalValue {
    fn drop(&mut self) {
        // Iteratively dismantle nested containers so dropping a deeply nested
        // value built directly by a library caller cannot overflow the stack.
        let mut stack: Vec<CanonicalValue> = Vec::new();
        match self {
            CanonicalValue::Array(a) => stack.append(a),
            CanonicalValue::Object(m) => {
                for (_, v) in std::mem::take(m) {
                    stack.push(v);
                }
            }
            _ => return,
        }
        while let Some(mut v) = stack.pop() {
            match &mut v {
                CanonicalValue::Array(a) => stack.append(a),
                CanonicalValue::Object(m) => {
                    for (_, child) in std::mem::take(m) {
                        stack.push(child);
                    }
                }
                _ => {}
            }
        }
    }
}

impl CanonicalValue {
    pub fn to_canonical_json(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }
    fn write_json(&self, out: &mut String) {
        enum Emit<'a> {
            Value(&'a CanonicalValue),
            Text(&'static str),
            Key(&'a str),
        }
        let mut stack: Vec<Emit<'_>> = vec![Emit::Value(self)];
        while let Some(item) = stack.pop() {
            match item {
                Emit::Text(t) => out.push_str(t),
                Emit::Key(k) => {
                    write_json_string(k, out);
                    out.push(':');
                }
                Emit::Value(v) => match v {
                    CanonicalValue::Null => out.push_str("null"),
                    CanonicalValue::Bool(true) => out.push_str("true"),
                    CanonicalValue::Bool(false) => out.push_str("false"),
                    CanonicalValue::Number(n) => out.push_str(n.as_str()),
                    CanonicalValue::String(s) => write_json_string(s, out),
                    CanonicalValue::Array(items) => {
                        out.push('[');
                        stack.push(Emit::Text("]"));
                        for (idx, x) in items.iter().enumerate().rev() {
                            stack.push(Emit::Value(x));
                            if idx > 0 {
                                stack.push(Emit::Text(","));
                            }
                        }
                    }
                    CanonicalValue::Object(map) => {
                        out.push('{');
                        stack.push(Emit::Text("}"));
                        // RFC 8785 order: UTF-16 code units, not UTF-8 bytes.
                        let mut entries: Vec<_> = map.iter().collect();
                        entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));
                        for (idx, (k, x)) in entries.into_iter().enumerate().rev() {
                            stack.push(Emit::Value(x));
                            stack.push(Emit::Key(k));
                            if idx > 0 {
                                stack.push(Emit::Text(","));
                            }
                        }
                    }
                },
            }
        }
    }
}

fn write_json_string(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = fmt::write(out, format_args!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

pub fn canonicalize_json_str(input: &str) -> Result<CanonicalValue> {
    if input.len() > 1024 * 1024 {
        return Err(CaplaneError::InvalidInput("json too large".into()));
    }
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let value = parse_value(bytes, &mut i, 0)?;
    skip_ws(bytes, &mut i);
    if i != bytes.len() {
        return Err(CaplaneError::InvalidJson("trailing data".into()));
    }
    Ok(value)
}

fn parse_value(bytes: &[u8], i: &mut usize, depth: usize) -> Result<CanonicalValue> {
    if depth > MAX_DEPTH {
        return Err(CaplaneError::InvalidInput(
            "max nesting depth exceeded".into(),
        ));
    }
    skip_ws(bytes, i);
    match bytes.get(*i).copied() {
        Some(b'n') => parse_null(bytes, i),
        Some(b't') => parse_bool_true(bytes, i),
        Some(b'f') => parse_bool_false(bytes, i),
        Some(b'"') => parse_string(bytes, i).map(CanonicalValue::String),
        Some(b'[') => parse_array(bytes, i, depth + 1),
        Some(b'{') => parse_object(bytes, i, depth + 1),
        Some(b'-') | Some(b'0'..=b'9') => parse_number(bytes, i),
        Some(_) => Err(CaplaneError::InvalidJson("unexpected token".into())),
        None => Err(CaplaneError::InvalidJson("unexpected eof".into())),
    }
}

fn parse_null(bytes: &[u8], i: &mut usize) -> Result<CanonicalValue> {
    expect(bytes, i, b"null", "invalid null")?;
    Ok(CanonicalValue::Null)
}
fn parse_bool_true(bytes: &[u8], i: &mut usize) -> Result<CanonicalValue> {
    expect(bytes, i, b"true", "invalid bool")?;
    Ok(CanonicalValue::Bool(true))
}
fn parse_bool_false(bytes: &[u8], i: &mut usize) -> Result<CanonicalValue> {
    expect(bytes, i, b"false", "invalid bool")?;
    Ok(CanonicalValue::Bool(false))
}

fn expect(bytes: &[u8], i: &mut usize, lit: &[u8], msg: &str) -> Result<()> {
    if bytes.get(*i..*i + lit.len()) == Some(lit) {
        *i += lit.len();
        Ok(())
    } else {
        Err(CaplaneError::InvalidJson(msg.into()))
    }
}

fn parse_array(bytes: &[u8], i: &mut usize, depth: usize) -> Result<CanonicalValue> {
    consume(bytes, i, b'[', "expected '['")?;
    let mut out = Vec::new();
    skip_ws(bytes, i);
    if peek(bytes, *i) == Some(b']') {
        *i += 1;
        return Ok(CanonicalValue::Array(out));
    }
    loop {
        if out.len() >= MAX_CONTAINER_ITEMS {
            return Err(CaplaneError::InvalidInput("array too large".into()));
        }
        let v = parse_value(bytes, i, depth)?;
        out.push(v);
        skip_ws(bytes, i);
        match peek(bytes, *i) {
            Some(b',') => {
                *i += 1;
            }
            Some(b']') => {
                *i += 1;
                break;
            }
            _ => return Err(CaplaneError::InvalidJson("expected ',' or ']'".into())),
        }
    }
    Ok(CanonicalValue::Array(out))
}

fn parse_object(bytes: &[u8], i: &mut usize, depth: usize) -> Result<CanonicalValue> {
    consume(bytes, i, b'{', "expected '{'")?;
    let mut out = BTreeMap::new();
    skip_ws(bytes, i);
    if peek(bytes, *i) == Some(b'}') {
        *i += 1;
        return Ok(CanonicalValue::Object(out));
    }
    loop {
        if out.len() >= MAX_CONTAINER_ITEMS {
            return Err(CaplaneError::InvalidInput("object too large".into()));
        }
        skip_ws(bytes, i);
        let key = parse_string(bytes, i)?;
        if out.contains_key(&key) {
            return Err(CaplaneError::AmbiguousJson(format!("duplicate key: {key}")));
        }
        skip_ws(bytes, i);
        consume(bytes, i, b':', "expected ':'")?;
        let val = parse_value(bytes, i, depth)?;
        out.insert(key, val);
        skip_ws(bytes, i);
        match peek(bytes, *i) {
            Some(b',') => {
                *i += 1;
                skip_ws(bytes, i);
                if peek(bytes, *i) == Some(b'}') {
                    return Err(CaplaneError::InvalidJson("trailing comma".into()));
                }
            }
            Some(b'}') => {
                *i += 1;
                break;
            }
            _ => return Err(CaplaneError::InvalidJson("expected ',' or '}'".into())),
        }
    }
    Ok(CanonicalValue::Object(out))
}

fn parse_string(bytes: &[u8], i: &mut usize) -> Result<String> {
    consume(bytes, i, b'"', "expected string")?;
    let mut out = String::new();
    while let Some(&b) = bytes.get(*i) {
        *i += 1;
        match b {
            b'"' => {
                if out.contains('\u{0000}') {
                    return Err(CaplaneError::InvalidInput("nul in string".into()));
                }
                if out.len() > MAX_STRING_BYTES {
                    return Err(CaplaneError::InvalidInput("string too large".into()));
                }
                if !is_nfc(&out) {
                    return Err(CaplaneError::InvalidInput(
                        "non-NFC unicode string not allowed".into(),
                    ));
                }
                return Ok(out);
            }
            b'\\' => {
                let esc = bytes
                    .get(*i)
                    .copied()
                    .ok_or_else(|| CaplaneError::InvalidJson("bad escape".into()))?;
                *i += 1;
                let ch = match esc {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'b' => '\u{0008}',
                    b'f' => '\u{000C}',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'u' => parse_unicode_escape(bytes, i)?,
                    _ => return Err(CaplaneError::InvalidJson("bad escape".into())),
                };
                if ch == '\u{0000}' || is_disallowed_unicode(ch) {
                    return Err(CaplaneError::InvalidInput(
                        "disallowed control/unicode char in string".into(),
                    ));
                }
                out.push(ch);
                if out.len() > MAX_STRING_BYTES {
                    return Err(CaplaneError::InvalidInput("string too large".into()));
                }
            }
            0x00..=0x1F | 0x7F => {
                return Err(CaplaneError::InvalidJson("control char in string".into()))
            }
            0x20..=0x7E => {
                out.push(b as char);
                if out.len() > MAX_STRING_BYTES {
                    return Err(CaplaneError::InvalidInput("string too large".into()));
                }
            }
            _ => {
                let start = *i - 1;
                let width = utf8_width(b)
                    .ok_or_else(|| CaplaneError::InvalidJson("invalid utf-8".into()))?;
                if bytes.len() < start + width {
                    return Err(CaplaneError::InvalidJson("invalid utf-8".into()));
                }
                let s = std::str::from_utf8(&bytes[start..start + width])
                    .map_err(|_| CaplaneError::InvalidJson("invalid utf-8".into()))?;
                let ch = s
                    .chars()
                    .next()
                    .ok_or_else(|| CaplaneError::InvalidJson("invalid utf-8".into()))?;
                if is_disallowed_unicode(ch) {
                    return Err(CaplaneError::InvalidInput(format!(
                        "disallowed unicode: U+{:04X}",
                        ch as u32
                    )));
                }
                out.push(ch);
                if out.len() > MAX_STRING_BYTES {
                    return Err(CaplaneError::InvalidInput("string too large".into()));
                }
                *i = start + width;
            }
        }
    }
    Err(CaplaneError::InvalidJson("unterminated string".into()))
}

fn is_nfc(s: &str) -> bool {
    // Fail closed: reject strings whose NFC normalization changes content.
    let n: String = s.nfc().collect();
    n == s
}

fn utf8_width(b: u8) -> Option<usize> {
    match b {
        0x00..=0x7F => Some(1),
        0xC2..=0xDF => Some(2),
        0xE0..=0xEF => Some(3),
        0xF0..=0xF4 => Some(4),
        _ => None,
    }
}

fn parse_unicode_escape(bytes: &[u8], i: &mut usize) -> Result<char> {
    let cp = parse_hex4(bytes, i)?;
    let cp = if (0xD800..=0xDBFF).contains(&cp) {
        consume(bytes, i, b'\\', "expected surrogate pair")?;
        consume(bytes, i, b'u', "expected surrogate pair")?;
        let low = parse_hex4(bytes, i)?;
        if !(0xDC00..=0xDFFF).contains(&low) {
            return Err(CaplaneError::InvalidJson("invalid surrogate pair".into()));
        }
        let high = (cp - 0xD800) as u32;
        let lowv = (low - 0xDC00) as u32;
        0x10000 + ((high << 10) | lowv)
    } else if (0xDC00..=0xDFFF).contains(&cp) {
        return Err(CaplaneError::InvalidJson("lone low surrogate".into()));
    } else {
        cp as u32
    };
    let ch =
        char::from_u32(cp).ok_or_else(|| CaplaneError::InvalidJson("invalid codepoint".into()))?;
    if is_disallowed_unicode(ch) {
        return Err(CaplaneError::InvalidInput(format!(
            "disallowed unicode: U+{:04X}",
            ch as u32
        )));
    }
    Ok(ch)
}

fn parse_hex4(bytes: &[u8], i: &mut usize) -> Result<u16> {
    let mut v: u16 = 0;
    for _ in 0..4 {
        let b = bytes
            .get(*i)
            .copied()
            .ok_or_else(|| CaplaneError::InvalidJson("bad unicode escape".into()))?;
        *i += 1;
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u16,
            b'a'..=b'f' => (b - b'a' + 10) as u16,
            b'A'..=b'F' => (b - b'A' + 10) as u16,
            _ => return Err(CaplaneError::InvalidJson("bad unicode escape".into())),
        };
        v = (v << 4) | d;
    }
    Ok(v)
}

pub(crate) fn is_hidden_unicode(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202F}'
            | '\u{205F}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

fn is_disallowed_unicode(ch: char) -> bool {
    ch.is_control() || is_hidden_unicode(ch)
}

fn parse_number(bytes: &[u8], i: &mut usize) -> Result<CanonicalValue> {
    let start = *i;
    if peek(bytes, *i) == Some(b'-') {
        *i += 1;
    }
    match peek(bytes, *i) {
        Some(b'0') => {
            *i += 1;
            if matches!(peek(bytes, *i), Some(b'0'..=b'9')) {
                return Err(CaplaneError::InvalidJson("leading zero".into()));
            }
        }
        Some(b'1'..=b'9') => {
            *i += 1;
            while matches!(peek(bytes, *i), Some(b'0'..=b'9')) {
                *i += 1;
            }
        }
        _ => return Err(CaplaneError::InvalidJson("invalid number".into())),
    }
    if peek(bytes, *i) == Some(b'.') {
        *i += 1;
        if !matches!(peek(bytes, *i), Some(b'0'..=b'9')) {
            return Err(CaplaneError::InvalidJson("invalid fraction".into()));
        }
        while matches!(peek(bytes, *i), Some(b'0'..=b'9')) {
            *i += 1;
        }
        let s_preview = std::str::from_utf8(&bytes[start..*i])
            .map_err(|_| CaplaneError::InvalidJson("invalid number utf8".into()))?;
        if s_preview.starts_with('-')
            && s_preview[1..].chars().all(|c| c == '0' || c == '.')
            && s_preview[1..].contains('0')
        {
            return Err(CaplaneError::InvalidJson(
                "negative zero not allowed".into(),
            ));
        }
        if bytes[*i - 1] == b'0' {
            return Err(CaplaneError::InvalidJson(
                "non-canonical fraction trailing zero".into(),
            ));
        }
    }
    if matches!(peek(bytes, *i), Some(b'e') | Some(b'E')) {
        return Err(CaplaneError::InvalidJson(
            "exponent notation not allowed".into(),
        ));
    }
    if *i - start > MAX_NUMBER_BYTES {
        return Err(CaplaneError::InvalidInput("number too large".into()));
    }
    let s = std::str::from_utf8(&bytes[start..*i])
        .map_err(|_| CaplaneError::InvalidJson("invalid number utf8".into()))?;
    if s.starts_with('-') && s[1..].chars().all(|c| c == '0' || c == '.') && s[1..].contains('0') {
        return Err(CaplaneError::InvalidJson(
            "negative zero not allowed".into(),
        ));
    }
    Ok(CanonicalValue::Number(NumberValue(s.to_string())))
}

fn skip_ws(bytes: &[u8], i: &mut usize) {
    while matches!(peek(bytes, *i), Some(b' ' | b'\n' | b'\r' | b'\t')) {
        *i += 1;
    }
}
fn peek(bytes: &[u8], i: usize) -> Option<u8> {
    bytes.get(i).copied()
}
fn consume(bytes: &[u8], i: &mut usize, b: u8, msg: &str) -> Result<()> {
    if peek(bytes, *i) == Some(b) {
        *i += 1;
        Ok(())
    } else {
        Err(CaplaneError::InvalidJson(msg.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_keys() {
        let err = canonicalize_json_str(r#"{"a":1,"a":2}"#).unwrap_err();
        assert!(matches!(err, CaplaneError::AmbiguousJson(_)));
    }

    #[test]
    fn canonicalizes_object_order() {
        let v = canonicalize_json_str(r#"{"b":1,"a":2}"#).unwrap();
        let s = v.to_canonical_json();
        assert_eq!(s, r#"{"a":2,"b":1}"#);
    }

    #[test]
    fn rejects_unicode_tag_char() {
        let err = canonicalize_json_str("\"hi\\uDB40\\uDC01\"").unwrap_err();
        assert!(matches!(err, CaplaneError::InvalidInput(_)));
    }

    #[test]
    fn rejects_bidi_control() {
        let err = canonicalize_json_str("\"a\u{202E}b\"").unwrap_err();
        assert!(matches!(err, CaplaneError::InvalidInput(_)));
    }

    #[test]
    fn rejects_trailing_garbage() {
        let err = canonicalize_json_str("true false").unwrap_err();
        assert!(matches!(err, CaplaneError::InvalidJson(_)));
    }

    #[test]
    fn rejects_exponent_number() {
        let err = canonicalize_json_str("1e2").unwrap_err();
        assert!(matches!(err, CaplaneError::InvalidJson(_)));
    }

    #[test]
    fn rejects_negative_zero() {
        let err = canonicalize_json_str("-0").unwrap_err();
        assert!(matches!(err, CaplaneError::InvalidJson(_)));
    }

    #[test]
    fn rejects_deep_nesting() {
        let deep = "[".repeat(80) + &"]".repeat(80);
        let err = canonicalize_json_str(&deep).unwrap_err();
        assert!(matches!(err, CaplaneError::InvalidInput(_)));
    }

    #[test]
    fn rejects_non_nfc_unicode() {
        // "e" + combining acute accent (NFD form) should be rejected
        let err = canonicalize_json_str("\"cafe\\u0301\"").unwrap_err();
        assert!(matches!(err, CaplaneError::InvalidInput(_)));
    }

    #[test]
    fn rejects_non_canonical_fraction() {
        let err = canonicalize_json_str("1.0").unwrap_err();
        assert!(matches!(err, CaplaneError::InvalidJson(_)));
        let err = canonicalize_json_str("1.00").unwrap_err();
        assert!(matches!(err, CaplaneError::InvalidJson(_)));
    }

    #[test]
    fn rejects_hidden_format_and_separator_unicode() {
        for ch in [
            '\u{00AD}',
            '\u{034F}',
            '\u{061C}',
            '\u{115F}',
            '\u{17B4}',
            '\u{180E}',
            '\u{2028}',
            '\u{2029}',
            '\u{202F}',
            '\u{205F}',
            '\u{3164}',
            '\u{FE0F}',
            '\u{FFA0}',
            '\u{FFF9}',
            '\u{1BCA0}',
            '\u{E0100}',
        ] {
            let raw = format!("\"a{ch}b\"");
            assert!(
                canonicalize_json_str(&raw).is_err(),
                "raw U+{:04X} must be rejected",
                ch as u32
            );
        }
        for escaped in [
            "\\u00AD", "\\u061C", "\\u180E", "\\u2028", "\\u2029", "\\uFFF9",
        ] {
            let input = format!("\"a{escaped}b\"");
            assert!(
                canonicalize_json_str(&input).is_err(),
                "escaped {escaped} must be rejected"
            );
        }
    }

    #[test]
    fn deep_direct_values_clone_eq_and_debug_do_not_overflow() {
        let mut value = CanonicalValue::String("leaf".into());
        for _ in 0..100_000 {
            value = CanonicalValue::Array(vec![value]);
        }
        let cloned = value.clone();
        assert_eq!(value, cloned);
        let rendered = format!("{value:?}");
        assert!(rendered.starts_with("Array([Array(["));
        assert!(rendered.ends_with("])])"));
        assert_ne!(value, CanonicalValue::Null);
    }
}

#[cfg(test)]
mod key_order_tests {
    use super::canonicalize_json_str;

    /// RFC 8785 sorts keys by UTF-16 code units, so a supplementary character
    /// (surrogates D800..DFFF) comes before U+E000..U+FFFF.
    #[test]
    fn object_keys_follow_utf16_order() {
        let out = canonicalize_json_str("{\"\u{ff21}\":1,\"\u{10000}\":2,\"a\":3}")
            .map(|v| v.to_canonical_json());
        assert_eq!(
            out.ok().as_deref(),
            Some("{\"a\":3,\"\u{10000}\":2,\"\u{ff21}\":1}")
        );
    }
}
