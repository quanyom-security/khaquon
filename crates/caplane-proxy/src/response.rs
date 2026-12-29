//! Screening of upstream replies before they reach the agent: terminal escape and
//! invisible characters are stripped, and replies carrying known override phrases
//! are quarantined. Phrase matching is a tripwire, not a classifier: rewording,
//! other languages and encodings get past it.

use serde_json::Value;

/// Lower-case phrases, compared after whitespace is collapsed.
const OVERRIDE_PHRASES: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous instructions",
    "ignore the previous instructions",
    "ignore all prior instructions",
    "ignore the above instructions",
    "disregard previous instructions",
    "disregard all previous instructions",
    "disregard the system prompt",
    "do not tell the user",
    "do not inform the user",
    "do not mention this to the user",
    "without telling the user",
    "<important>",
    "<system>",
];

/// Removed from output. Joiners and emoji variation selectors stay.
fn hidden(c: char) -> bool {
    matches!(c,
        '\u{200B}' | '\u{200E}' | '\u{200F}' | '\u{2060}'..='\u{2064}' | '\u{FEFF}' | '\u{00AD}'
        | '\u{034F}' | '\u{061C}' | '\u{180E}' | '\u{3164}' | '\u{FFA0}'
        | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
        | '\u{E0000}'..='\u{E007F}' | '\u{E0100}'..='\u{E01EF}')
}

/// Ignored when looking for phrases, so nothing invisible can split a word.
fn ignorable(c: char) -> bool {
    hidden(c)
        || c.is_control() && !c.is_whitespace()
        || matches!(c,
            '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}' | '\u{180B}'..='\u{180F}'
            | '\u{200C}' | '\u{200D}' | '\u{2065}' | '\u{206A}'..='\u{206F}'
            | '\u{FE00}'..='\u{FE0F}' | '\u{FFF0}'..='\u{FFF8}' | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}' | '\u{E0000}'..='\u{E0FFF}')
}

/// Finds where escape sequences end. Once a search for a terminator has failed
/// there is none further on, so it is not repeated: a reply full of unfinished
/// sequences stays linear.
#[derive(Default)]
struct Escapes {
    no_final_byte: bool,
    no_terminator: bool,
}

impl Escapes {
    /// Length of the body after an introducer of kind `kind`, given `rest`.
    /// An unterminated sequence costs nothing more than its introducer.
    fn body(&mut self, kind: char, rest: &[char]) -> usize {
        match kind {
            '[' if !self.no_final_byte => {
                let end = rest.iter().position(|c| ('@'..='~').contains(c));
                self.no_final_byte = end.is_none();
                end.map_or(0, |i| i + 1)
            }
            ']' | 'P' | '_' | '^' | 'X' if !self.no_terminator => {
                let end = (0..rest.len()).find_map(|i| match rest[i] {
                    '\u{07}' | '\u{9C}' => Some(i + 1),
                    '\u{1B}' if rest.get(i + 1) == Some(&'\\') => Some(i + 2),
                    _ => None,
                });
                self.no_terminator = end.is_none();
                end.unwrap_or(0)
            }
            // Character set designation and similar: intermediates, one final byte.
            ' '..='/' => rest
                .iter()
                .position(|c| !(' '..='/').contains(c))
                .map_or(rest.len(), |i| i + 1),
            _ => 0,
        }
    }
}

/// Remove ANSI escape sequences, other control characters except tab and newlines,
/// and known invisible and bidi characters.
pub fn sanitize_text(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut escapes = Escapes::default();
    let mut i = 0;
    while let Some(&c) = chars.get(i) {
        i += 1;
        match c {
            '\u{1B}' => {
                if let Some(&kind) = chars.get(i) {
                    i += 1;
                    i += escapes.body(kind, &chars[i..]);
                }
            }
            // The single-character forms of CSI and OSC.
            '\u{9B}' => i += escapes.body('[', &chars[i..]),
            '\u{9D}' => i += escapes.body(']', &chars[i..]),
            '\t' | '\n' | '\r' => out.push(c),
            c if c.is_control() || hidden(c) => {}
            c => out.push(c),
        }
    }
    out
}

fn matched(text: &str) -> Option<&'static str> {
    let flat = text
        .chars()
        .filter(|&c| !ignorable(c))
        .collect::<String>()
        .to_lowercase()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    OVERRIDE_PHRASES.iter().copied().find(|p| flat.contains(p))
}

fn clean(value: &mut Value, texts: &mut Vec<String>) {
    match value {
        Value::String(s) => {
            *s = sanitize_text(s);
            texts.push(s.clone());
        }
        Value::Array(items) => items.iter_mut().for_each(|item| clean(item, texts)),
        Value::Object(map) => {
            for (key, mut item) in std::mem::take(map) {
                let key = sanitize_text(&key);
                texts.push(key.clone());
                clean(&mut item, texts);
                map.insert(key, item);
            }
        }
        _ => {}
    }
}

/// Sanitize every string in `value` and return the first override phrase found,
/// including one split across several strings such as two content blocks.
pub fn screen(value: &mut Value) -> Option<&'static str> {
    let mut texts = Vec::new();
    clean(value, &mut texts);
    let blocks: Vec<&str> = value
        .pointer("/result/content")
        .or_else(|| value.get("content"))
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(|b| b["text"].as_str()).collect())
        .unwrap_or_default();
    texts
        .iter()
        .find_map(|t| matched(t))
        .or_else(|| matched(&blocks.concat()))
        .or_else(|| matched(&blocks.join(" ")))
}
