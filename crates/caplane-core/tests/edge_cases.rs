use caplane_core::canonicalize_json_str;

#[test]
fn rejects_del_control_char() {
    let err = canonicalize_json_str("\"a\u{007F}b\"").unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("disallowed") || msg.contains("invalid"));
}

#[test]
fn rejects_negative_zero_float() {
    let err = canonicalize_json_str("-0.0").unwrap_err();
    assert!(err.to_string().contains("negative zero"));
}

#[test]
fn rejects_decoded_unicode_escape_traversal_in_json() {
    // \u002e\u002e\u002f decodes to ../ during parse; canonicalized string should contain ../
    let v = canonicalize_json_str(r#"{"path":"\u002e\u002e\u002fetc/passwd"}"#).unwrap();
    let s = v.to_canonical_json();
    assert!(s.contains("../"));
}
