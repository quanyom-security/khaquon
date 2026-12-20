use caplane_core::canonicalize_json_str;
use proptest::prelude::*;

proptest! {
    #[test]
    fn canonicalizer_never_panics_on_arbitrary_input(s in "\\PC{0,256}") {
        let _ = canonicalize_json_str(&s);
    }

    #[test]
    fn canonical_json_roundtrips_structurally(s in "\\PC{0,128}") {
        if let Ok(v) = canonicalize_json_str(&s) {
            let out = v.to_canonical_json();
            let v2 = canonicalize_json_str(&out).expect("canonical output must parse");
            assert_eq!(v, v2);
        }
    }
}
