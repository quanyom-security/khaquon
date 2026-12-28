//! Non-secret preferences.

use crate::error::{invalid, io, Result};
use crate::paths::write_atomic;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Settings {
    /// Customer control-plane URL. Saved only: this build never contacts it.
    #[serde(default)]
    pub vpc_url: Option<String>,
}

/// `https` origin with a DNS name and no userinfo, path, query or fragment.
pub fn parse_vpc_url(raw: &str) -> Result<String> {
    let bad = |why: &str| Err(invalid(format!("VPC address refused: {why}.")));
    if raw.len() > 253 + 16 || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return bad("it is too long or contains spaces");
    }
    let u = url::Url::parse(raw).map_err(|e| invalid(format!("VPC address refused: {e}.")))?;
    if u.scheme() != "https" {
        return bad("it must start with https://");
    }
    if !matches!(u.host(), Some(url::Host::Domain(d)) if d.contains('.')) {
        return bad("it needs a full host name");
    }
    if !u.username().is_empty() || u.password().is_some() {
        return bad("it must not contain a user name or password");
    }
    if u.path() != "/" || u.query().is_some() || u.fragment().is_some() {
        return bad("it must not contain a path or query");
    }
    Ok(u.origin().ascii_serialization())
}

pub fn load(path: &Path) -> Result<Settings> {
    match std::fs::read(path) {
        Ok(raw) if raw.len() <= 64 * 1024 => serde_json::from_slice(&raw).map_err(invalid),
        Ok(_) => Err(invalid("Settings file is too large.")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Settings::default()),
        Err(e) => Err(io(e)),
    }
}

pub fn save(path: &Path, settings: &Settings) -> Result<()> {
    write_atomic(path, &serde_json::to_vec_pretty(settings).map_err(invalid)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vpc_url_is_strict() {
        assert_eq!(
            parse_vpc_url("https://khaquon.internal").unwrap(),
            "https://khaquon.internal"
        );
        assert_eq!(
            parse_vpc_url("https://khaquon.corp.example:8443/").unwrap(),
            "https://khaquon.corp.example:8443"
        );
        for bad in [
            "http://khaquon.internal",
            "https://localhost",
            "https://10.0.0.1",
            "https://u:p@khaquon.internal",
            "https://khaquon.internal/admin",
            "https://khaquon.internal/?x=1",
            "javascript:alert(1)",
            "",
        ] {
            assert!(parse_vpc_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn settings_round_trip_and_reject_unknown_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        assert_eq!(load(&path).unwrap(), Settings::default());
        let s = Settings {
            vpc_url: Some("https://khaquon.internal".into()),
        };
        save(&path, &s).unwrap();
        assert_eq!(load(&path).unwrap(), s);
        std::fs::write(&path, r#"{"token":"x"}"#).unwrap();
        assert!(load(&path).is_err());
    }
}
