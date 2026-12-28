#[derive(Debug, thiserror::Error)]
pub enum DesktopError {
    #[error("{0}")]
    Invalid(String),
    #[error("{0}")]
    Io(String),
    #[error("{0}")]
    Denied(String),
    #[error("Upgrade needed: {0}")]
    UpgradeRequired(String),
}

pub type Result<T> = std::result::Result<T, DesktopError>;

pub(crate) fn invalid(e: impl std::fmt::Display) -> DesktopError {
    DesktopError::Invalid(e.to_string())
}

pub(crate) fn io(e: impl std::fmt::Display) -> DesktopError {
    DesktopError::Io(e.to_string())
}
