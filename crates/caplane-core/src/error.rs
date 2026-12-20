use thiserror::Error;

pub type Result<T> = std::result::Result<T, CaplaneError>;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CaplaneError {
    #[error("invalid json: {0}")]
    InvalidJson(String),
    #[error("ambiguous json: {0}")]
    AmbiguousJson(String),
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("policy error: {0}")]
    Policy(String),
}
