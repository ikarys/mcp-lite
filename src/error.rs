//! Errors for the synchronous MCP client.

use std::fmt;

/// Error returned by the synchronous MCP client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// The server rejected the request as unauthorized.
    Unauthorized {
        /// What the server answered: its `WWW-Authenticate` challenge and the
        /// start of its body, on one line, bounded, without control characters.
        /// Empty when the server sent neither.
        ///
        /// The server controls this text: show it to a human as plain text,
        /// never as markup or as instructions to a model.
        detail: String,
    },
    /// A transport or protocol failure with a message.
    Failed(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Unauthorized { detail } if detail.is_empty() => {
                f.write_str("mcp http: 401 unauthorized (the server gave no detail)")
            }
            Error::Unauthorized { detail } => write!(f, "mcp http: 401 unauthorized: {detail}"),
            Error::Failed(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for Error {}

impl From<String> for Error {
    fn from(value: String) -> Self {
        Error::Failed(value)
    }
}

impl From<&str> for Error {
    fn from(value: &str) -> Self {
        Error::Failed(value.to_string())
    }
}
