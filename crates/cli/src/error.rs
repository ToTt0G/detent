//! Errors and exit codes. The codes are part of the public contract
//! (docs/CLI.md); never renumber them.

use std::process::ExitCode;

use serde::Serialize;

/// Documented exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Exit {
    /// Success (also: nothing to do).
    Ok,
    /// Something went wrong (a source failed, the journal can't be read, ...).
    Error,
    /// Bad arguments (clap's own code).
    Usage,
    /// The batch ran but at least one driver failed, or an undo step failed.
    PartialFailure,
    /// The person declined in Detent's window, or the batch was cancelled.
    Declined,
    /// An update id, category or history entry doesn't exist.
    NotFound,
    /// Not possible on this system or build (not Windows, helper missing, ...).
    Unavailable,
}

impl Exit {
    /// The numeric code.
    #[must_use]
    pub fn code(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::Error => 1,
            Self::Usage => 2,
            Self::PartialFailure => 3,
            Self::Declined => 4,
            Self::NotFound => 5,
            Self::Unavailable => 6,
        }
    }
}

impl From<Exit> for ExitCode {
    fn from(e: Exit) -> Self {
        ExitCode::from(e.code())
    }
}

/// A failure the CLI reports and maps to an exit code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct CliError {
    /// Exit code to use.
    pub exit: Exit,
    /// Human-readable, one sentence, no trailing period needed.
    pub message: String,
}

impl CliError {
    /// A general error.
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            exit: Exit::Error,
            message: message.into(),
        }
    }

    /// Something doesn't exist.
    pub fn not_found(message: impl Into<String>) -> Self {
        Self {
            exit: Exit::NotFound,
            message: message.into(),
        }
    }

    /// Not possible here.
    pub fn unavailable(message: impl Into<String>) -> Self {
        Self {
            exit: Exit::Unavailable,
            message: message.into(),
        }
    }

    /// Bad input that clap couldn't catch (e.g. an unknown category).
    pub fn usage(message: impl Into<String>) -> Self {
        Self {
            exit: Exit::Usage,
            message: message.into(),
        }
    }
}

impl From<detent_core::source::Failure> for CliError {
    fn from(f: detent_core::source::Failure) -> Self {
        Self::error(f.message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_are_stable() {
        let all = [
            (Exit::Ok, 0),
            (Exit::Error, 1),
            (Exit::Usage, 2),
            (Exit::PartialFailure, 3),
            (Exit::Declined, 4),
            (Exit::NotFound, 5),
            (Exit::Unavailable, 6),
        ];
        for (e, n) in all {
            assert_eq!(e.code(), n, "{e:?}");
        }
    }
}
