use std::fmt;

#[derive(Debug)]
pub enum KernelError {
    Io(std::io::Error),
    Json(serde_json::Error),
    Validation(String),
    Conflict(String),
    NotFound(String),
    NotAllowed(String),
    Unauthenticated(String),
    Forbidden(String),
    /// 稳定错误码（如 escrow.shares / escrow.unseal），供程序化断言与跨宿主展示。
    Coded {
        code: &'static str,
        message: String,
    },
}

impl KernelError {
    pub fn coded(code: &'static str, message: impl Into<String>) -> Self {
        Self::Coded {
            code,
            message: message.into(),
        }
    }

    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::Coded { code, .. } => Some(code),
            _ => None,
        }
    }
}

impl fmt::Display for KernelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "io error: {e}"),
            Self::Json(e) => write!(f, "json error: {e}"),
            Self::Validation(msg) => write!(f, "validation error: {msg}"),
            Self::Conflict(msg) => write!(f, "conflict: {msg}"),
            Self::NotFound(msg) => write!(f, "not found: {msg}"),
            Self::NotAllowed(msg) => write!(f, "not allowed: {msg}"),
            Self::Unauthenticated(msg) => write!(f, "unauthenticated: {msg}"),
            Self::Forbidden(msg) => write!(f, "forbidden: {msg}"),
            Self::Coded { code, message } => write!(f, "{code}: {message}"),
        }
    }
}

impl std::error::Error for KernelError {}

impl From<std::io::Error> for KernelError {
    fn from(value: std::io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<serde_json::Error> for KernelError {
    fn from(value: serde_json::Error) -> Self {
        Self::Json(value)
    }
}
