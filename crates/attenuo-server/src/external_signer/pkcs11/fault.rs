//! What a PKCS#11 call answered when it failed, and what that means for a signature.

use attenuo_token::{SignerError, SignerErrorKind};
use cryptoki::context::Function;
use cryptoki::error::{Error, RvError};

use super::BACKEND;

/// Longest text of a module or a token in a message, in characters.
const MAX_TEXT_CHARS: usize = 200;

/// A call into the module that failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Fault {
    /// The module answered with an error code.
    Code {
        /// The code (`CKR_...`).
        rv: RvError,
        /// The function that gave it, as `C_Sign`.
        call: String,
    },
    /// The module's answer made no sense, or it lacks the function. The text is cleaned.
    Odd(String),
}

impl From<Error> for Fault {
    fn from(e: Error) -> Self {
        match e {
            Error::Pkcs11(rv, function) => Self::new(rv, function),
            // The text of these can hold what the dynamic loader or the module said.
            other => Self::Odd(clean(&other.to_string())),
        }
    }
}

impl std::fmt::Display for Fault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Code { rv, call } => write!(f, "{call} answered {}", code(*rv)),
            Self::Odd(text) => f.write_str(text),
        }
    }
}

impl Fault {
    pub(super) fn new(rv: RvError, function: Function) -> Self {
        Self::Code {
            rv,
            call: format!("C_{function:?}"),
        }
    }

    /// The code, if there is one.
    pub(super) fn rv(&self) -> Option<RvError> {
        match self {
            Self::Code { rv, .. } => Some(*rv),
            Self::Odd(_) => None,
        }
    }

    /// Whether the session, the login or the key's handle is gone while the token may be fine:
    /// a new session and a login may help at once.
    pub(super) fn lost_session(&self) -> bool {
        matches!(
            self.rv(),
            Some(
                RvError::SessionClosed
                    | RvError::SessionHandleInvalid
                    | RvError::UserNotLoggedIn
                    | RvError::DeviceRemoved
                    | RvError::TokenNotPresent
                    | RvError::KeyHandleInvalid
                    | RvError::ObjectHandleInvalid
                    | RvError::OperationActive
            )
        )
    }

    /// The category of the failure and, where one cause is usual, what to check.
    fn means(&self) -> (SignerErrorKind, &'static str) {
        use SignerErrorKind::{BadResponse, Denied, MessageTooLarge, Unavailable};
        let Some(rv) = self.rv() else {
            return (BadResponse, "");
        };
        match rv {
            // Unavailable: the HSM cannot be reached, is busy, or lost what the session held.
            // Asked again within the signature's bound, in a new session.
            RvError::DeviceError
            | RvError::DeviceMemory
            | RvError::DeviceRemoved
            | RvError::HostMemory
            | RvError::TokenNotPresent
            | RvError::SlotIdInvalid
            | RvError::SessionClosed
            | RvError::SessionHandleInvalid
            | RvError::UserNotLoggedIn
            | RvError::KeyHandleInvalid
            | RvError::ObjectHandleInvalid
            | RvError::OperationActive
            | RvError::OperationNotInitialized
            | RvError::FunctionCanceled
            | RvError::Cancel
            | RvError::CryptokiNotInitialized => (Unavailable, ""),
            RvError::SessionCount => (
                Unavailable,
                " (the HSM has no free session: lower max_sessions, or raise the HSM's own limit)",
            ),
            // A failure with no reason given. The standard says that the same call may succeed
            // later.
            RvError::GeneralError | RvError::FunctionFailed => (Unavailable, ""),
            // A code of the vendor's own, or one from a later standard: nobody here knows what
            // it means, and asking for a signature again does no harm.
            RvError::VendorDefined(_) | RvError::UnknownErrorCode(_) => (
                Unavailable,
                " (the vendor's documentation says what this code means)",
            ),
            // Denied: the PIN or the user. The PIN's file is read again, and the call is made
            // again only when it holds another PIN.
            RvError::PinIncorrect
            | RvError::PinInvalid
            | RvError::PinLenRange
            | RvError::PinExpired
            | RvError::PinLocked
            | RvError::PinTooWeak
            | RvError::UserPinNotInitialized
            | RvError::UserTypeInvalid
            | RvError::UserAnotherAlreadyLoggedIn
            | RvError::UserTooManyTypes
            | RvError::SessionReadWriteSoExists => (Denied, ""),
            // Too long for the HSM. Asking again does not help, and neither does another key.
            RvError::DataLenRange => (
                MessageTooLarge,
                " (the HSM limits what it signs: set max_message_bytes to its limit)",
            ),
            // Misconfigured: the mechanism, the key or the module is not what the config says.
            // Not asked again.
            RvError::MechanismInvalid
            | RvError::MechanismParamInvalid
            | RvError::CurveNotSupported => (
                BadResponse,
                " (the HSM does not sign with CKM_EDDSA: check mechanism, and that the HSM's \
                 firmware and mode allow Ed25519)",
            ),
            RvError::KeyFunctionNotPermitted
            | RvError::KeyTypeInconsistent
            | RvError::KeySizeRange
            | RvError::ActionProhibited => (
                BadResponse,
                " (the HSM does not let this key sign: check key_label, key_id and the key's \
                 attributes)",
            ),
            RvError::FunctionNotSupported | RvError::CantLock | RvError::NeedToCreateThreads => (
                BadResponse,
                " (the module lacks something this server needs)",
            ),
            // Anything else is not an answer to what was asked. Not asked again.
            _ => (BadResponse, ""),
        }
    }

    /// The signer's error for this failure.
    pub(super) fn signer_error(&self) -> SignerError {
        let (kind, hint) = self.means();
        error(kind, format!("{self}{hint}"))
    }
}

/// A [`SignerError`] of this backend.
pub(super) fn error(kind: SignerErrorKind, detail: impl Into<String>) -> SignerError {
    SignerError::new(BACKEND, kind, detail)
}

/// The name of `rv` in the standard, or its number when it has none.
fn code(rv: RvError) -> String {
    match rv {
        RvError::VendorDefined(n) => format!("the vendor's own code 0x{n:08x}"),
        RvError::UnknownErrorCode(n) => format!("the unknown code 0x{n:08x}"),
        known => {
            let mut name = String::from("CKR");
            for c in format!("{known:?}").chars() {
                if c.is_ascii_uppercase() {
                    name.push('_');
                }
                name.push(c.to_ascii_uppercase());
            }
            name
        }
    }
}

/// Text of the module, the token or the dynamic loader, for a message: control characters (a
/// newline, an escape sequence) become blanks, and a long one is cut, with `...`.
pub(super) fn clean(text: &str) -> String {
    let mut out: String = text
        .chars()
        .take(MAX_TEXT_CHARS)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if text.chars().count() > MAX_TEXT_CHARS {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(rv: RvError) -> SignerError {
        Fault::new(rv, Function::Sign).signer_error()
    }

    /// One code of each group, and that a code nobody knows keeps its number.
    #[test]
    fn each_code_has_the_kind_that_says_what_to_do() {
        for (rv, kind) in [
            (RvError::DeviceError, SignerErrorKind::Unavailable),
            (RvError::GeneralError, SignerErrorKind::Unavailable),
            (RvError::SessionCount, SignerErrorKind::Unavailable),
            (RvError::UserNotLoggedIn, SignerErrorKind::Unavailable),
            (RvError::SessionHandleInvalid, SignerErrorKind::Unavailable),
            (RvError::KeyHandleInvalid, SignerErrorKind::Unavailable),
            (
                RvError::VendorDefined(0x8000_0123),
                SignerErrorKind::Unavailable,
            ),
            (
                RvError::UnknownErrorCode(0x777),
                SignerErrorKind::Unavailable,
            ),
            (RvError::PinIncorrect, SignerErrorKind::Denied),
            (RvError::PinLocked, SignerErrorKind::Denied),
            (RvError::DataLenRange, SignerErrorKind::MessageTooLarge),
            (RvError::MechanismInvalid, SignerErrorKind::BadResponse),
            (
                RvError::KeyFunctionNotPermitted,
                SignerErrorKind::BadResponse,
            ),
            (RvError::ArgumentsBad, SignerErrorKind::BadResponse),
        ] {
            assert_eq!(sign(rv).kind, kind, "{rv:?}");
        }
        assert!(sign(RvError::VendorDefined(0x8000_0123))
            .detail
            .starts_with("C_Sign answered the vendor's own code 0x80000123"));
        assert_eq!(
            sign(RvError::DeviceError).detail,
            "C_Sign answered CKR_DEVICE_ERROR"
        );
        assert_eq!(
            code(RvError::UserPinNotInitialized),
            "CKR_USER_PIN_NOT_INITIALIZED"
        );
    }

    /// A lost session is worth a new one at once; a device that fails is not.
    #[test]
    fn a_lost_session_is_told_from_a_failing_device() {
        let lost = |rv| Fault::new(rv, Function::Sign).lost_session();
        for rv in [
            RvError::SessionHandleInvalid,
            RvError::SessionClosed,
            RvError::UserNotLoggedIn,
            RvError::DeviceRemoved,
            RvError::TokenNotPresent,
            RvError::KeyHandleInvalid,
            RvError::ObjectHandleInvalid,
            RvError::OperationActive,
        ] {
            assert!(lost(rv), "{rv:?}");
            // So that the core asks again.
            assert_eq!(sign(rv).kind, SignerErrorKind::Unavailable, "{rv:?}");
        }
        for rv in [RvError::DeviceError, RvError::PinIncorrect] {
            assert!(!lost(rv), "{rv:?}");
        }
        assert!(!Fault::Odd("?".into()).lost_session());
    }

    /// What the module or the token gives as text can neither break a log line nor fill it.
    #[test]
    fn text_of_the_module_is_cleaned() {
        assert_eq!(clean("a\nb\u{1b}[31mc"), "a b [31mc");
        let long = clean(&"x".repeat(MAX_TEXT_CHARS + 1));
        assert_eq!(long.len(), MAX_TEXT_CHARS + 3);
        assert!(long.ends_with("..."));
        let e = Fault::from(Error::MissingSymbol("C_GetFunctionList"));
        assert!(e.to_string().contains("C_GetFunctionList"), "{e}");
    }
}
