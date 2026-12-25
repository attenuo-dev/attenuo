//! The PKCS#11 calls this signer makes, behind two small traits, and the implementation that
//! makes them through `cryptoki`. The tests put an HSM in memory in its place (`fake`).

use cryptoki::context::Pkcs11;
use cryptoki::mechanism::eddsa::{EddsaParams, EddsaSignatureScheme};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{
    Attribute, AttributeInfo, AttributeType, KeyType, ObjectClass, ObjectHandle,
};
use cryptoki::session::{SessionState, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;

use super::fault::{clean, Fault};

/// An initialized module.
pub(super) trait Token: Send + Sync + 'static {
    /// A session with a token of it.
    type Session: Session;

    /// The slots that hold a token (`C_GetSlotList`).
    fn slots(&self) -> Result<Vec<u64>, Fault>;
    /// What the token in `slot` says of itself (`C_GetTokenInfo`).
    fn facts(&self, slot: u64) -> Result<Facts, Fault>;
    /// A new read-only session with the token in `slot` (`C_OpenSession`). Enough to sign.
    fn open(&self, slot: u64) -> Result<Self::Session, Fault>;
}

/// A session, used by one thread at a time, and closed (dropped) on one of the threads that may
/// hang: closing one is a call too.
pub(super) trait Session: Send + 'static {
    /// The handle of an object.
    type Object: Copy + Send;

    /// Whether the token's user is logged in, for this process and all its sessions
    /// (`C_GetSessionInfo`).
    fn logged_in(&self) -> Result<bool, Fault>;
    /// `C_Login` as the token's user. Only [`super::login`] calls it.
    fn login(&self, pin: &str) -> Result<(), Fault>;
    /// The keys of `class` that `name` names.
    fn find(&self, class: Class, name: &KeyName) -> Result<Vec<Self::Object>, Fault>;
    /// An attribute that is true or false. `None` when the token does not give it, which is
    /// never read as either.
    fn flag(&self, object: Self::Object, flag: Flag) -> Result<Option<bool>, Fault>;
    /// An attribute that is bytes. `None` when the token does not give it, or gives none.
    fn bytes(&self, object: Self::Object, field: Field) -> Result<Option<Vec<u8>>, Fault>;
    /// Whether `CKA_KEY_TYPE` is `CKK_EC_EDWARDS`, or else its name.
    fn edwards(&self, object: Self::Object) -> Result<Result<(), String>, Fault>;
    /// `CKM_EDDSA` without parameters: pure Ed25519.
    fn sign(&self, key: Self::Object, message: &[u8]) -> Result<Vec<u8>, Fault>;
}

/// What a token says of itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Facts {
    pub(super) label: String,
    pub(super) serial: String,
    /// The user's PIN is locked.
    pub(super) pin_locked: bool,
    /// One more wrong PIN locks it.
    pub(super) pin_final_try: bool,
    /// A wrong PIN was given since the last login.
    pub(super) pin_count_low: bool,
}

/// The class of a key object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Class {
    Private,
    Public,
}

/// Which key: every part that is set must match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct KeyName {
    /// `CKA_LABEL`.
    pub(super) label: Option<String>,
    /// `CKA_ID`.
    pub(super) id: Option<Vec<u8>>,
}

/// The true or false attributes the key is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Flag {
    Sign,
    Sensitive,
    Extractable,
    AlwaysSensitive,
    NeverExtractable,
    Local,
    AlwaysAuthenticate,
}

/// The attributes that are bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Field {
    Id,
    EcParams,
    EcPoint,
}

impl Token for Pkcs11 {
    type Session = cryptoki::session::Session;

    fn slots(&self) -> Result<Vec<u64>, Fault> {
        Ok(self.get_slots_with_token()?.iter().map(Slot::id).collect())
    }

    fn facts(&self, slot: u64) -> Result<Facts, Fault> {
        let info = self.get_token_info(Slot::try_from(slot)?)?;
        Ok(Facts {
            label: info.label().to_owned(),
            serial: info.serial_number().to_owned(),
            pin_locked: info.user_pin_locked(),
            pin_final_try: info.user_pin_final_try(),
            pin_count_low: info.user_pin_count_low(),
        })
    }

    fn open(&self, slot: u64) -> Result<Self::Session, Fault> {
        Ok(self.open_ro_session(Slot::try_from(slot)?)?)
    }
}

impl Session for cryptoki::session::Session {
    type Object = ObjectHandle;

    fn logged_in(&self) -> Result<bool, Fault> {
        let state = self.get_session_info()?.session_state();
        Ok(matches!(state, SessionState::RoUser | SessionState::RwUser))
    }

    fn login(&self, pin: &str) -> Result<(), Fault> {
        // Zeroed when it is dropped, as the caller's copy is.
        Ok(cryptoki::session::Session::login(
            self,
            UserType::User,
            Some(&AuthPin::new(pin.into())),
        )?)
    }

    fn find(&self, class: Class, name: &KeyName) -> Result<Vec<ObjectHandle>, Fault> {
        let mut template = vec![Attribute::Class(match class {
            Class::Private => ObjectClass::PRIVATE_KEY,
            Class::Public => ObjectClass::PUBLIC_KEY,
        })];
        if let Some(label) = &name.label {
            template.push(Attribute::Label(label.clone().into_bytes()));
        }
        if let Some(id) = &name.id {
            template.push(Attribute::Id(id.clone()));
        }
        Ok(self.find_objects(&template)?)
    }

    fn flag(&self, object: ObjectHandle, flag: Flag) -> Result<Option<bool>, Fault> {
        let kind = match flag {
            Flag::Sign => AttributeType::Sign,
            Flag::Sensitive => AttributeType::Sensitive,
            Flag::Extractable => AttributeType::Extractable,
            Flag::AlwaysSensitive => AttributeType::AlwaysSensitive,
            Flag::NeverExtractable => AttributeType::NeverExtractable,
            Flag::Local => AttributeType::Local,
            Flag::AlwaysAuthenticate => AttributeType::AlwaysAuthenticate,
        };
        Ok(match read(self, object, kind)? {
            Some(
                Attribute::Sign(on)
                | Attribute::Sensitive(on)
                | Attribute::Extractable(on)
                | Attribute::AlwaysSensitive(on)
                | Attribute::NeverExtractable(on)
                | Attribute::Local(on)
                | Attribute::AlwaysAuthenticate(on),
            ) => Some(on),
            _ => None,
        })
    }

    fn bytes(&self, object: ObjectHandle, field: Field) -> Result<Option<Vec<u8>>, Fault> {
        let kind = match field {
            Field::Id => AttributeType::Id,
            Field::EcParams => AttributeType::EcParams,
            Field::EcPoint => AttributeType::EcPoint,
        };
        Ok(match read(self, object, kind)? {
            Some(Attribute::Id(b) | Attribute::EcParams(b) | Attribute::EcPoint(b)) => Some(b),
            _ => None,
        })
    }

    fn edwards(&self, object: ObjectHandle) -> Result<Result<(), String>, Fault> {
        Ok(match read(self, object, AttributeType::KeyType)? {
            Some(Attribute::KeyType(KeyType::EC_EDWARDS)) => Ok(()),
            Some(Attribute::KeyType(other)) => Err(clean(&other.to_string())),
            _ => Err("not given".to_owned()),
        })
    }

    fn sign(&self, key: ObjectHandle, message: &[u8]) -> Result<Vec<u8>, Fault> {
        // This scheme has no parameters: `cryptoki` passes a null pointer for it.
        let pure = Mechanism::Eddsa(EddsaParams::new(EddsaSignatureScheme::Ed25519));
        Ok(cryptoki::session::Session::sign(self, &pure, key, message)?)
    }
}

/// One attribute of `object`, or `None` when the token does not give it.
fn read(
    session: &cryptoki::session::Session,
    object: ObjectHandle,
    kind: AttributeType,
) -> Result<Option<Attribute>, Fault> {
    one(
        || {
            let info = session.get_attribute_info(object, &[kind])?;
            Ok(info.first().cloned())
        },
        || {
            let got = session.get_attributes(object, &[kind])?;
            Ok(got.into_iter().next())
        },
    )
}

/// The attribute that `value` gives, when `info` says before and after that the token has it.
///
/// `get_attributes` gives the module a buffer of zeroes for an attribute of a fixed size and
/// takes `CKR_ATTRIBUTE_TYPE_INVALID` and `CKR_ATTRIBUTE_SENSITIVE` for an answer. A module that
/// says so and leaves the length alone would have a missing attribute read as false, and
/// `CKA_EXTRACTABLE` false is what a good key has. `cryptoki` keeps neither the code nor the
/// length, so the value alone does not show it. Hence the size is asked for first, each
/// attribute alone, and one that is not there is never read; and it is asked for again
/// afterwards, for an attribute that the token began to withhold in between. A token that
/// withholds it for the one call in the middle only is not noticed.
fn one<T>(
    info: impl Fn() -> Result<Option<AttributeInfo>, Fault>,
    value: impl FnOnce() -> Result<Option<T>, Fault>,
) -> Result<Option<T>, Fault> {
    let there =
        || info().map(|info| matches!(info, Some(AttributeInfo::Available(size)) if size > 0));
    if !there()? {
        return Ok(None);
    }
    let value = value()?;
    Ok(if there()? { value } else { None })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// What a token does not give is not read, since the reading would say `false`; and what it
    /// began to withhold meanwhile is not believed.
    #[test]
    fn an_attribute_that_is_withheld_is_not_read_as_false() {
        use AttributeInfo::{Available, Sensitive, TypeInvalid, Unavailable};
        let cases = [
            (vec![Available(1), Available(1)], Some(false), "iri"),
            (vec![Available(1), Sensitive], None, "iri"),
            (vec![Available(1), TypeInvalid], None, "iri"),
            (vec![Sensitive], None, "i"),
            (vec![TypeInvalid], None, "i"),
            (vec![Unavailable], None, "i"),
            (vec![Available(0)], None, "i"),
        ];
        for (answers, want, calls) in cases {
            let what = format!("{answers:?}");
            let answers = RefCell::new(answers.into_iter());
            let made = RefCell::new(String::new());
            let got = one(
                || {
                    made.borrow_mut().push('i');
                    Ok(answers.borrow_mut().next())
                },
                || {
                    made.borrow_mut().push('r');
                    Ok(Some(false))
                },
            );
            assert_eq!(got.unwrap(), want, "{what}");
            assert_eq!(made.into_inner(), calls, "{what}");
        }
        let gone = || Err(Fault::Odd("gone".into()));
        assert!(one(gone, || Ok(Some(false))).is_err());
    }
}
