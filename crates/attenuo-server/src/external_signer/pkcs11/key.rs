//! Finding the token, the private key and its public key, and the rules they are held to.
//!
//! What a token says of a key is not proof: a hostile module can say anything. The rules catch
//! a key that was made or imported in a way that defeats the HSM (it can be read out, say) and
//! a config that names another key than was meant. Which key is the issuer's is decided by
//! `expected_kids` alone, and each signature is checked under the public key.

use attenuo_token::{SignerError, SignerErrorKind};

use super::fault::{clean, error};
use super::token::{Class, Facts, Field, Flag, KeyName, Session, Token};

/// `CKA_EC_PARAMS` as the OID 1.3.101.112 (id-Ed25519, RFC 8410) in DER.
const PARAMS_OID: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70];
/// `CKA_EC_PARAMS` as the curve's name, a PrintableString in DER.
const PARAMS_NAME: &[u8] = b"\x13\x0cedwards25519";
/// The head of a DER OCTET STRING of 32 bytes.
const OCTETS_32: &[u8] = &[0x04, 0x20];

/// The error of a token or key that is not what the config asks for. Asking again does not
/// help.
fn wrong(detail: impl Into<String>) -> SignerError {
    error(SignerErrorKind::BadResponse, detail)
}

/// The slot whose token has `label` and, when one is given, `serial`.
///
/// # Errors
///
/// When none has, or more than one: no slot is ever picked by its place.
pub(super) fn find_slot<T: Token>(
    token: &T,
    label: &str,
    serial: Option<&str>,
) -> Result<(u64, Facts), SignerError> {
    let slots = token.slots().map_err(|f| f.signer_error())?;
    let mut found = Vec::new();
    let mut others = Vec::new();
    let mut unread = None;
    for slot in slots {
        match token.facts(slot) {
            Ok(f) if f.label == label && serial.is_none_or(|s| f.serial == s) => {
                found.push((slot, f));
            }
            Ok(f) => others.push(format!(
                "`{}` (serial `{}`)",
                clean(&f.label),
                clean(&f.serial)
            )),
            // Another token that is broken does not stop ours from being used.
            Err(fault) => unread = Some(fault),
        }
    }
    let named = match serial {
        Some(serial) => format!("slot_label `{label}` and slot_serial `{serial}`"),
        None => format!("slot_label `{label}`"),
    };
    match (found.len(), unread) {
        (1, _) => Ok(found.swap_remove(0)),
        // It may be ours that could not be read: worth asking again.
        (0, Some(fault)) => {
            let e = fault.signer_error();
            Err(error(
                e.kind,
                format!(
                    "no token with {named} was found, and a token could not be read: {}",
                    e.detail
                ),
            ))
        }
        // The token may have been taken out and come back.
        (0, None) if others.is_empty() => Err(error(
            SignerErrorKind::Unavailable,
            "the module shows no token at all: is the HSM connected, and the module's own \
             configuration in place?",
        )),
        (0, None) => {
            others.truncate(8);
            Err(error(
                SignerErrorKind::Unavailable,
                format!(
                    "no token has {named}; the module shows {}",
                    others.join(", ")
                ),
            ))
        }
        (n, _) => {
            let serials: Vec<String> = found
                .iter()
                .take(8)
                .map(|(_, f)| format!("`{}`", clean(&f.serial)))
                .collect();
            Err(wrong(format!(
                "{n} tokens have {named} (serials {}); set slot_serial to the one that holds \
                 the key",
                serials.join(", ")
            )))
        }
    }
}

/// The private key `name` names, with the attributes a key must have to sign for the issuer.
///
/// # Errors
///
/// When there is no such key or more than one; and when it is no Ed25519 key, may not sign,
/// can be read out of the HSM, or needs a PIN for each signature. An attribute that the token
/// does not give counts as the wrong one.
pub(super) fn find_private<S: Session>(
    session: &S,
    name: &KeyName,
) -> Result<S::Object, SignerError> {
    let fails = |f: super::fault::Fault| f.signer_error();
    let found = session.find(Class::Private, name).map_err(fails)?;
    let key = match found.as_slice() {
        [key] => *key,
        [] => {
            return Err(wrong(format!(
                "the token holds no private key with {}, or does not show it to this user",
                describe(name)
            )))
        }
        many => {
            return Err(wrong(format!(
                "{} private keys have {}; name one of them alone, with key_label and key_id \
                 together",
                many.len(),
                describe(name)
            )))
        }
    };
    if let Err(other) = session.edwards(key).map_err(fails)? {
        return Err(wrong(format!(
            "the private key's CKA_KEY_TYPE is {other}; the issuer signs with a CKK_EC_EDWARDS \
             (Ed25519) key only"
        )));
    }
    // What the key must say, and what it means when it does not. `None` is what the token does
    // not give.
    for (flag, must, attribute, why) in [
        (Flag::Sign, true, "CKA_SIGN", "it may not sign"),
        (
            Flag::Sensitive,
            true,
            "CKA_SENSITIVE",
            "it can be read out of the HSM in the clear",
        ),
        (
            Flag::Extractable,
            false,
            "CKA_EXTRACTABLE",
            "it can be taken out of the HSM, wrapped by another key",
        ),
    ] {
        match session.flag(key, flag).map_err(fails)? {
            Some(is) if is == must => {}
            Some(_) => {
                return Err(wrong(format!(
                "the private key's {attribute} is {}: {why}. Make a key with {attribute} {must}",
                !must
            )))
            }
            None => {
                return Err(wrong(format!(
                    "the token does not give the private key's {attribute}, which must be {must}; \
                     it is not taken for granted"
                )))
            }
        }
    }
    if session.flag(key, Flag::AlwaysAuthenticate).map_err(fails)? == Some(true) {
        return Err(wrong(
            "the private key's CKA_ALWAYS_AUTHENTICATE is true: the HSM wants the PIN again for \
             each signature, which this server does not do. Make a key without it",
        ));
    }
    Ok(key)
}

/// What the token says of the past of `private` that lets a copy of it exist: each attribute
/// that is not true, with what that means. An attribute the token does not give is named too.
///
/// Such a key is used all the same, and the caller names the attributes in the log: an operator
/// who moves an issuer from a key file to an HSM imports the key on purpose, so that its `kid`
/// stays, and the HSM can say no more than that it was so.
pub(super) fn copies_may_exist<S: Session>(
    session: &S,
    private: S::Object,
) -> Result<Vec<(&'static str, &'static str)>, SignerError> {
    let mut out = Vec::new();
    for (flag, attribute, means) in [
        (
            Flag::AlwaysSensitive,
            "CKA_ALWAYS_SENSITIVE",
            "the key could be read in the clear at some time",
        ),
        (
            Flag::NeverExtractable,
            "CKA_NEVER_EXTRACTABLE",
            "the key could be taken out of the HSM at some time",
        ),
        (Flag::Local, "CKA_LOCAL", "the key was not made in the HSM"),
    ] {
        if session.flag(private, flag).map_err(|f| f.signer_error())? != Some(true) {
            out.push((attribute, means));
        }
    }
    Ok(out)
}

/// The Ed25519 public key of the public key object `object`, or of a private key object that
/// holds it too. `None` when it gives no `CKA_EC_POINT`.
///
/// # Errors
///
/// When the curve or the point is in no form this server knows.
fn point_of<S: Session>(session: &S, object: S::Object) -> Result<Option<[u8; 32]>, SignerError> {
    let get = |field| session.bytes(object, field).map_err(|f| f.signer_error());
    let Some(point) = get(Field::EcPoint)? else {
        return Ok(None);
    };
    let params = get(Field::EcParams)?.unwrap_or_default();
    if params != PARAMS_OID && params != PARAMS_NAME {
        return Err(wrong(format!(
            "the public key's CKA_EC_PARAMS is not Ed25519 (the OID 1.3.101.112, or the name \
             edwards25519): {}",
            hex_of(&params)
        )));
    }
    let raw = point.strip_prefix(OCTETS_32).filter(|p| p.len() == 32);
    let raw = raw.unwrap_or(&point);
    <[u8; 32]>::try_from(raw).map(Some).map_err(|_| {
        wrong(format!(
            "the public key's CKA_EC_POINT is neither 32 bytes nor an OCTET STRING of 32 bytes: {}",
            hex_of(&point)
        ))
    })
}

/// A public key and its `CKA_ID`.
pub(super) type Public = (Vec<u8>, [u8; 32]);

/// The public keys that go with `name`, each with its `CKA_ID`: what a session shows before
/// the login. Some tokens do not show them to a user who is logged in.
pub(super) fn publics<S: Session>(session: &S, name: &KeyName) -> Result<Vec<Public>, SignerError> {
    let mut out = Vec::new();
    for object in session
        .find(Class::Public, name)
        .map_err(|f| f.signer_error())?
    {
        let id = session
            .bytes(object, Field::Id)
            .map_err(|f| f.signer_error())?
            .unwrap_or_default();
        if let Some(point) = point_of(session, object)? {
            out.push((id, point));
        }
    }
    Ok(out)
}

/// The public key of `private`, and its `CKA_ID`: of the public key object with the same
/// `CKA_ID`, else of `before` (what [`publics`] gave before the login), else of the private key
/// object itself.
///
/// # Errors
///
/// When none of them gives it, when they do not agree, and when it is a key that no private key
/// stands behind.
pub(super) fn public_key<S: Session>(
    session: &S,
    private: S::Object,
    before: &[Public],
) -> Result<Public, SignerError> {
    let id = session
        .bytes(private, Field::Id)
        .map_err(|f| f.signer_error())?
        .unwrap_or_default();
    let mut points: Vec<[u8; 32]> = Vec::new();
    // Without an id nothing ties a public key object to the private one.
    if !id.is_empty() {
        let same_id = KeyName {
            label: None,
            id: Some(id.clone()),
        };
        points = publics(session, &same_id)?
            .into_iter()
            .chain(before.iter().filter(|(i, _)| *i == id).cloned())
            .map(|(_, point)| point)
            .collect();
    }
    points.extend(point_of(session, private)?);
    points.dedup();
    let point =
        match points.as_slice() {
            [point] => *point,
            [] => return Err(wrong(
                "the token gives no public key for the private key: keep the public key object, \
                 with the same CKA_ID as the private key's",
            )),
            _ => {
                return Err(wrong(
                    "the token gives more than one public key for the private key's CKA_ID; give \
                 each key pair an id of its own",
                ))
            }
        };
    if attenuo_token::is_weak_ed25519_key(&point) {
        return Err(wrong(
            "the public key is a point of small order or not canonically encoded: no private \
             key stands behind it, and some signatures verify under it for any message",
        ));
    }
    Ok((id, point))
}

/// `key_label `a` and key_id 01`, for messages.
fn describe(name: &KeyName) -> String {
    let label = name.label.as_ref().map(|l| format!("key_label `{l}`"));
    let id = name
        .id
        .as_ref()
        .map(|i| format!("key_id {}", hex::encode(i)));
    label
        .into_iter()
        .chain(id)
        .collect::<Vec<_>>()
        .join(" and ")
}

/// `bytes` in hex, cut, for messages. Public values only.
fn hex_of(bytes: &[u8]) -> String {
    if bytes.is_empty() {
        return "the token does not give it".into();
    }
    clean(&hex::encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::super::fake::{facts, FakeHsm};
    use super::*;
    use crate::external_signer::limiter::SystemTime;
    use crate::external_signer::pkcs11::login::Pin;
    use cryptoki::error::RvError;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn name() -> KeyName {
        KeyName {
            label: Some("issuer".into()),
            id: None,
        }
    }

    /// A session that is logged in.
    fn session(hsm: &FakeHsm) -> <FakeHsm as Token>::Session {
        let session = hsm.open(7).unwrap();
        let pin = hsm.state().pin.clone();
        super::super::login::Logins::new(Arc::new(SystemTime))
            .of(&facts("attenuo", "s1"))
            .ensure(
                &session,
                &Pin::new(&pin),
                || hsm.facts(7),
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap();
        session
    }

    fn refused(hsm: &FakeHsm) -> String {
        let e = find_private(&session(hsm), &name()).unwrap_err();
        assert_eq!(e.kind, SignerErrorKind::BadResponse);
        e.detail
    }

    /// The token is chosen by its label, and by its serial where two share one; none and two
    /// are refused, and a broken token beside it does no harm.
    #[test]
    fn exactly_one_token_must_match() {
        let hsm = FakeHsm::new();
        let slot = |label, serial| {
            find_slot(&hsm, label, serial)
                .map(|(slot, _)| slot)
                .map_err(|e| (e.kind, e.detail))
        };
        assert_eq!(slot("attenuo", None).unwrap(), 7);
        assert_eq!(slot("attenuo", Some("s1")).unwrap(), 7);
        let (kind, e) = slot("attenuo", Some("s2")).unwrap_err();
        assert_eq!(kind, SignerErrorKind::Unavailable);
        assert!(e.contains("`attenuo` (serial `s1`)"), "{e}");
        hsm.state()
            .tokens
            .extend([(3, Ok(facts("attenuo", "s2"))), (4, Ok(facts("x\n", "s3")))]);
        let (kind, e) = slot("attenuo", None).unwrap_err();
        assert_eq!(kind, SignerErrorKind::BadResponse);
        assert!(
            e.contains("2 tokens") && e.contains("set slot_serial"),
            "{e}"
        );
        assert_eq!(slot("attenuo", Some("s2")).unwrap(), 3);
        let (_, e) = slot("none", None).unwrap_err();
        assert!(e.contains("`x ` (serial `s3`)"), "cleaned: {e}");
        hsm.state().tokens.push((5, Err(RvError::DeviceError)));
        assert_eq!(slot("attenuo", Some("s1")).unwrap(), 7);
        let (kind, e) = slot("none", None).unwrap_err();
        assert_eq!(kind, SignerErrorKind::Unavailable);
        assert!(e.contains("CKR_DEVICE_ERROR"), "{e}");
        hsm.state().tokens.clear();
        assert!(slot("attenuo", None)
            .unwrap_err()
            .1
            .contains("no token at all"));
    }

    #[test]
    fn exactly_one_private_key_must_match() {
        let hsm = FakeHsm::new();
        find_private(&session(&hsm), &name()).unwrap();
        let mut second = hsm.state().objects[0].clone();
        second.id = vec![2];
        hsm.state().objects.push(second);
        assert!(refused(&hsm).contains("2 private keys have key_label `issuer`"));
        let both = |id| KeyName {
            id: Some(vec![id]),
            ..name()
        };
        find_private(&session(&hsm), &both(2)).unwrap();
        let e = find_private(&session(&hsm), &both(3)).unwrap_err();
        let e = e.detail;
        assert!(e.contains("no private key with key_label `issuer` and key_id 03"));
    }

    /// The attributes that keep the key in the HSM, each with the wrong value and not given at
    /// all: a token that says nothing is not taken to say that all is well.
    #[test]
    fn a_key_that_can_leave_the_hsm_is_refused() {
        for (flag, wrong, attribute) in [
            (Flag::Sign, false, "CKA_SIGN"),
            (Flag::Sensitive, false, "CKA_SENSITIVE"),
            (Flag::Extractable, true, "CKA_EXTRACTABLE"),
        ] {
            let hsm = FakeHsm::new();
            hsm.private(|key| {
                key.flags.insert(flag, wrong);
            });
            let e = refused(&hsm);
            assert!(e.contains(&format!("{attribute} is {wrong}")), "{e}");
            hsm.private(|key| {
                key.flags.remove(&flag);
            });
            let e = refused(&hsm);
            assert!(e.contains(&format!("not give the private key's {attribute}")));
        }
        let hsm = FakeHsm::new();
        hsm.private(|key| key.edwards = Err("CKK_EC".into()));
        assert!(refused(&hsm).contains("CKA_KEY_TYPE is CKK_EC;"));
        let hsm = FakeHsm::new();
        hsm.private(|key| {
            key.flags.insert(Flag::AlwaysAuthenticate, true);
        });
        assert!(refused(&hsm).contains("CKA_ALWAYS_AUTHENTICATE is true"));
    }

    /// A key that was imported is used, and each attribute that says so is named; one that the
    /// token does not give is no reason to be at ease.
    #[test]
    fn an_imported_key_is_used_and_named() {
        let hsm = FakeHsm::new();
        let named = || {
            let session = session(&hsm);
            let key = find_private(&session, &name()).unwrap();
            let named = copies_may_exist(&session, key).unwrap();
            named.into_iter().map(|(a, _)| a).collect::<Vec<_>>()
        };
        assert!(named().is_empty());
        hsm.private(|key| {
            key.flags.insert(Flag::AlwaysSensitive, false);
            key.flags.remove(&Flag::NeverExtractable);
            key.flags.insert(Flag::Local, false);
        });
        assert_eq!(
            named(),
            ["CKA_ALWAYS_SENSITIVE", "CKA_NEVER_EXTRACTABLE", "CKA_LOCAL"]
        );
    }

    fn read_public(hsm: &FakeHsm, before: &[Public]) -> Result<Public, String> {
        let session = session(hsm);
        let private = find_private(&session, &name()).unwrap();
        public_key(&session, private, before).map_err(|e| e.detail)
    }

    /// The two ways to write the curve and the two ways to write the point, and nothing else.
    #[test]
    fn the_public_key_has_known_forms_only() {
        let hsm = FakeHsm::new();
        let raw = hsm.public();
        let octets = [OCTETS_32, &raw].concat();
        let set = |params: Option<&[u8]>, point: &[u8]| {
            hsm.public_object(|key| {
                key.bytes.clear();
                key.bytes.insert(Field::EcPoint, point.to_vec());
                if let Some(params) = params {
                    key.bytes.insert(Field::EcParams, params.to_vec());
                }
            });
            read_public(&hsm, &[])
        };
        for params in [PARAMS_OID, PARAMS_NAME] {
            for point in [&raw[..], &octets] {
                assert_eq!(set(Some(params), point).unwrap(), (vec![1], raw));
            }
        }
        // Another curve, X25519, the name as another string type, and none.
        for params in [
            Some(&b"\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07"[..]),
            Some(b"\x06\x03\x2b\x65\x6e"),
            Some(b"\x0c\x0cedwards25519"),
            None,
        ] {
            let e = set(params, &octets).unwrap_err();
            assert!(e.contains("CKA_EC_PARAMS is not Ed25519"), "{e}");
        }
        let long = [&octets[..], &[0]].concat();
        let bits = [&[0x03, 0x21, 0x00], &raw[..]].concat();
        for point in [&long[..], &bits, &raw[..31], &octets[..33], &[]] {
            let e = set(Some(PARAMS_OID), point).unwrap_err();
            assert!(e.contains("CKA_EC_POINT is neither"), "{e}");
        }
        // The point of order one: every signature of zeroes verifies under it.
        let mut weak = [0; 32];
        weak[0] = 1;
        let e = set(Some(PARAMS_OID), &weak).unwrap_err();
        assert!(e.contains("small order"), "{e}");
    }

    /// The public key object is tied to the private one by the id; without one, or without
    /// such an object, the private key object may give the point, or a session before the login.
    #[test]
    fn the_public_key_is_the_private_keys_own() {
        let hsm = FakeHsm::new();
        let raw = hsm.public();
        let bytes = hsm.state().objects[1].bytes.clone();
        // Another pair's public key with the same label is not taken.
        let other = FakeHsm::new().public();
        let mut stranger = hsm.state().objects[1].clone();
        stranger.id = vec![2];
        stranger.bytes.insert(Field::EcPoint, other.to_vec());
        hsm.state().objects.push(stranger);
        assert_eq!(read_public(&hsm, &[]).unwrap(), (vec![1], raw));
        // Two keys with the one id: which is it?
        hsm.state().objects[2].id = vec![1];
        let e = read_public(&hsm, &[]).unwrap_err();
        assert!(e.contains("more than one public key"), "{e}");
        hsm.state().objects.truncate(1);
        let e = read_public(&hsm, &[]).unwrap_err();
        assert!(e.contains("gives no public key"), "{e}");
        // Seen before the login, with this id only.
        let before = [(vec![2], other), (vec![1], raw)];
        assert_eq!(read_public(&hsm, &before).unwrap(), (vec![1], raw));
        assert!(read_public(&hsm, &before[..1]).is_err());
        // From the private key object, which needs no id for it.
        hsm.private(|key| {
            key.bytes = bytes;
            key.id.clear();
        });
        assert_eq!(read_public(&hsm, &[]).unwrap(), (vec![], raw));
    }
}
