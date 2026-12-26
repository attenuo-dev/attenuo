//! The reader of the P-256 signatures a key service answers with (`EcdsaSignature::to_jws`,
//! ADR-0047 section 3): a DER sequence, or `R` and `S` of 32 bytes each.
//!
//! - **raw**: any bytes, read in both forms.
//! - **numbers**: two numbers of 32 bytes, written in both forms.
//! - **changed**: two numbers in DER, with bytes changed, put in or taken out.
//!
//! What is read has both numbers from 1 to `n - 1` and the lower `S`, and is written back as the
//! input, with that `S` or with the other. So a signature has one spelling in each form.
#![no_main]

use std::cmp::Ordering;

use arbitrary::{Arbitrary, Result, Unstructured};
use attenuo_token::EcdsaSignature;
use libfuzzer_sys::fuzz_target;

#[derive(Debug)]
enum Input {
    Raw(Vec<u8>),
    Numbers([u8; 32], [u8; 32]),
    Changed(Vec<u8>),
}

/// The order `n` of P-256, big-endian.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// A number of 32 bytes, often a short one or one beside zero, `n / 2` or `n`.
fn number(u: &mut Unstructured<'_>) -> Result<[u8; 32]> {
    let mut out = match u.int_in_range(0u8..=5)? {
        0 => [0; 32],
        1 => ORDER,
        2 => {
            // n / 2, rounded down.
            let mut half = [0; 32];
            for i in 0..32 {
                let above = if i == 0 { 0 } else { ORDER[i - 1] & 1 };
                half[i] = above << 7 | ORDER[i] >> 1;
            }
            half
        }
        3 => {
            let mut short = [0; 32];
            let from = u.int_in_range(0usize..=32)?;
            u.fill_buffer(&mut short[from..])?;
            return Ok(short);
        }
        _ => return u.arbitrary(),
    };
    out[31] = out[31].wrapping_add_signed(u.int_in_range(-2i8..=2)?);
    Ok(out)
}

/// DER of the positive integer `n`, in the shortest form.
fn integer(n: &[u8; 32]) -> Vec<u8> {
    let mut digits: &[u8] = n;
    while let [0, rest @ ..] = digits {
        if rest.first().is_none_or(|next| *next >= 0x80) {
            break;
        }
        digits = rest;
    }
    let sign = (digits[0] >= 0x80).then_some(0);
    let digits: Vec<u8> = sign.into_iter().chain(digits.iter().copied()).collect();
    [&[2, digits.len() as u8], &digits[..]].concat()
}

fn der(r: &[u8; 32], s: &[u8; 32]) -> Vec<u8> {
    let body = [integer(r), integer(s)].concat();
    [&[0x30, body.len() as u8], &body[..]].concat()
}

/// `n - s`, for an `s` from 1 to `n - 1`.
fn other(s: &[u8; 32]) -> [u8; 32] {
    let mut out = [0; 32];
    let mut borrow = 0;
    for i in (0..32).rev() {
        let digit = i16::from(ORDER[i]) - i16::from(s[i]) - borrow;
        borrow = i16::from(digit < 0);
        out[i] = digit.rem_euclid(256) as u8;
    }
    out
}

fn in_range(n: &[u8; 32]) -> bool {
    *n != [0; 32] && *n < ORDER
}

impl<'a> Arbitrary<'a> for Input {
    fn arbitrary(u: &mut Unstructured<'a>) -> Result<Self> {
        Ok(match u.int_in_range(0u8..=2)? {
            0 => Self::Raw(u.arbitrary()?),
            1 => Self::Numbers(number(u)?, number(u)?),
            _ => {
                let mut bytes = der(&number(u)?, &number(u)?);
                for _ in 0..u.int_in_range(1u8..=3)? {
                    let at = u.int_in_range(0..=bytes.len())?;
                    let byte = u.arbitrary()?;
                    match u.int_in_range(0u8..=2)? {
                        0 => bytes.insert(at, byte),
                        1 if at < bytes.len() => bytes[at] = byte,
                        _ if at < bytes.len() => drop(bytes.remove(at)),
                        _ => {}
                    }
                }
                Self::Changed(bytes)
            }
        })
    }
}

/// What is true of every signature that is read: its numbers, and `S` the lower of the two.
fn halves(read: [u8; 64]) -> ([u8; 32], [u8; 32]) {
    let r = read[..32].try_into().expect("32 bytes");
    let s = read[32..].try_into().expect("32 bytes");
    assert!(in_range(&r) && in_range(&s));
    // `n` is odd, so the two are never equal.
    assert_eq!(s.cmp(&other(&s)), Ordering::Less);
    (r, s)
}

fn check_bytes(bytes: &[u8]) {
    if let Some(read) = EcdsaSignature::Der(bytes.to_vec()).to_jws() {
        let (r, s) = halves(read);
        assert!(bytes == der(&r, &s) || bytes == der(&r, &other(&s)));
    }
    let fixed = EcdsaSignature::Fixed(bytes.to_vec()).to_jws();
    if let Some(read) = fixed {
        let (r, s) = halves(read);
        assert!(bytes == [r, s].concat() || bytes == [r, other(&s)].concat());
    }
}

fuzz_target!(|input: Input| {
    match input {
        Input::Raw(bytes) | Input::Changed(bytes) => check_bytes(&bytes),
        Input::Numbers(r, s) => {
            let fixed = EcdsaSignature::Fixed([r, s].concat()).to_jws();
            assert_eq!(fixed.is_some(), in_range(&r) && in_range(&s));
            assert_eq!(EcdsaSignature::Der(der(&r, &s)).to_jws(), fixed);
            if let Some(read) = fixed {
                assert_eq!(halves(read), (r, s.min(other(&s))));
            }
        }
    }
});
