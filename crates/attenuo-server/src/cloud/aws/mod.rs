//! AWS, by hand and without its SDK: request signing ([`sigv4`]), the credentials to sign with
//! ([`creds`]) and the one XML answer that carries them ([`xml`]).

pub mod creds;
pub mod sigv4;
pub mod xml;
