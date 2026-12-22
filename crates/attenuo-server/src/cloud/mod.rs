//! What the cloud signers share (ADR-0041): the HTTP client rules ([`http`]), AWS request
//! signing and credentials ([`aws`]), and the egress check at start ([`check_egress`]).
//!
//! **Only [`aws::sigv4`] is in use today**, by the S3 checkpoint sink. No config section names a
//! cloud signer yet, so nothing in a running server builds a client or a credential provider
//! from here, and nothing calls [`check_egress`].

pub mod aws;
pub mod http;

use std::net::{IpAddr, Ipv4Addr};

use crate::tenancy::egress::EgressAllow;

/// The link-local addresses that hand out cloud credentials: the instance metadata server (AWS
/// and Google Cloud), the ECS container endpoint and the EKS Pod Identity agent.
pub const CREDENTIAL_ADDRESSES: [Ipv4Addr; 3] = [
    Ipv4Addr::new(169, 254, 169, 254),
    Ipv4Addr::new(169, 254, 170, 2),
    Ipv4Addr::new(169, 254, 170, 23),
];

/// The start check of `[tenancy] egress_allow` for a server with a cloud signer (`signer` is
/// its section, such as `[issuer.aws_kms]`): no range may hold an address of
/// [`CREDENTIAL_ADDRESSES`]. A tenant's URL could otherwise reach the credentials that sign
/// with the organisation's key. A listed name needs no check here: a name that resolves to a
/// link-local address is refused at connect unless a range holds that address.
///
/// # Errors
///
/// The first credential address a range holds.
pub fn check_egress(signer: &str, allow: &EgressAllow) -> Result<(), String> {
    for ip in CREDENTIAL_ADDRESSES {
        if allow.allows_address(IpAddr::V4(ip)) {
            return Err(format!(
                "[tenancy] egress_allow covers {ip}, an address that hands out cloud \
                 credentials, and {signer} is configured: a tenant's URL could read the \
                 credentials that sign with this server's key. Remove the range, or split it \
                 so that it leaves {ip} out"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(entries: &[&str]) -> Result<(), String> {
        let entries: Vec<String> = entries.iter().map(|s| (*s).to_owned()).collect();
        check_egress("[issuer.aws_kms]", &EgressAllow::parse(&entries).unwrap())
    }

    #[test]
    fn egress_allow_must_not_cover_a_credential_address() {
        for (entry, ip) in [
            ("169.254.169.254", "169.254.169.254"),
            ("169.254.170.2/32", "169.254.170.2"),
            ("169.254.170.23", "169.254.170.23"),
            ("::ffff:169.254.170.23", "169.254.170.23"),
            ("169.254.170.16/28", "169.254.170.23"),
            ("169.254.0.0/16", "169.254.169.254"),
            ("0.0.0.0/0", "169.254.169.254"),
        ] {
            // Also when it is not the first entry.
            let e = check(&["idp.example.com", "10.0.0.0/8", entry]).unwrap_err();
            assert!(e.contains(&format!("covers {ip},")), "{entry}: {e}");
            assert!(e.contains("[issuer.aws_kms]"), "{e}");
        }
        for ok in [
            &[][..],
            &["*.example.com", "10.0.0.0/8", "127.0.0.0/8"],
            &["169.254.170.3", "169.254.0.0/17", "169.254.170.24/29"],
        ] {
            check(ok).unwrap();
        }
    }

    /// Credentials come from named settings only (ADR-0041 section 4).
    #[test]
    fn nothing_here_reads_the_environment() {
        for text in [
            include_str!("http.rs"),
            include_str!("aws/creds.rs"),
            include_str!("aws/sigv4.rs"),
            include_str!("aws/xml.rs"),
        ] {
            assert!(!text.contains("env::") && !text.contains("env!("));
        }
    }
}
