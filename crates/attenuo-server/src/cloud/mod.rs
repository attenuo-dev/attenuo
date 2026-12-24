//! What the cloud signers share (ADR-0041): the HTTP client rules ([`http`]), the provider that
//! keeps temporary credentials fresh ([`refresh`]), AWS request signing and credentials
//! ([`aws`]), the Google Cloud access token ([`gcp`]), and the egress check at start
//! ([`check_egress`]).
//!
//! `[issuer.gcp_kms]` uses the Google Cloud part, and the S3 checkpoint sink [`aws::sigv4`]. No
//! config section names an AWS signer yet. Nothing calls [`check_egress`]: it is for a server
//! with tenants, and `[issuer.gcp_kms]` is refused there.

pub mod aws;
pub mod gcp;
pub mod http;
pub mod refresh;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::tenancy::egress::EgressAllow;

/// The addresses that hand out cloud credentials. IPv4: the instance metadata server (AWS and
/// Google Cloud), the ECS container endpoint and the EKS Pod Identity agent. IPv6: the AWS
/// instance metadata server, the EKS Pod Identity agent and the Google Cloud metadata server.
pub const CREDENTIAL_ADDRESSES: [IpAddr; 6] = [
    IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
    IpAddr::V4(Ipv4Addr::new(169, 254, 170, 2)),
    IpAddr::V4(Ipv4Addr::new(169, 254, 170, 23)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x23)),
    IpAddr::V6(Ipv6Addr::new(0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254)),
];

/// The start check of `[tenancy] egress_allow` for a server with a cloud signer (`signer` is
/// its section, such as `[issuer.aws_kms]`): no range may hold an address of
/// [`CREDENTIAL_ADDRESSES`]. A tenant's URL could otherwise reach the credentials that sign
/// with the organisation's key. A listed name needs no check here: none of these addresses is
/// public, so a name that resolves to one is refused at connect unless a range holds it.
///
/// # Errors
///
/// The first credential address a range holds.
pub fn check_egress(signer: &str, allow: &EgressAllow) -> Result<(), String> {
    for ip in CREDENTIAL_ADDRESSES {
        if allow.allows_address(ip) {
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
            ("fd00:ec2::254", "fd00:ec2::254"),
            ("fd00:ec2::23/128", "fd00:ec2::23"),
            ("fd20:ce::254", "fd20:ce::254"),
            ("fd00:ec2::/64", "fd00:ec2::254"),
            ("fd00:ec2::/120", "fd00:ec2::23"),
            ("fd20:ce::/32", "fd20:ce::254"),
            ("fd00::/8", "fd00:ec2::254"),
            ("::/0", "fd00:ec2::254"),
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
            &["fd00:ec2::253", "fd00:ec2::100/120", "fd00:ec2:1::/48"],
            &["fd20:ce::253", "fd12:3456::/32", "fe80::/10", "::1"],
        ] {
            check(ok).unwrap();
        }
        // What `check_egress` says of a listed name rests on this.
        for ip in CREDENTIAL_ADDRESSES {
            assert!(!crate::tenancy::egress::is_public(ip), "{ip}");
        }
    }

    /// Credentials come from named settings only (ADR-0041 section 4).
    #[test]
    fn nothing_here_reads_the_environment() {
        for text in [
            include_str!("http.rs"),
            include_str!("refresh.rs"),
            include_str!("aws/creds.rs"),
            include_str!("aws/sigv4.rs"),
            include_str!("aws/xml.rs"),
            include_str!("gcp/token.rs"),
            include_str!("gcp/testing.rs"),
        ] {
            assert!(!text.contains("env::") && !text.contains("env!("));
        }
    }
}
