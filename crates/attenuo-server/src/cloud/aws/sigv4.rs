//! AWS Signature Version 4, header form, by hand: what it signs ([`SigV4Request`]), the
//! `Authorization` value ([`sigv4_authorization`]) and the credentials it signs with
//! ([`AwsCredentials`]). Shared by the S3 checkpoint sink ([`crate::sink`]) and the cloud
//! signers (ADR-0041 section 4). Checked against AWS's published examples in the tests below.

use std::time::SystemTime;

use sha2::{Digest, Sha256};
use zeroize::Zeroize as _;

/// AWS credentials as SigV4 uses them: for the S3 sink ([`crate::sink::S3Credentials`]) and the
/// cloud signers ([`super::creds`]). The secrets are zeroed when the value is dropped.
#[derive(Clone)]
pub struct AwsCredentials {
    /// AWS access key id.
    pub access_key_id: String,
    /// AWS secret access key. Left out of `Debug`.
    pub secret_access_key: String,
    /// STS session token, sent as `x-amz-security-token` when set. Left out of `Debug`.
    pub session_token: Option<String>,
}

impl std::fmt::Debug for AwsCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsCredentials")
            .field("access_key_id", &self.access_key_id)
            .finish_non_exhaustive()
    }
}

impl Drop for AwsCredentials {
    fn drop(&mut self) {
        self.secret_access_key.zeroize();
        self.session_token.zeroize();
    }
}

/// The `host` header value SigV4 signs for `endpoint`: what the HTTP client sends, so the
/// host as the URL parser normalizes it (lowercased) and the port only when it is not the
/// scheme's default (`http://s3:80` sends `Host: s3`). Signing the endpoint as written made
/// S3 answer 403 for an endpoint with an explicit default port.
pub fn signed_host(endpoint: &str) -> String {
    match reqwest::Url::parse(endpoint) {
        Ok(url) => match (url.host_str(), url.port()) {
            (Some(h), Some(p)) => format!("{h}:{p}"),
            (Some(h), None) => h.to_string(),
            (None, _) => String::new(),
        },
        Err(_) => endpoint
            .split_once("://")
            .map_or("", |(_, h)| h)
            .to_string(),
    }
}

/// `YYYYMMDD'T'HHMMSS'Z'` in UTC.
pub fn amz_date(t: SystemTime) -> String {
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let dt = i64::try_from(secs)
        .ok()
        .and_then(|s| time::OffsetDateTime::from_unix_timestamp(s).ok())
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        dt.year(),
        u8::from(dt.month()),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    )
}

/// RFC 3986 percent-encoding as SigV4 wants it: unreserved characters kept, everything else
/// `%XX` (uppercase); `/` kept unless `encode_slash`.
pub fn uri_encode(s: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b'/' if !encode_slash => out.push('/'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// What SigV4 signs.
pub struct SigV4Request<'a> {
    /// HTTP method, for example `PUT`.
    pub method: &'a str,
    /// Already encoded with [`uri_encode`].
    pub canonical_uri: &'a str,
    /// Canonical query string, already encoded and sorted; empty when there is none.
    pub canonical_query: &'a str,
    /// Lowercase names; every header listed here is signed.
    pub headers: &'a [(String, String)],
    /// Hex SHA-256 of the request body.
    pub payload_sha256: &'a str,
    /// AWS region, for example `us-east-1`.
    pub region: &'a str,
    /// AWS service name, for example `s3`.
    pub service: &'a str,
    /// Request time as `YYYYMMDD'T'HHMMSS'Z'` (the `x-amz-date` header); its first eight
    /// characters are the scope date.
    pub amz_date: &'a str,
    /// The signing credentials.
    pub creds: &'a AwsCredentials,
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let k = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, key);
    aws_lc_rs::hmac::sign(&k, data).as_ref().to_vec()
}

/// The SigV4 canonical request of `r` and its signed-header list: headers lowercased, values
/// with runs of whitespace folded to one space, sorted by name.
pub(crate) fn sigv4_canonical_request(r: &SigV4Request<'_>) -> (String, String) {
    let mut headers: Vec<(String, String)> = r
        .headers
        .iter()
        .map(|(k, v)| {
            let v = v.split_whitespace().collect::<Vec<_>>().join(" ");
            (k.to_ascii_lowercase(), v)
        })
        .collect();
    headers.sort();
    let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers = headers
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        r.method,
        r.canonical_uri,
        r.canonical_query,
        canonical_headers,
        signed_headers,
        r.payload_sha256
    );
    (canonical_request, signed_headers)
}

/// The `Authorization` header value for `r` (AWS Signature Version 4, header form).
pub fn sigv4_authorization(r: &SigV4Request<'_>) -> String {
    let (canonical_request, signed_headers) = sigv4_canonical_request(r);
    let date = &r.amz_date[..8];
    let scope = format!("{date}/{}/{}/aws4_request", r.region, r.service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        r.amz_date,
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    let secret = zeroize::Zeroizing::new(format!("AWS4{}", r.creds.secret_access_key));
    let k_date = hmac(secret.as_bytes(), date.as_bytes());
    let k_region = hmac(&k_date, r.region.as_bytes());
    let k_service = hmac(&k_region, r.service.as_bytes());
    let k_signing = hmac(&k_service, b"aws4_request");
    let signature = hex::encode(hmac(&k_signing, string_to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
        r.creds.access_key_id
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn example_creds() -> AwsCredentials {
        AwsCredentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            session_token: None,
        }
    }

    /// AWS's published example "GET Object" (Signature Version 4, header form, S3 docs
    /// "Examples of signature calculations").
    #[test]
    fn sigv4_matches_the_aws_get_object_example() {
        let empty = hex::encode(Sha256::digest(b""));
        let headers = vec![
            (
                "host".to_string(),
                "examplebucket.s3.amazonaws.com".to_string(),
            ),
            ("range".to_string(), "bytes=0-9".to_string()),
            ("x-amz-content-sha256".to_string(), empty.clone()),
            ("x-amz-date".to_string(), "20130524T000000Z".to_string()),
        ];
        let auth = sigv4_authorization(&SigV4Request {
            method: "GET",
            canonical_uri: "/test.txt",
            canonical_query: "",
            headers: &headers,
            payload_sha256: &empty,
            region: "us-east-1",
            service: "s3",
            amz_date: "20130524T000000Z",
            creds: &example_creds(),
        });
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, \
             SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, \
             Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    /// AWS's published example "PUT Object".
    #[test]
    fn sigv4_matches_the_aws_put_object_example() {
        let body_hash = hex::encode(Sha256::digest(b"Welcome to Amazon S3."));
        let headers = vec![
            (
                "date".to_string(),
                "Fri, 24 May 2013 00:00:00 GMT".to_string(),
            ),
            (
                "host".to_string(),
                "examplebucket.s3.amazonaws.com".to_string(),
            ),
            ("x-amz-content-sha256".to_string(), body_hash.clone()),
            ("x-amz-date".to_string(), "20130524T000000Z".to_string()),
            (
                "x-amz-storage-class".to_string(),
                "REDUCED_REDUNDANCY".to_string(),
            ),
        ];
        let auth = sigv4_authorization(&SigV4Request {
            method: "PUT",
            canonical_uri: &format!("/{}", uri_encode("test$file.text", false)),
            canonical_query: "",
            headers: &headers,
            payload_sha256: &body_hash,
            region: "us-east-1",
            service: "s3",
            amz_date: "20130524T000000Z",
            creds: &example_creds(),
        });
        assert!(
            auth.ends_with(
                "Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
            ),
            "{auth}"
        );
    }

    /// The signed `host` is the one reqwest sends: a default port (`:80` for http, `:443` for
    /// https) is not sent, so it must not be signed, or S3 answers 403 SignatureDoesNotMatch
    /// (seen against MinIO at `http://127.0.0.1:80`); the host is sent lowercased.
    #[test]
    fn signed_host_is_the_host_header_sent() {
        assert_eq!(signed_host("http://127.0.0.1:9000"), "127.0.0.1:9000");
        assert_eq!(signed_host("http://127.0.0.1:80"), "127.0.0.1");
        assert_eq!(
            signed_host("https://s3.eu-west-1.amazonaws.com:443"),
            "s3.eu-west-1.amazonaws.com"
        );
        assert_eq!(signed_host("http://minio:443"), "minio:443");
        assert_eq!(signed_host("https://S3.Example.com"), "s3.example.com");
        assert_eq!(signed_host("http://[::1]:9000"), "[::1]:9000");
        for endpoint in [
            "http://127.0.0.1:80",
            "https://S3.Example.com:443",
            "http://[::1]:9000",
            "http://minio:9000",
        ] {
            let url = reqwest::Url::parse(&format!("{endpoint}/bucket/key")).unwrap();
            let sent = match url.port() {
                Some(p) => format!("{}:{p}", url.host_str().unwrap()),
                None => url.host_str().unwrap().to_string(),
            };
            assert_eq!(signed_host(endpoint), sent, "{endpoint}");
        }
    }

    #[test]
    fn amz_date_and_uri_encoding() {
        let t = SystemTime::UNIX_EPOCH + Duration::from_secs(1_369_353_600);
        assert_eq!(amz_date(t), "20130524T000000Z");
        assert_eq!(uri_encode("a b/c~d$", false), "a%20b/c~d%24");
        assert_eq!(uri_encode("a/b", true), "a%2Fb");
    }
}
