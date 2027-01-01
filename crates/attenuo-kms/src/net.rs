//! Small checks on URLs and errors that every HTTP client of attenuo shares. They live in the
//! lowest crate that makes HTTP calls, so that there is one copy of each check.

/// Does the absolute URL `url` name a loopback host: `localhost`, an address in `127.0.0.0/8`
/// or `[::1]`? `false` for anything that does not parse as a URL with a host.
///
/// `localhost` passes on its name, which a resolver can send elsewhere: a caller that would
/// send a secret in the clear asks [`host_is_loopback_address`] instead.
pub fn url_host_is_loopback(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    // The parser lowercases domain names and prints IPv6 addresses in brackets.
    host == "localhost" || host_is_loopback_address(&parsed)
}

/// `builder` for a client whose every request goes to the host of `url`: a loopback host
/// ([`url_host_is_loopback`]) is reached directly, never through a proxy that `HTTP_PROXY`,
/// `HTTPS_PROXY` or `ALL_PROXY` names, and any other host as `builder` says (ADR-0049).
pub fn direct_to_loopback(builder: reqwest::ClientBuilder, url: &str) -> reqwest::ClientBuilder {
    if url_host_is_loopback(url) {
        builder.no_proxy()
    } else {
        builder
    }
}

/// Whether `url`'s host is a loopback IP address written as one (`127.0.0.1`, `[::1]`). A
/// name, `localhost` included, is not: what it resolves to is up to the host's resolver, so
/// plain `http://` to it is not known to stay on the host.
pub fn host_is_loopback_address(url: &reqwest::Url) -> bool {
    // The parser writes an IP host in its canonical form, an IPv6 one in brackets; a name
    // never parses as an address.
    url.host_str().is_some_and(|h| {
        h.trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    })
}

/// `err` and its causes, outermost first, joined by `: ` (for a failed request: `error sending
/// request: client error (Connect): invalid peer certificate: UnknownIssuer`). A cause whose
/// text the previous one already contains is left out, as some errors repeat their source.
///
/// For the server log and for messages to an operator. It does not remove a URL's user info
/// or query: a caller whose URL may hold a secret takes the URL off the error first
/// (`reqwest::Error::without_url`).
pub fn error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut out = err.to_string();
    let mut last = out.clone();
    let mut next = err.source();
    while let Some(cause) = next {
        let text = cause.to_string();
        if !text.is_empty() && !last.contains(&text) {
            out.push_str(": ");
            out.push_str(&text);
        }
        last = text;
        next = cause.source();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Plain `http://` goes only to a loopback address written as one; a name, `localhost`
    /// included, is refused.
    #[test]
    fn only_a_literal_loopback_address_is_one() {
        for yes in [
            "http://127.0.0.1:8200",
            "http://127.9.9.9",
            "http://[::1]:8200",
        ] {
            assert!(host_is_loopback_address(&yes.parse().unwrap()), "{yes}");
            assert!(url_host_is_loopback(yes), "{yes}");
        }
        for no in [
            "http://localhost:8200",
            "http://LOCALHOST",
            "http://localhost.",
            "http://127.0.0.1.example",
            "http://10.0.0.1",
            "http://[::2]",
        ] {
            assert!(!host_is_loopback_address(&no.parse().unwrap()), "{no}");
        }
        assert!(url_host_is_loopback("http://LOCALHOST"));
        assert!(!url_host_is_loopback("http://127.0.0.1.example"));
    }
}
