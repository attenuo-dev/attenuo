//! The credentials in the answer to `AssumeRoleWithWebIdentity`, read by a small strict
//! extractor instead of an XML parser.
//!
//! STS answers with one known document, so anything unusual is refused rather than understood:
//! an entity or character reference, a `DOCTYPE`, `CDATA`, a comment, a processing instruction
//! past the declaration, tags that do not nest, an element missing, given twice or in another
//! place (the elements around the four values too, so all four are of one set of credentials),
//! and a value with whitespace inside it. The errors are fixed texts and quote nothing
//! of the answer.

/// Largest document read. An answer is about 2 KiB, most of it the session token.
pub const MAX_DOCUMENT: usize = 64 * 1024;

/// Deepest nesting read; the credentials are at 4.
const MAX_DEPTH: usize = 16;

/// The elements read, all children of [`PARENT`].
const NAMES: [&str; 4] = [
    "AccessKeyId",
    "SecretAccessKey",
    "SessionToken",
    "Expiration",
];

/// Where they are. Each of these is there once, too.
const PARENT: [&str; 3] = [
    "AssumeRoleWithWebIdentityResponse",
    "AssumeRoleWithWebIdentityResult",
    "Credentials",
];

/// The four values, as the document writes them. `Debug` shows none.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StsCredentials<'a> {
    /// `AccessKeyId`.
    pub access_key_id: &'a str,
    /// `SecretAccessKey`.
    pub secret_access_key: &'a str,
    /// `SessionToken`.
    pub session_token: &'a str,
    /// `Expiration`: an RFC 3339 time, not checked here.
    pub expiration: &'a str,
}

impl std::fmt::Debug for StsCredentials<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StsCredentials").finish_non_exhaustive()
    }
}

/// Read the credentials of an `AssumeRoleWithWebIdentity` answer. Whitespace around a value is
/// dropped.
///
/// # Errors
///
/// Why the document is not such an answer; a fixed text.
pub fn sts_credentials(document: &[u8]) -> Result<StsCredentials<'_>, &'static str> {
    if document.len() > MAX_DOCUMENT {
        return Err("the document is larger than 64 KiB");
    }
    let text = std::str::from_utf8(document).map_err(|_| "the document is not UTF-8")?;
    if text.contains('&') {
        return Err("the document holds an entity or character reference");
    }
    let mut rest = text;
    if let Some(after) = rest.strip_prefix("<?xml ") {
        let (declaration, after) = after
            .split_once("?>")
            .ok_or("the XML declaration does not end")?;
        if declaration.contains('<') {
            return Err("the XML declaration holds a tag");
        }
        rest = after;
    }
    let mut found: [Option<&str>; 4] = [None; 4];
    let mut parents_seen = [false; 3];
    let mut open: Vec<&str> = Vec::new();
    let mut root_seen = false;
    while let Some(lt) = rest.find('<') {
        // Text of `NAMES` is taken with its element below; here only text outside the root
        // matters.
        if open.is_empty() && !is_space(&rest[..lt]) {
            return Err("the document has text outside its root element");
        }
        rest = &rest[lt + 1..];
        if rest.starts_with(['!', '?']) {
            return Err("the document holds a DOCTYPE, CDATA, a comment or an instruction");
        }
        if let Some(close) = rest.strip_prefix('/') {
            let (name, after) = close.split_once('>').ok_or("a tag does not end")?;
            if open.pop() != Some(name.trim_end_matches(is_space_char)) {
                return Err("the tags do not nest");
            }
            rest = after;
            continue;
        }
        let (name, empty, after) = open_tag(rest)?;
        rest = after;
        if open.is_empty() {
            if root_seen {
                return Err("the document has more than one root element");
            }
            root_seen = true;
        }
        let Some(at) = NAMES.iter().position(|n| *n == name) else {
            if let Some(depth) = PARENT.iter().position(|p| *p == name) {
                if open.as_slice() != &PARENT[..depth] {
                    return Err("an element of the credentials is in another place");
                }
                // A second one could hold values of other credentials.
                if std::mem::replace(&mut parents_seen[depth], true) {
                    return Err("an element of the credentials is given twice");
                }
            }
            if !empty {
                if open.len() == MAX_DEPTH {
                    return Err("the document is nested too deeply");
                }
                open.push(name);
            }
            continue;
        };
        if open.as_slice() != PARENT.as_slice() {
            return Err("an element of the credentials is in another place");
        }
        if found[at].is_some() {
            return Err("an element of the credentials is given twice");
        }
        if empty {
            return Err("an element of the credentials is empty");
        }
        // Its text up to the next tag, which must be its own end tag.
        let (value, after) = rest.split_once('<').ok_or("a tag does not end")?;
        let after = after
            .strip_prefix('/')
            .and_then(|a| a.strip_prefix(name))
            .and_then(|a| a.trim_start_matches(is_space_char).strip_prefix('>'))
            .ok_or("an element of the credentials holds more than text")?;
        let value = value.trim_matches(is_space_char);
        if value.is_empty() {
            return Err("an element of the credentials is empty");
        }
        if value.contains(|c: char| c.is_whitespace() || c.is_control()) {
            return Err("an element of the credentials holds whitespace");
        }
        found[at] = Some(value);
        rest = after;
    }
    if !open.is_empty() || !root_seen {
        return Err("the document is not complete");
    }
    if !is_space(rest) {
        return Err("the document has text outside its root element");
    }
    let [Some(access_key_id), Some(secret_access_key), Some(session_token), Some(expiration)] =
        found
    else {
        return Err("an element of the credentials is missing");
    };
    Ok(StsCredentials {
        access_key_id,
        secret_access_key,
        session_token,
        expiration,
    })
}

fn is_space_char(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n')
}

fn is_space(s: &str) -> bool {
    s.chars().all(is_space_char)
}

/// The start tag after `<`: its name, whether it is `<name/>`, and what follows its `>`.
/// Attributes are read over (a quoted value may hold `>`) and must be well formed.
fn open_tag(text: &str) -> Result<(&str, bool, &str), &'static str> {
    const BAD: &str = "a tag is not well formed";
    let is_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':');
    let name_end = text.find(|c| !is_name(c)).ok_or("a tag does not end")?;
    let (name, mut rest) = text.split_at(name_end);
    if !name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_') {
        return Err(BAD);
    }
    loop {
        let trimmed = rest.trim_start_matches(is_space_char);
        if let Some(after) = trimmed.strip_prefix('>') {
            return Ok((name, false, after));
        }
        if let Some(after) = trimmed.strip_prefix("/>") {
            return Ok((name, true, after));
        }
        if trimmed.is_empty() {
            return Err("a tag does not end");
        }
        // An attribute: a space before it, a name, `=`, a quoted value without `<`.
        let end = trimmed.find(|c| !is_name(c)).ok_or("a tag does not end")?;
        if trimmed.len() == rest.len() || end == 0 {
            return Err(BAD);
        }
        let value = trimmed[end..].strip_prefix('=').ok_or(BAD)?;
        let quote = match value.chars().next() {
            Some(q @ ('"' | '\'')) => q,
            _ => return Err(BAD),
        };
        let (value, after) = value[1..].split_once(quote).ok_or("a tag does not end")?;
        if value.contains('<') {
            return Err(BAD);
        }
        rest = after;
    }
}

/// The `<Code>` of an AWS error answer in XML (`ExpiredToken`, `AccessDenied`, ...), when it is
/// a short run of ASCII letters and digits; nothing else of the answer is worth trusting to a
/// log line.
pub(crate) fn error_code(body: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    let start = text.find("<Code>")? + "<Code>".len();
    let len = text[start..].find("</Code>")?;
    let code = &text[start..start + len];
    (!code.is_empty() && code.len() <= 64 && code.bytes().all(|b| b.is_ascii_alphanumeric()))
        .then(|| code.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIELDS: &str = "<AccessKeyId>id-marker</AccessKeyId>\
        <SecretAccessKey>s/e+c=</SecretAccessKey>\
        <SessionToken>token-marker</SessionToken>\
        <Expiration>2026-12-22T10:00:00Z</Expiration>";

    fn around(credentials: &str, more: &str) -> String {
        format!(
            "<AssumeRoleWithWebIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\
             <AssumeRoleWithWebIdentityResult>{more}<Credentials>{credentials}</Credentials>\
             </AssumeRoleWithWebIdentityResult>\
             <ResponseMetadata><RequestId>r</RequestId></ResponseMetadata>\
             </AssumeRoleWithWebIdentityResponse>"
        )
    }

    /// The refusal of `doc`; it quotes nothing of the document.
    fn refused(doc: &str) -> &'static str {
        let e = sts_credentials(doc.as_bytes()).expect_err(doc);
        assert!(!e.contains("marker"), "{e}");
        e
    }

    #[test]
    fn the_four_values_are_read() {
        let want = StsCredentials {
            access_key_id: "id-marker",
            secret_access_key: "s/e+c=",
            session_token: "token-marker",
            expiration: "2026-12-22T10:00:00Z",
        };
        let plain = around(FIELDS, "<Audience>a b</Audience><PackedPolicySize/>");
        assert_eq!(sts_credentials(plain.as_bytes()), Ok(want));
        assert!(!format!("{want:?}").contains("marker"));
        // As STS writes it: a declaration, line breaks and indentation, also around a value.
        let spaced = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{}\n",
            plain.replace('>', ">\n  ").replace("</", "\n  </")
        );
        assert_eq!(sts_credentials(spaced.as_bytes()), Ok(want));
        // A `>` in an attribute does not end its tag.
        let attribute = plain.replace("<Audience>", "<Audience x='>' y=\"/>\" >");
        assert_eq!(sts_credentials(attribute.as_bytes()), Ok(want));
    }

    #[test]
    fn each_element_is_there_exactly_once() {
        for name in NAMES {
            let start = FIELDS.find(&format!("<{name}>")).unwrap();
            let end = FIELDS.find(&format!("</{name}>")).unwrap() + name.len() + 3;
            let element = &FIELDS[start..end];
            let missing = format!("{}{}", &FIELDS[..start], &FIELDS[end..]);
            assert!(refused(&around(&missing, "")).contains("missing"), "{name}");
            let twice = format!("{FIELDS}{element}");
            assert!(refused(&around(&twice, "")).contains("twice"), "{name}");
            for empty in [
                format!("<{name}/>"),
                format!("<{name}></{name}>"),
                format!("<{name}> \n</{name}>"),
            ] {
                let doc = around(&FIELDS.replace(element, &empty), "");
                assert!(refused(&doc).contains("empty"), "{empty}");
            }
        }
    }

    /// The four values cannot come from two sets of credentials: each element around them is
    /// there once, whether or not the second one holds a value.
    #[test]
    fn each_element_around_the_values_is_there_once() {
        let half = FIELDS.find("<SessionToken>").unwrap();
        let (one, two) = FIELDS.split_at(half);
        let result = |inner: &str| {
            format!("<AssumeRoleWithWebIdentityResult>{inner}</AssumeRoleWithWebIdentityResult>")
        };
        let set = |inner: &str| format!("<Credentials>{inner}</Credentials>");
        let response = |inner: &str| {
            format!(
                "<AssumeRoleWithWebIdentityResponse>{inner}</AssumeRoleWithWebIdentityResponse>"
            )
        };
        assert!(sts_credentials(response(&result(&set(FIELDS))).as_bytes()).is_ok());
        for doc in [
            // The four values, once each, over two parents.
            response(&result(&format!("{}{}", set(one), set(two)))),
            response(&format!("{}{}", result(&set(one)), result(&set(two)))),
            // A second parent that is empty, before the real one and after it.
            response(&result(&format!("<Credentials/>{}", set(FIELDS)))),
            response(&result(&format!("{}{}", set(FIELDS), set("")))),
            response(&format!(
                "<AssumeRoleWithWebIdentityResult/>{}",
                result(&set(FIELDS))
            )),
            response(&format!("{}{}", result(&set(FIELDS)), result(""))),
            // The whole set twice.
            response(&result(&set(FIELDS).repeat(2))),
        ] {
            assert!(refused(&doc).contains("twice"), "{doc}");
        }
        let whole = response(&result(&set(FIELDS)));
        assert!(refused(&whole.repeat(2)).contains("more than one root"));
        for doc in [
            response(&format!(
                "<Other>{}</Other>{}",
                response(""),
                result(&set(FIELDS))
            )),
            response(&format!("{}{}", result(&set(FIELDS)), response(""))),
            response(&format!(
                "<Other>{}</Other>{}",
                result(""),
                result(&set(FIELDS))
            )),
        ] {
            assert!(refused(&doc).contains("another place"), "{doc}");
        }
    }

    #[test]
    fn an_element_in_another_place_is_refused() {
        let id = "<AccessKeyId>x</AccessKeyId>";
        for doc in [
            around(FIELDS, id),
            around(FIELDS, &format!("<Other>{id}</Other>")),
            around(&format!("{FIELDS}<Other>{id}</Other>"), ""),
            around(&format!("<Credentials>{FIELDS}</Credentials>"), ""),
            around(FIELDS, "").replace(
                "<ResponseMetadata>",
                &format!("<ResponseMetadata><Credentials>{FIELDS}</Credentials>"),
            ),
            format!("<Credentials>{FIELDS}</Credentials>"),
            FIELDS.into(),
            around(FIELDS, "").replace("AssumeRoleWithWebIdentityResult", "Other"),
            around(FIELDS, "").replace("AssumeRoleWithWebIdentityResponse", "Other"),
        ] {
            assert!(refused(&doc).contains("another place"), "{doc}");
        }
        // Another element in the value's place.
        let nested = FIELDS.replace("id-marker", "<b>id-marker</b>");
        assert!(refused(&around(&nested, "")).contains("more than text"));
    }

    #[test]
    fn entities_doctype_cdata_and_comments_are_refused() {
        let doc = around(FIELDS, "");
        assert!(refused(&around(&FIELDS.replace("id-", "id&amp;"), "")).contains("entity"));
        assert!(refused(&around(&FIELDS.replace("id-", "&#65;"), "")).contains("entity"));
        assert!(refused(&around(FIELDS, "<Audience>&x;</Audience>")).contains("entity"));
        for bad in [
            format!("<!DOCTYPE a [<!ELEMENT a ANY>]>{doc}"),
            format!("<?xml version=\"1.0\"?><!DOCTYPE a>{doc}"),
            around(
                &FIELDS.replace("</AccessKeyId>", "<![CDATA[x]]></AccessKeyId>"),
                "",
            )
            .replace("id-marker", ""),
            around(FIELDS, "<![CDATA[x]]>"),
            around(FIELDS, "<!-- c -->"),
            around(FIELDS, "<?p x?>"),
            format!("{doc}<!-- c -->"),
        ] {
            let e = refused(&bad);
            assert!(
                e.contains("DOCTYPE") || e.contains("more than text"),
                "{bad}: {e}"
            );
        }
    }

    #[test]
    fn whitespace_in_a_value_and_malformed_documents_are_refused() {
        for bad in ["id marker", "id\nmarker", "id\u{a0}marker", "id\u{0}marker"] {
            let doc = around(&FIELDS.replace("id-marker", bad), "");
            assert!(refused(&doc).contains("whitespace"), "{bad:?}");
        }
        let doc = around(FIELDS, "");
        // Cut anywhere, it is refused.
        for at in 0..doc.len() {
            refused(&doc[..at]);
        }
        for bad in [
            format!("x{doc}"),
            format!("{doc}x"),
            format!("{doc}{doc}"),
            format!("{doc}<a/>"),
            format!(" <?xml version=\"1.0\"?>{doc}"),
            format!("<?xml version=\"1.0\"{doc}"),
            format!("<?xml <AccessKeyId>x</AccessKeyId>?>{doc}"),
            doc.replace("</Credentials>", "</Credential>"),
            doc.replace("<ResponseMetadata>", "<ResponseMetadata a>"),
            doc.replace("<ResponseMetadata>", "<ResponseMetadata a=b>"),
            doc.replace("<ResponseMetadata>", "<ResponseMetadata a=\u{2b79}>"),
            doc.replace("<ResponseMetadata>", "<ResponseMetadata a='<'>"),
            doc.replace("<ResponseMetadata>", "<ResponseMetadata a='b'c='d'>"),
            doc.replace("<ResponseMetadata>", "< ResponseMetadata>"),
            doc.replace("<ResponseMetadata>", &"<a>".repeat(40)),
        ] {
            refused(&bad);
        }
        assert!(sts_credentials(&[b'<', 0xff]).is_err());
    }

    #[test]
    fn an_oversize_document_is_refused() {
        let doc = around(FIELDS, "");
        let pad = |n: usize| format!("{doc}{}", " ".repeat(n - doc.len()));
        assert!(sts_credentials(pad(MAX_DOCUMENT).as_bytes()).is_ok());
        assert!(refused(&pad(MAX_DOCUMENT + 1)).contains("larger"));
    }
}
