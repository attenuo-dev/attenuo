//! What the pages show: plain HTML with forms and links, no script, and one style sheet.
//!
//! **Text from outside is escaped in one place.** [`Html`] takes markup as `&'static str` only,
//! so what is not written in this file cannot be markup. Everything else goes through
//! [`Html::text`], which escapes it for an element and for an attribute in double quotes, and
//! shows a control or invisible formatting character as a replacement character: a name cannot
//! turn the direction of the text around it or hide a part of itself.

use attenuo_core::display_text::is_invisible;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};

use super::sessions::SignedIn;
use super::{Pages, Tool};
use crate::oidc_client::places::NoPlace;

/// The style sheet of the pages.
pub(super) const STYLE: &str = include_str!("style.css");

/// A page as it is written.
pub(super) struct Html(String);

impl Html {
    /// A page with this title. `start` is what the paths of the pages start with.
    fn new(title: &'static str, start: &str) -> Self {
        Html(String::new())
            .raw("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n")
            .raw("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n")
            .raw("<title>")
            .raw(title)
            .raw("</title>\n<link rel=\"stylesheet\" href=\"")
            .text(start)
            .raw("/connect/style.css\">\n</head>\n<body>\n<main>\n<h1>")
            .raw(title)
            .raw("</h1>\n")
    }

    /// Markup, or text that needs no escaping: only what is written in the code.
    fn raw(mut self, markup: &'static str) -> Self {
        self.0.push_str(markup);
        self
    }

    /// Any text, as text of an element or of an attribute in double quotes.
    fn text(mut self, text: &str) -> Self {
        for c in text.chars() {
            match c {
                '&' => self.0.push_str("&amp;"),
                '<' => self.0.push_str("&lt;"),
                '>' => self.0.push_str("&gt;"),
                '"' => self.0.push_str("&quot;"),
                '\'' => self.0.push_str("&#39;"),
                c if c.is_control() || is_invisible(c) => self.0.push('\u{fffd}'),
                c => self.0.push(c),
            }
        }
        self
    }

    fn answer(self, status: StatusCode) -> Response {
        let body = self.raw("</main>\n</body>\n</html>\n").0;
        let html = HeaderValue::from_static("text/html; charset=utf-8");
        (status, [(header::CONTENT_TYPE, html)], body).into_response()
    }
}

/// Why a request to the pages was refused. The texts are fixed: nothing of the request or of the
/// provider's answer is in them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    /// The query of a request is too long, or a parameter is missing or there twice.
    BadRequest,
    /// There is no sign-in entry of this name.
    NoSuchSignIn,
    /// The sign-in is not one that this browser began, or its time is over, or its settings
    /// changed.
    SignInOver,
    /// The answer is not that of the provider that was asked.
    OtherProvider,
    /// The provider answered with an error.
    ProviderSaidNo,
    /// The provider did not take the code.
    CodeRefused,
    /// The ID token failed a check.
    TokenRefused,
    /// The ID token is not of the tenant that the `[[idps]]` entry names.
    OtherTenant,
    /// The provider does not name the user as the runs do.
    NoUserKey,
    /// The provider, or its keys, cannot be reached.
    ProviderUnavailable,
    /// As many requests wait for the provider's discovery document as may.
    TooManyWaiting,
    /// The code got no place to be sent from in time.
    TooManyCodes(NoPlace),
    /// The tenant has as many sessions as it may, and none can end.
    TooManySessions,
    /// A form that does not come from these pages.
    OtherOrigin,
    /// A form without the token of its session.
    WrongFormToken,
    /// A form of a session that has ended.
    SessionOver,
    /// The body of a `POST` is not a form.
    NotAForm,
    /// The body of a `POST` is too large, or broke off.
    FormTooLarge,
    /// The body of a `POST` did not arrive in time.
    FormTooSlow,
}

impl Refusal {
    /// The word for it in the log.
    pub(super) fn code(self) -> &'static str {
        match self {
            Refusal::BadRequest => "bad_request",
            Refusal::NoSuchSignIn => "no_such_sign_in",
            Refusal::SignInOver => "sign_in_over",
            Refusal::OtherProvider => "other_provider",
            Refusal::ProviderSaidNo => "provider_error",
            Refusal::CodeRefused => "code_refused",
            Refusal::TokenRefused => "id_token_refused",
            Refusal::OtherTenant => "other_idp_tenant",
            Refusal::NoUserKey => "no_user_key",
            Refusal::ProviderUnavailable => "provider_unavailable",
            Refusal::TooManyWaiting => "too_many_waiting",
            Refusal::TooManyCodes(_) => "too_many_codes",
            Refusal::TooManySessions => "too_many_sessions",
            Refusal::OtherOrigin => "other_origin",
            Refusal::WrongFormToken => "wrong_form_token",
            Refusal::SessionOver => "session_over",
            Refusal::NotAForm => "not_a_form",
            Refusal::FormTooLarge => "form_too_large",
            Refusal::FormTooSlow => "form_too_slow",
        }
    }

    pub(super) fn status(self) -> StatusCode {
        match self {
            Refusal::BadRequest
            | Refusal::SignInOver
            | Refusal::OtherProvider
            | Refusal::ProviderSaidNo
            | Refusal::CodeRefused
            | Refusal::TokenRefused => StatusCode::BAD_REQUEST,
            Refusal::NoSuchSignIn => StatusCode::NOT_FOUND,
            Refusal::OtherTenant
            | Refusal::NoUserKey
            | Refusal::OtherOrigin
            | Refusal::WrongFormToken
            | Refusal::SessionOver => StatusCode::FORBIDDEN,
            Refusal::ProviderUnavailable
            | Refusal::TooManyWaiting
            | Refusal::TooManyCodes(_)
            | Refusal::TooManySessions => StatusCode::SERVICE_UNAVAILABLE,
            Refusal::NotAForm => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Refusal::FormTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Refusal::FormTooSlow => StatusCode::REQUEST_TIMEOUT,
        }
    }

    /// Whether the sign-in can go on when the browser asks for the same address again: there was no
    /// place in a queue, and the code was not sent. After any other refusal the code may have been
    /// sent, or a second try would end in the same way.
    pub(super) fn leaves_the_sign_in(self) -> bool {
        matches!(self, Refusal::TooManyWaiting | Refusal::TooManyCodes(_))
    }

    fn says(self) -> &'static str {
        match self {
            Refusal::BadRequest => "The address is not complete, or it is too long.",
            Refusal::NoSuchSignIn => "There is no sign-in of this name here.",
            Refusal::SignInOver => {
                "This sign-in is over, or it was started in another browser. Please sign in again."
            }
            Refusal::OtherProvider => {
                "The answer did not come from the provider that was asked. Nobody was signed in. \
                 Please sign in again."
            }
            Refusal::ProviderSaidNo => {
                "The identity provider ended the sign-in with an error. You can try again."
            }
            Refusal::CodeRefused => {
                "The identity provider did not confirm the sign-in. Please sign in again."
            }
            Refusal::TokenRefused => {
                "What the identity provider said about you could not be checked. Nobody was signed \
                 in. If this happens again, tell the people who run this server."
            }
            Refusal::OtherTenant => {
                "Your account is of another company at this identity provider. You cannot \
                 sign in here with it."
            }
            Refusal::NoUserKey => {
                "The identity provider does not name you in the way this server needs. The people \
                 who run it have to change a setting."
            }
            Refusal::ProviderUnavailable => {
                "The identity provider cannot be reached now. Please try again in a moment."
            }
            Refusal::TooManyWaiting | Refusal::TooManyCodes(_) | Refusal::TooManySessions => {
                "Too many people are signing in now. Please try again in a moment."
            }
            Refusal::OtherOrigin | Refusal::WrongFormToken => {
                "This form was not sent from a page of this server that is still valid. Nothing \
                 was done. Go back to the list and try again."
            }
            Refusal::SessionOver => {
                "You are not signed in any more, so nothing was done. Please sign in again."
            }
            Refusal::NotAForm => "Only a form can be sent here.",
            Refusal::FormTooLarge => "The form is too large.",
            Refusal::FormTooSlow => "The form did not arrive in time. Nothing was done.",
        }
    }

    /// The page of the refusal.
    pub(super) fn answer(self, start: &str) -> Response {
        let mut answer = Html::new("That did not work", start)
            .raw("<p>")
            .raw(self.says())
            .raw("</p>\n<p><a href=\"")
            .text(start)
            .raw("/connect\">To the list of tools</a></p>\n")
            .answer(self.status());
        if self.status() == StatusCode::SERVICE_UNAVAILABLE {
            let seconds = match self {
                Refusal::TooManyCodes(none) => none.retry_after,
                _ => 5,
            };
            let headers = answer.headers_mut();
            headers.insert(header::RETRY_AFTER, HeaderValue::from(seconds));
        }
        answer
    }
}

/// The page of a user who is not signed in: the choice of a sign-in.
pub(super) fn choice(pages: &Pages) -> Response {
    let mut html = Html::new("Sign in", &pages.start)
        .raw("<p>Sign in with the identity provider of your company to see which tools your ")
        .raw("agents can use in your name.</p>\n<ul class=\"choice\">\n");
    for entry in &pages.entries {
        html = html
            .raw("<li><a class=\"button\" href=\"")
            .text(&sign_in_path(pages, &entry.name))
            .raw("\">Sign in with ")
            .text(&entry.name)
            .raw("</a></li>\n");
    }
    html.raw("</ul>\n").answer(StatusCode::OK)
}

/// What is known of a user's connection at a tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ToolState {
    NotConnected,
    Connected,
    SignInNeeded,
}

/// The page of the user `who`: the tools and their state, or that the state cannot be had
/// (`None`), and the way out.
pub(super) fn tools(
    pages: &Pages,
    who: &SignedIn,
    csrf: &str,
    tools: Option<Vec<(&Tool, ToolState)>>,
) -> Response {
    let mut html = Html::new("Your tools", &pages.start)
        .raw("<p>You are signed in as <strong>")
        .text(&who.shown)
        .raw("</strong> (")
        .text(who.user.key())
        .raw(") with ")
        .text(&who.entry)
        .raw(".</p>\n");
    let status = match tools {
        None => {
            html = html
                .raw("<p class=\"note\">The state of your tools cannot be shown now. Please try ")
                .raw("again in a moment.</p>\n");
            StatusCode::SERVICE_UNAVAILABLE
        }
        Some(tools) if tools.is_empty() => {
            html = html.raw("<p>There is no tool here that you could connect.</p>\n");
            StatusCode::OK
        }
        Some(tools) => {
            html = html
                .raw("<table>\n<thead><tr><th>Tool</th><th>Used for</th><th>State</th></tr>")
                .raw("</thead>\n<tbody>\n");
            for (tool, state) in tools {
                html = html
                    .raw("<tr><td>")
                    .text(&tool.provider)
                    .raw("</td><td>")
                    .text(&tool.upstreams.join(", "))
                    .raw("</td><td>")
                    .raw(match state {
                        ToolState::NotConnected => "not connected",
                        ToolState::Connected => "connected",
                        ToolState::SignInNeeded => "a new sign-in is needed",
                    })
                    .raw("</td></tr>\n");
            }
            html = html
                .raw("</tbody>\n</table>\n<p>To connect a tool, start from the link that your ")
                .raw("agent gives you.</p>\n");
            StatusCode::OK
        }
    };
    let mut answer = html
        .raw("<form method=\"post\" action=\"")
        .text(&pages.start)
        .raw("/connect/sign-out\">\n<input type=\"hidden\" name=\"csrf\" value=\"")
        .text(csrf)
        .raw("\">\n<button type=\"submit\">Sign out</button>\n</form>\n<p><a href=\"")
        .text(&sign_in_path(pages, &who.entry))
        .raw("&amp;again=1\">Sign in as someone else</a></p>\n")
        .answer(status);
    if status == StatusCode::SERVICE_UNAVAILABLE {
        let headers = answer.headers_mut();
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
    }
    answer
}

/// Where the sign-in through the entry `name` begins. A name needs no encoding.
fn sign_in_path(pages: &Pages, name: &str) -> String {
    format!("{}/connect/sign-in?with={name}", pages.start)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// All that means something in HTML is escaped, for an element and for an attribute, and what
    /// cannot be seen is shown.
    #[test]
    fn text_is_escaped() {
        let page = Html(String::new()).text("<b a=\"1\" b='2'>&amp;\u{202e}\n\u{200b}ü");
        assert_eq!(
            page.0,
            "&lt;b a=&quot;1&quot; b=&#39;2&#39;&gt;&amp;amp;\u{fffd}\u{fffd}\u{fffd}ü"
        );
    }
}
