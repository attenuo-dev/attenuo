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
use super::signed_in::Link;
use super::{Pages, Tool, FORM_SETTINGS, FORM_TOKEN};
use crate::oidc_client::places::NoPlace;
use crate::upstream_provider::{self, Secret};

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

    /// Who is signed in.
    fn who(self, who: &SignedIn) -> Self {
        self.raw("<p>You are signed in as <strong>")
            .text(&who.shown)
            .raw("</strong> (")
            .text(who.user.key())
            .raw(") with ")
            .text(&who.entry)
            .raw(".</p>\n")
    }

    /// Where the user can end a login at the tool: the rest of a paragraph.
    fn where_to_end(self, tool: &Tool) -> Self {
        self.raw("You can end it in the settings of your account at <strong>")
            .text(&tool.client.host())
            .raw("</strong>, where the apps are that may use it.</p>\n")
    }

    /// The way to the list of tools.
    fn list_link(self, pages: &Pages) -> Self {
        self.raw("<p><a href=\"")
            .text(&pages.start)
            .raw("/connect\">To the list of tools</a></p>\n")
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
    /// The `e` of a link is none that was made here, and nobody is signed in.
    LinkOver,
    /// No upstream uses a tool of this name.
    NoSuchTool,
    /// The flow is over, was taken before, or is not one of this browser and page session.
    FlowOver,
    /// The answer is not that of the tool that was asked.
    OtherTool,
    /// The tool answered with an error.
    ToolSaidNo,
    /// The settings of the tool are other ones than those the user agreed to.
    SettingsChanged,
    /// As many codes are being sent to the tool as may be, and this one did not get a turn.
    TooManyAtTool,
    /// The place of the connection did not come free in time.
    ConnectionBusy,
    /// The store or the keys cannot be had, or this node does not lead any more.
    NotReady,
    /// The same, for a disconnect, or the tenant is not served any more by the state it began in.
    NotDisconnected,
    /// As many disconnects of this connection are at work as may be.
    DisconnectUnderWay,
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
            Refusal::LinkOver => "link_over",
            Refusal::NoSuchTool => "no_such_tool",
            Refusal::FlowOver => "flow_over",
            Refusal::OtherTool => "other_tool",
            Refusal::ToolSaidNo => "tool_error",
            Refusal::SettingsChanged => "settings_changed",
            Refusal::TooManyAtTool => "too_many_codes_at_tool",
            Refusal::ConnectionBusy => "connection_busy",
            Refusal::NotReady => "not_ready",
            Refusal::NotDisconnected => "not_disconnected",
            Refusal::DisconnectUnderWay => "disconnect_under_way",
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
            | Refusal::TokenRefused
            | Refusal::LinkOver
            | Refusal::FlowOver
            | Refusal::OtherTool
            | Refusal::ToolSaidNo => StatusCode::BAD_REQUEST,
            Refusal::NoSuchSignIn | Refusal::NoSuchTool => StatusCode::NOT_FOUND,
            Refusal::SettingsChanged => StatusCode::CONFLICT,
            Refusal::OtherTenant
            | Refusal::NoUserKey
            | Refusal::OtherOrigin
            | Refusal::WrongFormToken
            | Refusal::SessionOver => StatusCode::FORBIDDEN,
            Refusal::ProviderUnavailable
            | Refusal::TooManyWaiting
            | Refusal::TooManyCodes(_)
            | Refusal::TooManySessions
            | Refusal::TooManyAtTool
            | Refusal::ConnectionBusy
            | Refusal::NotReady
            | Refusal::NotDisconnected
            | Refusal::DisconnectUnderWay => StatusCode::SERVICE_UNAVAILABLE,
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
            Refusal::LinkOver => {
                "This link is no longer valid. Go back to your agent and let it try again: it gets \
                 a new link."
            }
            Refusal::NoSuchTool => "There is no tool of this name here that you could connect.",
            Refusal::FlowOver => {
                "This sign-in at the tool is over, or it was started in another browser or by \
                 someone else. Nothing was connected. Please start again."
            }
            Refusal::OtherTool => {
                "The answer did not come from the tool that was asked. Nothing was connected. \
                 Please start again."
            }
            Refusal::ToolSaidNo => {
                "The tool ended the sign-in with an error, or you did not agree there. Nothing was \
                 connected. You can start again."
            }
            Refusal::SettingsChanged => {
                "The settings of this tool were changed while you signed in. Nothing was \
                 connected. Please start again."
            }
            Refusal::TooManyAtTool => {
                "Too many people are connecting this tool now. Nothing was sent to the tool. Please \
                 start again in a moment."
            }
            Refusal::ConnectionBusy => {
                "This connection is being used or changed at the moment. Nothing was sent to the \
                 tool. Please start again in a moment."
            }
            Refusal::NotReady => {
                "A sign-in cannot be stored now, so nothing was sent to the tool. Please start \
                 again in a moment."
            }
            Refusal::NotDisconnected => {
                "Your connections cannot be read or changed now. Please look at the list of tools \
                 in a moment, and try again if the tool is still connected there."
            }
            Refusal::DisconnectUnderWay => {
                "This server is ending your connection to this tool already. Please look at the \
                 list of tools in a moment, and try again if the tool is still connected there."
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

/// The page of a user who is not signed in: the choice of a sign-in, which goes on to `link`.
pub(super) fn choice(pages: &Pages, link: Option<&Link>) -> Response {
    let mut html = Html::new("Sign in", &pages.start)
        .raw("<p>Sign in with the identity provider of your company to see which tools your ")
        .raw("agents can use in your name.</p>\n<ul class=\"choice\">\n");
    for entry in &pages.entries {
        html = html
            .raw("<li><a class=\"button\" href=\"")
            .text(&sign_in_path(pages, &entry.name))
            .text(&onward_query(link))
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
    /// The settings of the tool are other ones than those of the sign-in.
    SettingsChanged,
}

/// What the page says of the account that the user has at the tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Account {
    /// There is no login, or it cannot be read now.
    Unknown,
    /// The tool named none.
    NotNamed,
    /// Its name, text from outside.
    Named(String),
}

/// The page of the user `who`: the tools and their state, or that the state cannot be had
/// (`None`), and the way out.
pub(super) fn tools(
    pages: &Pages,
    who: &SignedIn,
    csrf: &str,
    tools: Option<Vec<(&Tool, ToolState, Account)>>,
) -> Response {
    let mut html = Html::new("Your tools", &pages.start).who(who);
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
                .raw("<table>\n<thead><tr><th>Tool</th><th>Used for</th><th>State</th>")
                .raw("<th>Account at the tool</th><th>Change</th></tr></thead>\n<tbody>\n");
            for (tool, state, account) in tools {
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
                        ToolState::SettingsChanged => {
                            "a new sign-in is needed, because the settings of the tool changed"
                        }
                    })
                    .raw("</td><td>");
                html = match account {
                    Account::Unknown => html,
                    Account::NotNamed => html.raw("not named by the tool"),
                    Account::Named(name) => html.text(&name),
                };
                html = html.raw("</td><td>");
                if state != ToolState::NotConnected {
                    html = html
                        .raw("<a href=\"")
                        .text(&pages.start)
                        .raw("/connect/to/")
                        .text(&tool.provider)
                        .raw("\">Sign in again</a>\n<form method=\"post\" action=\"")
                        .text(&pages.start)
                        .raw("/connect/disconnect/")
                        .text(&tool.provider)
                        .raw("\">\n<input type=\"hidden\" name=\"csrf\" value=\"")
                        .text(csrf)
                        .raw("\">\n<button type=\"submit\">Disconnect ")
                        .text(&tool.provider)
                        .raw("</button>\n</form>\n");
                }
                html = html.raw("</td></tr>\n");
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

/// `link` as more parameters of [`sign_in_path`].
fn onward_query(link: Option<&Link>) -> String {
    link.map(|link| format!("&{}", link.query()))
        .unwrap_or_default()
}

/// The page of a link that is damaged, over, or was made before a restart or a takeover.
pub(super) fn link_over(pages: &Pages, who: &SignedIn) -> Response {
    Html::new("This link is no longer valid", &pages.start)
        .who(who)
        .raw("<p>Nothing was started. Go back to your agent and let it try again: it gets a new ")
        .raw("link.</p>\n")
        .list_link(pages)
        .answer(StatusCode::BAD_REQUEST)
}

/// The page of a link that was made for another user than `who`. It does not say for whom.
pub(super) fn for_someone_else(pages: &Pages, who: &SignedIn, link: Option<&Link>) -> Response {
    Html::new("This link was made for someone else", &pages.start)
        .who(who)
        .raw("<p>Nothing was started. If somebody sent you this link, do not use it. If it is ")
        .raw("from your own agent, sign in as the user the agent works for.</p>\n<p><a href=\"")
        .text(&sign_in_path(pages, &who.entry))
        .raw("&amp;again=1")
        .text(&onward_query(link))
        .raw("\">Sign in as someone else</a></p>\n")
        .list_link(pages)
        .answer(StatusCode::FORBIDDEN)
}

/// How the user came to the consent page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum From {
    /// With a link that fits.
    Link,
    /// Without one.
    Nowhere,
    /// The settings are other ones than those of the page whose button was used.
    Changed,
}

/// The page on which the user `who` agrees to connect `tool`. Nothing has been started.
pub(super) fn consent(
    pages: &Pages,
    tool: &Tool,
    who: &SignedIn,
    csrf: &str,
    from: From,
) -> Response {
    let mut html = Html::new("Connect a tool", &pages.start).who(who);
    let status = match from {
        From::Link => StatusCode::OK,
        From::Nowhere => {
            html = html
                .raw("<p class=\"note\">You came here without a link of your agent. Your agent ")
                .raw("may work under another name than the one above, and it would not find this ")
                .raw("connection then. It is best to start from the link that your agent gives ")
                .raw("you.</p>\n");
            StatusCode::OK
        }
        From::Changed => {
            html = html
                .raw("<p class=\"note\">The settings of this tool were changed. Please read them ")
                .raw("again.</p>\n");
            StatusCode::CONFLICT
        }
    };
    html = html
        .raw("<p>You are about to connect <strong>")
        .text(&tool.provider)
        .raw("</strong> at <strong>")
        .text(&tool.client.host())
        .raw("</strong>. Sign in there with your own account.</p>\n<dl>\n<dt>What is asked ")
        .raw("for</dt><dd>");
    html = match tool.client.scopes() {
        [] => html.raw("what the tool gives without a list of scopes"),
        scopes => html.text(&scopes.join(", ")),
    };
    html = html
        .raw("</dd>\n<dt>Used for</dt><dd>")
        .text(&tool.upstreams.join(", "))
        .raw("</dd>\n</dl>\n<p>Every agent that you start can use this connection within the ")
        .raw("policy of this server, until you or an operator end it.</p>\n");
    let settings = tool.settings.digest_for(who.user.issuer());
    html.raw("<form method=\"post\" action=\"")
        .text(&pages.start)
        .raw("/connect/to/")
        .text(&tool.provider)
        .raw("\">\n<input type=\"hidden\" name=\"")
        .raw(FORM_TOKEN)
        .raw("\" value=\"")
        .text(csrf)
        .raw("\">\n<input type=\"hidden\" name=\"")
        .raw(FORM_SETTINGS)
        .raw("\" value=\"")
        .text(settings.unwrap_or_default())
        .raw("\">\n<button type=\"submit\">Connect</button>\n</form>\n<p><a href=\"")
        .text(&sign_in_path(pages, &who.entry))
        .raw("&amp;again=1\">Sign in as someone else</a></p>\n")
        .list_link(pages)
        .answer(status)
}

/// The page that goes on to the tool, at the address `to`. It is a link and no redirect: the rule
/// `form-action 'self'` holds for where the answer to a form leads too. No other page has `state`
/// in it.
pub(super) fn onward(pages: &Pages, tool: &Tool, who: &SignedIn, to: &Secret) -> Response {
    Html::new("Go on to the tool", &pages.start)
        .who(who)
        .raw("<p>Sign in at <strong>")
        .text(&tool.client.host())
        .raw("</strong> with your own account within the next 10 minutes. You come back here ")
        .raw("after it.</p>\n<p><a class=\"button\" rel=\"noreferrer\" href=\"")
        .text(to.expose())
        .raw("\">Go on to ")
        .text(&tool.provider)
        .raw("</a></p>\n")
        .list_link(pages)
        .answer(StatusCode::OK)
}

/// Why a login that a tool gave, or may have given, is not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NotKept {
    /// The tool did not take the code, so there is none.
    CodeRefused,
    /// The tool gave no answer that can be used.
    NoAnswer,
    /// The login ends soon and cannot be renewed.
    EndsSoon,
    /// The login never ends, which the entry does not allow.
    NeverEnds,
    /// The page session ended meanwhile.
    SessionOver,
    /// The record could not be written.
    NotRecorded,
    /// The store did not take it, or does not say whether it did.
    NotStored,
}

impl std::convert::From<upstream_provider::NotKept> for NotKept {
    fn from(why: upstream_provider::NotKept) -> Self {
        match why {
            upstream_provider::NotKept::EndsSoon => NotKept::EndsSoon,
            upstream_provider::NotKept::NeverEnds => NotKept::NeverEnds,
        }
    }
}

impl NotKept {
    /// The word for it in the log.
    pub(super) fn code(self) -> &'static str {
        match self {
            NotKept::CodeRefused => "code_refused",
            NotKept::NoAnswer => "no_answer",
            NotKept::EndsSoon => "ends_soon",
            NotKept::NeverEnds => "never_ends",
            NotKept::SessionOver => "session_over",
            NotKept::NotRecorded => "not_recorded",
            NotKept::NotStored => "not_stored",
        }
    }

    fn status(self) -> StatusCode {
        match self {
            NotKept::CodeRefused => StatusCode::BAD_REQUEST,
            NotKept::NoAnswer | NotKept::EndsSoon | NotKept::NeverEnds => StatusCode::BAD_GATEWAY,
            NotKept::SessionOver => StatusCode::FORBIDDEN,
            NotKept::NotRecorded | NotKept::NotStored => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    fn says(self) -> &'static str {
        match self {
            NotKept::CodeRefused => {
                "The tool did not confirm the sign-in, so there is no new connection. You can start \
                 again."
            }
            NotKept::NoAnswer => {
                "The tool gave no answer that can be used, so there is no new connection. You can \
                 start again in a moment."
            }
            NotKept::EndsSoon => {
                "The tool gave a login that ends soon and cannot be renewed, so it was not kept. \
                 The people who run this server have to change what is asked for at the tool: many \
                 tools need the scope offline_access."
            }
            NotKept::NeverEnds => {
                "The tool gave a login that never ends, and this server does not keep one. The \
                 people who run it have to change the settings of the tool."
            }
            NotKept::SessionOver => {
                "You are not signed in here any more, so the new sign-in at the tool was not kept. \
                 Please sign in and start again."
            }
            NotKept::NotRecorded | NotKept::NotStored => {
                "The new sign-in at the tool could not be stored, so it was not kept. You can start \
                 again in a moment."
            }
        }
    }
}

/// What is left of a login that is not kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Left {
    /// There is none, or the tool ended it.
    Nothing,
    /// It may still be good at the tool.
    MayBeThere,
}

/// What became of the connection the user had before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Older {
    /// There was none.
    None,
    /// The tool gave no new login, so nothing is said of it.
    Unknown,
    /// It is there, and its login may have ended with the new one.
    MayNotWork,
    /// It has gone, or may have.
    Gone,
}

/// The page of a login that is not kept.
pub(super) fn not_kept(
    pages: &Pages,
    tool: &Tool,
    why: NotKept,
    left: Left,
    older: Older,
) -> Response {
    let mut html = Html::new("The tool is not connected", &pages.start)
        .raw("<p>")
        .raw(why.says())
        .raw("</p>\n");
    html = match older {
        Older::None | Older::Unknown => html,
        Older::MayNotWork => html
            .raw("<p>You had connected ")
            .text(&tool.provider)
            .raw(" before. That connection may not work any more.</p>\n"),
        Older::Gone => html
            .raw("<p>You had connected ")
            .text(&tool.provider)
            .raw(" before. You are not connected any more.</p>\n"),
    };
    if left == Left::MayBeThere {
        html = html
            .raw("<p>The sign-in may still be listed at the tool. ")
            .where_to_end(tool);
    }
    let mut answer = html.list_link(pages).answer(why.status());
    if why.status() == StatusCode::SERVICE_UNAVAILABLE {
        let headers = answer.headers_mut();
        headers.insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
    }
    answer
}

/// What became of the connection that a user ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Disconnected {
    /// It has gone, and the tool is asked to end the login after this answer.
    ToolIsAsked,
    /// It has gone. The tool is not asked to end the login, or it is not known yet whether it is.
    LoginMayBeThere,
    /// It has gone, and held no login any more.
    NoLogin,
    /// There was none.
    NotThere,
    /// It could not be deleted, and that is tried again.
    MayBeStored,
}

/// The page after the button of a disconnect.
pub(super) fn disconnected(pages: &Pages, tool: &Tool, what: Disconnected) -> Response {
    let title = match what {
        Disconnected::MayBeStored => "The connection is not deleted yet",
        _ => "The tool is not connected",
    };
    let html = Html::new(title, &pages.start).raw("<p>");
    let html = match what {
        Disconnected::MayBeStored => html
            .raw("No agent can use your connection to <strong>")
            .text(&tool.provider)
            .raw("</strong> now. It could not be deleted, so it may still be stored. This server ")
            .raw("tries it again until it is gone.</p>\n"),
        Disconnected::NotThere => html
            .raw("You have no connection to <strong>")
            .text(&tool.provider)
            .raw("</strong>.</p>\n"),
        _ => html
            .raw("You ended your connection to <strong>")
            .text(&tool.provider)
            .raw("</strong>. No agent can use it any more.</p>\n"),
    };
    let html = match what {
        Disconnected::ToolIsAsked => html
            .raw("<p>This server asks the tool now to end the sign-in there too. If it is still ")
            .raw("listed at the tool later, end it yourself. ")
            .where_to_end(tool),
        Disconnected::LoginMayBeThere | Disconnected::MayBeStored => html
            .raw("<p>The sign-in may still be listed at the tool. ")
            .where_to_end(tool),
        Disconnected::NoLogin | Disconnected::NotThere => html,
    };
    let status = match what {
        Disconnected::MayBeStored => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::OK,
    };
    html.list_link(pages).answer(status)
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
