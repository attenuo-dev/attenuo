//! Whose requests to a server timed out since it last answered one (ADR-0046 section 4): a token
//! broker ([`crate::user_exchange`]) or a tool at which users signed in
//! ([`crate::user_connection`]). The time-outs of one user say nothing about the server, since it
//! may hang for that user only. Those of two do, and then it is paused for everyone.

/// Whose requests timed out since the last answer. The first user is enough to tell whether there
/// was a second. `U` is what a source knows a user by.
#[derive(Default, PartialEq)]
pub(crate) enum Unanswered<U> {
    #[default]
    NoUser,
    OneUser(U),
    SeveralUsers,
}

impl<U: Clone + PartialEq> Unanswered<U> {
    /// With one more request, of `user`.
    pub(crate) fn and(self, user: &U) -> Self {
        match self {
            Self::NoUser => Self::OneUser(user.clone()),
            Self::OneUser(first) if first == *user => Self::OneUser(first),
            Self::OneUser(_) | Self::SeveralUsers => Self::SeveralUsers,
        }
    }
}
