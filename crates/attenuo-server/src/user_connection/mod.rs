//! The logins that users left at the tools behind attenuo, in use (ADR-0046 section 8). **No
//! server uses this yet**: every setting of the second step is refused at start.
//!
//! - `settings.rs`: what decides where a login may go, and its digest.
//! - `kept.rs`: what is stored beside a token, and when a connection ends by its age.
//! - `memory.rs`: the access tokens, the closed entries and the place of each connection.
//! - `refresh.rs`: one refresh at a time, and what the answers of the tool and of the store mean.
//! - `source.rs`: what the proxy asks.
//! - `under_way.rs`: the refreshes that run now in the whole server, so that a connection has one
//!   at most and a stop can wait for them.
//!
//! The rows are those of [`attenuo_audit::UserConnectionsIn`], and the requests to a tool those of
//! [`crate::upstream_provider`]. A token belongs to one tenant, provider, issuer and user key, and
//! goes only to the origin that its settings name. An access token is in memory alone.

mod kept;
mod memory;
mod refresh;
mod settings;
mod source;
mod under_way;

pub(crate) use kept::{ends_at, Kept};
pub(crate) use memory::{ClosedToken, Connections, Life, Opening, Place, Who};
pub(crate) use settings::{ProviderSettings, Settings};
pub(crate) use source::Links;
pub(crate) use under_way::UnderWay;
