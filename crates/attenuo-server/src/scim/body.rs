//! The body of a call for a group (ADR-0045 section 8). It can hold as many members as
//! `[admin_ui.scim] max_members` allows, which is about 100 MB at the largest setting.
//!
//! **All long bodies share a bound.** A body above [`BODY_LIMIT`] takes its part of it before its
//! first byte is read, by what `Content-Length` says, or as a full one without that header. The bound
//! is two full bodies ([`LongBodies`]). A body for which there is no room waits, for as long as a
//! body may take to arrive. Once it has room, it has as long again to arrive, so that the wait is
//! not taken for a slow body. The request timeout bounds the two together. It gives its part back when
//! it is dropped, and the call keeps it until it ends.
//!
//! **The bound is on memory, and not on text.** A call takes more memory than its text, and at two
//! moments. While the text is read, there is the text, a copy of it when a long name has an escape,
//! or the ids of its members ([`MEMORY_OF_TEXT`]). When the store works on the ids, the text is gone,
//! and each id takes [`MEMORY_OF_ID`] or [`MEMORY_OF_MOST_IDS`] with what the store reads of its
//! account. A call has at most [`ScimLimits::most_ids`](super::limits::ScimLimits::most_ids) of them.
//! A long body takes the larger one of the two. These numbers were measured on SQLite at the default
//! and at the largest caps, with bodies made to take the most. An account with the longest names that
//! can be stored takes more, and only the accounts that are there do.
//!
//! **A short body never waits**, so a removal of one person is not held up by a long list.
//!
//! The bytes are copied once, from the frames of the connection into one buffer of the size that
//! the body has.

use std::sync::Arc;
use std::time::Duration;

use axum::http::{header, request, StatusCode};
use futures_util::StreamExt;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use super::{ScimError, BODY_LIMIT};
use crate::error::ApiError;
use crate::limits::{is_body_timeout, BodyDeadline};
use crate::routes::extract::body_refused;

/// The bytes of memory for one byte of text while it is read. Measured: up to 2.3.
const MEMORY_OF_TEXT: usize = 3;

/// The bytes of memory for an id in the store, with its account. Measured: 770.
const MEMORY_OF_ID: usize = 800;

/// The same as the mean of a call that names as many as it can: most of them have no account.
/// Measured: 335 to 435.
const MEMORY_OF_MOST_IDS: usize = 450;

/// The least bytes of text for an id: its 36 characters, two quotes and a comma.
const TEXT_OF_ID: usize = 39;

/// The memory for the calls with a long body that are served at once.
pub(crate) struct LongBodies {
    /// Most bytes of the text of one body.
    limit: usize,
    /// Most ids in one call.
    most_ids: usize,
    free: Arc<Semaphore>,
}

/// A body that was read, with its part of the bound.
pub(crate) struct ReadBody {
    bytes: Vec<u8>,
    held: Held,
}

/// The part of the bound that a body took. It is given back when this is dropped.
pub(crate) struct Held(#[allow(dead_code)] Option<OwnedSemaphorePermit>);

impl ReadBody {
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Drop the bytes, and keep their part of the bound: what was read of them is in memory still.
    pub(crate) fn into_held(self) -> Held {
        self.held
    }
}

impl LongBodies {
    /// Room for two bodies of `limit` bytes, each with at most `most_ids` ids.
    pub(crate) fn new(limit: usize, most_ids: usize) -> Self {
        let mut long = Self {
            limit,
            most_ids,
            free: Arc::new(Semaphore::new(0)),
        };
        let two = long.memory(limit).saturating_mul(2);
        long.free = Arc::new(Semaphore::new(two.min(Semaphore::MAX_PERMITS)));
        long
    }

    /// The bytes of memory that a call with `text` bytes can take.
    pub(crate) fn memory(&self, text: usize) -> usize {
        let ids = (text / TEXT_OF_ID).saturating_mul(MEMORY_OF_ID);
        let in_the_store = ids.min(self.most_ids.saturating_mul(MEMORY_OF_MOST_IDS));
        text.saturating_mul(MEMORY_OF_TEXT).max(in_the_store)
    }

    /// How many bytes of memory are free now.
    #[cfg(test)]
    pub(crate) fn free(&self) -> usize {
        self.free.available_permits()
    }

    /// Take the memory for a body of `text` bytes from the bound.
    ///
    /// # Errors
    ///
    /// 503 when they are not free within `wait`.
    pub(crate) async fn take(
        &self,
        text: usize,
        wait: Duration,
    ) -> Result<OwnedSemaphorePermit, ScimError> {
        let full = || {
            ScimError::from(
                ApiError::new(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "temporarily_unavailable",
                    "other calls with a long body are in progress; retry later",
                )
                .with_retry_after(1),
            )
        };
        let permits = u32::try_from(self.memory(text)).map_err(|_| full())?;
        let taken = Arc::clone(&self.free).acquire_many_owned(permits);
        match tokio::time::timeout(wait, taken).await {
            Ok(Ok(permit)) => Ok(permit),
            Ok(Err(_)) | Err(_) => Err(full()),
        }
    }

    /// [`take`](Self::take) for the body of the request with `parts`, whose time begins again then.
    async fn room(
        &self,
        parts: &request::Parts,
        text: usize,
        wait: Duration,
    ) -> Result<OwnedSemaphorePermit, ScimError> {
        let taken = self.take(text, wait).await?;
        if let Some(deadline) = parts.extensions.get::<BodyDeadline>() {
            deadline.begin_again(wait);
        }
        Ok(taken)
    }

    /// Read `body` to its end, the body of the request with `parts`. `wait` is how long a body may
    /// take to arrive.
    ///
    /// # Errors
    ///
    /// 413 for a body above the limit, 408 for one that does not arrive in time, 400 for one that
    /// breaks off, and 503 when there is no room for a long one.
    pub(crate) async fn read(
        &self,
        parts: &request::Parts,
        body: axum::body::Body,
        wait: Duration,
    ) -> Result<ReadBody, ScimError> {
        let too_large = || ScimError::from(body_refused(false, true));
        let size = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<usize>().ok());
        if size.is_some_and(|size| size > self.limit) {
            return Err(too_large());
        }
        let mut held = match size {
            Some(size) if size > BODY_LIMIT => Some(self.room(parts, size, wait).await?),
            _ => None,
        };
        // How much may be read now.
        let mut room = if held.is_some() {
            size.unwrap_or(BODY_LIMIT)
        } else {
            BODY_LIMIT
        };
        let mut bytes = Vec::with_capacity(size.unwrap_or(0));
        let mut frames = body.into_data_stream();
        while let Some(frame) = frames.next().await {
            let frame = frame.map_err(|e| {
                tracing::debug!(error = %e, "the body of a SCIM call could not be read");
                ScimError::from(body_refused(is_body_timeout(&e), false))
            })?;
            if bytes.len() + frame.len() > room {
                if held.is_some() {
                    return Err(too_large());
                }
                // Its size is not known: it can become a full one.
                held = Some(self.room(parts, self.limit, wait).await?);
                room = self.limit;
                if bytes.len() + frame.len() > room {
                    return Err(too_large());
                }
                bytes.reserve_exact(room - bytes.len());
            }
            bytes.extend_from_slice(&frame);
        }
        Ok(ReadBody {
            bytes,
            held: Held(held),
        })
    }
}

#[cfg(test)]
#[path = "body_tests.rs"]
mod tests;
