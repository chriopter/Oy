use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

/// A refusal: a status and, for some, a TLS-encoded body (a delivery's `409` names the devices).
#[derive(Debug)]
pub struct Refusal(pub StatusCode, pub Vec<u8>);

pub type Res<T> = Result<T, Refusal>;

/// Why an answer is a `5xx`, a fixed list: counted per hour as `http-5xx:REASON` beside `http-5xx` (`request::counted`),
/// so the operator finds the cause. Nothing of who asked or what for.
pub(crate) const REASONS: [&str; 20] = [
    // None named here.
    "other",
    // The database failed.
    "database",
    // Murmur writing the same file for longer than the busy timeout.
    "database-busy",
    // No majority, the leader or a holder out of reach, an election.
    "mesh",
    // This node is behind the others, or has not heard yet of what another one knows.
    "behind",
    // This node leaves the mesh, or its Murmur node stopped.
    "leaving",
    // An app only another node serves yet.
    "app-unknown",
    // One address has all its places for bodies.
    "busy-address",
    // The hub's places for bodies are taken.
    "busy",
    // The writer of deliveries is behind.
    "writer",
    // The same upload is under way or not done.
    "upload",
    // A file of a photo or video.
    "file",
    // Too many links open.
    "links",
    // Something made or stored here does not hold (a key, a proof, a group), or a handler broke.
    "internal",
    // `507`: the recipient's inbox, the account's storage pages, the app's total, the room for media, the disk.
    "inbox-full",
    "pages-full",
    "app-full",
    "media-full",
    "disk-full",
    // A service's web call.
    "service",
];

/// The reason (its place in `REASONS`) in an answer's extensions, for `request::counted`: never sent.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) struct Reason(pub(crate) usize);

impl Reason {
    pub(crate) fn named(name: &[u8]) -> Reason {
        Reason(REASONS.iter().position(|reason| reason.as_bytes() == name).unwrap_or(0))
    }
}

/// A `5xx` and why. The reason stands in the refusal's body until it is answered, which takes it out: a client gets
/// the empty body it always did.
pub(crate) fn failed(status: StatusCode, reason: &'static str) -> Refusal {
    debug_assert!(status.is_server_error() && REASONS.contains(&reason), "{status} {reason}");
    Refusal(status, reason.as_bytes().to_vec())
}

/// The same for a middleware's bare status, its headers as they were.
pub(crate) fn failed_bare(status: StatusCode, reason: &'static str) -> Response {
    let mut response = status.into_response();
    response.extensions_mut().insert(Reason::named(reason.as_bytes()));
    response
}

pub fn refuse(status: StatusCode) -> Refusal {
    Refusal(status, Vec::new())
}

/// `429` naming its limit (spec 4.1) in the body, and the seconds until a token as `Retry-After` where known.
pub fn limited(scope: &str, wait_ms: Option<u64>) -> Refusal {
    let body = match wait_ms {
        Some(ms) => format!("{scope} {}", ms.div_ceil(1000).max(1)),
        None => scope.to_owned(),
    };
    Refusal(StatusCode::TOO_MANY_REQUESTS, body.into_bytes())
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        if self.0.is_server_error() {
            let mut response = match self.0 {
                StatusCode::SERVICE_UNAVAILABLE => {
                    (self.0, [(axum::http::header::RETRY_AFTER, "1")], Vec::new()).into_response()
                }
                status => (status, Vec::new()).into_response(),
            };
            response.extensions_mut().insert(Reason::named(&self.1));
            return response;
        }
        let body = String::from_utf8_lossy(&self.1).into_owned();
        if let Some(seconds) =
            body.split_once(' ').map(|(_, s)| s.to_owned()).filter(|_| self.0 == StatusCode::TOO_MANY_REQUESTS)
        {
            return (self.0, [(axum::http::header::RETRY_AFTER, seconds)], self.1).into_response();
        }
        (self.0, self.1).into_response()
    }
}

impl From<rusqlite::Error> for Refusal {
    fn from(error: rusqlite::Error) -> Self {
        eprintln!("oy: database: {error}");
        if let rusqlite::Error::ToSqlConversionFailure(cause) = &error {
            use std::io::ErrorKind::*;
            // The mesh's "later": no majority (`TimedOut`: the outcome is unknown, the write may still be
            // committed), a holder or the leader out of reach, an election or a full write queue that outlasted
            // Murmur's own retries (`WouldBlock`, `ResourceBusy`), a peer that does not know this node yet
            // (`PermissionDenied` on a running node's call, oy14/murmur-api-final.md).
            match cause.downcast_ref::<std::io::Error>().map(|e| e.kind()) {
                Some(
                    NotConnected | TimedOut | ConnectionReset | ConnectionRefused | ConnectionAborted | BrokenPipe
                    | UnexpectedEof | WouldBlock | ResourceBusy | PermissionDenied,
                ) => return failed(StatusCode::SERVICE_UNAVAILABLE, "mesh"),
                Some(NotFound) => return refuse(StatusCode::NOT_FOUND),
                _ => {}
            }
        }
        // Murmur writing the same file meanwhile (a catch-up, a snapshot) past the busy timeout: later too.
        if matches!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
        ) {
            return failed(StatusCode::SERVICE_UNAVAILABLE, "database-busy");
        }
        failed(StatusCode::INTERNAL_SERVER_ERROR, "database")
    }
}

/// A write the database refused: `410` a device gone, `429` a support thread full, `507` an app at its total, `403` an
/// admit token gone, else `409`.
impl From<crate::db::Conflict> for Refusal {
    fn from(conflict: crate::db::Conflict) -> Self {
        use crate::db::Conflict;
        refuse(match conflict {
            Conflict::DeviceGone => StatusCode::GONE,
            Conflict::SupportFull => StatusCode::TOO_MANY_REQUESTS,
            Conflict::Full => return failed(StatusCode::INSUFFICIENT_STORAGE, "app-full"),
            Conflict::AdmitGone => StatusCode::FORBIDDEN,
            Conflict::DeviceLimit => return Refusal(StatusCode::CONFLICT, b"device_limit".to_vec()),
            _ => StatusCode::CONFLICT,
        })
    }
}

impl From<oyip::Error> for Refusal {
    fn from(_: oyip::Error) -> Self {
        refuse(StatusCode::BAD_REQUEST)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::ErrorKind::*;

    #[test]
    fn mesh_errors_keep_their_http_semantics() {
        for (kind, status) in [
            (NotConnected, 503),
            (TimedOut, 503),
            (ConnectionReset, 503),
            (ConnectionRefused, 503),
            (ConnectionAborted, 503),
            (BrokenPipe, 503),
            (UnexpectedEof, 503),
            (WouldBlock, 503),
            (ResourceBusy, 503),
            (PermissionDenied, 503),
            (NotFound, 404),
            (Other, 500),
        ] {
            let error = crate::murmur::sql_err(std::io::Error::from(kind));
            let response = Refusal::from(error).into_response();
            assert_eq!(response.status(), status);
            assert_eq!(
                response.headers().get("retry-after").and_then(|h| h.to_str().ok()),
                (status == 503).then_some("1")
            );
        }
        let busy = rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY), None);
        assert_eq!(Refusal::from(busy).into_response().status(), 503);
    }

    #[tokio::test]
    async fn a_reason_is_kept_for_the_count_and_never_sent() {
        for (refusal, reason) in [
            (failed(StatusCode::SERVICE_UNAVAILABLE, "writer"), "writer"),
            (failed(StatusCode::INSUFFICIENT_STORAGE, "inbox-full"), "inbox-full"),
            (refuse(StatusCode::INTERNAL_SERVER_ERROR), "other"),
            (Refusal::from(crate::murmur::sql_err(std::io::Error::from(TimedOut))), "mesh"),
            (Refusal::from(crate::murmur::sql_err(std::io::Error::from(Other))), "database"),
        ] {
            let response = refusal.into_response();
            assert_eq!(response.extensions().get::<Reason>().map(|r| REASONS[r.0]), Some(reason));
            assert!(axum::body::to_bytes(response.into_body(), 64).await.unwrap().is_empty(), "{reason}: not sent");
        }
        let conflict = Refusal(StatusCode::CONFLICT, b"vault".to_vec()).into_response();
        assert!(conflict.extensions().get::<Reason>().is_none());
        assert_eq!(&axum::body::to_bytes(conflict.into_body(), 64).await.unwrap()[..], b"vault");
    }
}
