use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};

/// A refusal: a status and, for some, a TLS-encoded body (a delivery's `409` names the devices).
#[derive(Debug)]
pub struct Refusal(pub StatusCode, pub Vec<u8>);

pub type Res<T> = Result<T, Refusal>;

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
        if self.0 == StatusCode::SERVICE_UNAVAILABLE {
            return (self.0, [(axum::http::header::RETRY_AFTER, "1")], self.1).into_response();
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
                ) => return refuse(StatusCode::SERVICE_UNAVAILABLE),
                Some(NotFound) => return refuse(StatusCode::NOT_FOUND),
                _ => {}
            }
        }
        // Murmur writing the same file meanwhile (a catch-up, a snapshot) past the busy timeout: later too.
        if matches!(
            error.sqlite_error_code(),
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
        ) {
            return refuse(StatusCode::SERVICE_UNAVAILABLE);
        }
        refuse(StatusCode::INTERNAL_SERVER_ERROR)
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
            Conflict::Full => StatusCode::INSUFFICIENT_STORAGE,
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
}
