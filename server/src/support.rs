//! Help (spec 4): what a phone tells the operator about the app, by a random install id (`Yo-Install`), never by
//! the account and never signed: messages to the operator and their thread, reports of users, crash and error
//! reports. Messages are plain text to the hub, not end-to-end encrypted (spec 4). A test robot's (`robot_ranges`)
//! are answered `204` and dropped.

use crate::db::Install;
use crate::error::{refuse, Res};
use crate::request::{bad, header, Hubs, Peer};
use crate::{blobs, now_ms, Hub};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use bytes::Bytes;
use oyip::{decode, encode, net::api};

/// The stray table `support_report`: a user's report (`crate::murmur::STRAY_SCHEMAS`).
pub(crate) const SUPPORT_REPORT_SCHEMA: &str = "\
CREATE TABLE IF NOT EXISTS support_report(id TEXT PRIMARY KEY, reporter TEXT, reported_id TEXT, reason INTEGER, created_at INTEGER);
CREATE INDEX IF NOT EXISTS support_report_idx0 ON support_report(reported_id,id);
";

/// The request's install id: `Yo-Install`, 32 lowercase hex digits.
fn install(headers: &HeaderMap) -> Res<Install> {
    header(headers, api::HEADER_INSTALL).filter(|text| api::install_valid(text)).and_then(blobs::unhex).ok_or_else(bad)
}

/// The install id of a request and its app: an install is one app's, its thread that app's operator's.
pub(crate) fn sender(hub: &Hub, headers: &HeaderMap) -> Res<(Install, std::sync::Arc<crate::apps::App>)> {
    Ok((install(headers)?, hub.request_app(headers)?))
}

/// `POST /v1/help/report`: a user reported, for the operator to review; the reporter is the install id.
pub(crate) async fn post_report(State(hub): Hubs, peer: Peer, headers: HeaderMap, body: Bytes) -> Res<StatusCode> {
    if hub.robot(peer.0, &headers) {
        return Ok(StatusCode::NO_CONTENT);
    }
    let request: api::Report = decode(&body)?;
    if !(api::REPORT_SPAM..=api::REPORT_OTHER).contains(&request.reason) {
        return Err(bad());
    }
    let (install, app) = sender(&hub, &headers)?;
    // Whether the reported user exists, as the mesh has it now: not "no such user" for a new one, and no report kept
    // for an account deleted meanwhile (its cleanup has run). Another app's account is none.
    hub.db.fresh().await?;
    if hub.db.app_of_user(&request.user_id)?.as_deref() != Some(app.name()) {
        return Err(refuse(StatusCode::NOT_FOUND));
    }
    if !hub.db.report(&install, &request.user_id, request.reason, now_ms()).await? {
        return Err(refuse(StatusCode::NOT_FOUND));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /v1/help/messages`: a message to the operator. `429`: the day's are used up, or the thread is full.
pub(crate) async fn post_message(State(hub): Hubs, peer: Peer, headers: HeaderMap, body: Bytes) -> Res<StatusCode> {
    if hub.robot(peer.0, &headers) {
        return Ok(StatusCode::NO_CONTENT);
    }
    let request: api::Feedback = decode(&body)?;
    let (text, app_version) = request.check().map_err(|_| bad())?;
    let (install, app) = sender(&hub, &headers)?;
    hub.db.support_message(app.name(), &install, text, app_version, now_ms()).await?.done()?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v1/help/messages`: the install's thread with the operator, empty before its first message.
pub(crate) async fn get_messages(State(hub): Hubs, headers: HeaderMap) -> Res<Vec<u8>> {
    let (install, app) = sender(&hub, &headers)?;
    // What it or the operator wrote through another node is here too.
    hub.db.fresh().await?;
    Ok(encode(&hub.db.support_thread(app.name(), &install)?))
}

/// `POST /v1/help/read`: the operator's answers read, up to an id.
pub(crate) async fn post_read(State(hub): Hubs, headers: HeaderMap, body: Bytes) -> Res<StatusCode> {
    let install = install(&headers)?;
    let request: api::SupportRead = decode(&body)?;
    if request.through > i64::MAX as u64 {
        return Err(bad());
    }
    let app = hub.request_app(&headers)?;
    hub.db.support_read(Some(app.name()), &install, true, request.through, now_ms()).await?;
    Ok(StatusCode::NO_CONTENT)
}

impl crate::murmur::Store {
    pub(crate) async fn store_report(
        &self,
        install: &Install,
        user: &oyip::UserId,
        reason: u8,
        now: u64,
    ) -> rusqlite::Result<()> {
        let value = serde_json::json!({"reporter":blobs::hex(install),"reported_id":blobs::hex(user),"reason":reason,"created_at":now});
        let id = format!("{}/{}/{now}/{reason}", blobs::hex(user), blobs::hex(install));
        self.handle
            .put_stray("support_report", murmur::Row { id, value: value.to_string(), blob: None }, &[])
            .await
            .map_err(crate::murmur::sql_err)
    }

    pub(crate) async fn clear_reports(&self, user: &oyip::UserId) -> rusqlite::Result<()> {
        let params = [blobs::hex(user).into()];
        loop {
            let page = self
                .handle
                .query_stray("support_report", "reported_id=?", &params, "id", 128, &[])
                .await
                .map_err(crate::murmur::sql_err)?;
            if page.rows.is_empty() {
                return crate::db::cleared(page.complete);
            }
            for row in page.rows {
                self.delete_found("support_report", &row.id).await?;
            }
        }
    }
}
