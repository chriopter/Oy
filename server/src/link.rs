//! Linking a device (spec 2.5): the new device opens a link, the old one leaves a sealed bundle there, the new one
//! takes it once, each at whatever node it reaches (db/link.rs); the hub sees a link id, a time and ciphertext, and
//! keeps no id. Only on a hub that adds devices (`YO_ADD_DEVICES`); elsewhere every route is `404`.

use crate::db::LinkPut;
use crate::error::{failed, refuse, Refusal, Res};
use crate::request::{path_id, query, Auth, Hubs, Peer};
use axum::extract::Path;
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use oyip::net::{api, limits};
use std::sync::Arc;
use std::time::Duration;

/// How often a waiting `GET` looks at this node's copy: the bundle may be put in at another node.
const LOOK: Duration = Duration::from_millis(250);

/// Linking is on for the app this request names (`[apps.NAME] link`): that app; else no such route (`404`).
fn enabled(hub: &crate::Hub, headers: &HeaderMap) -> Res<Arc<crate::apps::App>> {
    let app = hub.request_app(headers)?;
    match app.config.add_devices {
        true => Ok(app),
        false => Err(refuse(StatusCode::NOT_FOUND)),
    }
}

/// `POST /v1/link`: a new link id, open `LINK_MS`. Limited per address as a registration is.
pub(crate) async fn post_link(
    axum::extract::State(hub): Hubs,
    axum::extract::ConnectInfo(peer): Peer,
    headers: HeaderMap,
    body: bytes::Bytes,
) -> Res<Response> {
    let app = enabled(&hub, &headers)?;
    hub.limit_expensive(peer, &headers)?;
    // A v2 link's key: kept only where the app has the vault, else the body is ignored as before.
    // Link v2 once the old path is off (`vault_enforce`) and for a build the vault is shown to: before, a v1 code
    // every app reads.
    let v2 = app.config.vault_enforce && crate::vault::seen(&app, &headers);
    let key = match (v2, body.is_empty()) {
        (true, false) if oyip::seal::vault::mailbox_key_usable(&body) => Some(body),
        (true, false) => return Err(refuse(StatusCode::BAD_REQUEST)),
        _ => None,
    };
    let id = hub.db.open_link(app.name(), key.as_deref(), hub.clock_ms()).await?;
    let id = id.ok_or_else(|| failed(StatusCode::SERVICE_UNAVAILABLE, "links"))?;
    // A v2 link (its key kept) answers `ID.pq`: the new device shows the v2 code; else the id as before.
    let answer = match key.is_some() {
        true => format!("{}.pq", oyip::b64(&id)),
        false => oyip::b64(&id),
    };
    Ok(answer.into_response())
}

/// `PUT /v1/link/{id}`, signed: the sealed bundle, once.
pub(crate) async fn put_link(
    axum::extract::State(hub): Hubs,
    Path(id): Path<String>,
    Auth(device, body): Auth,
) -> Res<StatusCode> {
    if !device.app.config.add_devices {
        return Err(refuse(StatusCode::NOT_FOUND));
    }
    let id: [u8; 16] = path_id(&id)?;
    if body.is_empty() || body.len() > api::MAX_LINK_BUNDLE {
        return Err(refuse(StatusCode::BAD_REQUEST));
    }
    match hub.db.answer_link(device.app.name(), &id, &body, hub.clock_ms()).await? {
        LinkPut::Done => Ok(StatusCode::NO_CONTENT),
        LinkPut::There => Err(refuse(StatusCode::CONFLICT)),
        LinkPut::Gone => Err(refuse(StatusCode::NOT_FOUND)),
    }
}

/// `GET /v1/link/{id}/key`: a v2 link's key, for the old device to check and seal to; `404` none. A link another node
/// opened just now is found after a read barrier.
pub(crate) async fn get_link_key(
    axum::extract::State(hub): Hubs,
    axum::extract::ConnectInfo(peer): Peer,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Res<Vec<u8>> {
    let app = enabled(&hub, &headers)?;
    hub.limit_anonymous(peer, &headers)?;
    let id: [u8; 16] = path_id(&id)?;
    let key = async || {
        let (app, now) = (app.clone(), hub.clock_ms());
        hub.blocking(move |hub| hub.db.link_key(app.name(), &id, now)).await?.map_err(Refusal::from)
    };
    let found = match key().await? {
        Some(found) => Some(found),
        None => {
            hub.db.fresh().await?;
            key().await?
        }
    };
    // A v1 link (no key) is `404` as before.
    found.flatten().ok_or_else(|| refuse(StatusCode::NOT_FOUND))
}

/// `GET /v1/link/{id}?wait=S`: the bundle, taken once (the link ends with it); `204` none within the wait.
pub(crate) async fn get_link(
    axum::extract::State(hub): Hubs,
    axum::extract::ConnectInfo(peer): Peer,
    Path(id): Path<String>,
    uri: Uri,
    headers: HeaderMap,
) -> Res<Response> {
    let app = enabled(&hub, &headers)?;
    hub.limit_anonymous(peer, &headers)?;
    let id: [u8; 16] = path_id(&id)?;
    let wait_s = query::<u64>(&uri, "wait").unwrap_or(0).min(limits::MAX_WAIT_S);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_s);
    let answered = async || {
        let (app, now) = (app.clone(), hub.clock_ms());
        hub.blocking(move |hub| hub.db.link_answered(app.name(), &id, now)).await?.map_err(Refusal::from)
    };
    // Opened at another node just now: found after a read barrier.
    if answered().await?.is_none() {
        hub.db.fresh().await?;
    }
    let mut closing = hub.closing.subscribe();
    loop {
        // A hub that leaves the mesh or whose node stopped: "later", its copy no longer follows the others.
        if hub.halted() || hub.db.murm.as_ref().is_some_and(|store| store.handle.leaving()) {
            return Err(failed(StatusCode::SERVICE_UNAVAILABLE, "leaving"));
        }
        match answered().await? {
            None => return Err(refuse(StatusCode::NOT_FOUND)),
            Some(true) => {
                // Taken to its end even if the request is cut off.
                let (db, now) = (hub.db.clone(), hub.clock_ms());
                let take = tokio::spawn(async move { db.take_link(app.name(), &id, now).await });
                let taken = take.await.map_err(|_| failed(StatusCode::INTERNAL_SERVER_ERROR, "internal"))?;
                let bundle = taken?.ok_or_else(|| refuse(StatusCode::NOT_FOUND))?;
                return Ok(crate::request::octets(bundle.len() as u64, bundle.into()));
            }
            Some(false) if tokio::time::Instant::now() >= deadline => return Ok(StatusCode::NO_CONTENT.into_response()),
            Some(false) => {}
        }
        // A stopping hub answers at once.
        tokio::select! {
            _ = tokio::time::sleep_until(deadline.min(tokio::time::Instant::now() + LOOK)) => {}
            _ = closing.wait_for(|closing| *closing) => return Ok(StatusCode::NO_CONTENT.into_response()),
        }
    }
}
