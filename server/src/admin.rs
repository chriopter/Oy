//! The operator's routes behind `Yo-Admin-Token` (README.md, Routes): support threads, diagnostics, reserved
//! names, deleting a user, the live strip's stream of Yos. Missing, disabled and incorrect credentials all answer `404`;
//! behind Cloudflare (`YO_TRUST_CLOUDFLARE`) so does every request but the server's own (`Hub::own_service`).
//! Through the local admin socket (`YO_ADMIN_SOCKET`, `Hub::admin_socket_router`) no token is asked: the socket's
//! permissions decide (issue #20: the admin token goes once the admin page uses the socket).

use crate::error::{refuse, Res};
use crate::request::{bad, Hubs};
use crate::{blobs, db, now_ms, Event, Hub};
use axum::extract::{ConnectInfo, Path, Request, State};
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::sse::{self, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use bytes::Bytes;
use futures_core::Stream;
use oyip::{net::limits, sha256, UserId};
use serde_json::{json, Value};
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

pub(crate) fn routes(hub: &Arc<Hub>) -> Router<Arc<Hub>> {
    let mut routes = Router::new().route("/v1/admin/users/{user}", delete(delete_user));
    if hub.config.support_enabled {
        routes = routes
            .route("/v1/admin/messages", get(get_threads))
            .route("/v1/admin/messages/{install}", get(get_thread).post(post_reply))
            .route("/v1/admin/messages/{install}/handled", post(post_handled))
            .route("/v1/admin/messages/done/{id}", post(post_message_done));
    }
    if hub.config.diag_enabled {
        routes = routes.route("/v1/admin/diagnostics", get(get_diagnostics).put(put_diagnostics));
    }
    routes
        .route("/v1/admin/reserved", get(get_reserved).post(post_reserved))
        .route("/v1/admin/reserved/{name}", delete(delete_reserved))
        .route("/v1/admin/names/import", post(post_names_import))
        .route("/v1/admin/names/test", post(post_names_test))
        .route("/v1/admin/names/report", get(get_names_report))
        .route("/v1/admin/push-banned", get(get_push_banned).post(post_push_banned))
        .route("/v1/admin/push-banned/{hash}", delete(delete_push_banned))
        .route_layer(axum::middleware::from_fn_with_state(hub.clone(), admin_only))
}

/// The live strip's stream, apart from the routes above: it stays open, off the blocking places and the request
/// deadline.
pub(crate) fn live_route(hub: &Arc<Hub>) -> Router<Arc<Hub>> {
    Router::new()
        .route("/v1/admin/live", get(get_live))
        .route_layer(axum::middleware::from_fn_with_state(hub.clone(), admin_only))
}

/// Marks a request that came through the local admin socket: set by `Hub::admin_socket_router` only, never from the
/// wire.
#[derive(Clone, Copy)]
pub(crate) struct Socket;

async fn admin_only(State(hub): Hubs, request: Request, next: Next) -> Response {
    use subtle::ConstantTimeEq;
    if request.extensions().get::<Socket>().is_some() {
        return next.run(request).await;
    }
    let token = hub.config.admin_token.as_deref().filter(|token| !token.is_empty());
    let supplied = request.headers().get("yo-admin-token").map(|v| v.as_bytes()).unwrap_or_default();
    // Hashed to one length before the constant-time comparison.
    let admitted = token.is_some_and(|token| bool::from(sha256(token.as_bytes()).ct_eq(&sha256(supplied))));
    // Behind Cloudflare only the server itself (the admin page): never through the tunnel, whatever it carries.
    let peer = request.extensions().get::<ConnectInfo<std::net::SocketAddr>>().map(|ConnectInfo(peer)| *peer);
    let local = !hub.config.trust_cloudflare || peer.is_some_and(|peer| hub.own_service(peer, request.headers()));
    match admitted && local {
        true => next.run(request).await,
        false => StatusCode::NOT_FOUND.into_response(),
    }
}

/// A user id in a path, as the admin page writes it: 32 hex digits.
fn user_id(text: &str) -> Res<UserId> {
    blobs::unhex(text).ok_or_else(bad)
}

/// An install id in a path (spec 4): 32 hex digits.
fn install(text: &str) -> Res<db::Install> {
    blobs::unhex(text).ok_or_else(bad)
}

/// A body that is a number, as text.
fn parsed<T: std::str::FromStr>(body: &[u8]) -> Res<T> {
    std::str::from_utf8(body).map_err(|_| bad())?.parse().map_err(|_| bad())
}

fn json_body(body: &[u8]) -> Res<Value> {
    serde_json::from_slice(body).map_err(|_| bad())
}

async fn delete_user(State(hub): Hubs, Path(user): Path<String>) -> Res<StatusCode> {
    let user = user_id(&user)?;
    let blobs = hub.db.admin_delete_user(&user, now_ms()).await?.ok_or_else(|| refuse(StatusCode::NOT_FOUND))?;
    hub.count(crate::Event::AccountGone, 1);
    for blob in &blobs {
        hub.blobs.remove(blob);
    }
    Ok(StatusCode::NO_CONTENT)
}

// ---- banned push tokens (spec 2.2) ----

/// A token's SHA-256 in a path or a list: 64 hex digits.
fn token_hash(text: &str) -> Res<[u8; 32]> {
    let digits = text.as_bytes();
    if digits.len() != 64 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err(bad());
    }
    let byte = |i: usize| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|_| bad());
    let mut hash = [0; 32];
    for (i, b) in hash.iter_mut().enumerate() {
        *b = byte(i)?;
    }
    Ok(hash)
}

/// The banned tokens' hashes, newest first.
async fn get_push_banned(State(hub): Hubs) -> Res<Json<Value>> {
    hub.db.fresh().await?;
    let bans = hub.db.push_bans()?;
    Ok(Json(json!(bans.iter().map(|(h, at)| json!({"hash": blobs::hex(h), "at": at})).collect::<Vec<_>>())))
}

/// Bans push tokens: `{"hash": "<SHA-256 of the token, hex>"}`, or `{"user": "<user id>"}` for the tokens its devices
/// have now (a squatter's newest account holds the token its next one takes). The tokens themselves never leave the
/// hub. Answers how many hashes it banned.
async fn post_push_banned(State(hub): Hubs, body: Bytes) -> Res<Json<Value>> {
    let entries: Vec<Value> = serde_json::from_slice(&body).map_err(|_| bad())?;
    if entries.is_empty() || entries.len() > 1000 {
        return Err(bad());
    }
    hub.db.fresh().await?;
    let mut hashes = Vec::new();
    for entry in entries {
        match (entry.get("hash").and_then(Value::as_str), entry.get("user").and_then(Value::as_str)) {
            (Some(hash), None) => hashes.push(token_hash(hash)?),
            (None, Some(user)) => hashes.extend(hub.db.push_token_hashes(&user_id(user)?)?),
            _ => return Err(bad()),
        }
    }
    hub.db.set_push_bans(&hashes, true, now_ms()).await?;
    Ok(Json(json!({"banned": hashes.len()})))
}

async fn delete_push_banned(State(hub): Hubs, Path(hash): Path<String>) -> Res<StatusCode> {
    hub.db.set_push_bans(&[token_hash(&hash)?], false, now_ms()).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- support threads ----

/// Every node has every thread (synced in a mesh): the read waits until this one has what the mesh confirmed.
async fn get_threads(State(hub): Hubs) -> Res<Json<Value>> {
    hub.db.fresh().await?;
    Ok(Json(hub.db.support_threads()?))
}

/// One install's thread with an app (`?app=NAME`, else `yo`): the same install's thread with another app is another.
async fn get_thread(State(hub): Hubs, uri: axum::http::Uri, Path(id): Path<String>) -> Res<Json<Value>> {
    let app = admin_app(&hub, &uri)?;
    let id = install(&id)?;
    hub.db.fresh().await?;
    Ok(Json(hub.db.admin_support_thread(app.name(), &id)?))
}

async fn post_reply(State(hub): Hubs, uri: axum::http::Uri, Path(id): Path<String>, body: Bytes) -> Res<StatusCode> {
    let app = admin_app(&hub, &uri)?;
    let id = install(&id)?;
    let text = std::str::from_utf8(&body).map_err(|_| bad())?;
    if text.trim().is_empty() || body.len() > limits::MAX_FEEDBACK_LEN {
        return Err(bad());
    }
    if !hub.db.support_reply(app.name(), &id, text, now_ms()).await? {
        return Err(refuse(StatusCode::CONFLICT));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The install's messages to an app (`?app=NAME`, else `yo`) handled, up to an id.
async fn post_handled(State(hub): Hubs, uri: axum::http::Uri, Path(id): Path<String>, body: Bytes) -> Res<StatusCode> {
    let app = admin_app(&hub, &uri)?;
    let through: u64 = parsed(&body)?;
    if through > i64::MAX as u64 {
        return Err(bad());
    }
    let id = install(&id)?;
    hub.db.support_read(Some(app.name()), &id, false, through, now_ms()).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// "1" done (now), "0" open again.
fn done_body(body: &[u8]) -> Res<Option<u64>> {
    match body {
        b"1" => Ok(Some(now_ms())),
        b"0" => Ok(None),
        _ => Err(bad()),
    }
}

fn found(changed: bool) -> Res<StatusCode> {
    match changed {
        true => Ok(StatusCode::NO_CONTENT),
        false => Err(refuse(StatusCode::NOT_FOUND)),
    }
}

/// A support message done ("1") or open again ("0").
async fn post_message_done(State(hub): Hubs, Path(id): Path<i64>, body: Bytes) -> Res<StatusCode> {
    found(hub.db.message_done(id, done_body(&body)?).await?)
}

// ---- the live strip ----

/// Server-Sent Events, one per Yo the moment it is counted: `{"k":"yo"}`, `{"k":"media"}` or `{"k":"bot"}` (a bot's Yo or photo, to or from it), nothing of
/// who; in a mesh with `"n"`, the node that took it (this one). A comment every 15 s keeps the connection open. Ends
/// when the hub shuts down.
async fn get_live(State(hub): Hubs) -> Sse<impl Stream<Item = Result<sse::Event, Infallible>>> {
    use tokio::sync::broadcast::error::RecvError;
    let node = hub.db.murm.as_ref().map(|m| m.node_id().to_owned());
    let state = (hub.live.subscribe(), hub.closing.subscribe());
    let yos = futures_util::stream::unfold(state, move |(mut yos, mut closing)| {
        let node = node.clone();
        async move {
            loop {
                if *closing.borrow_and_update() {
                    return None;
                }
                tokio::select! {
                    got = yos.recv() => match got {
                        Ok(event) => {
                            let event = sse::Event::default().data(live_data(event, node.as_deref()));
                            return Some((Ok(event), (yos, closing)));
                        }
                        Err(RecvError::Lagged(_)) => continue,
                        Err(RecvError::Closed) => return None,
                    },
                    changed = closing.changed() => if changed.is_err() {
                        return None;
                    },
                }
            }
        }
    });
    Sse::new(yos).keep_alive(KeepAlive::new().interval(Duration::from_secs(15)))
}

/// One live event's data: its kind and, in a mesh, the node that took it.
fn live_data(event: Event, node: Option<&str>) -> String {
    let k = match event {
        Event::MediaIn => "media",
        Event::YoInBot | Event::BotYo | Event::BotMedia => "bot",
        _ => "yo",
    };
    match node {
        Some(n) => serde_json::json!({ "k": k, "n": n }).to_string(),
        None => serde_json::json!({ "k": k }).to_string(),
    }
}

// ---- diagnostics ----

async fn get_diagnostics(State(hub): Hubs) -> Res<Json<Value>> {
    Ok(Json(hub.db.diagnostics()?))
}

/// `{"id", "done"}`: a diagnostic marked done or open; answers the list.
/// A group marked done or open again: by its `signature` (the mesh's groups, db/mesh_stat.rs, and this hub's own), or
/// by this hub's own `id` (and the mesh's group of the same signature).
async fn put_diagnostics(State(hub): Hubs, body: Bytes) -> Res<Json<Value>> {
    let change = json_body(&body)?;
    let done = change["done"].as_bool().ok_or_else(bad)?;
    let signature = match change["signature"].as_str() {
        Some(s) if !s.is_empty() && s.len() <= 64 => s.to_owned(),
        Some(_) => return Err(bad()),
        None => {
            let id = change["id"].as_i64().filter(|id| *id > 0).ok_or_else(bad)?;
            hub.db.diagnostic_done(id, done, now_ms())?;
            hub.db.diagnostic_signature_of(id)?.unwrap_or_default()
        }
    };
    if !signature.is_empty() {
        hub.db.mesh_diagnostic_done(&signature, done, now_ms()).await?;
    }
    // The open problems right after the change, for the operator's history.
    hub.db.sample_levels(now_ms(), true)?;
    get_diagnostics(State(hub)).await
}

// ---- reserved names (spec 2.2) ----

/// The names and the rules they are compared by.
async fn get_reserved(State(hub): Hubs, uri: axum::http::Uri) -> Res<Json<Value>> {
    let app = admin_app(&hub, &uri)?;
    let mut state = hub.db.reserved_state(app.name())?;
    state["rules"] = hub.db.name_rules(app.name())?.iter().map(rule_json).collect();
    state["app"] = json!(app.name());
    state["name_min"] = json!(app.config.name_min);
    state["name_max"] = json!(oyip::net::handle::USERNAME_MAX);
    state["name_comparison"] = json!("skeleton");
    state["name_form"] =
        json!("NFC Latin letters, digits, underscore or emoji; no _ first, at least one letter or emoji");
    Ok(Json(state))
}

/// A list of names to reserve: `"Name"` adds it, `{"name": "Name", "note": "why"}` adds it or, if reserved
/// already, replaces its note (empty or absent clears it). `"kind"`: `exact` (the default, a name), or a rule
/// (names.rs): `contains`, `word` or `allow` with its pattern as the name (a note given replaces the rule's).
async fn post_reserved(State(hub): Hubs, uri: axum::http::Uri, body: Bytes) -> Res<Json<Value>> {
    let app = admin_app(&hub, &uri)?;
    let entries: Vec<Value> = serde_json::from_slice(&body).map_err(|_| bad())?;
    if entries.len() > 1000 {
        return Err(bad());
    }
    let (mut plain, mut noted, mut rules) = (Vec::new(), Vec::new(), Vec::new());
    for entry in entries {
        let (name, note, kind) = match entry {
            Value::String(name) => (name, None, None),
            Value::Object(mut fields) => {
                let name = fields.remove("name").and_then(|v| v.as_str().map(str::to_owned)).ok_or_else(bad)?;
                let note = match fields.remove("note") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(note)) => Some(note.trim().to_owned()).filter(|note| !note.is_empty()),
                    Some(_) => return Err(bad()),
                };
                let kind = match fields.remove("kind") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(kind)) if kind == "exact" => None,
                    Some(Value::String(kind)) => Some(crate::names::Kind::parse(&kind).ok_or_else(bad)?),
                    Some(_) => return Err(bad()),
                };
                if !fields.is_empty() || note.as_ref().is_some_and(|note| note.chars().count() > RESERVED_NOTE_MAX) {
                    return Err(bad());
                }
                (name, note, Some(kind))
            }
            _ => return Err(bad()),
        };
        if name.trim().is_empty() || name.len() > 256 {
            return Err(bad());
        }
        match kind {
            None => plain.push(db::Reserved { spelling: name.trim().into(), note }),
            Some(None) => noted.push(db::Reserved { spelling: name.trim().into(), note }),
            Some(Some(kind)) => {
                let line = format!("{}{}", kind.mark(), name.trim());
                rules.push(crate::names::Rule::parse(&line, note).ok_or_else(bad)?);
            }
        }
    }
    hub.db.add_reserved(app.name(), &plain, now_ms()).await?;
    hub.db.set_reserved_notes(app.name(), &noted, now_ms()).await?;
    hub.db.add_name_rules(app.name(), &rules, true, now_ms()).await?;
    get_reserved(State(hub), uri).await
}

/// The longest reason kept with a reserved name, in characters.
const RESERVED_NOTE_MAX: usize = 200;

/// A reserved name, or with `?kind=contains|word|allow` a rule by its pattern.
async fn delete_reserved(State(hub): Hubs, uri: axum::http::Uri, Path(name): Path<String>) -> Res<StatusCode> {
    let app = admin_app(&hub, &uri)?;
    let kind = match crate::request::query::<String>(&uri, "kind").as_deref() {
        None | Some("exact") => None,
        Some(kind) => Some(crate::names::Kind::parse(kind).ok_or_else(bad)?),
    };
    hub.db.remove_reserved(app.name(), &name, kind).await?;
    Ok(StatusCode::NO_CONTENT)
}

// ---- name rules (names.rs): reserved names of kind contains, word or allow ----

fn rule_json(rule: &crate::names::Rule) -> Value {
    json!({"kind": rule.kind.name(), "pattern": rule.pattern, "note": rule.reason, "line": rule.line()})
}

/// A rules file (`server/names/rules.txt`) as the body: every line checked before any is added; `?app=NAME`, else
/// `yo`. Rules there already keep their notes. Answers how many were new.
async fn post_names_import(State(hub): Hubs, uri: axum::http::Uri, body: Bytes) -> Res<Json<Value>> {
    let app = admin_app(&hub, &uri)?;
    let text = std::str::from_utf8(&body).map_err(|_| bad())?;
    let rules = crate::names::parse_file(text).map_err(|_| bad())?;
    if rules.is_empty() || rules.len() > NAME_RULES_MAX {
        return Err(bad());
    }
    let added = hub.db.add_name_rules(app.name(), &rules, false, now_ms()).await?;
    Ok(Json(json!({"added": added, "given": rules.len()})))
}

/// The most rules one import adds.
const NAME_RULES_MAX: usize = 10_000;

/// `{"name": NAME}`: whether a new account could have it in the app (`?app=NAME`, else `yo`): taken or reserved, or
/// the rule that refuses it, and the name as the rules read it (its words, folded).
async fn post_names_test(State(hub): Hubs, uri: axum::http::Uri, body: Bytes) -> Res<Json<Value>> {
    let app = admin_app(&hub, &uri)?;
    let name = json_body(&body)?["name"].as_str().filter(|n| n.len() <= 256).ok_or_else(bad)?.to_owned();
    let taken = hub.db.username_taken(app.name(), oyip::net::handle::skeleton(&name).as_bytes())?;
    let rules = hub.name_rules(app.name())?;
    let rule = rules.check(&name);
    let folded: Vec<String> = crate::names::fold(&name).into_iter().map(|f| f.words).collect();
    Ok(Json(json!({
        "name": name,
        "taken_or_reserved": taken,
        "rule": rule.map(rule_json),
        "refused": taken || rule.is_some(),
        "folded": folded,
    })))
}

/// The accounts of the app (`?app=NAME`, else `yo`) whose names a rule matches, with the rule: for the operator to
/// decide; nothing is changed.
async fn get_names_report(State(hub): Hubs, uri: axum::http::Uri) -> Res<Json<Value>> {
    let app = admin_app(&hub, &uri)?;
    let rules = hub.name_rules(app.name())?;
    let names = hub.db.usernames(app.name())?;
    let matching: Vec<Value> = names
        .iter()
        .filter_map(|name| rules.check(name).map(|rule| json!({"name": name, "rule": rule_json(rule)})))
        .collect();
    Ok(Json(json!({"app": app.name(), "accounts": names.len(), "rules": rules.len(), "matching": matching})))
}

/// The app an operator's request is about: `?app=NAME`, else `yo`; one this network serves (disabled or not).
fn admin_app(hub: &Hub, uri: &axum::http::Uri) -> Res<std::sync::Arc<crate::apps::App>> {
    let name = crate::request::query::<String>(uri, "app").unwrap_or_else(|| crate::config::DEFAULT_APP.into());
    hub.apps().get(&name).cloned().ok_or_else(|| crate::error::refuse(StatusCode::NOT_FOUND))
}

#[cfg(test)]
mod live_tests {
    use super::*;

    #[test]
    fn a_live_event_says_its_kind_and_the_node_that_took_it_nothing_else() {
        assert_eq!(live_data(Event::YoIn, Some("hub-14")), r#"{"k":"yo","n":"hub-14"}"#);
        assert_eq!(live_data(Event::MediaIn, Some("hub-14")), r#"{"k":"media","n":"hub-14"}"#);
        assert_eq!(live_data(Event::BotYo, None), r#"{"k":"bot"}"#);
        assert_eq!(live_data(Event::YoIn, Some(r#"a"b"#)), r#"{"k":"yo","n":"a\"b"}"#);
    }
}
