//! Device attestation (spec 4.2). Only the operator sees the measurements.
//! Challenge: 32 random bytes, only the device's latest valid, for 5 minutes, at most 20 per device and hour.
//! Unsigned (before `Register`): bound to the challenge itself, single use, 5 minutes, limited per address like
//! every unsigned request (and at most `MOST_OPEN` open at once); the client names it in `Yo-Attest-Challenge` on
//! the name check and on `Register`. Both kept in the synced `attest_challenge` (db/challenge.rs): issued at one
//! node, found at every other.
//! Attest: consumes the challenge once; an unknown platform or a payload over 16 KiB is `400`.
//! Verdicts: attested 1, failed 2, unjudged 3; unjudged leaves the record unchanged, a success persists through
//! later failures. Tokens, attestation certificates and key ids are never stored; a challenge only until it is used or
//! expired. An App Attest key counts its short names for the day only as a hash salted with the app and the day
//! (`Db::short_names`, spec 2.2).

mod android;
pub(crate) mod ios;

use crate::error::{refuse, Res};
use crate::request::{bad, Auth, Hubs, Peer, HOUR};
use crate::Hub;
use axum::extract::{ConnectInfo, State};
use axum::http::{header::CACHE_CONTROL, HeaderMap, Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use oyip::{decode, encode, net::api};

pub(crate) use crate::db::Challenge;

/// The challenge a client names in `Yo-Attest-Challenge`, if any.
pub(crate) fn named_challenge(headers: &HeaderMap) -> Option<Vec<u8>> {
    oyip::unb64(headers.get(api::HEADER_ATTEST_CHALLENGE)?.to_str().ok()?).ok()
}

/// A checked attestation: its platform, Android level, and the failure reason if it does not hold; the attested App
/// Attest key's id where it holds (Play Integrity names no device).
pub(crate) struct Checked {
    pub platform: &'static str,
    pub level: Option<&'static str>,
    pub result: Result<(), &'static str>,
    pub key: Option<[u8; 32]>,
}

/// The root App Attest chains end in: Apple's, or in the hub's own tests their private CA's once one is made.
fn apple_root() -> &'static [u8] {
    #[cfg(test)]
    if let Some(ca) = TEST_CA.get() {
        return &ca.root;
    }
    ios::ROOT
}

#[cfg(test)]
static TEST_CA: std::sync::OnceLock<ios::testing::TestCa> = std::sync::OnceLock::new();

/// The test CA standing in for Apple's from now on in this test binary (Apple's own sample is checked directly).
#[cfg(test)]
pub(crate) fn test_ca() -> &'static ios::testing::TestCa {
    TEST_CA.get_or_init(ios::testing::test_ca)
}

/// Verifies an attestation over `challenge` as `POST /attest` does: `Err` `400` for a malformed one, `Ok(None)`
/// when it cannot be judged (Android without keys).
pub(crate) fn check(
    _hub: &Hub,
    app: &crate::apps::App,
    att: &api::Attest,
    challenge: Option<Challenge>,
    now: u64,
) -> Res<Option<Checked>> {
    if att.payload.as_slice().len() > api::MAX_ATTEST_PAYLOAD {
        return Err(bad());
    }
    let platform = match att.platform {
        api::ATTEST_IOS => "ios",
        api::ATTEST_ANDROID => "android",
        _ => return Err(bad()),
    };
    let Some(challenge) = challenge else { return Ok(None) };
    let mut level = None;
    let (result, key) = if att.platform == api::ATTEST_IOS {
        let ids = &app.config.apple_app_ids;
        let development = app.config.apple_development;
        match ios::verify(att.payload.as_slice(), &oyip::sha256(&challenge), ids, development, apple_root(), now) {
            Ok(key) => (Ok(()), Some(key)),
            Err(reason) => (Err(reason), None),
        }
    } else {
        let Some(keys) = &app.config.play_keys else { return Ok(None) };
        (android::verify(att.payload.as_slice(), keys, &challenge, &app.config.play_package, now, &mut level), None)
    };
    Ok(Some(Checked { platform, level, result, key }))
}

/// Reports a failed attestation to the operator's diagnostics.
pub(crate) fn report(hub: &Hub, checked: &Checked, app: Option<&str>, now: u64) -> Res<()> {
    if let Err(reason) = checked.result {
        let payload = serde_json::json!({"severity":"expected","domain":"attest","code":reason,"place":checked.platform,"app":app.unwrap_or("hub")});
        hub.db.diagnostic("error", &payload, None, now)?;
    }
    Ok(())
}

/// `GET /attest/challenge`: signed for the signing device, unsigned (no `Yo-Device`) before `Register`.
pub(crate) async fn challenge(
    State(hub): Hubs,
    ConnectInfo(peer): Peer,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Res<Response> {
    // One synced write each (db/challenge.rs): never before the request's own limit passed.
    let issued = if headers.contains_key(oyip::net::request::HEADER_DEVICE) {
        let device = hub.authenticate(&method, &uri, &headers, &body)?;
        if !device.app.config.attest {
            return Ok((StatusCode::NO_CONTENT, [(CACHE_CONTROL, "no-store")]).into_response());
        }
        hub.limit_signed(&device, "attest", &device.device_id, 20, HOUR)?;
        hub.db.issue_challenge(device.app.name(), Some(&device.device_id), hub.clock_ms()).await?
    } else {
        // Before registration: the app it names measures, or it gets none.
        if !hub.request_app(&headers)?.config.attest {
            return Ok((StatusCode::NO_CONTENT, [(CACHE_CONTROL, "no-store")]).into_response());
        }
        let app = hub.limit_anonymous(peer, &headers)?;
        hub.db.issue_challenge(app.name(), None, hub.clock_ms()).await?
    };
    // As many open as the mesh keeps (`MOST_OPEN`): later; the app registers unattested meanwhile.
    let challenge = issued.ok_or_else(|| refuse(StatusCode::TOO_MANY_REQUESTS))?;
    Ok(([(CACHE_CONTROL, "no-store")], encode(&api::AttestChallenge { challenge: challenge.to_vec().into() }))
        .into_response())
}

pub(crate) async fn submit(State(hub): Hubs, Auth(device, body): Auth) -> Res<Vec<u8>> {
    let answer = |verdict| encode(&api::AttestResult { verdict });
    if !device.app.config.attest {
        return Ok(answer(api::ATTEST_UNJUDGED));
    }
    let now = hub.clock_ms();
    let att: api::Attest = decode(&body)?;
    let challenge = hub.db.take_device_challenge(&device.device_id, now).await?;
    let Some(checked) = check(&hub, &device.app, &att, challenge, now)? else {
        return Ok(answer(api::ATTEST_UNJUDGED));
    };
    if checked.result.is_err() {
        let app = hub.db.device(&device.device_id)?.and_then(|d| d.app);
        report(&hub, &checked, app.as_deref(), now)?;
    }
    hub.db.record_attestation(&device.device_id, checked.platform, checked.result.err(), checked.level, now).await?;
    Ok(answer(if checked.result.is_ok() { api::ATTEST_ATTESTED } else { api::ATTEST_FAILED }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TestWait;
    use crate::{config::Config, push, request::Signed, Hub};
    use bytes::Bytes;
    use std::sync::Arc;

    #[tokio::test]
    async fn switch_and_missing_keys_leave_no_measurement() {
        let auth = |body: Vec<u8>| {
            Auth(Signed { device_id: [0; 16], user_id: [0; 16], app: crate::apps::test_app() }, Bytes::from(body))
        };
        for enabled in [false, true] {
            let hub = Hub::new(
                {
                    let mut c = Config { ..Config::for_tests() };
                    c.yo_mut().attest = enabled;
                    c
                },
                Arc::new(push::Recorder::default()),
            )
            .unwrap();
            let peer = ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 1)));
            let uri: Uri = api::ATTEST_CHALLENGE.parse().unwrap();
            let response =
                challenge(State(hub.clone()), peer, Method::GET, uri, HeaderMap::new(), Bytes::new()).await.unwrap();
            let status = response.status();
            let challenge = axum::body::to_bytes(response.into_body(), 128).await.unwrap();
            let body = if enabled {
                assert_eq!(status, StatusCode::OK);
                assert_eq!(decode::<api::AttestChallenge>(&challenge).unwrap().challenge.as_slice().len(), 32);
                encode(&api::Attest { platform: api::ATTEST_ANDROID, payload: vec![1].into() })
            } else {
                assert_eq!(status, StatusCode::NO_CONTENT);
                assert!(challenge.is_empty());
                vec![255; api::MAX_ATTEST_PAYLOAD + 1]
            };
            let response = submit(State(hub.clone()), auth(body)).await.unwrap();
            assert_eq!(decode::<api::AttestResult>(&response).unwrap().verdict, api::ATTEST_UNJUDGED);
            assert!(!hub.db.conn().prepare("SELECT 1 FROM account_attestation").unwrap().exists([]).unwrap());
        }
    }
    #[tokio::test]
    async fn signed_routes_bind_one_submission_and_report_failures() {
        use axum::body::{to_bytes, Body};
        use axum::http::Request;
        use oyip::{b64, net::request};
        use tower::ServiceExt;

        let hub = Hub::new(
            {
                let mut c = Config { ..Config::for_tests() };
                c.yo_mut().attest = true;
                c
            },
            Arc::new(push::Recorder::default()),
        )
        .unwrap();
        let pair = libsignal_protocol::KeyPair::generate(&mut rand::rng());
        let device = crate::db::NewDevice {
            device_id: rand::random(),
            device_key: rand::random(),
            auth_key: pair.public_key.public_key_bytes().try_into().unwrap(),
            registration_id: 1,
            push_platform: 0,
            push_token: vec![],
            app: None,
            version: None,
        };
        let prekeys = api::Prekeys { signed: None, last_resort: None, one_time: vec![], kyber: vec![] };
        hub.db
            .register("yo", b"test", "test", &rand::random(), &rand::random(), &device, &prekeys, 10, None, 0)
            .wait()
            .unwrap()
            .done()
            .unwrap();
        let send = |method: &str, path: &str, body: Vec<u8>| {
            let time = crate::now_ms();
            let sig = pair
                .private_key
                .calculate_signature(&request::to_be_signed(method, path, time, &body), &mut rand::rng())
                .unwrap();
            let req = Request::builder()
                .method(method)
                .uri(path)
                .header(request::HEADER_DEVICE, b64(&device.device_id))
                .header(request::HEADER_TIME, time.to_string())
                .header(request::HEADER_SIGNATURE, b64(&sig))
                .header("Yo-App", "ios/2")
                .extension(ConnectInfo(std::net::SocketAddr::from(([127, 0, 0, 1], 1))))
                .body(Body::from(body))
                .unwrap();
            hub.router().oneshot(req)
        };
        let issued = send("GET", api::ATTEST_CHALLENGE, vec![]).await.unwrap();
        assert_eq!(issued.status(), StatusCode::OK);
        assert_eq!(issued.headers()[CACHE_CONTROL], "no-store");
        let body = |platform, payload: Vec<u8>| encode(&api::Attest { platform, payload: payload.into() });
        for verdict in [api::ATTEST_FAILED, api::ATTEST_UNJUDGED] {
            let response = send("POST", api::ATTEST, body(api::ATTEST_IOS, vec![0])).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                decode::<api::AttestResult>(&to_bytes(response.into_body(), 64).await.unwrap()).unwrap().verdict,
                verdict
            );
        }
        for malformed in [body(99, vec![]), body(api::ATTEST_IOS, vec![0; api::MAX_ATTEST_PAYLOAD + 1])] {
            assert_eq!(send("POST", api::ATTEST, malformed).await.unwrap().status(), StatusCode::BAD_REQUEST);
        }
        let payload: String = hub
            .db
            .conn()
            .query_row("SELECT payload FROM diag WHERE kind='error' AND count=1", [], |r| r.get(0))
            .unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&payload).unwrap(),
            serde_json::json!(
                {"domain":"attest","code":"format","severity":"expected","place":"ios","app":"ios/2"}
            )
        );
    }
}
