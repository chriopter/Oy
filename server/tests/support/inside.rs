//! A test's requests as an app sends them (spec 4.1): OyIP's `/v1/` routes inside OHTTP, a blob's bytes by a ticket
//! asked for inside. Wrapped to the test hubs' X25519 key (`oy test-keys`, `Config::for_tests`).

use oy_hub::config::{TEST_OHTTP_KEY, TEST_OHTTP_KEY_ID};
use oyip::net::{api, limits};
use reqwest::header::{CONTENT_LENGTH, CONTENT_TYPE};
use reqwest::{Client, Method, Request, RequestBuilder, Response};

pub trait Inside {
    /// `send`, the request inside OHTTP: the answer is the one inside.
    async fn inside(self) -> reqwest::Result<Response>;
}

impl Inside for RequestBuilder {
    async fn inside(self) -> reqwest::Result<Response> {
        let (client, request) = self.build_split();
        let mut request = request?;
        let blob = request.url().path().starts_with(&format!("{}/", api::BLOBS));
        let asks = request.headers().contains_key(api::HEADER_TICKET);
        if !blob || asks || !matches!(*request.method(), Method::GET | Method::PUT) {
            return wrapped(&client, &request).await;
        }
        // The transfer itself goes direct, by the ticket its request inside is answered with.
        let body = request.body_mut().take();
        let length = body.as_ref().and_then(|b| b.as_bytes()).map_or(0, <[u8]>::len);
        let headers = request.headers_mut();
        headers.remove(CONTENT_LENGTH);
        headers.insert(api::HEADER_TICKET, "1".parse().unwrap());
        if body.is_some() {
            headers.insert(api::HEADER_BLOB_LENGTH, length.into());
        }
        let answer = wrapped(&client, &request).await?;
        if answer.status() != 200 {
            return Ok(answer);
        }
        let ticket = answer.text().await?;
        let mut url = request.url().clone();
        url.set_path(&api::ticket_path(&ticket));
        url.set_query(None);
        let mut transfer = client.request(request.method().clone(), url);
        if let Some(body) = body {
            transfer = transfer.header(CONTENT_LENGTH, length).body(body);
        }
        transfer.send().await
    }
}

/// A delivery's body (`Yo-Copies`): `envelope` for each of a user's first `devices` devices.
#[allow(dead_code)]
pub fn copies(devices: u8, envelope: Vec<u8>) -> Vec<u8> {
    let copy = |device| api::CopyFor { device, envelope: envelope.clone().into() };
    oyip::encode(&api::Copies { copies: (1..=devices).map(copy).collect() })
}

/// `reqwest::get`, inside OHTTP.
#[allow(dead_code)] // not every test's binary asks so
pub async fn get(url: String) -> reqwest::Result<Response> {
    Client::new().get(url).inside().await
}

/// `request` wrapped, posted to `/v1/ohttp`, and its answer unwrapped; an outer answer other than `200` as it is.
async fn wrapped(client: &Client, request: &Request) -> reqwest::Result<Response> {
    let url = request.url();
    let path = url.query().map_or(url.path().to_owned(), |query| format!("{}?{query}", url.path()));
    let method = request.method().as_str().as_bytes().to_vec();
    let mut message = bhttp::Message::request(method, b"https".to_vec(), Vec::new(), path.into_bytes());
    for (name, value) in request.headers() {
        message.put_header(name.as_str(), value.as_bytes());
    }
    message.put_header("date", httpdate::fmt_http_date(std::time::SystemTime::now()));
    message.write_content(request.body().and_then(|body| body.as_bytes()).unwrap_or_default());
    let mut plain = Vec::new();
    message.write_bhttp(bhttp::Mode::KnownLength, &mut plain).unwrap();
    plain.resize(limits::ohttp_padded(plain.len(), limits::OHTTP_REQUEST_OVERHEAD).expect("a request's size"), 0);
    let config = oy_hub::ohttp::key_config(TEST_OHTTP_KEY_ID, &TEST_OHTTP_KEY).unwrap();
    let (body, opener) = ohttp::ClientRequest::from_encoded_config(&config).unwrap().encapsulate(&plain).unwrap();

    let mut outer = client.post(url.join(api::OHTTP).unwrap()).header(CONTENT_TYPE, api::OHTTP_REQUEST_TYPE);
    if let Some(timeout) = request.timeout() {
        outer = outer.timeout(*timeout);
    }
    let answer = outer.body(body).send().await?;
    if answer.status() != 200 {
        return Ok(answer);
    }
    let plain = opener.decapsulate(&answer.bytes().await?).expect("the hub's answer opens");
    let message = bhttp::Message::read_bhttp(&mut std::io::Cursor::new(&plain[..])).unwrap();
    let mut inner = axum::http::Response::builder().status(message.control().status().unwrap().code());
    for field in message.header().iter() {
        inner = inner.header(field.name(), field.value());
    }
    Ok(inner.body(message.content().to_vec()).unwrap().into())
}
