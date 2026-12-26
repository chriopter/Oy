//! The services' catalog (spec 4.5): the same for everybody, asked for without account or install id.

use crate::{expect, Error, Result, Transport};
use oyip::net::api::{self, status};

/// The catalog as the hub has it, JSON, not checked: words from outside. `Refused(404)`: a hub from before it.
pub fn catalog(transport: &dyn Transport) -> Result<Vec<u8>> {
    get(transport, api::SERVICES)
}

/// A logo (PNG) by the path the catalog names. `Protocol` for another path, `Refused(404)`: none.
pub fn logo(transport: &dyn Transport, path: &str) -> Result<Vec<u8>> {
    get(transport, &api::service_logo_path(path).ok_or(Error::Protocol("logo path"))?)
}

fn get(transport: &dyn Transport, path: &str) -> Result<Vec<u8>> {
    let response = transport.request("GET", path, &[], &[]).map_err(Error::Network)?;
    Ok(expect(response, status::OK)?.body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Response;

    /// Answers every request with its status, and notes what was asked.
    struct Hub(u16, std::sync::Mutex<Vec<String>>);
    impl Transport for Hub {
        fn request(
            &self,
            method: &str,
            path: &str,
            headers: &[(String, String)],
            body: &[u8],
        ) -> std::result::Result<Response, String> {
            assert!(headers.is_empty() && body.is_empty(), "nothing of who asks");
            self.1.lock().unwrap().push(format!("{method} {path}"));
            Ok(Response { status: self.0, body: b"[]".to_vec() })
        }
    }

    #[test]
    fn the_catalog_and_its_logos_only() {
        let hub = Hub(200, Default::default());
        assert_eq!(catalog(&hub).unwrap(), b"[]");
        assert!(logo(&hub, "/services/ifttt.png?v=1f").is_ok());
        assert!(matches!(logo(&hub, "/services/../inbox"), Err(Error::Protocol(_))), "asks nothing");
        assert_eq!(*hub.1.lock().unwrap(), ["GET /v1/services", "GET /v1/services/ifttt.png?v=1f"]);
        assert!(matches!(catalog(&Hub(404, Default::default())), Err(Error::Refused(404))), "a hub from before it");
    }
}
