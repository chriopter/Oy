//! The services as a list for the apps and the web (the services' API host's `/services`), from the definitions in the
//! checkout (`GROUP/SERVICE/SERVICE.toml`) and their logos (`logo.png`, at most `MOST_LOGO`), read with the pins.

use crate::gatekeeper::header::Header;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const MOST_LOGO: u64 = 256 * 1024;
const MOST_DEFINITION: u64 = 64 * 1024;

#[derive(Default, Debug)]
pub struct List {
    /// `[{ name, group, about, bridge, logo }]`: `group` the folder above, `bridge` `{ return_url, help_url, open }` or
    /// null (`open` false: the apps do not offer to connect it yet), `logo` its path at the API host
    /// (`/services/FOLDER.png?v=…`, another for another picture) or null.
    pub json: String,
    /// The logos (PNG), by the service's folder.
    pub logos: HashMap<String, Vec<u8>>,
}

impl List {
    /// Every `GROUP/SERVICE` folder of `root` whose definition reads (a folder or group beginning with `_` or `.` is
    /// none: a template); links are not followed.
    pub fn read(root: &Path) -> List {
        let mut found: Vec<(String, String, Header, Option<Vec<u8>>)> =
            folders(root).iter().flat_map(|group| folders(group)).filter_map(|f| service(&f)).collect();
        found.sort_by(|a, b| a.0.cmp(&b.0));
        let mut list = List::default();
        let mut values = Vec::new();
        for (folder, group, header, logo) in found {
            let Some(name) = header.names.first() else { continue };
            let path = logo.as_ref().map(|png| {
                let hash = Sha256::digest(png);
                format!("/services/{folder}.png?v={:02x}{:02x}{:02x}{:02x}", hash[0], hash[1], hash[2], hash[3])
            });
            let bridge = header.bridge.as_ref();
            let bridge = bridge.map(|b| json!({ "return_url": b.return_url, "help_url": b.help_url, "open": b.open }));
            values.push(json!({ "name": name, "group": group, "about": header.about, "bridge": bridge, "logo": path }));
            if let Some(logo) = logo {
                list.logos.insert(folder, logo);
            }
        }
        list.json = Value::Array(values).to_string();
        list
    }
}

fn folders(of: &Path) -> Vec<PathBuf> {
    let entries = std::fs::read_dir(of).into_iter().flatten().flatten();
    entries
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter(|e| e.file_name().to_str().is_some_and(|n| !n.starts_with('_') && !n.starts_with('.')))
        .map(|e| e.path())
        .collect()
}

/// A file of its own (no link), at most `most` bytes.
fn read_file(path: &Path, most: u64) -> Option<Vec<u8>> {
    let meta = path.symlink_metadata().ok()?;
    if !meta.is_file() || meta.len() > most {
        return None;
    }
    std::fs::read(path).ok().filter(|b| b.len() as u64 <= most)
}

fn service(folder: &Path) -> Option<(String, String, Header, Option<Vec<u8>>)> {
    let name = folder.file_name()?.to_str()?.to_owned();
    let text = String::from_utf8(read_file(&folder.join(format!("{name}.toml")), MOST_DEFINITION)?).ok()?;
    let header = Header::parse(&text, &name).map_err(|why| eprintln!("oy: not listed: {name}: {why}")).ok()?;
    let logo = read_file(&folder.join("logo.png"), MOST_LOGO).filter(|png| png.starts_with(b"\x89PNG\r\n\x1a\n"));
    let group = folder.parent()?.file_name()?.to_str()?.to_owned();
    Some((name, group, header, logo))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each definition that reads, by its folder, with its group, about, bridge and logo; templates and broken ones not.
    #[test]
    fn the_list_has_every_service_that_reads_and_its_logo() {
        let dir = tempfile_dir();
        let at = |p: &str| dir.join(p);
        std::fs::create_dir_all(at("yo/ping")).unwrap();
        std::fs::write(at("yo/ping/ping.toml"), "names = [\"PING\"]\nabout = \"answers\"\ntriggers = [\"yo\"]\n")
            .unwrap();
        std::fs::write(at("yo/ping/logo.png"), b"\x89PNG\r\n\x1a\nrest").unwrap();
        std::fs::create_dir_all(at("partner/broken")).unwrap();
        std::fs::write(at("partner/broken/broken.toml"), "names = 3\n").unwrap();
        std::fs::create_dir_all(at("_template/_template")).unwrap();
        std::fs::write(
            at("_template/_template/_template.toml"),
            "names = [\"T\"]\nabout = \"t\"\ntriggers = [\"yo\"]\n",
        )
        .unwrap();
        let list = List::read(&dir);
        let parsed: Value = serde_json::from_str(&list.json).unwrap();
        assert_eq!(parsed.as_array().unwrap().len(), 1, "{parsed}");
        assert_eq!(parsed[0]["name"], "PING");
        assert_eq!(parsed[0]["group"], "yo");
        assert_eq!(parsed[0]["about"], "answers");
        assert!(parsed[0]["bridge"].is_null());
        assert!(parsed[0]["logo"].as_str().unwrap().starts_with("/services/ping.png?v="));
        assert_eq!(list.logos.get("ping").map(Vec::len), Some(12));
        assert_eq!(List::read(&dir.join("none")).json, "[]");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Open unless its definition says it is not yet; the addresses are listed either way (the web flow reads them).
    #[test]
    fn a_bridge_not_open_yet_is_listed_as_such() {
        let dir = tempfile_dir();
        let folder = dir.join("partner/other");
        std::fs::create_dir_all(&folder).unwrap();
        for (said, open) in [("", true), ("open = true\n", true), ("open = false\n", false)] {
            let definition = format!(
                "names = [\"OTHER\"]\nabout = \"a\"\ntriggers = [\"yo\"]\nexternal = true\n[bridge]\nclient_id = \"c\"\n\
                 return_url = \"https://example.com/back\"\nhelp_url = \"https://example.com/help\"\n\
                 call_urls = [\"https://example.com/a/\"]\nkey_header = \"X-Key\"\n{said}"
            );
            std::fs::write(folder.join("other.toml"), definition).unwrap();
            let list: Value = serde_json::from_str(&List::read(&dir).json).unwrap();
            let bridge = json!({ "return_url": "https://example.com/back", "help_url": "https://example.com/help", "open": open });
            assert_eq!(list[0]["bridge"], bridge, "{said}");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn tempfile_dir() -> PathBuf {
        let mut id = [0u8; 8];
        getrandom::fill(&mut id).unwrap();
        let dir =
            std::env::temp_dir().join(format!("oy-list-{}", id.iter().map(|b| format!("{b:02x}")).collect::<String>()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}
