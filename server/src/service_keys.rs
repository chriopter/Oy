//! The service seed (spec 4.1, hub keys; YoAgain/yo#20): one 32-byte secret in the operator's password manager, and a
//! spare one, from which the operator's machine derives every key a hub holds for the service. Only the derived keys
//! go to a hub; the seed and the trust root's private key never touch one, so a hub that leaks cannot derive the next
//! version of anything.
//!
//! Each key is HKDF-SHA256(seed, salt "oy service seed v1", info "oy service key LABEL vVERSION"), 32 bytes:
//! - `ohttp mlkem1024`: the ML-KEM-1024 OHTTP key's material (`YO_OHTTP_PQ_KEY_FILE`), pinned in the apps;
//! - `trust root`: libsignal's trust root (Curve25519); it signs the server certificate here and is then forgotten;
//! - `server key APP KEY_ID`: the app's server signing key, certified by that root (`YO_SERVER_CERT_FILE`);
//! - `zkgroup APP`: the app's zkgroup `ServerSecretParams` (`YO_ZK_PARAMS_FILE`);
//!
//! oy-node-stats' read key, the bearer token its endpoints ask (not part of OyIP: an operator's key), is
//! HKDF-SHA256(seed, the same salt, info "oy/stats-read/vVERSION") (YoAgain/yo#20; hex; oy-deploy derives it alike).
//! The one of before (label `stats read` in the scheme above) is written beside it during the change, a second
//! line (`--with-before`).
//!
//! A new version of one label rotates that key alone. Today's keys (random, made by `oy trust-root`, `oy zk`,
//! `oy ohttp`, `oy hub-key`) stay valid: `--keep DIR` copies them into a hub's set instead of deriving their kind,
//! so nothing is rotated until the operator chooses to.

use std::path::Path;

pub const SEED_LEN: usize = 32;
const SALT: &[u8] = b"oy service seed v1";

/// The ML-KEM-1024 OHTTP key id of the service seed's key and of the spare seed's (`--spare`): neither 1 nor 2, the
/// X25519 keys' of today, so an old hub answers `422` to it and a new client tries its next pin.
pub const OHTTP_ID: u8 = 3;
pub const OHTTP_SPARE_ID: u8 = 4;

/// What to derive: the versions and ids, all 1 (and `OHTTP_ID`, app `yo`) unless rotated.
#[derive(Debug, Clone)]
pub struct Choice {
    pub app: String,
    pub ohttp_id: u8,
    pub ohttp_version: u32,
    pub root_version: u32,
    pub server_key_id: u32,
    pub zk_version: u32,
}

impl Default for Choice {
    fn default() -> Self {
        Choice {
            app: crate::config::DEFAULT_APP.into(),
            ohttp_id: OHTTP_ID,
            ohttp_version: 1,
            root_version: 1,
            server_key_id: 1,
            zk_version: 1,
        }
    }
}

pub struct Seed([u8; SEED_LEN]);

impl Drop for Seed {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
    }
}

impl Seed {
    pub fn new() -> Result<Seed, String> {
        let mut seed = [0u8; SEED_LEN];
        getrandom::fill(&mut seed).map_err(|e| e.to_string())?;
        Ok(Seed(seed))
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Seed, String> {
        Ok(Seed(bytes.try_into().map_err(|_| format!("a service seed is {SEED_LEN} bytes"))?))
    }

    pub fn read(path: &str) -> Result<Seed, String> {
        let mut bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
        let seed = Seed::from_bytes(&bytes).map_err(|e| format!("{path}: {e}"));
        zeroize::Zeroize::zeroize(&mut bytes);
        seed
    }

    pub fn bytes(&self) -> &[u8; SEED_LEN] {
        &self.0
    }

    /// 32 bytes for `label` at `version`.
    pub fn derive(&self, label: &str, version: u32) -> [u8; 32] {
        self.expand(&format!("oy service key {label} v{version}"))
    }

    /// 32 bytes for an HKDF `info` as it is.
    fn expand(&self, info: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        hkdf::Hkdf::<sha2::Sha256>::new(Some(SALT), &self.0).expand(info.as_bytes(), &mut out).expect("32 bytes");
        out
    }

    /// The ML-KEM-1024 OHTTP key material (the file `YO_OHTTP_PQ_KEY_FILE` holds).
    pub fn ohttp(&self, choice: &Choice) -> [u8; 32] {
        self.derive("ohttp mlkem1024", choice.ohttp_version)
    }

    /// The trust root's private key.
    fn trust_root(&self, choice: &Choice) -> [u8; 32] {
        self.derive("trust root", choice.root_version)
    }

    /// The app's server signing key, certified by the trust root: the file `YO_SERVER_CERT_FILE` holds.
    pub fn server_certificate(&self, choice: &Choice) -> Result<Vec<u8>, String> {
        let server = self.derive(&format!("server key {} {}", choice.app, choice.server_key_id), choice.root_version);
        crate::certificate::server_file_with_key(&self.trust_root(choice), &server, choice.server_key_id)
    }

    /// The app's zkgroup params: the secret (`YO_ZK_PARAMS_FILE`) and the public ones apps pin.
    pub fn zk_params(&self, choice: &Choice) -> (Vec<u8>, Vec<u8>) {
        crate::groups::params_from(self.derive(&format!("zkgroup {}", choice.app), choice.zk_version))
    }

    /// oy-node-stats' read key at `version` (`oy/stats-read/vN`): 64 hex digits, the bearer token its endpoints ask
    /// (ops/admin).
    pub fn stats_read(&self, version: u32) -> String {
        hex(&self.expand(&format!("oy/stats-read/v{version}")))
    }

    /// The read key of before (Oy v0.6.0 to v0.6.2, label `stats read`): accepted beside the new one while the nodes
    /// and the admin page change to it.
    pub fn stats_read_before(&self, version: u32) -> String {
        hex(&self.derive("stats read", version))
    }

    /// What apps pin: the OHTTP key config, the trust root's public key, the zkgroup public params.
    pub fn public(&self, choice: &Choice) -> Pins {
        let root = libsignal_protocol::PrivateKey::deserialize(&self.trust_root(choice)).expect("32 bytes");
        Pins {
            ohttp: oyip::net::ohttp::PrivateKey::derive(choice.ohttp_id, &self.ohttp(choice)).config(),
            trust_root: root.public_key().expect("a public key").public_key_bytes().try_into().expect("32 bytes"),
            zk_params: self.zk_params(choice).1,
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub struct Pins {
    pub ohttp: Vec<u8>,
    pub trust_root: [u8; 32],
    pub zk_params: Vec<u8>,
}

impl Pins {
    /// One line each, `NAME BASE64URL`, as the apps' pins and `oy … public` print them.
    pub fn lines(&self) -> String {
        format!(
            "ohttp {}\ntrust-root {}\nzk-params {}",
            oyip::b64(&self.ohttp),
            oyip::b64(&self.trust_root),
            oyip::b64(&self.zk_params)
        )
    }
}

/// The files of a hub's set and what each holds; `ohttp.key` and `hub.key` are today's (X25519 OHTTP, hub key),
/// only ever kept, never derived: they go at the cutoff.
pub const HUB_FILES: [&str; 5] = ["ohttp-pq.key", "server.cert", "zk.params", "ohttp.key", "hub.key"];

/// Writes the keys a hub needs into the new directory `out`: the ML-KEM OHTTP key derived; the server certificate and
/// zkgroup params derived unless `keep` (a directory with today's files of those names) has them, which are then
/// copied as they are, as are its `ohttp.key` and `hub.key`. Returns a line per file: derived or kept.
pub fn write_hub(seed: &Seed, choice: &Choice, out: &Path, keep: Option<&Path>) -> Result<Vec<String>, String> {
    std::fs::create_dir(out).map_err(|e| format!("{}: {e} (a new directory)", out.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(out, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    let kept = |name: &str| -> Result<Option<Vec<u8>>, String> {
        let Some(path) = keep.map(|dir| dir.join(name)) else { return Ok(None) };
        match std::fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    };
    let mut report = Vec::new();
    for name in HUB_FILES {
        let (bytes, how) = match (name, kept(name)?) {
            ("ohttp-pq.key", _) => (seed.ohttp(choice).to_vec(), "derived"),
            (_, Some(bytes)) => (bytes, "kept"),
            ("server.cert", None) => (seed.server_certificate(choice)?, "derived"),
            ("zk.params", None) => (seed.zk_params(choice).0, "derived"),
            (_, None) => continue,
        };
        check(name, &bytes)?;
        write_new(&out.join(name), &bytes)?;
        report.push(format!("{name}: {how}"));
    }
    Ok(report)
}

/// A kept file must be what its name says, so a hub does not find out at its start.
fn check(name: &str, bytes: &[u8]) -> Result<(), String> {
    let ok = match name {
        "server.cert" => crate::certificate::Signer::from_bytes(bytes).map(|_| ()),
        "zk.params" => crate::groups::Zk::from_bytes(bytes).map(|_| ()),
        _ if bytes.len() == 32 => Ok(()),
        _ => Err("not 32 bytes".into()),
    };
    ok.map_err(|e| format!("{name}: {e}"))
}

/// A new file readable by its owner alone, never over one that is there.
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|e| format!("{}: {e}", path.display()))
}

/// `oy service-keys …` (main.rs's usage).
pub fn command(args: &[&str]) -> Result<String, String> {
    const USAGE: &str = "usage: oy service-keys new SEED_FILE [--spare] | public SEED_FILE [OPTIONS] | \
                         hub SEED_FILE OUT_DIR [--keep DIR] [OPTIONS] | \
                         stats-read SEED_FILE OUT_FILE [--stats-read-version N] [--with-before]; \
                         OPTIONS: --spare --app NAME \
                         --ohttp-id N --ohttp-version N --root-version N --server-key-id N --zk-version N";
    let (words, flags) = match args.iter().position(|a| a.starts_with("--")) {
        Some(at) => args.split_at(at),
        None => (args, &[][..]),
    };
    let mut choice = Choice::default();
    let mut keep = None;
    let mut stats_version = 1;
    let mut with_before = false;
    let mut flags = flags.iter();
    while let Some(flag) = flags.next() {
        if *flag == "--spare" {
            choice.ohttp_id = OHTTP_SPARE_ID;
            continue;
        }
        if *flag == "--with-before" {
            with_before = true;
            continue;
        }
        let value = *flags.next().ok_or(USAGE)?;
        let number = || value.parse::<u32>().map_err(|_| format!("{flag}: a number"));
        match *flag {
            "--app" if crate::config::valid_app_name(value) => choice.app = value.into(),
            "--ohttp-id" => choice.ohttp_id = value.parse().map_err(|_| "--ohttp-id: 0 to 255")?,
            "--ohttp-version" => choice.ohttp_version = number()?,
            "--root-version" => choice.root_version = number()?,
            "--server-key-id" => choice.server_key_id = number()?,
            "--zk-version" => choice.zk_version = number()?,
            "--keep" => keep = Some(std::path::PathBuf::from(value)),
            "--stats-read-version" => stats_version = number()?,
            _ => return Err(USAGE.into()),
        }
    }
    if matches!(choice.ohttp_id, 1 | 2) {
        return Err("--ohttp-id: 1 and 2 are today's X25519 keys'".into());
    }
    match words {
        ["new", file] => {
            let seed = Seed::new()?;
            write_new(Path::new(file), seed.bytes())?;
            Ok(seed.public(&choice).lines())
        }
        ["public", file] => Ok(Seed::read(file)?.public(&choice).lines()),
        ["hub", file, out] => {
            let seed = Seed::read(file)?;
            let report = write_hub(&seed, &choice, Path::new(out), keep.as_deref())?;
            Ok(format!("{}\n{}", report.join("\n"), seed.public(&choice).lines()))
        }
        ["stats-read", file, out] => {
            // One key a line: the one in use first; with --with-before the one of before after it (accepted too,
            // never sent once the admin page has the first).
            let seed = Seed::read(file)?;
            let mut keys = format!("{}\n", seed.stats_read(stats_version));
            if with_before {
                keys += &format!("{}\n", seed.stats_read_before(stats_version));
            }
            write_new(Path::new(out), keys.as_bytes())?;
            Ok(format!("stats-read v{stats_version}{}: {out}", if with_before { " and the one before" } else { "" }))
        }
        _ => Err(USAGE.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(byte: u8) -> Seed {
        Seed::from_bytes(&[byte; 32]).unwrap()
    }

    #[test]
    fn every_key_is_derived_again_the_same_and_each_label_and_version_apart() {
        let choice = Choice::default();
        let (a, b) = (seed(1).public(&choice), seed(1).public(&choice));
        assert_eq!((a.ohttp.clone(), a.trust_root, a.zk_params.clone()), (b.ohttp, b.trust_root, b.zk_params));
        let spare = seed(2).public(&Choice { ohttp_id: OHTTP_SPARE_ID, ..Choice::default() });
        assert_ne!(spare.trust_root, a.trust_root);
        assert_eq!((spare.ohttp[0], a.ohttp[0]), (OHTTP_SPARE_ID, OHTTP_ID));
        // A new OHTTP version rotates that key alone.
        let rotated = seed(1).public(&Choice { ohttp_version: 2, ..Choice::default() });
        assert_ne!(rotated.ohttp, a.ohttp);
        assert_eq!((rotated.trust_root, rotated.zk_params), (a.trust_root, a.zk_params.clone()));
        // Another app: its own zk params and server key, the network's one trust root.
        let todo = Choice { app: "todo".into(), ..Choice::default() };
        assert_ne!(seed(1).public(&todo).zk_params, a.zk_params);
        assert_eq!(seed(1).public(&todo).trust_root, a.trust_root);
        // The server certificate is the app's key under that root.
        let signer = crate::certificate::Signer::from_bytes(&seed(1).server_certificate(&todo).unwrap()).unwrap();
        assert_eq!((signer.root(), signer.key_id()), (a.trust_root, 1));
        assert!(a.lines().starts_with("ohttp "));
    }

    #[test]
    fn a_hubs_set_holds_derived_keys_and_keeps_todays() {
        let dir = tempfile::tempdir().unwrap();
        let choice = Choice::default();
        let report = write_hub(&seed(1), &choice, &dir.path().join("derived"), None).unwrap();
        assert_eq!(report, ["ohttp-pq.key: derived", "server.cert: derived", "zk.params: derived"]);
        let derived = |name: &str| std::fs::read(dir.path().join("derived").join(name)).unwrap();
        assert_eq!(derived("ohttp-pq.key"), seed(1).ohttp(&choice));
        assert_eq!(derived("zk.params"), seed(1).zk_params(&choice).0);
        // Not over an existing set.
        assert!(write_hub(&seed(1), &choice, &dir.path().join("derived"), None).is_err());

        // Today's live keys, kept as they are: the import path, no rotation.
        let today = dir.path().join("today");
        std::fs::create_dir(&today).unwrap();
        let (zk, _) = crate::groups::new_params();
        let cert = crate::certificate::test_file();
        for (name, bytes) in
            [("server.cert", &cert[..]), ("zk.params", &zk[..]), ("ohttp.key", &[9; 32][..]), ("hub.key", &[8; 32])]
        {
            std::fs::write(today.join(name), bytes).unwrap();
        }
        let report = write_hub(&seed(1), &choice, &dir.path().join("kept"), Some(&today)).unwrap();
        let expected =
            ["ohttp-pq.key: derived", "server.cert: kept", "zk.params: kept", "ohttp.key: kept", "hub.key: kept"];
        assert_eq!(report, expected);
        for name in ["server.cert", "zk.params", "ohttp.key", "hub.key"] {
            assert_eq!(
                std::fs::read(dir.path().join("kept").join(name)).unwrap(),
                std::fs::read(today.join(name)).unwrap()
            );
        }
        // A kept file that is not what its name says is refused.
        std::fs::write(today.join("zk.params"), b"nonsense").unwrap();
        assert!(write_hub(&seed(1), &choice, &dir.path().join("bad"), Some(&today)).is_err());
    }

    /// The keys a seed's set holds serve: the hub opens a request wrapped to the pinned config.
    #[test]
    fn the_pinned_config_is_the_hubs_key() {
        let choice = Choice::default();
        let pins = seed(1).public(&choice);
        let key = oyip::net::ohttp::PrivateKey::derive(choice.ohttp_id, &seed(1).ohttp(&choice));
        let (request, _) = oyip::net::ohttp::Config::decode(&pins.ohttp).unwrap().encapsulate(b"x").unwrap();
        assert_eq!(key.decapsulate(&request).unwrap().0, b"x");
    }

    /// The read key of oy-node-stats, `oy/stats-read/vN`: fixed for a seed and version (oy-deploy's own derivation
    /// checks the same values, ops/deploy/tests), another version another key, written once; the one of before
    /// (label `stats read`) as a second line only when asked.
    #[test]
    fn the_stats_read_key_is_fixed_per_version() {
        assert_eq!(seed(1).stats_read(1), STATS_READ_SEED_1_V1);
        assert_eq!(seed(1).stats_read_before(1), STATS_READ_BEFORE_SEED_1_V1);
        assert_ne!(seed(1).stats_read(2), STATS_READ_SEED_1_V1);
        assert_ne!(seed(2).stats_read(1), STATS_READ_SEED_1_V1);
        let dir = tempfile::tempdir().unwrap();
        let (file, out) = (dir.path().join("seed"), dir.path().join("stats-read.key"));
        std::fs::write(&file, [1u8; 32]).unwrap();
        let (file, out) = (file.to_str().unwrap(), out.to_str().unwrap());
        command(&["stats-read", file, out]).unwrap();
        assert_eq!(std::fs::read_to_string(out).unwrap(), format!("{STATS_READ_SEED_1_V1}\n"));
        assert!(command(&["stats-read", file, out]).is_err(), "never over a key");
        let both = dir.path().join("both.key");
        let both = both.to_str().unwrap();
        command(&["stats-read", file, both, "--with-before"]).unwrap();
        let expected = format!("{STATS_READ_SEED_1_V1}\n{STATS_READ_BEFORE_SEED_1_V1}\n");
        assert_eq!(std::fs::read_to_string(both).unwrap(), expected);
    }

    /// HKDF-SHA256(seed 32 × 0x01, salt "oy service seed v1", info "oy/stats-read/v1"), computed apart.
    const STATS_READ_SEED_1_V1: &str = "e5b0bd4299bf16fda3a3b32fbd903f3cdd9ee5b72af7b7823b68cc4d026a4810";
    /// The same with info "oy service key stats read v1" (Oy v0.6.0 to v0.6.2).
    const STATS_READ_BEFORE_SEED_1_V1: &str = "2332bb19e6e8978bf54488d6b5dc4e9f1476b6299729b427e657f02a18bf14dd";

    #[test]
    fn the_command_refuses_todays_key_ids_and_writes_no_seed_twice() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("seed");
        let file = file.to_str().unwrap();
        let pins = command(&["new", file]).unwrap();
        assert_eq!(command(&["public", file]).unwrap(), pins);
        assert!(command(&["new", file]).is_err(), "never over a seed");
        assert!(command(&["public", file, "--ohttp-id", "1"]).is_err());
        assert_ne!(command(&["public", file, "--spare"]).unwrap(), pins);
        assert_eq!(std::fs::read(file).unwrap().len(), SEED_LEN);
    }
}
