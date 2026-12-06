//! The physical ceilings of one core for the hub's per-request work (issue #14 bench): each operation timed alone.
//!   cargo run --release -p oy-hub --example ceilings [DB_DIR]

use std::time::Instant;

fn per_s(label: &str, n: u64, f: impl FnMut(u64)) {
    let mut f = f;
    for i in 0..n / 10 {
        f(i);
    }
    let t = Instant::now();
    for i in 0..n {
        f(i);
    }
    let s = t.elapsed().as_secs_f64();
    println!("{label:<52} {:>10.0}/s  {:>8.2} us", n as f64 / s, s * 1e6 / n as f64);
}

fn main() {
    let dir = std::env::args().nth(1).unwrap_or_else(|| ".".into());
    let mut rng = rand::rng();
    // XEdDSA (libsignal), as a signed request's check.
    let pair = libsignal_protocol::KeyPair::generate(&mut rng);
    let msg = [7u8; 96];
    let sig = pair.private_key.calculate_signature(&msg, &mut rng).unwrap();
    per_s("XEdDSA verify (signed request)", 20_000, |_| {
        assert!(pair.public_key.verify_signature(&msg, &sig));
    });
    // SHA-256 of a 1 KB envelope.
    use sha2::Digest;
    let body = vec![5u8; 1024];
    per_s("SHA-256 1 KB", 1_000_000, |_| {
        std::hint::black_box(sha2::Sha256::digest(&body));
    });
    // OHTTP with ML-KEM-1024, as the hub opens a wrapped request and seals its answer.
    let key = oyip::net::ohttp::PrivateKey::derive(1, &[3u8; 32]);
    let config = oyip::net::ohttp::Config::decode(&key.config()).unwrap();
    let requests: Vec<Vec<u8>> = (0..2_200).map(|_| config.encapsulate(&body).unwrap().0).collect();
    per_s("OHTTP ML-KEM-1024 decapsulate + answer 64 B", 2_000, |i| {
        let (_, wrap) = key.decapsulate(&requests[i as usize % requests.len()]).unwrap();
        std::hint::black_box(wrap.encapsulate(&[0u8; 64]).unwrap());
    });
    // SQLite: a 1 KB row with one index, WAL.
    for (label, sync, batch) in [
        ("SQLite insert, own commit, synchronous=NORMAL", "NORMAL", 1u64),
        ("SQLite insert, own commit, synchronous=FULL", "FULL", 1),
        ("SQLite insert, 100 per commit, synchronous=FULL", "FULL", 100),
        ("SQLite insert, 100 per commit, synchronous=NORMAL", "NORMAL", 100),
    ] {
        let path = format!("{dir}/ceil-{sync}-{batch}.db");
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(format!("{path}-wal"));
        let db = rusqlite::Connection::open(&path).unwrap();
        db.execute_batch(&format!(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous={sync};
             CREATE TABLE m(id INTEGER PRIMARY KEY, device BLOB, envelope BLOB); CREATE INDEX m_d ON m(device, id);"
        ))
        .unwrap();
        let n = if sync == "FULL" && batch == 1 { 2_000 } else { 50_000 };
        let stmt_db = db;
        per_s(label, n, |i| {
            if i % batch == 0 {
                stmt_db.execute_batch("BEGIN").unwrap();
            }
            stmt_db
                .prepare_cached("INSERT INTO m(device, envelope) VALUES (?1, ?2)")
                .unwrap()
                .execute(rusqlite::params![&[(i % 64) as u8; 16][..], &body[..]])
                .unwrap();
            if i % batch == batch - 1 {
                stmt_db.execute_batch("COMMIT").unwrap();
            }
        });
        if !stmt_db.is_autocommit() {
            stmt_db.execute_batch("COMMIT").unwrap();
        }
        let wal = std::fs::metadata(format!("{path}-wal")).map(|m| m.len()).unwrap_or(0);
        println!("{:<52} WAL {} KB", "", wal / 1024);
        drop(stmt_db);
        for f in [path.clone(), format!("{path}-wal"), format!("{path}-shm")] {
            let _ = std::fs::remove_file(f);
        }
    }
}
