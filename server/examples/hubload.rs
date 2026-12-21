//! hubload: a hub's own work under load, its requests inside OHTTP (the hub holds `oy test-keys`' OHTTP key).
//!   hubload URL [--recipients 64] [--steps 16,32,64,128] [--seconds 30] [--envelope 1024] [--no-fetch]
//! Recipients sign up first (in parallel). Each step: CONNS closed-loop senders post sealed contact envelopes (the
//! body and headers prepared once per recipient, a marker written in), round robin over the recipients; each
//! recipient long-polls and acknowledges what it got (signed, as a phone). One JSON line per step: accepted/s,
//! statuses, send latency p50/p99/max, delivered/s, the fetch+ack round, the generator's own CPU.

#[path = "../tests/support/inside.rs"]
mod inside;

use inside::Inside;
use libsignal_protocol::KeyPair;
use oyip::net::{api, cert, devices, handle::Handle, request};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Phone {
    user: oyip::UserId,
    device: oyip::DeviceId,
    hash: [u8; 32],
    auth: KeyPair,
    last_time: AtomicU64,
}

fn public(pair: &KeyPair) -> [u8; 32] {
    pair.public_key.public_key_bytes().try_into().unwrap()
}

fn signed_prekey(id: u32) -> api::SignedPrekey {
    api::SignedPrekey { id, key: vec![(id & 0xff) as u8; 32].into(), signature: vec![0x5a; 64].into() }
}

impl Phone {
    async fn register(http: &reqwest::Client, url: &str, name: &str, n: u64) -> Self {
        let account = KeyPair::generate(&mut rand::rng());
        let auth = KeyPair::generate(&mut rand::rng());
        let device_key = public(&KeyPair::generate(&mut rand::rng()));
        let mut device_id = [0u8; 16];
        device_id[..8].copy_from_slice(&n.to_be_bytes());
        device_id[8..16].copy_from_slice(&rand::random::<u64>().to_be_bytes());
        let handle = Handle::username(name);
        let sign = |msg: &[u8]| -> [u8; 64] {
            (*account.private_key.calculate_signature(msg, &mut rand::rng()).unwrap()).try_into().unwrap()
        };
        let certificate = cert::DeviceCertificate {
            account_key: public(&account),
            signature: sign(&cert::to_be_signed(&device_key)),
        };
        let body = oyip::encode(&api::Register {
            username: handle.value.clone(),
            attest: None,
            device: api::NewDevice {
                device_id,
                device_key,
                auth_key: public(&auth),
                certificate: certificate.to_bytes().into(),
                push: api::Push::none(),
                registration_id: 1,
                proof: sign(&api::registration_to_be_signed(&handle, &device_id, &device_key, &public(&auth))),
                prekeys: api::Prekeys {
                    signed: Some(signed_prekey(1)),
                    last_resort: Some(signed_prekey(2)),
                    one_time: vec![],
                    kyber: vec![],
                },
            },
        });
        loop {
            let r = http.post(format!("{url}{}", api::REGISTER)).body(body.clone()).inside().await;
            match r {
                Ok(r) if r.status().as_u16() == 200 => {
                    let bytes = r.bytes().await.unwrap();
                    let user = oyip::decode::<api::Registered>(&bytes).unwrap().user_id;
                    let hash = devices::hash(&public(&account), &[device_key]);
                    return Phone { user, device: device_id, hash, auth, last_time: AtomicU64::new(0) };
                }
                Ok(r) if matches!(r.status().as_u16(), 503 | 429) => {
                    tokio::time::sleep(Duration::from_millis(200)).await
                }
                Ok(r) => panic!("sign-up {name}: {} {}", r.status(), r.text().await.unwrap_or_default()),
                Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
            }
        }
    }

    fn signed(
        &self,
        http: &reqwest::Client,
        url: &str,
        method: reqwest::Method,
        path: &str,
        body: Vec<u8>,
    ) -> reqwest::RequestBuilder {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        let time = now.max(self.last_time.load(Relaxed) + 1);
        self.last_time.fetch_max(time, Relaxed);
        let hash: [u8; 32] = Sha256::digest(&body).into();
        let data = request::to_be_signed_hash(method.as_str(), path, time, &hash);
        let signature = self.auth.private_key.calculate_signature(&data, &mut rand::rng()).unwrap();
        http.request(method, format!("{url}{path}"))
            .header(request::HEADER_TIME, time.to_string())
            .header(request::HEADER_SIGNATURE, oyip::b64(&signature))
            .header(request::HEADER_DEVICE, oyip::b64(&self.device))
            .body(body)
    }
}

fn quantile(sorted: &[u32], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    sorted[((sorted.len() as f64 * q) as usize).min(sorted.len() - 1)] as f64 / 1000.0
}

fn cpu_s() -> f64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
    let f: Vec<&str> = stat.rsplit(')').next().unwrap().split_whitespace().collect();
    (f[11].parse::<f64>().unwrap() + f[12].parse::<f64>().unwrap()) / 100.0
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let url = args.next().expect("URL");
    let (mut recipients, mut steps, mut seconds, mut size, mut fetch) =
        (64usize, vec![16usize, 32, 64, 128], 30u64, 1024usize, true);
    while let Some(flag) = args.next() {
        let mut v = || args.next().expect("value");
        match flag.as_str() {
            "--recipients" => recipients = v().parse().unwrap(),
            "--steps" => steps = v().split(',').map(|s| s.parse().unwrap()).collect(),
            "--seconds" => seconds = v().parse().unwrap(),
            "--envelope" => size = v().parse().unwrap(),
            "--no-fetch" => fetch = false,
            other => panic!("unknown {other}"),
        }
    }
    let http = reqwest::Client::builder().pool_max_idle_per_host(4096).tcp_nodelay(true).build().unwrap();
    let tag = rand::random::<u32>() % 100_000;
    let t = Instant::now();
    let signups: Vec<_> = (0..recipients)
        .map(|i| {
            let (http, url) = (http.clone(), url.clone());
            tokio::spawn(
                async move { Arc::new(Phone::register(&http, &url, &format!("load{tag}x{i}"), i as u64).await) },
            )
        })
        .collect();
    let mut phones: Vec<Arc<Phone>> = vec![];
    for s in signups {
        phones.push(s.await.unwrap());
    }
    eprintln!("{} recipients signed up in {:.1} s", phones.len(), t.elapsed().as_secs_f64());
    // Prepared once: each recipient's path and header values.
    let targets: Arc<Vec<(String, String)>> = Arc::new(
        phones.iter().map(|p| (format!("{url}{}/{}", api::INBOX, oyip::b64(&p.user)), oyip::b64(&p.hash))).collect(),
    );
    let mut template = vec![oyip::seal::envelope::SEALED; size];
    template[9..].iter_mut().enumerate().for_each(|(i, b)| *b = (i * 31 % 251) as u8);
    let template = bytes::Bytes::from(template);
    let delivered = Arc::new(AtomicU64::new(0));
    let fetch_ms = Arc::new(Mutex::new(Vec::<u32>::new()));
    let fetch_errors = Arc::new(AtomicU64::new(0));
    let stop_fetch = Arc::new(AtomicBool::new(false));
    let mut fetchers = vec![];
    if fetch {
        for phone in &phones {
            let (phone, http, url) = (phone.clone(), http.clone(), url.clone());
            let (delivered, fetch_ms, fetch_errors, stop) =
                (delivered.clone(), fetch_ms.clone(), fetch_errors.clone(), stop_fetch.clone());
            fetchers.push(tokio::spawn(async move {
                while !stop.load(Relaxed) {
                    let t = Instant::now();
                    let r = phone.signed(&http, &url, reqwest::Method::GET, &api::inbox_path(2), vec![]).inside().await;
                    let Ok(r) = r else {
                        fetch_errors.fetch_add(1, Relaxed);
                        continue;
                    };
                    if r.status().as_u16() != 200 {
                        fetch_errors.fetch_add(1, Relaxed);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                    let inbox: api::Inbox = oyip::decode(&r.bytes().await.unwrap()).unwrap();
                    if inbox.items.is_empty() {
                        continue;
                    }
                    let ids: Vec<u64> = inbox.items.iter().map(|i| i.id).collect();
                    let n = ids.len() as u64;
                    let body = oyip::encode(&api::Ack { ids });
                    match phone.signed(&http, &url, reqwest::Method::POST, api::INBOX_ACK, body).inside().await {
                        Ok(r) if r.status().as_u16() == 204 => {
                            delivered.fetch_add(n, Relaxed);
                            fetch_ms.lock().unwrap().push(t.elapsed().as_micros() as u32);
                        }
                        _ => {
                            fetch_errors.fetch_add(1, Relaxed);
                        }
                    }
                }
            }));
        }
    }
    let marker = Arc::new(AtomicU64::new(1));
    for &conns in &steps {
        let deadline = Instant::now() + Duration::from_secs(seconds);
        let d0 = delivered.load(Relaxed);
        fetch_ms.lock().unwrap().clear();
        let c0 = cpu_s();
        let started = Instant::now();
        let tasks: Vec<_> = (0..conns)
            .map(|c| {
                let (http, targets, template, marker) =
                    (http.clone(), targets.clone(), template.clone(), marker.clone());
                tokio::spawn(async move {
                    let mut lat = Vec::new();
                    let mut statuses = BTreeMap::<u16, u64>::new();
                    let mut k = c;
                    while Instant::now() < deadline {
                        let (path, hash) = &targets[k % targets.len()];
                        k += 1;
                        let mut body = template.to_vec();
                        body[1..9].copy_from_slice(&marker.fetch_add(1, Relaxed).to_be_bytes());
                        let t = Instant::now();
                        let request = http.post(path).header(api::HEADER_DEVICES, hash.as_str());
                        let r = request.header(api::HEADER_COPIES, "1").body(inside::copies(1, body)).inside().await;
                        let status = match r {
                            Ok(r) => {
                                let s = r.status().as_u16();
                                let _ = r.bytes().await;
                                s
                            }
                            Err(_) => 599,
                        };
                        if status == 202 {
                            lat.push(t.elapsed().as_micros() as u32);
                        }
                        *statuses.entry(status).or_default() += 1;
                    }
                    (lat, statuses)
                })
            })
            .collect();
        let mut lat = vec![];
        let mut statuses = BTreeMap::<u16, u64>::new();
        for task in tasks {
            let (l, s) = task.await.unwrap();
            lat.extend(l);
            for (k, v) in s {
                *statuses.entry(k).or_default() += v;
            }
        }
        let wall = started.elapsed().as_secs_f64();
        let gen_cpu = (cpu_s() - c0) / wall;
        // The tail: what was accepted, delivered (up to 15 s more).
        let accepted = statuses.get(&202).copied().unwrap_or(0);
        let drain_started = Instant::now();
        while fetch && delivered.load(Relaxed) - d0 < accepted && drain_started.elapsed() < Duration::from_secs(15) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let got = delivered.load(Relaxed) - d0;
        lat.sort_unstable();
        let mut fm = fetch_ms.lock().unwrap().clone();
        fm.sort_unstable();
        let line = serde_json::json!({
            "conns": conns, "seconds": wall, "accepted": accepted, "accepted_per_s": accepted as f64 / wall,
            "statuses": statuses, "send_ms": {"p50": quantile(&lat, 0.5), "p99": quantile(&lat, 0.99), "max": quantile(&lat, 1.0)},
            "delivered": got, "drain_after_s": drain_started.elapsed().as_secs_f64(),
            "fetch_ack_ms": {"p50": quantile(&fm, 0.5), "p99": quantile(&fm, 0.99), "rounds": fm.len()},
            "fetch_errors": fetch_errors.load(Relaxed), "generator_cores": gen_cpu,
        });
        println!("{line}");
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    stop_fetch.store(true, Relaxed);
    for f in fetchers {
        let _ = f.await;
    }
}
