//! Oblivious HTTP (spec 4.1, RFC 9458 with Binary HTTP, RFC 9292): a `Transport` that wraps every request to the
//! hub's pinned OHTTP key and posts it to `/v1/ohttp` over the platform's transport; blob data goes direct, by a
//! one-time ticket asked for inside OHTTP. Anonymous and signed requests keep their separate connections: each goes
//! over its own inner transport (`signed`, `anonymous`), which must never share a connection pool.
//! A failing OHTTP path never falls back to direct requests, and a wrapped request is never sent twice by itself.
//! Only an answer unwrapped from an outer `200` is the hub's: any other outer status (a `422` aside), and any status of
//! a direct blob transfer but its success, is a transport failure (`Err`), whoever sent it. An outer `429` (too many
//! requests from this address, refused before unwrapping) is no failure of the network: it is told as one with this
//! device's own words (`limit_answer`), and nothing goes for the time it names, `LIMIT_MOST` at most, for anyone on the
//! way may have sent it. It never settles anything.
//!
//! ML-KEM-1024 only (issue #20, `oyip::net::ohttp`, pure post-quantum): this client never wraps to an X25519 key, and
//! a config of any other KEM given to it is dropped. Hubs keep serving their X25519 key (id 1) for apps from before;
//! a hub that does not hold the pinned key answers `422` (nothing processed) and the next pin, the spare, is tried.

use crate::net::{Response, Transport};
use oyip::net::{api, limits};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The ML-KEM-1024 OHTTP key configs apps pin, per hub (`oy service-keys public SEED_FILE [--spare]`): the one the
/// hubs hold (key id 3) first, then the spare (key id 4), offline until a rotation.
pub const PINNED: &[(&str, &[&str])] = &[
    (
        "hub.justyo.app",
        &[
            "AwBCxiInfEqm_-TF_uoPwAhUc9c0wZpqHwIVrMEvxREXYfBeGcJNhwh1-kid0bRMuBpLrhGyYAytw6ZaWQixcdQspZIhrZVgDoBo0dccibmxfakD9JYQEcplzrtChKZV2zGyzciwyaOfi5hZ0xFkZ0C5dbpXKtKjBBWQo6owGaAP94ljvvgodfeTPEpPAhwklqNeGimIvNYqFgkhlqk-vShKjWWSDRGGHezAt_KxsEBnhPjDGuQ-eCFDQBiifhbJmIZ_QTtZ7XiUQoyXn9VUFwmwp3kDrmSxD6y2nkQ1jxmaFjQ4bpzFd3VYPdxsltWNPNzLP7hB4VCymBdh5mBMxCmCB5cjTsKc4bF0i-kDTYWqhBURSiyWf6dbI3V4TEZoLZqgWrFQjqjGlkQ0OOLBzbRgJ-uWcONjaDUQNoGkvnp1JnBdF0UZtUpATiacz7tujnNKuTJC5_yU50KQzqbOgiGVWVaOrHMHeTgtizIlsbC91DUMldrLw-NeBPcRxzkclmVNO2luFFVJUwg2i_PNJwSb-bhqKLPEaeLMbxGr35wS3PavEbEcChAn6BFNPfcSfSh-wlozL9ZlT8wb0OmWA2Bj3qBKbnNNilpJWit-i4TEMACsKIGvYSDOjNBi87CAW4aiZWrHFPpmqxRGW2SmuFEmgLhM4uNMC4egaoEhXDcuA5eZhAqx-GFniTEQRJBKe4gMExlSL_tHYvF3W7MKo4sDrCcHZPuV7kh7d6cD82AixYYN2SjGpsG-b1gRyNu54kGpjgyf8xWcEEa2PhewsOFqiFgClcNfpTRrUXCXT2Y5vfqJlDxyQUECTLzFqcM9eKFVPPceT-yyRSId-mm5fucCecw4M9WoR4JmAIFOTVd3V2a-BXYOgQdyYAyruLyMTMc0ypckmYaBBTgYh_ZMdiA2xKxyE7SyjJOMG9WhEZbLIOEkLxIizvp-IdVxXCBMRCg7iXZ1swApI7AaMeVg1jjKozKxNKq9mwhWB8p-N0VOBLimadLMorugVggXHKgsMreYitSjJvuPIAU2kaosSSFMGCK17rMtB2Vm3WeeVntMOoKN5pLJhjEKnwXAr1TGDyZgueYNNCakyyaWPVyZCwJ5Zfaau8tEwEsamJhlYaohY7AAuCYXa3p753URVWC2AYQrh3WUfVMvv5iHjny9EdZxOFkJmtq0GgiWDrwnGVE5iyd5jzVFiSQ9KiIdk5Yf0liGVtS24jI7saVbo5AD0YWeqIeQQHZfO9QGXzSOYitbu9Qa_7yL2wpTl_dI7ipMD0kdDRWNsNAOhvCeSWhCEXUikxDK5WiS2KNfn_MGXEkaxaRHZ0AaJCvMtXt4NbOlzpuG9xWvivQ1UCYnVtMTlQOGX8Cxm9gSHVlYakuikemL3hhaguGJvAyaFZR6D9BGWXZma6zO-qyAGhxc88OLSKuOTNFPdEpWjjtyVWCmKlWt7hd9EuOJavx3mDNLXDFMZ1BCmqNOAVN2V6qQQxZIkwUEmZIjY2sQbrtgz3fCbXplvjSpyDY2pWQ7eaLL3Wyi2RLDhPiIGXihFpE2xfpvN2KKCEkA0cxmzdux-rl7TLuW18Qj-WLMVopeQZSC3HkG1GeM6StMw_oayeNzlpOeCKADf2eI0TuRZBk5hlAwHLZsyFA_qJK5yrGSsdE5h1shwmGtDwxHd6gBtNKXn8VvDRqOm8gIiaJ9VFJOoeJ1NycwHipMR3ybfpuELkOYv4el-KCmNwixGrszxnJON4ZZ2JJT9QCSDXlYC4qEKjw-srxDdfWp0VqxYyy1voddH8xq2bNuf6QREFsa09UaAzGM8oRUDbsx57IxsQCxhOHEJpiUmRs0m_JkX1tWk4SCHKU5oHmvJzuR34Y996iV-PsmWetPeIJAIPJxoSgyj8FQdRY0IbiJIwEmHQE6ayBFofNNaokFfOsROpJpYdUsRWR-YJAY0NgcGcJNv0NuxiEzh4WHBoxr0pkW-wZ47iyrXvGEzVul4pVxJShnRtLE1QFTl1EAmErMfjAbfXA8h-W0svCOakleFol0FZsxpgEI6IK6rYkq3Ag0ujno8-WUcdBoXHFgtLDukYnuuFHMkfbQKplQQfMABAABAAI",
            "BABCtWhYTdezFCN7AzNSukxRTJmGcCWxAQmTzFAUqrV5zCuQhmvDsQtOeOauwsUPonCFC0ujjyli2iu9JuCNabiHpmgZJpthg0OF1UJJepSS4It2indJoSYuUJAYk5wxJ7BHMkON11A8ghyTCAAQZlxV_xZq3UK-Vqg__VUWG-MTWcAwGxWmFgNpQXU5WhOGbFS8ZNxtVay-P4QD8wSbUgQChfpnlvY1MwWYUKwCAmezOEMG0-g3zbGRiDAFZkFZjTly-ows8AF3TDMD5RaRW3F9PThSxKZZicjBD4F5YDUhTMhkqDRdj_W-2uld-lm9YwQnDJBMrxENQ_SYd6c1NKRyh7qp0qdYI0xEHuIc4Si62zQ1NsWLCrkliAKh6iqzVwnMGCcbkdp3ucuV_dUUVFuxIDEd2LtYz5yIpshnkJzHvLwPWZZ6y2QdhUKBHkkr2fShw9MDxdUaU3OBcyKCOSoG22i731Aew2WuCFJ8a-stZYg42ZJ6UGMDugIb1PeEbEFGjwDB5wpfHeQzarkmFABe88Sj3nd3KMKta0GkfTVYpTun_PCG-MSI51l57vCgKYZ1cvEqFCFTWTTKoKowtbHHsfQk8rWP3UQ1jNIYDVtUKIZ00OeI7ElU0ZiGqOh5ybrCaSvMTCNLA5mkdxArarJR22prRYsrl0o-cjBfDEInoeGEPNQUjJpr8LItmLXBCTkmfYdhbXSN3IVm0CXPTcIXtlIHBSHJvyR8YBRpmfIioAYsawSOF5dXl7VBHtoycaybbzBu1wGAzDNIBkRaEtMiOEqDJuIAh9kIN4LCn1tiL9NaloiXLTViu7Cgt7CVgSqPiHe09qIZECJvirYgL2dLx0g-KifN9klQnRcowQS8XXu_qilZ8bo8hUadSBLG05Q_EjUYJNo2vkkUY2pr2zTKu4MWeONM_KKw8dxdNazCpsIq_WUpxghwfRFl4UOX2KWeXKESftm6Zvie0uNlUlQ4biAaAKCDjICoI7Qb8KvHr4loV0Ky5bRQv5O_kAE6RBtDlfaEdrjLrWgG-hYa4BFE_qwX1TW6OlFXYZGy_nGNo0UZsNOM0EKlLLEpxth-w9REwcWdtamYBGchmKGkw9sferJqVTmVtWhm7RGP9BSp7AzDV4B-30K0i_wZ4ItsXOPJc7EKCKN08UMIuEKdhuOErMUtTLO-NEZWEdY22FBtrCSkB9O3BqN_LJUARaGUWgAAmVqOMpOKpUWpxTWW9kcyIYJ92Kpajmynl7hZkydkDWoVyPgDsAjKsycJKhZtI-oKK8tjZ7GZ-pQk4eB15SQlGGnCO4WHocfE2UyUVswmfDQdHEBct4hz_fO-BldYS9xfF0Gd0vkuHYmFspoYLdUjQidPNmu2w2EO9bwfyzoMBRjIH-eKUPJ4n1DL1qwZOtSXQoBU7uWKIUAhtniEllAEiMtWBFtPlykyIcp8G2E_I9lviuF5iYy7TqIpBNlU2EwEp4ROiVKCzwC-orMcADCykhYkfVwYxUxAsyV5htoW2jGnZSh7XSKNlSllgetmBVYC8vIXM1wQSJsdZ_jIoLYuHZZA0dsSyKVLA2V_5grKT2I-zhS-U-Z5qdNeIwARK5IYKrFAyuedXjSlSmA05TBztwa2zSSh0JErUbzHb2JFw_tG1zS2JxlJ8aWwuCaY97iqJahox-xjL8aKdXFJmWtqlCllTclaxDZu8ZBx5bvGRFKkbjx54eNI9sXFyoeGwIGMtiNaRItczpU2Xup2f8GE3AR2giewwirJj4ObudpZzoSdW2ySuraZfzyNq8Uvm5aq-yQrz9TMdryw-ZN5MdJdf4GASvyhgdWSDbcAynl7eVap1JZVK_VB6sZ1cEquo8BVaeJUhgiW_qoL_RXPhpo86ixj1ugFdvSDKYu5MtgIRMm55BiAv0lXE_Kix5AOgQHE9kl0C4QQ16cZtkhTtaNW5LcQTxennNQvhXYwq-w7PMaSgYZYxUhypIkTJtNzJcKq8Us3rpquLURqoCyMe0S3-QKSf-gxZkvD5HdZxZrCE2YgS3UnnpgO-FWBL4iBqAg9VW-XqewQvcW_A9fvQBoKDCdWYjvGvTUiIa9JXXjs988ABAABAAI",
        ],
    ),
    ("dev.justyo.app", &["AwBCqqcjSZTLtCx-GWGJ8di08wkIPItastFnQoS1XfVxNeht2_Szv_w7gKduDzQHM-JmhWsODWKVjauWSgmlR8UJX6gZxOmha_KTCdXLD6ioZFofseVHO9Z4VlZEsYpBYSG5TkarRvXHdoeFNOwHoKqwSit7VBY43NUDShl0vFQfO9sWFEcaguxJUMGtxsCSpiJEZIN5iokMGDptolKqatZhVnJ9SUxksYJ71lZpRoA8dTkgA0U9qqV7aKob9JTJEGnKcnkiSMBYROQ3-xCnAsFRglQKr5efoKsvzDtB0TuXRlc7b0tiA8Wo4Twej5gBN7epTZtH3oynpfC7ROibcSEzzWoHRlEwKIaWpXTLnUbK63CY9_KFttwxdCII0xchfiNJTPrL8bagRCmRn5KNbnQFcEiLnWaZgvBLdzcegJFSw1eQ7EGmoGS1yKvCHxxaVtXEdqNm_buEzQR-4fidibkIyaGz_ysWEcRxjHVFhbsfsUSzb7OH46K0AMljERG6drw9wArGYXNjJdse-aY6_nRrBdt54jxS3jo4JYWJzTWnJ7aO4heT5GxF4vqK0qu72mEIaUiMpkQGk5PKyPqRWnvEo1pWKIgCc4DI96jAZ_q3vhREDdO8apQnWqQvITqMpGJbGxenfyGVtkSWz9UxIrZmLjkAyEUsTStpfWmE2tBytTtjPPswv_VwPeIWssyg-UrEg7c6K2wKezc7pWiGWxus2alHJqKJBDl74eRaK2kpi0UYMlEH30h-SSqXFJsy68SuW0ZXxUakwXEdkkcQRUKYPiSJ2LQ_NTgJcWO3ugUH_dbNufayslNDR_pci7ZULPuo7AF-J3pI7CxB3gtK49ESrwBwQXLBu4PPAvhL2ecshnEwLYwIiSkJB6gi99RtoQpgxBdvrJwpNVSEd4pzLXww_jmmENGMhNyJ-rAG2Yoql3s3gsUimMqmV0BEQCi5LTwGGHa8crEVu6gGYkE1SukEr5GBkWFQMee3TFAu8TVEUSnITAk9r_mtl7sCwsSyDfuV0LSlkzsDOMiVuyWRO7Y9WksWoCVTMnRjFUkLajyNDekcmRAbSDfH8li97uSB_LO5UyoG-PVT5trA3YWD6uTBbupc8kcZbHIXPcSbiOUOPlXIdNkcLuuh5fDHUYwePCsdklVZspLOz7GJHBFBY5ZGirVX8Cu5ormQiog_s2K0yRIYnHe5bFg1JfS6sPgg-AcvlMOZCAPN6vnCOwpcVeLND-dhtLKUGSvIMSqRs_kAVoopF7kWoqRDxjMjAmEoQmvGG2Ml3fs81HA2yToeU2cxe3Y0UUMlBMgHAIlKIrbLoUTOt2NwOkV7HhxlFjSSbkFauHuouOuLSohCrMpJvjlLYKhSLsh2vER36uSqO9UqRMQ3gDM39HoReLsnXfrOz_oVsSp7C0VILTFc4mWomesKA0VM8rXA7BaWoxO6U0OqI_q7F8Y3j2YbDuUH3UGnUiJvZaUst2O4CYR6wkQAHupUB8kYh7IffMiDx_Nh_IpfICoLUBWLopBNHNU2LyRUvBti0AW5GxEdfLwLybd5VlInu_QXxFI9KXqaEjDF7ERx4hwFIgBbUQqsRaW8RmkNSughv_ltkiCCcMmrOhhKecyASuEai6EzfkIUsuAx2OwhHRS7-ukaXAJmEOgWdhZIE-C6a4eY9PmtNfBVaHRZL9RaDhPKNbFR08wY72KDlWk0LdquhniXbRRqSsxKyiGTGCOHQtA61-QkTLswEuhxwirMFVl9UpeDyKSRJ-egFiIh18CsZzM9H_ihw9tL8ai30oCFDhq3KmeUM8Q8xaq3x1eD3fZv9naYJANVu_KQtWKl3nm8BcKoJuK4NXQ7RwFfzZs3yqk5yLh9yftOnuVacvfJURrMVAFwuJqxgwR3JrpAbwMgNWMbsbWfVRgAm9IAa6Jn15lU9-FW80eS7aU9lud2HIpsmnRux-Ju5sZZUCUhrEZpoWsK57tWKtbKvAOWuXUMibSifyFpntRoRuEZB7xVTkGrEoDDJFcb83WjN9QkEJkzwza9-Ry0TUbHa6apGoGulBIbocyqOIlUc-ebs0HNJmGFUPFDb4dIuyFKRy3ItYEABAABAAI"]),
];

/// The pinned configs of a hub's host, decoded; none for a hub not listed.
pub fn pinned(host: &str) -> Vec<Vec<u8>> {
    let host = host.trim_start_matches("https://").trim_start_matches("http://").split(['/', ':']).next().unwrap_or("");
    PINNED
        .iter()
        .filter(|(h, _)| *h == host)
        .flat_map(|(_, configs)| configs.iter())
        .filter_map(|c| oyip::unb64(c).ok())
        .collect()
}

/// An ML-KEM-1024 key config; none for any other KEM or one that does not decode.
fn mlkem(config: &[u8]) -> Option<oyip::net::ohttp::Config> {
    match oyip::net::ohttp::kem_of(config) {
        Some(oyip::net::ohttp::KEM_MLKEM1024) => oyip::net::ohttp::Config::decode(config).ok(),
        _ => None,
    }
}

/// How long a pin a hub answered `422` to (a key it does not hold) is skipped while another remains.
const REFUSED_FOR: Duration = Duration::from_secs(3600);

/// How long an outer `429` holds what follows if it names no time (or no number of seconds), and at most: it is not
/// authenticated.
const LIMIT_DEFAULT: Duration = Duration::from_secs(5);
const LIMIT_MOST: Duration = Duration::from_secs(300);
/// What the body of an outer `429` begins with as this device words it, then the ms to wait (`limit_told`).
const LIMIT_OUTER: &str = "outer";

/// The wait an outer `429` asks for in its `Retry-After`, longer by chance (`jitter`).
fn limit_wait(headers: &[(String, String)]) -> Duration {
    let named = headers.iter().find(|(name, _)| name.eq_ignore_ascii_case("retry-after"));
    let named = named.and_then(|(_, s)| s.trim().parse().ok()).map(Duration::from_secs);
    let wait = named.unwrap_or(LIMIT_DEFAULT).clamp(Duration::from_secs(1), LIMIT_MOST);
    wait + Duration::from_millis(jitter(wait.as_millis() as u64))
}

/// Up to a quarter of a wait, a second at least: a group's phones on one address, refused together, do not all come
/// back at once.
pub(crate) fn jitter(ms: u64) -> u64 {
    u64::from_le_bytes(crate::identity::random()) % ((ms / 4).max(1000) + 1)
}

/// An outer `429` as an answer: the ms to wait, in this device's words (never what came in its body).
fn limit_answer(wait: Duration) -> Response {
    Response { status: 429, body: format!("{LIMIT_OUTER} {}", wait.as_millis().max(1)).into_bytes() }
}

/// The ms `limit_answer` told, if `response` is one.
pub(crate) fn limit_told(response: &Response) -> Option<u64> {
    let body = std::str::from_utf8(&response.body).ok().filter(|_| response.status == 429)?;
    body.strip_prefix(LIMIT_OUTER)?.trim().parse().ok()
}

/// A round trip's bucket (spec 4.1, round trip): 0 < 50 ms, 1 < 100, 2 < 200, 3 < 400, 4 beyond.
pub(crate) fn rtt_bucket(ms: u128) -> u8 {
    match ms {
        0..50 => 0,
        50..100 => 1,
        100..200 => 2,
        200..400 => 3,
        _ => 4,
    }
}

/// The last round trip's bucket, in memory only, and when the next report may go (every 10 minutes at most).
#[derive(Default)]
struct Rtt {
    pending: Option<u8>,
    next: Option<Instant>,
}

impl Rtt {
    /// The bucket to report on this anonymous request, if one is due.
    fn take(&mut self, now: Instant) -> Option<u8> {
        if self.next.is_some_and(|next| now < next) {
            return None;
        }
        let bucket = self.pending.take()?;
        self.next = Some(now + Duration::from_secs(600));
        Some(bucket)
    }
}

pub struct Ohttp {
    rtt: Mutex<Rtt>,
    signed: Arc<dyn Transport>,
    anonymous: Arc<dyn Transport>,
    /// Pinned ML-KEM-1024 key configs (`application/ohttp-keys` items), in the order given.
    configs: Vec<oyip::net::ohttp::Config>,
    /// When the hub last answered `422` to each pin (it does not hold that key).
    refused: Mutex<Vec<Option<Instant>>>,
    /// How far the hub's clock is from this device's (ms), as its last `503 clock` told: the `Date` is the hub's time.
    offset_ms: AtomicI64,
    /// Until when an outer `429` holds every request: none is sent before, each is answered with the rest of the wait.
    limited: Mutex<Option<Instant>>,
    /// The app's `Yo-App` (spec 4.1), named inside every wrapped request that names none (`with_app`).
    app: Option<String>,
}

impl Ohttp {
    pub fn new(signed: Arc<dyn Transport>, anonymous: Arc<dyn Transport>, configs: Vec<Vec<u8>>) -> Ohttp {
        let configs: Vec<_> = configs.iter().filter_map(|c| mlkem(c)).collect();
        Ohttp {
            signed,
            anonymous,
            refused: Mutex::new(vec![None; configs.len()]),
            configs,
            rtt: Mutex::default(),
            offset_ms: AtomicI64::new(0),
            limited: Mutex::default(),
            app: None,
        }
    }

    /// Names the app (`Yo-App`, spec 4.1) inside every wrapped request. Outside, where the platform names it too, the
    /// TLS proxy may change it; the hub takes the one inside first, so only this one counts.
    pub fn with_app(mut self, app: &str) -> Ohttp {
        self.app = Some(app.to_owned());
        self
    }

    /// The pins to try now, in order; one the hub refused within the hour only if nothing else is left.
    fn order(&self, now: Instant) -> Vec<usize> {
        let usable: Vec<usize> = (0..self.configs.len()).collect();
        let refused = self.refused.lock().unwrap();
        let fresh = |i: &usize| refused[*i].is_none_or(|at| now.duration_since(at) >= REFUSED_FOR);
        let (mut order, later): (Vec<usize>, Vec<usize>) = usable.into_iter().partition(fresh);
        order.extend(later);
        order
    }

    /// One request wrapped, sent and its answer unwrapped. Dated outside the hub's window (one of the clocks off, Oy#2)
    /// it was not processed: the hub's time told is taken and it goes once more, dated by it (spec 4.1).
    fn wrapped(
        &self,
        line: &dyn Transport,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<(Response, Vec<(String, String)>), String> {
        let answer = self.wrapped_once(line, method, path, headers, body)?;
        let Some(hub) = clock_told(&answer.0) else { return Ok(answer) };
        self.offset_ms.store(hub as i64 - wall_ms() as i64, Ordering::Relaxed);
        self.wrapped_once(line, method, path, headers, body)
    }

    /// Whether the hub holds the blob an upload by ticket just sent (`path`: its `PUT` path), as the hub says inside:
    /// the direct transfer's `201` is not its answer (spec 4.1). Asked as a fetch ticket would be (anonymous, nothing
    /// spent); a hub before this check issues one for any blob, which is taken as held.
    fn held(&self, path: &str) -> Result<(), String> {
        let blob = path.split_once('?').map_or(path, |(blob, _)| blob);
        let mut ask = vec![(api::HEADER_TICKET.to_owned(), "1".to_owned())];
        if let Some(app) = &self.app {
            ask.push((api::HEADER_APP.to_owned(), app.clone()));
        }
        let (answer, _) = self.wrapped(self.anonymous.as_ref(), "GET", blob, &ask, &[])?;
        match answer.status {
            200 => Ok(()),
            status => Err(format!("ohttp: the hub does not say it holds the blob sent ({status})")),
        }
    }

    /// This device's clock corrected by the hub's (`offset_ms`).
    fn date(&self) -> SystemTime {
        let ms = wall_ms().saturating_add_signed(self.offset_ms.load(Ordering::Relaxed));
        UNIX_EPOCH + Duration::from_millis(ms)
    }

    /// `wrapped` without the second try. A `422` (key id unknown: not processed) tries the spare.
    fn wrapped_once(
        &self,
        line: &dyn Transport,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<(Response, Vec<(String, String)>), String> {
        if self.configs.is_empty() {
            return Err("no ML-KEM-1024 OHTTP key pinned for this hub".into());
        }
        let started = Instant::now();
        let limited = *self.limited.lock().unwrap();
        if let Some(rest) = limited.and_then(|until| until.checked_duration_since(started)).filter(|d| !d.is_zero()) {
            return Ok((limit_answer(rest), Vec::new()));
        }
        let message = encode_message(method, path, headers, body, self.date())?;
        let outer = [("content-type".to_owned(), api::OHTTP_REQUEST_TYPE.to_owned())];
        for i in self.order(started) {
            let mut plain = message.clone();
            plain.resize(limits::ohttp_pq_request_padded(plain.len()).ok_or("request too large")?, 0);
            let (mut request, mut opener) = self.configs[i].encapsulate(&plain).map_err(|e| e.to_string())?;
            let wrapped = started.elapsed();
            let send = |request: &[u8]| line.request_headers("POST", api::OHTTP, &outer, request);
            let (mut answer, unanswered) = crate::relay::watched(|| send(&request));
            // No answer from the relay, a hub maybe having had it: once more (the relay rests) if the request inside is
            // safe to take twice, in a wrapping of its own, for the hub refuses one it has seen. A signed one that it
            // had is a `401` then, which the client signs anew.
            if unanswered && crate::relay::idempotent(method, path) {
                (request, opener) = self.configs[i].encapsulate(&plain).map_err(|e| e.to_string())?;
                answer = crate::relay::shared(|| send(&request));
            }
            let (response, answer_headers) = answer?;
            let answered = started.elapsed();
            match response.status {
                200 => {
                    let long_poll = path.split_once('?').is_some_and(|(_, query)| query.contains("wait="));
                    if !long_poll && request.len() <= 16 * 1024 && response.body.len() <= 16 * 1024 {
                        self.rtt.lock().unwrap().pending = Some(rtt_bucket((answered - wrapped).as_millis()));
                    }
                    let plain =
                        opener.decapsulate(&response.body).map_err(|_| "ohttp: the answer does not open".to_owned())?;
                    self.refused.lock().unwrap()[i] = None;
                    if crate::timing::on() {
                        crate::timing::note(&format!(
                            "ohttp {method} {} wrap {:?} http {:?} unwrap {:?} out {} in {}",
                            crate::timing::route(path),
                            wrapped,
                            answered - wrapped,
                            started.elapsed() - answered,
                            request.len(),
                            response.body.len()
                        ));
                    }
                    return decode_response(&plain);
                }
                422 => {
                    self.refused.lock().unwrap()[i] = Some(Instant::now());
                    continue;
                }
                // Too many from this address, by the hub, the relay or whoever says so: nothing goes for a while.
                429 => {
                    let wait = limit_wait(&answer_headers);
                    *self.limited.lock().unwrap() = Some(Instant::now() + wait);
                    return Ok((limit_answer(wait), Vec::new()));
                }
                // Any other outer status is no answer of the hub's: the relay or anyone on the way may send it, and
                // only what opens from a `200` is authenticated (spec 4.1). Refused before it was unwrapped (a limit,
                // a broken request, the relay down) or forged, it is a transport failure: "not now", never a `410`
                // that signs out, a `409` with a roster, a `202` that settles a delivery.
                status => return Err(outer_failure(status)),
            }
        }
        Err("ohttp: the hub knows none of the pinned keys".into())
    }
}

/// A transport failure for an outer status other than `200` (or `422`, the spare tried, or `429`): not the hub's answer.
fn outer_failure(status: u16) -> String {
    format!("ohttp: outer status {status}, no answer of the hub's")
}

/// The answer of a blob transfer by ticket (direct, outside OHTTP): taken only if it says it went, `200` for a fetch
/// (its bytes checked against the Yo by the caller), `201` or `409` (stored before) for an upload. Every other status
/// is a transport failure: whether a blob is gone, or this device replaced, only the hub's answers inside tell.
fn transfer_answer(method: &str, response: Response) -> Result<Response, String> {
    let taken = match method {
        "GET" => response.status == 200,
        _ => matches!(response.status, 201 | 409),
    };
    match taken {
        true => Ok(response),
        false => Err(format!("ohttp: blob transfer answered {}, no answer of the hub's", response.status)),
    }
}

fn wall_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// The hub's time an inner `503` tells: the request's `Date` was outside its window, nothing was processed (spec 4.1).
pub fn clock_told(response: &Response) -> Option<u64> {
    (response.status == 503).then(|| oyip::net::request::clock_of(&response.body)).flatten()
}

/// A request as Binary HTTP with its `Date`, not yet padded.
fn encode_message(
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
    date: SystemTime,
) -> Result<Vec<u8>, String> {
    let mut message = ::bhttp::Message::request(method.into(), b"https".to_vec(), Vec::new(), path.into());
    for (name, value) in headers {
        message.put_header(name.to_ascii_lowercase(), value.as_bytes());
    }
    message.put_header("date", ::httpdate::fmt_http_date(date));
    message.write_content(body);
    let mut out = Vec::new();
    message.write_bhttp(::bhttp::Mode::KnownLength, &mut out).map_err(|e| format!("bhttp: {e}"))?;
    Ok(out)
}

fn decode_response(plain: &[u8]) -> Result<(Response, Vec<(String, String)>), String> {
    let mut cursor = std::io::Cursor::new(plain);
    let message = ::bhttp::Message::read_bhttp(&mut cursor).map_err(|_| "bhttp: the answer does not parse")?;
    let status = message.control().status().map(|s| s.code()).ok_or("bhttp: no status")?;
    let headers = message
        .header()
        .iter()
        .map(|f| {
            (String::from_utf8_lossy(f.name()).to_ascii_lowercase(), String::from_utf8_lossy(f.value()).into_owned())
        })
        .collect();
    Ok((Response { status, body: message.content().to_vec() }, headers))
}

impl Transport for Ohttp {
    fn authenticated(&self) -> bool {
        true
    }

    fn warm(&self) {
        self.anonymous.warm();
    }

    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        self.request_headers(method, path, headers, body).map(|(response, _)| response)
    }

    /// A blob's fetch: its ticket inside OHTTP, then the transfer direct into `sink` (spec 4.1); else as `request`.
    fn get_into(&self, path: &str, sink: &mut dyn std::io::Write) -> Result<u16, String> {
        if !path.starts_with(&format!("{}/", api::BLOBS)) {
            let response = self.request("GET", path, &[], &[])?;
            if response.status == 200 {
                sink.write_all(&response.body).map_err(|e| e.to_string())?;
            }
            return Ok(response.status);
        }
        let mut asking = vec![(api::HEADER_TICKET.to_owned(), "1".to_owned())];
        if let Some(app) = &self.app {
            asking.push((api::HEADER_APP.to_owned(), app.clone()));
        }
        let line = self.anonymous.as_ref();
        let (answer, _) = self.wrapped(line, "GET", path, &asking, &[])?;
        if answer.status != 200 {
            return Ok(answer.status);
        }
        let ticket = std::str::from_utf8(&answer.body).map_err(|_| "ohttp: no ticket")?;
        match line.get_into(&api::ticket_path(ticket), sink)? {
            // `200`, or this blob not now: that transfer alone waits.
            status @ (200 | 429) => Ok(status),
            status => Err(format!("ohttp: blob transfer answered {status}, no answer of the hub's")),
        }
    }

    fn request_headers(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<(Response, Vec<(String, String)>), String> {
        let signed = headers.iter().any(|(name, _)| name.eq_ignore_ascii_case(oyip::net::request::HEADER_DEVICE));
        let anonymous = !signed && api::anonymous(method, path);
        let line = if anonymous { self.anonymous.as_ref() } else { self.signed.as_ref() };
        let mut headers = std::borrow::Cow::Borrowed(headers);
        if headers.iter().any(|(name, _)| name.eq_ignore_ascii_case(api::HEADER_RTT)) {
            headers.to_mut().retain(|(name, _)| !name.eq_ignore_ascii_case(api::HEADER_RTT));
        }
        if let Some(app) = &self.app {
            if !headers.iter().any(|(name, _)| name.eq_ignore_ascii_case(api::HEADER_APP)) {
                headers.to_mut().push((api::HEADER_APP.to_owned(), app.clone()));
            }
        }
        if anonymous {
            if let Some(bucket) = self.rtt.lock().unwrap().take(Instant::now()) {
                headers.to_mut().push((api::HEADER_RTT.to_owned(), bucket.to_string()));
            }
        }
        let blob = path.starts_with(&format!("{}/", api::BLOBS));
        if !(blob && matches!(method, "PUT" | "GET")) {
            return self.wrapped(line, method, path, &headers, body);
        }
        // Media (spec 4.1): a ticket inside OHTTP for this blob and direction, then the transfer direct.
        let mut asking = headers.into_owned();
        asking.push((api::HEADER_TICKET.to_owned(), "1".to_owned()));
        if method == "PUT" {
            asking.push((api::HEADER_BLOB_LENGTH.to_owned(), body.len().to_string()));
        }
        let (answer, answer_headers) = self.wrapped(line, method, path, &asking, &[])?;
        if answer.status != 200 {
            return Ok((answer, answer_headers));
        }
        let ticket = std::str::from_utf8(&answer.body).map_err(|_| "ohttp: no ticket")?;
        let (response, told) = line.request_headers(method, &api::ticket_path(ticket), &[], body)?;
        if response.status == 429 {
            return Ok((limit_answer(limit_wait(&told)), Vec::new())); // this blob, not now: that transfer alone waits
        }
        let response = transfer_answer(method, response)?;
        if method == "PUT" {
            self.held(path)?;
        }
        Ok((response, Vec::new()))
    }
}

#[cfg(test)]
mod tests {
    use super::{Duration, Response, Transport};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A line that refuses everything with an outer `429`, naming this `Retry-After`.
    struct Limited(Option<&'static str>, AtomicUsize);

    impl Transport for Limited {
        fn request(&self, _: &str, _: &str, _: &[(String, String)], _: &[u8]) -> Result<Response, String> {
            unreachable!("asked for the headers")
        }

        fn request_headers(
            &self,
            _: &str,
            _: &str,
            _: &[(String, String)],
            _: &[u8],
        ) -> Result<(Response, Vec<(String, String)>), String> {
            self.1.fetch_add(1, Ordering::SeqCst);
            let named = self.0.map(|s| ("retry-after".to_owned(), s.to_owned()));
            Ok((Response { status: 429, body: b"ip 86400".to_vec() }, named.into_iter().collect()))
        }
    }

    fn limited(named: Option<&'static str>) -> (Arc<Limited>, super::Ohttp) {
        let line = Arc::new(Limited(named, AtomicUsize::new(0)));
        (line.clone(), super::Ohttp::new(line.clone(), line, super::pinned("dev.justyo.app")))
    }

    /// An outer `429` is told as one, with the time its `Retry-After` names, kept sane, and a little by chance on top;
    /// what its body says counts for nothing.
    #[test]
    fn an_outer_429_names_a_sane_wait() {
        let seconds = [
            (Some("30"), 30),
            (Some("0"), 1),
            (Some("99999999"), 300),
            (Some("99999999999999999999999"), 5),
            (Some("-3"), 5),
            (Some("Wed, 21 Oct 2026 07:28:00 GMT"), 5),
            (Some(""), 5),
            (None, 5),
        ];
        for (named, s) in seconds {
            let (_, ohttp) = limited(named);
            let answer = ohttp.request("GET", "/v1/inbox", &[], &[]).unwrap();
            assert_eq!(answer.status, 429, "{named:?}: too many requests, not no network");
            let ms = super::limit_told(&answer).expect("the wait");
            assert!((s * 1000..=(s * 1000 + (s * 250).max(1000))).contains(&ms), "{named:?}: {ms}");
        }
        let waits: std::collections::BTreeSet<u64> = (0..50).map(|_| super::jitter(60_000)).collect();
        assert!(waits.len() > 40 && waits.iter().all(|ms| *ms <= 15_000), "not all at once: {waits:?}");
    }

    /// Nothing goes before that time, whatever asks: each request is answered with what is left of it.
    #[test]
    fn nothing_goes_before_the_time_an_outer_429_names() {
        let (line, ohttp) = limited(Some("1"));
        let ask = || super::limit_told(&ohttp.request("GET", "/v1/inbox", &[], &[]).unwrap()).unwrap();
        let first = ask();
        let started = std::time::Instant::now();
        assert!(ask() <= first && ask() <= first);
        assert_eq!(line.1.load(Ordering::SeqCst), 1, "one asked, the others not sent");
        std::thread::sleep(Duration::from_millis(first + 20).saturating_sub(started.elapsed()));
        ask();
        assert_eq!(line.1.load(Ordering::SeqCst), 2, "sent again after it");
    }

    /// The inbox's wait at the relay of before, lost as another was just named (the phone moved, then went to the
    /// background, where nothing gets through): asked again at the shared host, and the new relay, never asked, does not
    /// rest for it.
    #[test]
    fn a_wait_lost_as_a_new_relay_is_named_goes_again_to_the_shared_host() {
        struct Away(Arc<crate::relay::Relay>, std::sync::Mutex<Vec<Option<String>>>);
        impl Transport for Away {
            fn request(&self, _: &str, _: &str, _: &[(String, String)], _: &[u8]) -> Result<Response, String> {
                unreachable!("asked for the headers")
            }
            fn request_headers(
                &self,
                _: &str,
                _: &str,
                headers: &[(String, String)],
                _: &[u8],
            ) -> Result<(Response, Vec<(String, String)>), String> {
                let host = headers.iter().find(|(n, _)| n == crate::relay::HEADER_HOST).map(|(_, v)| v.clone());
                self.1.lock().unwrap().push(host);
                self.0.learn(&[("oy-relay".into(), "hub-fra.justyo.app".into())]);
                Err("no network".into())
            }
        }
        let relay = Arc::new(crate::relay::Relay::new("https://dev.justyo.app", None));
        relay.learn(&[("oy-relay".into(), "hub-nrt.justyo.app".into())]);
        let away = Arc::new(Away(relay.clone(), Default::default()));
        let line = Arc::new(crate::relay::Relayed::new(away.clone(), relay.clone()));
        let ohttp = super::Ohttp::new(line.clone(), line, super::pinned("dev.justyo.app"));
        assert!(ohttp.request("GET", "/v1/inbox?wait=25", &[], &[]).is_err());
        assert_eq!(*away.1.lock().unwrap(), [Some("hub-nrt.justyo.app".to_owned()), None]);
        assert_eq!(relay.current(super::Instant::now()).as_deref(), Some("hub-fra.justyo.app"), "well, so used");
    }

    #[test]
    fn round_trip_buckets() {
        for (ms, bucket) in [(0, 0), (49, 0), (50, 1), (99, 1), (100, 2), (199, 2), (200, 3), (399, 3), (400, 4)] {
            assert_eq!(super::rtt_bucket(ms), bucket);
        }
    }

    #[test]
    fn round_trip_reports_take_the_latest_bucket_every_ten_minutes() {
        use super::{Duration, Instant, Rtt};
        let now = Instant::now();
        let mut rtt = Rtt::default();
        assert_eq!(rtt.take(now), None);
        rtt.pending = Some(1);
        assert_eq!(rtt.take(now), Some(1));
        rtt.pending = Some(2);
        assert_eq!(rtt.take(now + Duration::from_secs(599)), None);
        rtt.pending = Some(3);
        assert_eq!(rtt.take(now + Duration::from_secs(600)), Some(3));
        assert_eq!(rtt.take(now + Duration::from_secs(1200)), None);
    }

    #[test]
    fn the_pinned_configs_are_mlkem_1024_only() {
        for (host, n) in [("hub.justyo.app", 2), ("https://dev.justyo.app/", 1)] {
            let configs = super::pinned(host);
            assert_eq!(configs.len(), n, "{host}");
            for config in &configs {
                assert!(super::mlkem(config).is_some(), "{host}: an ML-KEM-1024 config");
            }
            // The hubs' key (id 3) first, then the spare (id 4).
            assert_eq!(configs.iter().map(|c| c[0]).collect::<Vec<_>>(), [3, 4][..n].to_vec(), "{host}");
        }
        assert!(super::pinned("example.org").is_empty());
    }

    #[test]
    fn an_x25519_config_is_never_used() {
        // A config of the X25519 kind (key id 1, KEM 0x0020): dropped, so the transport has no key at all.
        let x25519 = oyip::unb64("AQAg_zAjtMn6p4tcnHm8nuP7Uuf0KUxuWKxjOaEE-jiA8SYABAABAAE").unwrap();
        assert!(super::mlkem(&x25519).is_none());
    }
}
