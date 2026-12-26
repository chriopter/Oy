//! `oy group-send-back`: whatever comes in between, no message that waits is lost, and `ok:` comes only once none is
//! open. The long ones are `#[ignore]`d; `OY_TEST_SEEDS=4,5` replays some seeds or tries others.

use super::*;
use std::sync::atomic::AtomicBool;

/// `n` messages to `ann`, taken at `at`.
async fn some_for(cluster: &MurmCluster, ann: &Member, at: usize, n: u8) {
    let mut sender = Sender::new();
    for n in 0..n {
        let body = sender.seal(&[to(ann)], &[n + 1], SIZE).await;
        assert_eq!(sent(&cluster.urls[at], &token(&[ann.user()]), body).await, []);
    }
}

/// `oy group-send-back` at `i`, not waited for.
fn going_back(cluster: &MurmCluster, i: usize) -> Child {
    let mut oy = Command::new(env!("CARGO_BIN_EXE_oy"));
    oy.env_clear().args(["group-send-back", "--config"]).arg(cluster.root.join(format!("config-{i}")));
    oy.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap()
}

/// A hub that left stays on the list until it is removed, and is named. Started again, a plain `oy remove` where the
/// mesh is led takes it off; one that cannot be started (`lost`) goes only with the word for it. Then the way back
/// ends.
async fn a_hub_that_left(lost: bool) {
    let mut cluster = cluster(|_| {}).await;
    all_on(&cluster).await;
    cluster.three_voters().await;
    let ann = member(&cluster, "goneann", &[2], NEW).await;
    known_build(&cluster, &ann.phones[0], NEW).await;
    some_for(&cluster, &ann, 0, 3).await;
    gets(&ann.phones[0], &cluster.urls[2], 3).await;
    assert_eq!(cluster.command(2, &["leave"]).trim(), "ok");
    cluster.kill(2);
    let (code, out, err) = cluster.try_command(0, &["group-send-back"]);
    assert!(code != Some(0) && err.contains("hub-2 is leaving or has left"), "{out}{err}");
    let leads = |cluster: &MurmCluster| [0, 1].into_iter().find(|i| cluster.status(*i)["role"] == "leader");
    wait_for("one of the two leads", Duration::from_secs(30), || leads(&cluster).is_some()).await;
    let leader = leads(&cluster).unwrap();
    // Without the word nothing is done while it does not answer.
    let (code, out, err) = cluster.try_command(leader, &["remove", "hub-2"]);
    assert!(code != Some(0) && err.contains("does not answer, nothing done"), "{out}{err}");
    if lost {
        assert!(cluster.command(leader, &["remove", "hub-2", "--accept-loss"]).starts_with("ok: removed hub-2"));
    } else {
        (cluster.hubs[2], cluster.urls[2]) = cluster.spawn_with(2, Launch::Again, &[]).await;
        let mut said = String::new();
        wait_for("removed without it", Duration::from_secs(60), || {
            let (code, out, err) = cluster.try_command(leader, &["remove", "hub-2"]);
            said = format!("{out}{err}");
            code == Some(0)
        })
        .await;
        assert!(said.starts_with("ok: removed hub-2"), "{said}");
    }
    let done = cluster.command(0, &["group-send-back"]);
    assert!(done.starts_with("ok: "), "{done}");
    assert_eq!(gets(&ann.phones[0], &cluster.urls[1], 3).await.len(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_that_left_is_started_and_removed_before_the_way_back_ends() {
    a_hub_that_left(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_that_left_and_is_lost_goes_only_with_the_word_for_it() {
    a_hub_that_left(true).await;
}

/// A hub with rows is away: an error with its name, and nothing is lost. One is acknowledged meanwhile. It comes back
/// with its old rows: the same command ends, each of the others is there once, and the acknowledged one stays away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_away_keeps_the_way_back_from_its_end() {
    let mut cluster = cluster(|_| {}).await;
    all_on(&cluster).await;
    cluster.three_voters().await;
    let ann = member(&cluster, "awayann", &[2], NEW).await;
    known_build(&cluster, &ann.phones[0], NEW).await;
    some_for(&cluster, &ann, 0, 4).await;
    let items = gets(&ann.phones[0], &cluster.urls[2], 4).await;
    wait_for("it has them all", Duration::from_secs(20), || rows(&cluster, "group_message")[2] == 4).await;
    cluster.kill(2);
    let (code, out, err) = cluster.try_command(0, &["group-send-back"]);
    assert!(code != Some(0) && err.contains("hub-2 is away"), "{out}{err}");
    assert_eq!(gets(&ann.phones[0], &cluster.urls[1], 4).await.len(), 4);
    ann.phones[0].ack(&cluster.urls[1], vec![items[0].id]).await;
    assert_eq!(rows(&cluster, "group_message")[2], 4, "its old rows");
    cluster.restart(2).await;
    let done = cluster.command(0, &["group-send-back"]);
    assert!(done.starts_with("ok: "), "{done}");
    let left: std::collections::BTreeSet<u64> = items[1..].iter().map(|item| item.id).collect();
    for url in &cluster.urls {
        let ids: Vec<u64> = gets(&ann.phones[0], url, 3).await.iter().map(|item| item.id).collect();
        assert_eq!(ids.iter().copied().collect::<std::collections::BTreeSet<_>>(), left);
    }
    assert_eq!(rows(&cluster, "group_message"), [0, 0, 0]);
}

/// A second command elsewhere is refused while the first runs, with a hub of another release in the mesh too
/// (`beside`), which goes on as ever and is no other to the rest: the entry is no node. Killed in the middle, its own
/// node may at once.
async fn one_at_a_time(beside: Option<&str>) {
    let mut cluster = cluster(|_| {}).await;
    all_on(&cluster).await;
    cluster.three_voters().await;
    let ann = member(&cluster, "oneann", &[0], NEW).await;
    known_build(&cluster, &ann.phones[0], NEW).await;
    some_for(&cluster, &ann, 0, 3).await;
    if let Some(bin) = beside {
        let section = cluster.group_send.take();
        cluster.restart_with(2, &[("YO_TEST_BIN", bin)]).await;
        cluster.group_send = section;
        cluster.three_voters().await;
    }
    let mut first = going_back(&cluster, 0);
    let has = |cluster: &MurmCluster, i: usize| {
        let sql = "SELECT count(*) FROM node_feature WHERE node='!group-send-back'";
        cluster.db(i, "app").query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap()
    };
    wait_for("the entry at every hub", Duration::from_secs(20), || (0..3).all(|i| has(&cluster, i) == 1)).await;
    let (code, out, err) = cluster.try_command(1, &["group-send-back"]);
    assert!(code != Some(0) && err.contains("hub-0 is at it already"), "{out}{err}");
    // The others serve and send as ever; the one beside starts with the entry there, and leaves it.
    if let Some(bin) = beside {
        let section = cluster.group_send.take();
        cluster.restart_with(2, &[("YO_TEST_BIN", bin)]).await;
        cluster.group_send = section;
        assert_eq!(has(&cluster, 2), 1);
    }
    for url in &cluster.urls {
        assert_eq!(
            definite(async || deliver_status(url, &ann.phones[0].user, &ann.phones[0].hash, 1).await).await,
            202
        );
    }
    cluster.kill(0);
    let _ = first.wait();
    cluster.restart(0).await;
    let (code, out, err) = cluster.try_command(0, &["group-send-back"]);
    if code != Some(0) {
        // This start of hub 0 has not seen one of the earlier build since the stop: named, and what to do.
        assert!(beside.is_some() && err.contains("hub-2 runs an earlier build"), "{out}{err}");
        let section = cluster.group_send.take();
        cluster.restart_with(2, &[("YO_TEST_BIN", beside.unwrap())]).await;
        cluster.group_send = section;
        let done = cluster.command(0, &["group-send-back"]);
        assert!(done.starts_with("ok: "), "{done}");
    }
    wait_for("the entry gone at every hub", Duration::from_secs(20), || (0..3).all(|i| has(&cluster, i) == 0)).await;
    assert_eq!(gets(&ann.phones[0], &cluster.urls[1], 6).await.len(), 6);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_way_back_is_refused_while_one_runs() {
    one_at_a_time(None).await;
}

/// Beside an earlier build with group messages (`OY_EARLIER_BIN`), and beside one of before them (`OY_OLD_BIN`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_way_back_is_refused_beside_other_releases() {
    for name in ["OY_EARLIER_BIN", "OY_OLD_BIN"] {
        match std::env::var(name) {
            Ok(bin) => one_at_a_time(Some(&bin)).await,
            Err(_) => eprintln!("not run: {name} names no release"),
        }
    }
}

/// With a hub of an earlier build that has them (`OY_EARLIER_BIN`), no hub of this one takes any, also where one is put
/// back to it later. That one does, if it has the section: the known limit, so the section comes once all are of this
/// release. The way back names it until it has started again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn beside_an_earlier_build_with_them_only_that_one_takes_messages_for_many() {
    let Ok(bin) = std::env::var("OY_EARLIER_BIN") else {
        return eprintln!("not run: OY_EARLIER_BIN names no release");
    };
    let mut cluster = cluster(|_| {}).await;
    all_on(&cluster).await;
    cluster.three_voters().await;
    let ann = member(&cluster, "mixedann", &[0], NEW).await;
    known_build(&cluster, &ann.phones[0], NEW).await;
    cluster.restart_with(2, &[("YO_TEST_BIN", &bin)]).await;
    // Told before it serves.
    for i in [0, 1] {
        let body = Sender::new().seal(&[to(&ann)], b"mixed", SIZE).await;
        assert_eq!(send(&cluster.urls[i], &token(&[ann.user()]), body).await.status(), 404, "hub-{i}");
        let waits = cluster.status(i)["group_send"]["waits_for"].clone();
        assert_eq!(waits, serde_json::json!([{"node": "hub-2", "why": "older release"}]));
    }
    wait_until_async(Duration::from_secs(30), async || on(&cluster, 2).await).await;
    some_for(&cluster, &ann, 2, 2).await;
    // A hub of this release hands them out all the same.
    assert_eq!(gets(&ann.phones[0], &cluster.urls[1], 2).await.len(), 2);
    let (code, out, err) = cluster.try_command(0, &["group-send-back"]);
    assert!(code != Some(0) && err.contains("hub-2 runs an earlier build"), "{out}{err}");
    cluster.restart_with(2, &[("YO_TEST_BIN", &bin)]).await;
    let done = cluster.command(0, &["group-send-back"]);
    assert!(done.starts_with("ok: "), "{done}");
    assert_eq!(gets(&ann.phones[0], &cluster.urls[1], 2).await.len(), 2);
}

/// A hub put back to the release before too soon (`OY_OLD_BIN`), with rows nobody else has any more: named, and what to
/// do. Done, they are ordinary envelopes. One without any is not in the way.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rows_at_a_hub_of_the_release_before_keep_the_way_back_from_its_end() {
    let Ok(old) = std::env::var("OY_OLD_BIN") else {
        return eprintln!("not run: OY_OLD_BIN names no release before");
    };
    let mut cluster = cluster(|_| {}).await;
    all_on(&cluster).await;
    cluster.three_voters().await;
    let ann = member(&cluster, "earlyann", &[2], NEW).await;
    known_build(&cluster, &ann.phones[0], NEW).await;
    some_for(&cluster, &ann, 2, 3).await;
    gets(&ann.phones[0], &cluster.urls[2], 3).await;
    let section = cluster.group_send.take();
    cluster.restart_with(2, &[("YO_TEST_BIN", &old)]).await;
    cluster.group_send = section;
    // The copies at the two others are lost.
    for i in [0, 1] {
        cluster.kill(i);
        for table in ["group_message", "group_body"] {
            let db = stopped(&cluster, i);
            db.execute(&format!("DELETE FROM {table}"), []).unwrap();
            db.execute(&format!("DELETE FROM records WHERE id LIKE '{table}%'"), []).unwrap();
        }
    }
    cluster.restart(0).await;
    cluster.restart(1).await;
    cluster.three_voters().await;
    let (code, out, err) = cluster.try_command(0, &["group-send-back"]);
    assert!(
        code != Some(0) && err.contains("hub-2 runs a release before") && err.contains("has 3 of them"),
        "{out}{err}"
    );
    cluster.restart(2).await;
    let done = cluster.command(0, &["group-send-back"]);
    assert!(done.starts_with("ok: 3 waiting"), "{done}");
    cluster.group_send = None;
    cluster.restart_with(2, &[("YO_TEST_BIN", &old)]).await;
    let done = cluster.command(0, &["group-send-back"]);
    assert!(done.starts_with("ok: 0 waiting"), "{done}");
    assert_eq!(gets(&ann.phones[0], &cluster.urls[2], 3).await.len(), 3);
}

/// Files of hub `i`, which is stopped, put aside or, `back`, there again: as it was then.
fn aside(cluster: &MurmCluster, i: usize, back: bool) {
    let (hub, kept) = (cluster.root.join(format!("hub-{i}")), cluster.root.join("aside"));
    fs::create_dir_all(&kept).unwrap();
    let (from, to) = if back { (&kept, &hub) } else { (&hub, &kept) };
    for name in ["stray.db", "stray.db-wal", "stray.db-shm"] {
        let _ = fs::remove_file(to.join(name));
        if from.join(name).exists() {
            fs::copy(from.join(name), to.join(name)).unwrap();
        }
    }
}

/// Hub 0 misses the deletes of what its phone acknowledged, as one killed before its own was written: all others know
/// them, and no query to all of them tells of its rows. `ok:` comes only once they are gone there. Else, once the word of
/// the deletes is gone, the phone gets them again: here a day at the release before, and then this one again.
async fn missed_deletes(at: usize, seen_before: bool) {
    let mut cluster = cluster(|_| {}).await;
    all_on(&cluster).await;
    cluster.three_voters().await;
    let ann = member(&cluster, "missedann", &[0], NEW).await;
    let phone = &ann.phones[0];
    known_build(&cluster, phone, NEW).await;
    some_for(&cluster, &ann, 1, 3).await;
    let ids: Vec<u64> = gets(phone, &cluster.urls[0], 3).await.iter().map(|item| item.id).collect();
    wait_for("all at hub-0", Duration::from_secs(20), || rows(&cluster, "group_message")[0] == 3).await;
    cluster.kill(0);
    aside(&cluster, 0, false);
    cluster.restart(0).await;
    cluster.three_voters().await;
    assert_eq!(definite(async || ack_status(phone, &cluster.urls[1], ids.clone()).await.as_u16()).await, 204);
    none_left(&cluster).await;
    cluster.kill(0);
    aside(&cluster, 0, true);
    let there: i64 = stopped(&cluster, 0)
        .query_row("SELECT count(*) FROM records WHERE deleted IS NULL AND id LIKE 'group_message%'", [], |r| r.get(0))
        .unwrap();
    assert_eq!(there, 3);
    if seen_before {
        put_back(&mut cluster, 0).await;
    } else {
        cluster.restart(0).await;
    }
    cluster.three_voters().await;
    eprintln!("MISSED before: {:?}", rows(&cluster, "group_message"));
    let done = cluster.command(at, &["group-send-back"]);
    assert!(done.starts_with("ok: 0 waiting"), "{done}");
    let left = rows(&cluster, "group_message");
    for i in 0..3 {
        put_back(&mut cluster, i).await;
    }
    for i in 0..3 {
        cluster.kill(i);
        stopped(&cluster, i)
            .execute("DELETE FROM records WHERE deleted IS NOT NULL AND id LIKE 'group_%'", [])
            .unwrap();
    }
    // All at once: one alone has no majority to start with.
    for i in 0..3 {
        (cluster.hubs[i], cluster.urls[i]) = cluster.spawn_with(i, Launch::Again, &[]).await;
    }
    for i in 0..3 {
        cluster.wait_serving(i).await;
    }
    all_on(&cluster).await;
    let mut again = 0;
    for _ in 0..20 {
        for url in &cluster.urls {
            again = again.max(inbox(phone, url, NEW, 0).await.len());
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    eprintln!(
        "MISSED at hub-{at}, hub-0 at a release before {seen_before}: {left:?} after ok, {again} handed out again"
    );
    assert_eq!((left, again), (vec![0, 0, 0], 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_a_hub_missed_is_there_before_the_way_back_ends() {
    missed_deletes(1, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_the_hub_that_goes_back_missed_is_there_before_its_end() {
    missed_deletes(0, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_missed_at_a_hub_of_the_release_before_is_there_before_the_end() {
    missed_deletes(1, true).await;
}

fn seeds(usual: &str) -> Vec<u64> {
    let named = std::env::var("OY_TEST_SEEDS").unwrap_or_else(|_| usual.into());
    named.split(',').map(|seed| seed.parse().unwrap()).collect()
}

struct Dice(u64);

impl Dice {
    fn of(seed: u64) -> Dice {
        Dice(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

type Ids = std::collections::BTreeSet<u64>;

/// What a phone was handed and what it acknowledged.
#[derive(Default)]
struct Had {
    sent: Ids,
    acked: Ids,
    /// Acknowledged, and the hub said "later": either is right.
    unsure: Ids,
    /// Handed out by a fetch that began after the acknowledgement was answered. Allowed (the app takes it once), and
    /// told.
    again: Ids,
}

impl Had {
    /// One fetch: its ids, none if the hub said "later".
    async fn fetch(&mut self, phone: &Phone, url: &str) -> Ids {
        let answer = ask(phone, url, NEW, &api::inbox_path(0)).await;
        if answer.status() != 200 {
            return Ids::new();
        }
        let items = oyip::decode::<api::Inbox>(&answer.bytes().await.unwrap()).unwrap().items;
        let ids: Ids = items.iter().map(|item| item.id).collect();
        self.again.extend(ids.intersection(&self.acked));
        ids
    }

    async fn ack(&mut self, phone: &Phone, url: &str, ids: Vec<u64>) {
        let body = oyip::encode(&api::Ack { ids: ids.clone() });
        match phone.signed(url, reqwest::Method::POST, api::INBOX_ACK, body).await.status().as_u16() {
            204 => {
                self.unsure.retain(|id| !ids.contains(id));
                self.acked.extend(ids);
            }
            503 => self.unsure.extend(ids),
            other => panic!("an acknowledgement answered {other}"),
        }
    }

    fn due(&self) -> Ids {
        self.sent.iter().filter(|id| !self.acked.contains(id) && !self.unsure.contains(id)).copied().collect()
    }
}

/// `oy ARGS` at hub `i`, not waited for.
fn begun(cluster: &MurmCluster, i: usize, args: &[&str]) -> Child {
    let mut oy = Command::new(env!("CARGO_BIN_EXE_oy"));
    oy.env_clear().args(args).arg("--config").arg(cluster.root.join(format!("config-{i}")));
    oy.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap()
}

/// How it ended and what it said.
async fn ended(mut oy: Child, most: Duration) -> String {
    let started = tokio::time::Instant::now();
    while oy.try_wait().unwrap().is_none() {
        if started.elapsed() > most {
            let _ = oy.kill();
            let _ = oy.wait();
            return format!("no end after {most:?}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let said = oy.wait_with_output().unwrap();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim().to_owned();
    format!("{:?} {}{}", said.status.code(), text(&said.stdout), text(&said.stderr))
}

const MOST: Duration = Duration::from_secs(600);
const BACK: [&str; 1] = ["group-send-back"];

/// Three hubs, four phones and what waits for them, some of it acknowledged. `dir`: where the hubs are told to stop and
/// say what they do (server/src/db/staged.rs).
struct Way {
    cluster: MurmCluster,
    dir: PathBuf,
    people: Vec<Member>,
    had: Vec<Had>,
}

/// Messages to all four, taken at each hub in turn; the phones fetch at `homes`.
async fn waiting(dice: &mut Dice, homes: [usize; 4]) -> Way {
    let cluster = cluster(|c| {
        let dir = c.root.join("way");
        fs::create_dir(&dir).unwrap();
        c.env.push(("YO_TEST_WAY_BACK", dir.to_str().unwrap().to_owned()));
    })
    .await;
    let dir = cluster.root.join("way");
    all_on(&cluster).await;
    cluster.three_voters().await;
    let mut people = Vec::new();
    for (name, at) in ["wayann", "wayben", "waycleo", "waydora"].into_iter().zip(homes) {
        people.push(member(&cluster, name, &[at], NEW).await);
    }
    let (users, all): (Vec<_>, Vec<_>) = people.iter().map(|who| (who.user(), to(who))).unzip();
    let mut sender = Sender::new();
    const SENT: usize = 12;
    for n in 0..SENT {
        let body = sender.seal(&all, &[b'w', n as u8 + 1], SIZE).await;
        assert_eq!(sent(&cluster.urls[n % 3], &token(&users), body).await, []);
    }
    let mut had: Vec<Had> = Vec::new();
    for (who, home) in people.iter().zip(homes) {
        let phone = &who.phones[0];
        known_build(&cluster, phone, NEW).await;
        let ids = gets(phone, &cluster.urls[home], SENT).await.iter().map(|item| item.id).collect();
        let mut one = Had { sent: ids, ..Default::default() };
        let acked: Vec<u64> = one.sent.iter().filter(|_| dice.below(4) == 0).copied().collect();
        if !acked.is_empty() {
            one.ack(phone, &cluster.urls[home], acked).await;
        }
        had.push(one);
    }
    Way { cluster, dir, people, had }
}

impl Way {
    fn say(&self, hub: usize, what: &str, word: &str) {
        // Whole at once, for a hub that looks.
        fs::write(self.dir.join("word"), word).unwrap();
        fs::rename(self.dir.join("word"), self.dir.join(format!("hub-{hub}.{what}"))).unwrap();
    }

    fn unsay(&self, hub: usize, what: &str) {
        let _ = fs::remove_file(self.dir.join(format!("hub-{hub}.{what}")));
    }

    async fn stopped(&self, hub: usize) {
        let said = self.dir.join(format!("hub-{hub}.stopped"));
        wait_for(&format!("hub-{hub} comes to the step"), Duration::from_secs(60), || said.exists()).await;
    }

    fn log(&self, hub: usize) -> String {
        fs::read_to_string(self.dir.join(format!("hub-{hub}.log"))).unwrap_or_default()
    }

    /// How many pages hub `i` read on its ways back so far.
    fn pages(&self, hub: usize) -> usize {
        self.log(hub).lines().filter(|line| line.contains(" page ")).count()
    }

    /// The ids whose envelope hub `i` put.
    fn put(&self, hub: usize) -> Ids {
        let log = self.log(hub);
        let lines = log.lines().map(|line| line.split(' ').collect::<Vec<_>>());
        lines.filter(|words| words[3] == "put").map(|words| words[0].parse().unwrap()).collect()
    }

    /// All that happened to `id` on the way back, and where it lies now.
    fn path_of(&self, hubs: &[usize], id: u64) -> String {
        let log: String = (0..3).map(|i| self.log(i)).collect();
        let mut lines: Vec<&str> = log.lines().filter(|line| line.split(' ').next() == Some(&id.to_string())).collect();
        lines.sort_by_key(|line| line.split(' ').nth(1).unwrap().parse::<u64>().unwrap());
        let mut path = lines.join("\n  ");
        for i in hubs {
            for table in ["message", "group_message"] {
                let sql = "SELECT deleted IS NOT NULL FROM records WHERE id=?1||char(0)||?2";
                let deleted = self.cluster.db(*i, "stray").query_row(sql, [table, &id.to_string()], |r| r.get(0));
                let what = deleted.map_or("nothing", |deleted: bool| if deleted { "deleted" } else { "there" });
                path += &format!("\n  now at hub-{i}, {table}: {what}");
            }
        }
        path
    }

    /// The rows of hub `i`, by whether they are `deleted` ("NULL", "NOT NULL").
    fn rows_of(&self, i: usize, deleted: &str) -> Ids {
        let sql = format!(
            "SELECT CAST(substr(id,15) AS INTEGER) FROM records
             WHERE substr(id,1,14)='group_message'||char(0) AND deleted IS {deleted}"
        );
        let db = self.cluster.db(i, "stray");
        let mut found = db.prepare(&sql).unwrap();
        found.query_map([], |r| r.get(0)).unwrap().collect::<Result<_, _>>().unwrap()
    }

    /// Asked of `hubs`: everything not acknowledged is handed out. The path of each that is not, and a line of counts.
    async fn verdict(&mut self, what: &str, hubs: &[usize]) -> Vec<String> {
        let started = tokio::time::Instant::now();
        let mut seen = vec![Ids::new(); self.people.len()];
        loop {
            for ((who, had), seen) in self.people.iter().zip(&mut self.had).zip(&mut seen) {
                for i in hubs {
                    seen.extend(had.fetch(&who.phones[0], &self.cluster.urls[*i]).await);
                }
            }
            let all = self.had.iter().zip(&seen).all(|(had, seen)| had.due().is_subset(seen));
            if all || started.elapsed() > Duration::from_secs(40) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let mut lost = Vec::new();
        for (had, seen) in self.had.iter().zip(&seen) {
            lost.extend(
                had.due().difference(seen).map(|id| format!("LOST {what}: {id}\n  {}", self.path_of(hubs, *id))),
            );
        }
        let sum = |of: fn(&Had) -> usize| self.had.iter().map(of).sum::<usize>();
        let (due, again, unsure) = (sum(|h| h.due().len()), sum(|h| h.again.len()), sum(|h| h.unsure.len()));
        eprintln!("WAY {what}: {due} due, {} lost, {again} handed out again, {unsure} answered \"later\"", lost.len());
        lost
    }
}

fn right(wrong: Vec<String>) {
    assert!(wrong.is_empty(), "{} wrong:\n{}", wrong.len(), wrong.join("\n"));
}

/// What becomes of the third hub while the two others are on the way back.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Third {
    Stays,
    /// It leaves, and is still handing over what it holds.
    Leaves,
    /// It left.
    Left,
}

/// `oy group-send-back` at two hubs at once: both have found the first row there and stop before they put its envelope.
/// Then they go on together, or with `one_first` the second only once the first is through and deleted the row: it
/// finds none, and must not take that for an acknowledgement. One phone fetches all the time and acknowledges some.
async fn two_ways_back(third: Third, one_first: bool, seed: u64) -> Vec<String> {
    let mut dice = Dice::of(seed);
    let gone = dice.below(3) as usize;
    let turn = 1 + dice.below(2) as usize;
    let (one, two) = ((gone + turn) % 3, (gone + 3 - turn) % 3);
    let mut way = waiting(&mut dice, [gone, one, two, one]).await;
    let mut dora = way.had.pop().unwrap();
    let done = AtomicBool::new(false);
    let fetching = async {
        let (phone, mut dice, mut n) = (&way.people[3].phones[0], Dice::of(seed + 77), 0);
        while !done.load(Ordering::SeqCst) {
            n += 1;
            let ids = dora.fetch(phone, &way.cluster.urls[[one, two][n % 2]]).await;
            let some: Vec<u64> = ids.into_iter().filter(|id| !dora.acked.contains(id) && dice.below(24) == 0).collect();
            if !some.is_empty() {
                dora.ack(phone, &way.cluster.urls[[one, two][n / 2 % 2]], some).await;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let going = async {
        for i in [one, two] {
            way.say(i, "stop", "put 1");
        }
        let [first, second] = [one, two].map(|i| begun(&way.cluster, i, &BACK));
        way.stopped(one).await;
        way.stopped(two).await;
        let mut leaving = (third != Third::Stays).then(|| begun(&way.cluster, gone, &["leave"]));
        if third == Third::Left {
            let left = ended(leaving.take().unwrap(), Duration::from_secs(90)).await;
            assert!(left.starts_with("Some(0)"), "{left}");
        }
        way.say(one, "on", "");
        let said = if one_first {
            let first = ended(first, MOST).await;
            way.say(two, "on", "");
            (first, ended(second, MOST).await)
        } else {
            way.say(two, "on", "");
            tokio::join!(ended(first, MOST), ended(second, MOST))
        };
        if let Some(leaving) = leaving {
            ended(leaving, Duration::from_secs(90)).await;
        }
        done.store(true, Ordering::SeqCst);
        said
    };
    let ((), (first, second)) = tokio::join!(fetching, going);
    way.had.push(dora);
    let what = format!("{third:?}, one first {one_first}, seed {seed}");
    let both = way.put(one).intersection(&way.put(two)).count();
    let mut wrong = way.verdict(&what, &[one, two]).await;
    eprintln!("  {both} put by both; hub-{one}: {first}; hub-{two}: {second}");
    if both == 0 {
        wrong.push(format!("{what}: not what it is about: none was put by both"));
    }
    for said in [first, second] {
        // One that left is on the list until it is removed.
        if (third == Third::Stays) != said.starts_with("Some(0) ok") {
            wrong.push(format!("{what}: {said}"));
        }
    }
    wrong
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_ways_back_at_once_lose_nothing() {
    right(two_ways_back(Third::Stays, true, 1).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "minutes: each of the third hub's ways, several seeds"]
async fn two_ways_back_at_once_lose_nothing_whatever_the_third_hub_does() {
    let mut wrong = Vec::new();
    for third in [Third::Stays, Third::Leaves, Third::Left] {
        for one_first in [true, false] {
            for seed in seeds("1,2,3,4") {
                wrong.extend(two_ways_back(third, one_first, seed).await);
            }
        }
    }
    right(wrong);
}

/// A hub killed at the `nth` time it comes to `step` on its way back, then the command again there or, `elsewhere`, at
/// another hub: while the first is down an error, once it is back `ok:`.
async fn killed(step: &str, nth: u64, elsewhere: bool, seed: u64) -> Vec<String> {
    let mut dice = Dice::of(seed);
    let first = dice.below(3) as usize;
    let other = (first + 1 + dice.below(2) as usize) % 3;
    let mut way = waiting(&mut dice, [first, other, 3 - first - other, other]).await;
    let us = if step == "during" { format!(" {}", dice.below(3000)) } else { String::new() };
    let what =
        format!("killed at {step} {nth}{us}, again {}, seed {seed}", if elsewhere { "elsewhere" } else { "there" });
    way.say(first, "stop", &format!("{step} {nth}{us}"));
    let caller = begun(&way.cluster, first, &BACK);
    way.stopped(first).await;
    if step == "during" {
        let hub = &mut way.cluster.hubs[first];
        wait_for("it is killed", Duration::from_secs(10), || hub.try_wait().unwrap().is_some()).await;
    }
    way.cluster.kill(first);
    let mut wrong = Vec::new();
    ended(caller, MOST).await;
    way.unsay(first, "stop");
    if elsewhere {
        let down = ended(begun(&way.cluster, other, &BACK), MOST).await;
        // If the first led the mesh, there may be nobody yet to begin it with.
        let names_it = down.contains(&format!("hub-{first}")) || down.contains("no read point");
        if !down.starts_with("Some(2)") || !names_it {
            wrong.push(format!("{what}: with the first down an error that says so, not: {down}"));
        }
    }
    way.cluster.restart(first).await;
    let again = ended(begun(&way.cluster, if elsewhere { other } else { first }, &BACK), MOST).await;
    if !again.starts_with("Some(0) ok") {
        wrong.push(format!("{what}: {again}"));
    }
    let left = rows(&way.cluster, "group_message");
    if left != [0, 0, 0] {
        wrong.push(format!("{what}: {left:?} left after ok"));
    }
    wrong.extend(way.verdict(&what, &[0, 1, 2]).await);
    wrong
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_way_back_killed_and_begun_again_loses_nothing() {
    right(killed("found", 3, false, 1).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "minutes: at each step, there and elsewhere"]
async fn a_way_back_killed_at_any_step_loses_nothing() {
    let mut wrong = Vec::new();
    for step in ["put", "asked", "found", "during", "deleted"] {
        for elsewhere in [false, true] {
            for seed in seeds("1,2") {
                // The first 20 are in every page; `found` comes 32 at a time.
                wrong.extend(killed(step, 1 + Dice::of(seed + 7).below(20), elsewhere, seed).await);
            }
        }
    }
    right(wrong);
}

/// The command ends (Ctrl-C), its hub works on. The next one there waits for it, as `oy status` does; one `elsewhere`
/// is a second way back at once.
async fn caller_gone(elsewhere: bool, seed: u64) -> Vec<String> {
    let mut dice = Dice::of(seed);
    let first = dice.below(3) as usize;
    let other = (first + 1 + dice.below(2) as usize) % 3;
    let mut way = waiting(&mut dice, [first, other, 3 - first - other, other]).await;
    let what = format!("its caller gone, again {}, seed {seed}", if elsewhere { "elsewhere" } else { "there" });
    way.say(first, "stop", &format!("found {}", 1 + dice.below(20)));
    let caller = begun(&way.cluster, first, &BACK);
    way.stopped(first).await;
    assert!(Command::new("kill").args(["-INT", &caller.id().to_string()]).status().unwrap().success());
    ended(caller, MOST).await;
    let mut status = begun(&way.cluster, first, &["status", "--json"]);
    let pages = [first, other].map(|i| way.pages(i));
    let mut second = begun(&way.cluster, if elsewhere { other } else { first }, &BACK);
    if elsewhere {
        wait_for("the second is at it too", Duration::from_secs(60), || way.pages(other) > pages[1]).await;
    } else {
        tokio::time::sleep(Duration::from_secs(8)).await;
        assert!(second.try_wait().unwrap().is_none(), "{what}: the second command waits behind the first");
        assert_eq!(way.pages(first), pages[0], "{what}: and does nothing meanwhile");
    }
    assert!(status.try_wait().unwrap().is_none(), "{what}: `oy status` waits while the first is under way");
    way.say(first, "on", "");
    let mut wrong = Vec::new();
    for (oy, begins) in [(status, "Some(0)"), (second, "Some(0) ok")] {
        let said = ended(oy, MOST).await;
        if !said.starts_with(begins) {
            wrong.push(format!("{what}: {said}"));
        }
    }
    wrong.extend(way.verdict(&what, &[0, 1, 2]).await);
    wrong
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "minutes: there and elsewhere, several seeds"]
async fn a_way_back_whose_caller_is_gone_goes_on_and_loses_nothing() {
    let mut wrong = Vec::new();
    for elsewhere in [false, true] {
        for seed in seeds("1,2") {
            wrong.extend(caller_gone(elsewhere, seed).await);
        }
    }
    right(wrong);
}

/// Hub 2 takes a message and stands still at `step`: `looked`, it knows that they are taken and has stored nothing;
/// `taken`, just before the row is put. The one request alone, or the `whole` hub (SIGSTOP). Meanwhile the way back at
/// hub 0, which waits as long as an operator's, longer than a hub works on a request (60 s): its sender hears that by
/// then and sends it again. After the end of the way back the message goes on: none of it stays. With the whole hub
/// still there is no end before it is back.
async fn stands_still(whole: bool, step: &str) -> Vec<String> {
    let mut way = waiting(&mut Dice(7), [0, 1, 2, 0]).await;
    // The clusters' minute is shorter.
    way.cluster.restart_with(0, &[("YO_MINUTE_MS", "60000")]).await;
    // Its steps are counted from its start.
    way.cluster.restart(2).await;
    way.cluster.three_voters().await;
    wait_until_async(Duration::from_secs(30), async || on(&way.cluster, 2).await).await;
    way.say(2, "stop", &format!("{step} 1"));
    let (url, ann) = (way.cluster.urls[2].clone(), &way.people[0]);
    let (token, body) = (token(&[ann.user()]), Sender::new().seal(&[to(ann)], b"still", SIZE).await);
    let sending = tokio::spawn(async move { send(&url, &token, body).await.status().as_u16() });
    way.stopped(2).await;
    if whole {
        way.cluster.signal(2, "-STOP");
        let said = ended(begun(&way.cluster, 0, &BACK), MOST).await;
        assert!(said.starts_with("Some(2)") && said.contains("hub-2"), "{said}");
        way.say(2, "on", "");
        way.cluster.signal(2, "-CONT");
    }
    let began = tokio::time::Instant::now();
    let said = ended(begun(&way.cluster, 0, &BACK), MOST).await;
    assert!(said.starts_with("Some(0) ok"), "{said}");
    assert!(began.elapsed() > Duration::from_secs(65), "{:?}", began.elapsed());
    // Its own look at the time may come before the end of the request if the whole hub stood still.
    let status = tokio::time::timeout(Duration::from_secs(60), sending).await.unwrap().unwrap();
    assert!(status == 408 || whole && status == 503, "sent again by its sender: {status}");
    // Of a request that ended nothing goes on: not even a row about to be put.
    if !whole {
        let before: Ids = way.had.iter().flat_map(|had| had.sent.iter().copied()).collect();
        let put_and_deleted = || !way.rows_of(2, "NOT NULL").is_subset(&before);
        assert!(!put_and_deleted(), "it still stands");
        way.say(2, "on", "");
        tokio::time::sleep(Duration::from_secs(5)).await;
        assert!(!put_and_deleted(), "nothing of it was put");
    }
    wait_for("none of them is left", Duration::from_secs(20), || rows(&way.cluster, "group_message") == [0, 0, 0])
        .await;
    way.verdict(&format!("stood still at {step}, the whole hub {whole}"), &[0, 1, 2]).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "minutes: the way back waits as long as an operator's"]
async fn a_message_that_stands_still_past_the_way_back_is_not_stored() {
    let mut wrong = Vec::new();
    for whole in [false, true] {
        for step in ["looked", "taken"] {
            wrong.extend(stands_still(whole, step).await);
        }
    }
    right(wrong);
}

/// Hub 1, which holds rows, goes once the first page is read and comes back with its old rows: the command ends with an
/// error that names it, and repeated, at hub 0 or 1, with `ok:`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a minute"]
async fn a_holder_gone_in_the_middle_comes_back_and_nothing_is_lost() {
    let mut wrong = Vec::new();
    for at in [0, 1] {
        let what = format!("a holder away in the middle, again at hub-{at}");
        let mut way = waiting(&mut Dice::of(1 + at as u64), [1, 0, 2, 1]).await;
        way.say(0, "stop", "put 1");
        let one = begun(&way.cluster, 0, &BACK);
        way.stopped(0).await;
        way.cluster.kill(1);
        way.say(0, "on", "");
        let one = ended(one, MOST).await;
        if one.starts_with("Some(0)") || !one.contains("hub-1 is away") {
            wrong.push(format!("{what}: with it away: {one}"));
        }
        assert!(rows(&way.cluster, "group_message")[1] > 0, "its old rows");
        way.cluster.restart(1).await;
        let two = ended(begun(&way.cluster, at, &BACK), MOST).await;
        if !two.starts_with("Some(0) ok") || rows(&way.cluster, "group_message") != [0, 0, 0] {
            wrong.push(format!("{what}: once it is back: {two}"));
        }
        wrong.extend(way.verdict(&what, &[0, 1, 2]).await);
    }
    right(wrong);
}
