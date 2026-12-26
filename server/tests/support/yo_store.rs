//! `oy yo-store`: a hub of a mesh keeps its waiting envelopes in `append.db` and goes back to `stray.db`, and no device
//! and no other hub notices.

use super::*;

/// What hub `i` says of itself (`oy status --json`).
fn state(cluster: &MurmCluster, i: usize) -> serde_json::Value {
    cluster.status(i)["yo_store"].clone()
}

/// The hubs that have hub 1's row for the others.
fn noted(cluster: &MurmCluster) -> usize {
    let sql = "SELECT count(*) FROM node_feature WHERE node='!yo-store:hub-1' AND fetch_all=0";
    (0..3).map(|i| cluster.db(i, "app").query_row(sql, [], |r| r.get::<_, usize>(0)).unwrap()).sum()
}

async fn on(cluster: &MurmCluster, i: usize) {
    // Not before every hub was heard with its release.
    wait_for("on", Duration::from_secs(20), || cluster.try_command(i, &["yo-store", "on"]).0 == Some(0)).await;
}

/// The markers of what waits for the phone at hub `i`, each once.
async fn waiting(cluster: &MurmCluster, i: usize, phone: &Phone) -> Vec<(u64, u8)> {
    let got = phone.inbox(&cluster.urls[i], 0).await;
    got.items.iter().map(|item| (item.id, item.envelope.as_slice()[1])).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_keeps_its_envelopes_in_append_db_and_goes_back() {
    let mut cluster = MurmCluster::start(false).await;
    cluster.three_voters().await;
    let mark = cluster.root.join("hub-1/restored-from-backup");
    let phone = Phone::register_with_prekeys(&cluster.urls[1], "waits", [98; 16], 1).await;
    for i in 0..3 {
        known_at(&cluster, i, &phone).await;
    }
    phone.inbox(&cluster.urls[1], 0).await;
    wait_for("it fetches at hub-1", Duration::from_secs(5), || fetches_at(&cluster, 0, &phone) == "hub-1").await;
    assert_eq!(state(&cluster, 1)["off"], true);
    Phone::deliver_to(&cluster.urls[0], &phone, 1).await;
    wait_for("the first at hub-1", Duration::from_secs(5), || copies_at(&cluster, 1, &phone) == 1).await;

    // On: from the next start, and the others know before.
    on(&cluster, 1).await;
    assert!(state(&cluster, 1)["says"].as_str().unwrap().starts_with("on from"));
    wait_for("the others know", Duration::from_secs(5), || noted(&cluster) == 3).await;
    assert!(!mark.exists());
    cluster.restart(1).await;
    for marker in 2..5 {
        Phone::deliver_to(&cluster.urls[usize::from(marker) % 3], &phone, marker).await;
    }
    wait_for("three in append.db", Duration::from_secs(5), || state(&cluster, 1)["rows"] == 3).await;
    assert_eq!((copies_at(&cluster, 1, &phone), mark.exists()), (1, true));
    let all = waiting(&cluster, 1, &phone).await;
    assert_eq!(all.iter().map(|(_, marker)| *marker).collect::<Vec<_>>(), [1, 2, 3, 4]);

    // The archive has them where every release looks.
    let archive = cluster.root.join("archive");
    super::group_send::oy(&cluster, 1, &["backup", "snapshot", archive.to_str().unwrap()]);
    assert!(!archive.join("append.db").exists());
    let copy = rusqlite::Connection::open(archive.join("stray.db")).unwrap();
    let held: i64 = copy.query_row(WAITING, [&hex(&phone.device)], |r| r.get(0)).unwrap();
    assert_eq!(held, 4);

    // Nor does the mesh go back to a release before meanwhile.
    let (code, _, said) = cluster.try_command(0, &["group-send-back"]);
    assert!(code != Some(0) && said.contains("hub-1") && said.contains("oy yo-store off"), "{said}");

    // Another start on it, for all its mark; what is acknowledged stays away, at every hub.
    phone.ack(&cluster.urls[1], vec![all[1].0]).await;
    cluster.restart(1).await;
    let left = [all[0], all[2], all[3]];
    assert_eq!(waiting(&cluster, 1, &phone).await, left);

    // Back, without a restart.
    cluster.command(1, &["yo-store", "off"]);
    Phone::deliver_to(&cluster.urls[1], &phone, 5).await;
    wait_for("off", Duration::from_secs(15), || state(&cluster, 1)["off"] == true).await;
    assert!(!mark.exists());
    assert_eq!(copies_at(&cluster, 1, &phone), 4);
    // Said by the command or, where it ended before the last went, by the hub's next minute.
    cluster.command(1, &["yo-store", "off"]);
    wait_for("the others know", Duration::from_secs(5), || noted(&cluster) == 0).await;
    let last = waiting(&cluster, 1, &phone).await;
    assert_eq!(last[..3], left);
    assert_eq!((last.len(), last[3].1), (4, 5));
    cluster.restart(1).await;
    assert!(!cluster.root.join("hub-1/append.db").exists());
    assert_eq!(waiting(&cluster, 1, &phone).await, last);
    phone.ack(&cluster.urls[1], last.iter().map(|(id, _)| *id).collect()).await;
    wait_for("none at any hub", Duration::from_secs(10), || (0..3).all(|i| copies_at(&cluster, i, &phone) == 0)).await;
}
