//! Import a schema-11 or schema-12 backup into a fresh first node (it founds the mesh and makes its node key), before
//! other hubs join it with join authorizations. A schema-11 store
//! knows no apps: every account, name, group and help thread it has becomes the app `yo`'s (the column's default).
use crate::{blobs::hex, murmur::Store};
use murmur::Value;
use rusqlite::{params_from_iter, Connection, OpenFlags};
use std::{error::Error, fs, path::Path};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

pub fn migrate(source: &Path, node_config: &Path, blob_dir: &Path) -> Result<()> {
    let mut cfg = crate::murmur::load_config(node_config)?;
    if !cfg.cluster.seeds.is_empty() {
        return Err("migration requires a first node with an empty seed list".into());
    }
    if cfg.node.key.is_absolute() || cfg.node.key.components().any(|part| part == std::path::Component::ParentDir) {
        return Err("the migrated node key must be inside its new data_dir".into());
    }
    // Membership persists the advertised address across restarts.
    if cfg.node.listen.port() == 0 {
        return Err("migration requires a fixed node listen port".into());
    }
    let destination = cfg.node.data_dir.clone();
    if destination.try_exists()? {
        return Err("migration requires a new data_dir".into());
    }
    let source = Connection::open_with_flags(source, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    source.execute_batch("BEGIN")?;
    if !matches!(source.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))?, 11 | 12) {
        return Err("expected a schema-11 or schema-12 SQLite backup".into());
    }
    let parent = destination.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let stage = tempfile::Builder::new().prefix(".yo-import-").tempdir_in(parent)?;
    cfg.node.data_dir = stage.path().into();
    // A node of a free name: its number from the hub.toml beside its murmur.toml (else YO_NODE_NUMBER, Store::node_tag).
    let number = match fs::read_to_string(node_config.with_file_name("hub.toml")) {
        Ok(text) => text.parse::<toml::Table>()?.get("node_number").and_then(|v| v.as_integer()).map(|n| n as u64),
        Err(_) => None,
    };
    let store = Store::start_numbered(cfg, None, true, number)?;
    crate::db::initialize(&store)?;
    for table in crate::backup::SYNCED {
        copy(&source, &store, table, true)?;
    }
    // Oy's own tables, in an export of an Oy backup (`oy backup export`); a Yo hub's store has none of them.
    for table in crate::backup::EXTRA_SYNCED {
        if source.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1")?.exists([table])? {
            copy(&source, &store, table, true)?;
        }
    }
    // By which app may be handed what the export made ordinary envelopes (`backup::FIRST_BUILDS`). The highest: a node of
    // the old mesh that was gone may have left a row too, and one too high withholds, one too low loses.
    let builds = crate::backup::FIRST_BUILDS;
    if source.prepare("SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?1")?.exists([builds])? {
        let mut highest =
            source.prepare(&format!("SELECT app,platform,max(build) FROM {builds} GROUP BY app,platform"))?;
        let mut rows = highest.query([])?;
        while let Some(row) = rows.next()? {
            let args = vec![row.get(0)?, row.get(1)?, store.node_id().to_owned().into(), row.get(2)?];
            let sql = format!("INSERT INTO {builds}(app,platform,node,build) VALUES(?,?,?,?)");
            store.wait(store.batch(vec![(sql, args)]))?;
        }
    }
    for table in
        ["message_blob_quota", "stat_request", "stat", "stat_minute", "diag", "diag_build", "diag_seen", "diag_install"]
    {
        copy(&source, &store, table, false)?;
    }
    let mut reports = source.prepare("SELECT reporter,reported_id,reason,created_at FROM support_report")?;
    let mut rows = reports.query([])?;
    while let Some(row) = rows.next()? {
        store.wait(store.store_report(&row.get(0)?, &row.get(1)?, row.get(2)?, row.get(3)?))?;
    }
    let home = store.node_id();
    let mut messages = source.prepare("SELECT id,device_id,envelope,received_at FROM message ORDER BY id")?;
    let mut rows = messages.query([])?;
    while let Some(row) = rows.next()? {
        store.wait(store.store_envelope(
            row.get(0)?,
            &row.get(1)?,
            &[home.to_owned()],
            row.get(3)?,
            &row.get::<_, Vec<u8>>(2)?,
        ))?;
    }
    // Include IDs already acknowledged, so an old ACK cannot match a new delivery.
    store.read()?.execute(
        "UPDATE local.message_clock SET tick=max(tick,?)",
        [source.query_row("SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name='message'),0)", [], |r| {
            r.get::<_, i64>(0)
        })? / 1024
            + 1],
    )?;
    let mut blobs =
        source.prepare("SELECT id,user_id,size,fetches_left+fetching,created_at FROM message_blob WHERE ready=1")?;
    let mut rows = blobs.query([])?;
    while let Some(row) = rows.next()? {
        let id: [u8; 16] = row.get(0)?;
        let at: u64 = row.get(4)?;
        let path = blob_dir.join(hex(&id[..1])).join(format!("{}.{at}", hex(&id)));
        if fs::metadata(&path)?.len() != row.get::<_, u64>(2)? {
            return Err("blob size mismatch".into());
        }
        let meta = crate::blobs::BlobMeta {
            from_node: home.to_owned(),
            hash_node: store.hash_node(&id)?,
            user_id: hex(&row.get::<_, Vec<u8>>(1)?),
            size: row.get(2)?,
            recipients: row.get(3)?,
            created_at: at,
        };
        store.wait(store.put_file_blob(&id, &meta, path))?;
    }
    store.read()?.execute(
        "INSERT INTO stray.blob_day SELECT lower(hex(user_id)),day,count,bytes FROM local.message_blob_quota",
        [],
    )?;
    drop(store);
    rustix::fs::renameat_with(
        rustix::fs::CWD,
        stage.path(),
        rustix::fs::CWD,
        &destination,
        rustix::fs::RenameFlags::NOREPLACE,
    )?;
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

fn copy(source: &Connection, store: &Store, table: &str, synced: bool) -> Result<()> {
    // Select by column name: ALTER TABLE upgrades can leave a different physical column order.
    let mut local = store.read()?;
    let destination = local.prepare(&format!("SELECT * FROM {table} LIMIT 0"))?;
    // Only the columns both have: one the source lacks (`app` of a schema-11 store) takes its default.
    let present: Vec<String> =
        source.prepare(&format!("SELECT * FROM {table} LIMIT 0"))?.column_names().map(str::to_owned).collect();
    let columns: Vec<_> =
        destination.column_names().filter(|&name| name != "home_node" && present.iter().any(|p| p == name)).collect();
    let mut stmt = source.prepare(&format!("SELECT {} FROM {table}", columns.join(",")))?;
    let n = columns.len();
    let (home_col, home_arg) = if table == "account_device" { (",home_node", ",?") } else { ("", "") };
    let sql =
        format!("INSERT INTO {table}({}{home_col}) VALUES({}{home_arg})", columns.join(","), vec!["?"; n].join(","));
    let mut rows = stmt.query([])?;
    let mut batch = Vec::new();
    let mut bytes = 0;
    drop(destination);
    let tx = local.transaction()?;
    while let Some(row) = rows.next()? {
        let mut args = (0..n).map(|i| row.get(i)).collect::<rusqlite::Result<Vec<Value>>>()?;
        if table == "account_device" {
            args.push(store.node_id().to_owned().into())
        }
        if synced {
            bytes += args
                .iter()
                .map(|v| match v {
                    Value::Blob(b) => b.len(),
                    Value::Text(t) => t.len(),
                    _ => 8,
                })
                .sum::<usize>();
            batch.push((sql.clone(), args));
            if bytes >= 256 * 1024 || batch.len() == 256 {
                store.wait(store.batch(std::mem::take(&mut batch)))?;
                bytes = 0;
            }
        } else {
            tx.prepare_cached(&sql)?.execute(params_from_iter(&args))?;
        }
    }
    tx.commit()?;
    if !batch.is_empty() {
        store.wait(store.batch(batch))?;
    }
    Ok(())
}
