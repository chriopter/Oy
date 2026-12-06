//! The stray table `message` without `message_idx0` (to_node, device, id): no query reads it (EXPLAIN QUERY PLAN of every
//! inbox query: fetches go by message_idx1, age by message_idx2, single rows by the primary key), yet every envelope
//! stored or deleted wrote it. New databases are made without it (`db::MESSAGE_SCHEMA`); this drops it from those
//! made before, at the start, before Murmur opens stray.db. A node of an earlier release keeps its own: an index is
//! not replicated. Kept while a node of an earlier release may be started on its data again.

/// The statement the releases before made it with (release-8's murmur.toml and `MESSAGE_SCHEMA` until now).
#[cfg(test)]
pub(crate) const CREATED_BY: &str =
    "CREATE INDEX IF NOT EXISTS message_idx0 ON message(to_node,device,CAST(id AS INTEGER));\n";

pub(crate) fn drop(stray: &rusqlite::Transaction<'_>) -> rusqlite::Result<()> {
    stray.execute_batch("DROP INDEX IF EXISTS message_idx0")
}
