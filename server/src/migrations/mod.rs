//! The hub's migrations of stored data, each in a file of its own named by when it came (Rails style,
//! YYYYMMDDHHMM_name.rs), saying what it migrates and how long it is kept. The hub's compatibility with old clients is
//! not here: it goes by the minimum builds (spec 4.4). Mounted under `db` (its steps use the store's own helpers).

#[path = "202612031450_before_the_mesh.rs"]
pub(crate) mod before_the_mesh;

#[path = "202612062030_message_idx0.rs"]
pub(crate) mod message_idx0;

#[path = "202612251800_refused_ip.rs"]
pub(crate) mod refused_ip;
