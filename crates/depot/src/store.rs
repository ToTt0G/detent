//! The depot's SQLite databases: `<data>/depot.sqlite` (WAL) holds
//! upstream status, subscribers, pairing codes, the shelf's bundles and each
//! subscriber's feed state; each upstream's offer index is its own file,
//! `<data>/index/<upstream>.sqlite`, attached to the same connection.
//!
//! [`Store`] is synchronous; the server reaches it through [`Db`], which
//! runs every call on Tokio's blocking pool behind one mutex.
//!
//! **Index files.** Offers are stored as JSON, with one row per hardware id
//! they list in `offer_hwids`, which is what matching reads. SDIO's full
//! index is about 50 000 offers listing 2.4 million hardware ids: written
//! into a live B-tree in hardware-id order, that rewrites most of the tree
//! on every commit. So a full index is built into a new file by an
//! [`IndexBuilder`] on its own connection, without the lock (rows appended,
//! indexes made at the end), and swapped in with [`Store::swap_index`],
//! which holds the lock for milliseconds. Readers see the old index or the
//! new one. On-demand lookups add a few offers in place
//! ([`Store::put_offer_rows`]).
//!
//! Secrets are never stored: tokens and pairing codes are kept as SHA-256
//! hashes.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use detent_depot_proto::{Inventory, UpstreamKind};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use crate::{
    bundle::InfFacts,
    config::{ALL_UPSTREAMS, parse_upstream, upstream_name},
    source::IndexedOffer,
};

/// A database failure.
#[derive(Debug, thiserror::Error)]
pub enum DbError {
    /// SQLite.
    #[error("database: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// A stored value that does not parse.
    #[error("database: corrupt {0}")]
    Corrupt(String),
    /// The blocking task panicked or was cancelled.
    #[error("database task failed: {0}")]
    Task(String),
}

/// Result alias.
pub type DbResult<T> = Result<T, DbError>;

/// `PRAGMA user_version` of [`SCHEMA`]. Version 2 moved the offer index
/// out to one file per upstream.
const SCHEMA_VERSION: i64 = 2;

/// Before [`SCHEMA`] on an older database: the index is rebuilt (the
/// upstreams' status is cleared, so every upstream reindexes at once).
const MIGRATE_TO_2: &str = "
DROP TABLE IF EXISTS offer_hwids;
DROP TABLE IF EXISTS offers;
DELETE FROM upstream_status;
";

/// Tables of an index file (`<schema>` is replaced by its schema name).
/// The hardware-id indexes come last: a builder makes them after the rows.
const INDEX_TABLES: &str = "
CREATE TABLE IF NOT EXISTS <schema>.offers (
    key INTEGER PRIMARY KEY,
    offer_id TEXT NOT NULL UNIQUE,
    json TEXT NOT NULL,
    json_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS <schema>.offer_hwids (
    hwid TEXT NOT NULL,
    offer_key INTEGER NOT NULL
);
";
const INDEX_INDEXES: &str = "
CREATE INDEX IF NOT EXISTS <schema>.offer_hwids_hwid ON offer_hwids(hwid, offer_key);
CREATE INDEX IF NOT EXISTS <schema>.offer_hwids_offer ON offer_hwids(offer_key);
";

/// The folder of index files in the data folder.
pub const INDEX_DIR: &str = "index";

/// An upstream's index schema name (`idx_sdio`, ...).
fn schema(upstream: UpstreamKind) -> String {
    format!("idx_{}", upstream_name(upstream))
}

/// The upstream an offer id belongs to (`sdio:...` → SDIO).
fn upstream_of(offer_id: &str) -> Option<UpstreamKind> {
    parse_upstream(offer_id.split_once(':')?.0)
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS upstream_status (
    upstream TEXT PRIMARY KEY,
    last_indexed INTEGER,
    last_attempt INTEGER,
    last_error TEXT
);
CREATE TABLE IF NOT EXISTS subscribers (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    client_version TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    inventory TEXT,
    inventory_hash TEXT,
    generation INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS subscriber_ready (
    subscriber_id TEXT NOT NULL,
    offer_id TEXT NOT NULL,
    since_generation INTEGER NOT NULL,
    PRIMARY KEY (subscriber_id, offer_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS pair_codes (
    code_hash TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS bundles (
    sha256 TEXT PRIMARY KEY,
    size_bytes INTEGER NOT NULL,
    offer_id TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    last_used INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS offer_bundles (
    offer_id TEXT PRIMARY KEY,
    offer_hash TEXT NOT NULL,
    sha256 TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS bundle_facts (
    sha256 TEXT PRIMARY KEY,
    json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fetch_failures (
    offer_id TEXT PRIMARY KEY,
    offer_hash TEXT NOT NULL,
    attempts INTEGER NOT NULL,
    last_attempt INTEGER NOT NULL,
    error TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    what TEXT NOT NULL
);
";

/// Lowercase hex SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// One upstream's row in `upstream_status`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpstreamRow {
    /// Last successful index (Unix seconds).
    pub last_indexed: Option<i64>,
    /// Last attempt (Unix seconds).
    pub last_attempt: Option<i64>,
    /// Error of the latest attempt, if it failed.
    pub last_error: Option<String>,
    /// Offers indexed.
    pub offers: u64,
}

/// A paired PC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriberRow {
    /// Id.
    pub id: String,
    /// Display name the PC gave.
    pub name: String,
    /// Detent's version on the PC.
    pub client_version: String,
    /// Paired at (Unix seconds).
    pub created_at: i64,
    /// Last request (Unix seconds).
    pub last_seen: i64,
    /// Latest inventory, if it sent one.
    pub inventory: Option<Inventory>,
    /// Feed generation.
    pub generation: u64,
}

/// A bundle on the shelf.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleRow {
    /// Lowercase hex SHA-256 (the file name).
    pub sha256: String,
    /// Size.
    pub size_bytes: u64,
    /// The offer it was sliced for.
    pub offer_id: String,
    /// Last pinned or downloaded (Unix seconds).
    pub last_used: i64,
}

/// A recorded fetch failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchFailure {
    /// Hash of the offer as it was when it failed.
    pub offer_hash: String,
    /// Consecutive failures.
    pub attempts: u32,
    /// Last attempt (Unix seconds).
    pub last_attempt: i64,
    /// The error.
    pub error: String,
}

fn to_u64(v: i64) -> u64 {
    u64::try_from(v).unwrap_or(0)
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// One offer serialized for the index (built off the database lock).
#[derive(Debug, Clone)]
pub struct OfferRow {
    /// Its id.
    pub offer_id: String,
    /// The offer as JSON.
    pub json: String,
    /// SHA-256 of `json`.
    pub hash: String,
    /// The hardware ids it lists.
    pub hwids: Vec<String>,
}

impl OfferRow {
    /// Serializes `offer`.
    pub fn new(offer: &IndexedOffer) -> DbResult<Self> {
        let json = serde_json::to_string(offer).map_err(|e| DbError::Corrupt(e.to_string()))?;
        Ok(Self {
            offer_id: offer.offer_id.clone(),
            hash: sha256_hex(json.as_bytes()),
            json,
            hwids: {
                let mut h: Vec<String> = offer
                    .hardware_ids
                    .iter()
                    .map(|h| h.as_str().to_owned())
                    .collect();
                h.sort_unstable();
                h.dedup();
                h
            },
        })
    }
}

/// The database.
#[derive(Debug)]
pub struct Store {
    conn: Connection,
    /// Where the index files are.
    index_dir: PathBuf,
    /// An in-memory store's index files live here.
    _scratch: Option<tempfile::TempDir>,
}

/// Builds a new index file for one upstream on its own connection (no
/// lock on the [`Store`]); [`Store::swap_index`] puts it in place.
#[derive(Debug)]
pub struct IndexBuilder {
    conn: Connection,
    path: PathBuf,
    offers: usize,
}

impl IndexBuilder {
    /// Starts a new, empty file at `path` (replacing any leftover).
    pub fn create(path: &Path) -> DbResult<Self> {
        remove_db_files(path);
        let conn = Connection::open(path)?;
        // A scratch file until it is swapped in: no journal.
        conn.pragma_update(None, "journal_mode", "OFF")?;
        conn.pragma_update(None, "synchronous", "OFF")?;
        conn.pragma_update(None, "cache_size", -32_768)?;
        conn.execute_batch(&INDEX_TABLES.replace("<schema>", "main"))?;
        conn.execute_batch("BEGIN")?;
        Ok(Self {
            conn,
            path: path.to_owned(),
            offers: 0,
        })
    }

    /// Appends `rows` (an id already added keeps its first row).
    pub fn add(&mut self, rows: &[OfferRow]) -> DbResult<()> {
        let mut put = self.conn.prepare_cached(
            "INSERT OR IGNORE INTO offers (offer_id, json, json_hash) VALUES (?1, ?2, ?3)",
        )?;
        let mut put_hw = self
            .conn
            .prepare_cached("INSERT INTO offer_hwids (hwid, offer_key) VALUES (?1, ?2)")?;
        for r in rows {
            if put.execute(params![r.offer_id, r.json, r.hash])? == 0 {
                continue;
            }
            let key = self.conn.last_insert_rowid();
            for h in &r.hwids {
                put_hw.execute(params![h, key])?;
            }
            self.offers += 1;
        }
        Ok(())
    }

    /// Makes the indexes and closes the file. Returns its path.
    pub fn finish(self) -> DbResult<PathBuf> {
        self.conn.execute_batch("COMMIT")?;
        self.conn
            .execute_batch(&INDEX_INDEXES.replace("<schema>", "main"))?;
        self.conn.pragma_update(None, "journal_mode", "WAL")?;
        self.conn.close().map_err(|(_, e)| e)?;
        std::fs::File::open(&self.path)
            .and_then(|f| f.sync_all())
            .map_err(|e| DbError::Corrupt(format!("{}: {e}", self.path.display())))?;
        Ok(self.path)
    }

    /// Offers added.
    #[must_use]
    pub fn len(&self) -> usize {
        self.offers
    }

    /// Nothing added yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.offers == 0
    }
}

/// Removes an index file [`Store::swap_index`] replaced.
pub fn remove_index_file(path: &Path) {
    remove_db_files(path);
}

/// Removes a database file and its WAL and shared-memory files.
fn remove_db_files(path: &Path) {
    let _ = std::fs::remove_file(path);
    for ext in ["-wal", "-shm", "-journal"] {
        let mut p = path.as_os_str().to_owned();
        p.push(ext);
        let _ = std::fs::remove_file(PathBuf::from(p));
    }
}

/// Every offer of `upstreams`' attached index schemas listing any of
/// `hwids`, each once, by id.
fn offers_for_hwids(
    conn: &Connection,
    upstreams: &[UpstreamKind],
    hwids: &BTreeSet<String>,
) -> DbResult<Vec<IndexedOffer>> {
    let mut out = Vec::new();
    for &u in upstreams {
        let s = schema(u);
        let mut keys = BTreeSet::new();
        let mut q = conn.prepare_cached(&format!(
            "SELECT offer_key FROM {s}.offer_hwids WHERE hwid = ?1"
        ))?;
        for h in hwids {
            for k in q.query_map([h], |r| r.get::<_, i64>(0))? {
                keys.insert(k?);
            }
        }
        let mut json =
            conn.prepare_cached(&format!("SELECT json FROM {s}.offers WHERE key = ?1"))?;
        for k in keys {
            if let Some(j) = json.query_row([k], |r| r.get::<_, String>(0)).optional()? {
                out.push(Store::decode_offer(&j)?);
            }
        }
    }
    out.sort_by(|a, b| a.offer_id.cmp(&b.offer_id));
    Ok(out)
}

/// Read-only access to a data folder's index files, for tools that must
/// not change a depot's files, even while it runs (the coverage report,
/// `tests/coverage.rs`). Each `<data>/index/<upstream>.sqlite` that
/// exists is attached read-only; missing ones are skipped.
#[derive(Debug)]
pub struct IndexReader {
    conn: Connection,
    upstreams: Vec<UpstreamKind>,
}

impl IndexReader {
    /// Opens `<data>/index/*.sqlite` read-only.
    pub fn open(data_dir: &Path) -> DbResult<Self> {
        use rusqlite::OpenFlags;
        let conn = Connection::open_with_flags(
            ":memory:",
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_URI,
        )?;
        let mut upstreams = Vec::new();
        for u in ALL_UPSTREAMS {
            let path = data_dir
                .join(INDEX_DIR)
                .join(format!("{}.sqlite", upstream_name(u)));
            if !path.is_file() {
                continue;
            }
            let path = path
                .to_str()
                .ok_or_else(|| DbError::Corrupt(format!("{}: not UTF-8", path.display())))?;
            // A URI, so `mode=ro` applies; `%`, `?` and `#` are escaped.
            let uri = format!(
                "file:{}?mode=ro",
                path.replace('%', "%25")
                    .replace('?', "%3f")
                    .replace('#', "%23")
            );
            conn.execute(&format!("ATTACH DATABASE ?1 AS {}", schema(u)), [uri])?;
            upstreams.push(u);
        }
        Ok(Self { conn, upstreams })
    }

    /// The upstreams with an index file.
    #[must_use]
    pub fn upstreams(&self) -> &[UpstreamKind] {
        &self.upstreams
    }

    /// Every offer listing any of `hwids` (upper case), each once, by id.
    pub fn offers_for_hwids(&self, hwids: &BTreeSet<String>) -> DbResult<Vec<IndexedOffer>> {
        offers_for_hwids(&self.conn, &self.upstreams, hwids)
    }
}

impl Store {
    /// Opens (creating if needed) the database at `path`, with its index
    /// files in [`INDEX_DIR`] next to it.
    pub fn open(path: &Path) -> DbResult<Self> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        let index_dir = path.parent().unwrap_or(Path::new(".")).join(INDEX_DIR);
        Self::init(conn, index_dir, None)
    }

    /// A private in-memory database (tests); its index files go in a
    /// temporary folder.
    pub fn open_in_memory() -> DbResult<Self> {
        let scratch = tempfile::tempdir().map_err(|e| DbError::Corrupt(e.to_string()))?;
        let dir = scratch.path().to_owned();
        Self::init(Connection::open_in_memory()?, dir, Some(scratch))
    }

    fn init(
        conn: Connection,
        index_dir: PathBuf,
        scratch: Option<tempfile::TempDir>,
    ) -> DbResult<Self> {
        conn.busy_timeout(std::time::Duration::from_secs(60))?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(DbError::Corrupt(format!(
                "schema version {version} (this build knows {SCHEMA_VERSION}); update detent-depot"
            )));
        }
        let has_status: bool = conn.query_row(
            "SELECT COUNT(*) > 0 FROM sqlite_master WHERE name = 'upstream_status'",
            [],
            |r| r.get(0),
        )?;
        if version < 2 && has_status {
            conn.execute_batch(MIGRATE_TO_2)?;
        }
        conn.execute_batch(SCHEMA)?;
        conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
        std::fs::create_dir_all(&index_dir)
            .map_err(|e| DbError::Corrupt(format!("{}: {e}", index_dir.display())))?;
        let store = Self {
            conn,
            index_dir,
            _scratch: scratch,
        };
        for u in ALL_UPSTREAMS {
            store.attach(u)?;
        }
        Ok(store)
    }

    /// An upstream's index file.
    #[must_use]
    pub fn index_path(&self, upstream: UpstreamKind) -> PathBuf {
        self.index_dir
            .join(format!("{}.sqlite", upstream_name(upstream)))
    }

    /// Where a full index of `upstream` is built before [`Self::swap_index`].
    #[must_use]
    pub fn next_index_path(&self, upstream: UpstreamKind) -> PathBuf {
        self.index_dir
            .join(format!("{}.next.sqlite", upstream_name(upstream)))
    }

    fn attach(&self, upstream: UpstreamKind) -> DbResult<()> {
        let path = self.index_path(upstream);
        let path = path
            .to_str()
            .ok_or_else(|| DbError::Corrupt(format!("{}: not UTF-8", path.display())))?;
        let s = schema(upstream);
        self.conn
            .execute(&format!("ATTACH DATABASE ?1 AS {s}"), [path])?;
        self.conn
            .pragma_update(Some(s.as_str()), "journal_mode", "WAL")?;
        self.conn
            .execute_batch(&INDEX_TABLES.replace("<schema>", &s))?;
        self.conn
            .execute_batch(&INDEX_INDEXES.replace("<schema>", &s))?;
        Ok(())
    }

    /// Puts a file an [`IndexBuilder`] finished in place of `upstream`'s
    /// index (renames only, so the lock is held briefly). Returns the old
    /// file, for [`remove_index_file`] once the lock is released.
    pub fn swap_index(&mut self, upstream: UpstreamKind, built: &Path) -> DbResult<PathBuf> {
        let s = schema(upstream);
        let path = self.index_path(upstream);
        let old = self
            .index_dir
            .join(format!("{}.old.sqlite", upstream_name(upstream)));
        remove_db_files(&old);
        self.conn.flush_prepared_statement_cache();
        self.conn.execute_batch(&format!("DETACH DATABASE {s}"))?;
        let moved = std::fs::rename(&path, &old)
            .and_then(|()| std::fs::rename(built, &path))
            .map_err(|e| DbError::Corrupt(format!("{}: {e}", path.display())));
        if moved.is_err() && !path.exists() {
            let _ = std::fs::rename(&old, &path);
        }
        self.attach(upstream)?;
        moved.map(|()| old)
    }

    // ---- index ------------------------------------------------------------

    /// Stores `offers` for `upstream`. `replace_all`: they replace every
    /// offer it had (built as a new file and swapped in); else they are
    /// added in place.
    pub fn put_offers(
        &mut self,
        upstream: UpstreamKind,
        offers: &[IndexedOffer],
        replace_all: bool,
    ) -> DbResult<()> {
        let rows = offers
            .iter()
            .map(OfferRow::new)
            .collect::<DbResult<Vec<_>>>()?;
        if replace_all {
            let mut b = IndexBuilder::create(&self.next_index_path(upstream))?;
            b.add(&rows)?;
            let built = b.finish()?;
            remove_index_file(&self.swap_index(upstream, &built)?);
            Ok(())
        } else {
            self.put_offer_rows(upstream, &rows)
        }
    }

    /// Every offer of `upstream`: id → hash of its JSON.
    pub fn offer_hashes(&self, upstream: UpstreamKind) -> DbResult<HashMap<String, String>> {
        let mut q = self.conn.prepare_cached(&format!(
            "SELECT offer_id, json_hash FROM {}.offers",
            schema(upstream)
        ))?;
        let rows = q.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Adds or replaces `rows` in `upstream`'s index, in one transaction.
    pub fn put_offer_rows(&mut self, upstream: UpstreamKind, rows: &[OfferRow]) -> DbResult<()> {
        let s = schema(upstream);
        let tx = self.conn.transaction()?;
        {
            let mut old = tx.prepare_cached(&format!(
                "SELECT key, json_hash FROM {s}.offers WHERE offer_id = ?1"
            ))?;
            let mut del_hw =
                tx.prepare_cached(&format!("DELETE FROM {s}.offer_hwids WHERE offer_key = ?1"))?;
            let mut update = tx.prepare_cached(&format!(
                "UPDATE {s}.offers SET json = ?2, json_hash = ?3 WHERE key = ?1"
            ))?;
            let mut insert = tx.prepare_cached(&format!(
                "INSERT INTO {s}.offers (offer_id, json, json_hash) VALUES (?1, ?2, ?3)"
            ))?;
            let mut put_hw = tx.prepare_cached(&format!(
                "INSERT INTO {s}.offer_hwids (hwid, offer_key) VALUES (?1, ?2)"
            ))?;
            for r in rows {
                let had: Option<(i64, String)> = old
                    .query_row([&r.offer_id], |row| Ok((row.get(0)?, row.get(1)?)))
                    .optional()?;
                let key = match had {
                    Some((_, hash)) if hash == r.hash => continue,
                    Some((key, _)) => {
                        del_hw.execute([key])?;
                        update.execute(params![key, r.json, r.hash])?;
                        key
                    }
                    None => {
                        insert.execute(params![r.offer_id, r.json, r.hash])?;
                        tx.last_insert_rowid()
                    }
                };
                for h in &r.hwids {
                    put_hw.execute(params![h, key])?;
                }
            }
        }
        tx.commit()?;
        Ok(())
    }

    fn decode_offer(json: &str) -> DbResult<IndexedOffer> {
        serde_json::from_str(json).map_err(|e| DbError::Corrupt(format!("offer: {e}")))
    }

    /// Every offer listing any of `hwids` (upper case), each once, by id.
    pub fn offers_for_hwids(&self, hwids: &BTreeSet<String>) -> DbResult<Vec<IndexedOffer>> {
        offers_for_hwids(&self.conn, &ALL_UPSTREAMS, hwids)
    }

    /// One offer.
    pub fn offer(&self, offer_id: &str) -> DbResult<Option<IndexedOffer>> {
        let Some(u) = upstream_of(offer_id) else {
            return Ok(None);
        };
        let json: Option<String> = self
            .conn
            .prepare_cached(&format!(
                "SELECT json FROM {}.offers WHERE offer_id = ?1",
                schema(u)
            ))?
            .query_row([offer_id], |r| r.get(0))
            .optional()?;
        json.as_deref().map(Self::decode_offer).transpose()
    }

    /// The stored hash of an offer's JSON (changes when the upstream
    /// changes anything about it).
    pub fn offer_hash(&self, offer_id: &str) -> DbResult<Option<String>> {
        let Some(u) = upstream_of(offer_id) else {
            return Ok(None);
        };
        Ok(self
            .conn
            .prepare_cached(&format!(
                "SELECT json_hash FROM {}.offers WHERE offer_id = ?1",
                schema(u)
            ))?
            .query_row([offer_id], |r| r.get(0))
            .optional()?)
    }

    /// Records an index run's outcome.
    pub fn set_upstream_result(
        &self,
        upstream: UpstreamKind,
        now: i64,
        error: Option<&str>,
    ) -> DbResult<()> {
        let up = upstream_name(upstream);
        self.conn.execute(
            "INSERT INTO upstream_status (upstream, last_indexed, last_attempt, last_error)
             VALUES (?1, CASE WHEN ?3 IS NULL THEN ?2 END, ?2, ?3)
             ON CONFLICT(upstream) DO UPDATE SET
               last_attempt = ?2,
               last_error = ?3,
               last_indexed = CASE WHEN ?3 IS NULL THEN ?2 ELSE last_indexed END",
            params![up, now, error],
        )?;
        Ok(())
    }

    /// Status of every upstream that has a row or offers.
    pub fn upstream_rows(&self) -> DbResult<HashMap<UpstreamKind, UpstreamRow>> {
        let mut out: HashMap<UpstreamKind, UpstreamRow> = HashMap::new();
        let mut q = self.conn.prepare(
            "SELECT upstream, last_indexed, last_attempt, last_error FROM upstream_status",
        )?;
        let rows = q.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, Option<i64>>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?;
        for row in rows {
            let (up, last_indexed, last_attempt, last_error) = row?;
            if let Some(k) = parse_upstream(&up) {
                out.insert(
                    k,
                    UpstreamRow {
                        last_indexed,
                        last_attempt,
                        last_error,
                        offers: 0,
                    },
                );
            }
        }
        for k in ALL_UPSTREAMS {
            let n: i64 = self
                .conn
                .prepare_cached(&format!("SELECT COUNT(*) FROM {}.offers", schema(k)))?
                .query_row([], |r| r.get(0))?;
            if n > 0 {
                out.entry(k).or_default().offers = to_u64(n);
            }
        }
        Ok(out)
    }

    // ---- subscribers ------------------------------------------------------

    /// Adds a subscriber.
    pub fn add_subscriber(
        &self,
        id: &str,
        name: &str,
        client_version: &str,
        token_hash: &str,
        now: i64,
    ) -> DbResult<()> {
        self.conn.execute(
            "INSERT INTO subscribers (id, name, client_version, token_hash, created_at, last_seen)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5)",
            params![id, name, client_version, token_hash, now],
        )?;
        Ok(())
    }

    /// The subscriber whose token hashes to `token_hash`.
    pub fn subscriber_by_token(&self, token_hash: &str) -> DbResult<Option<(String, i64)>> {
        Ok(self
            .conn
            .prepare_cached("SELECT id, last_seen FROM subscribers WHERE token_hash = ?1")?
            .query_row([token_hash], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()?)
    }

    /// Updates `last_seen`.
    pub fn touch_subscriber(&self, id: &str, now: i64) -> DbResult<()> {
        self.conn.execute(
            "UPDATE subscribers SET last_seen = ?2 WHERE id = ?1",
            params![id, now],
        )?;
        Ok(())
    }

    fn subscriber_from_row(
        r: &rusqlite::Row<'_>,
    ) -> rusqlite::Result<(SubscriberRow, Option<String>)> {
        Ok((
            SubscriberRow {
                id: r.get(0)?,
                name: r.get(1)?,
                client_version: r.get(2)?,
                created_at: r.get(3)?,
                last_seen: r.get(4)?,
                inventory: None,
                generation: to_u64(r.get(6)?),
            },
            r.get(5)?,
        ))
    }

    /// Every subscriber, oldest first.
    pub fn subscribers(&self) -> DbResult<Vec<SubscriberRow>> {
        let mut q = self.conn.prepare(
            "SELECT id, name, client_version, created_at, last_seen, inventory, generation
             FROM subscribers ORDER BY created_at, id",
        )?;
        let rows = q.query_map([], Self::subscriber_from_row)?;
        let mut out = Vec::new();
        for row in rows {
            let (mut s, inv) = row?;
            s.inventory = inv
                .as_deref()
                .map(serde_json::from_str)
                .transpose()
                .map_err(|e| DbError::Corrupt(format!("inventory of {}: {e}", s.id)))?;
            out.push(s);
        }
        Ok(out)
    }

    /// One subscriber.
    pub fn subscriber(&self, id: &str) -> DbResult<Option<SubscriberRow>> {
        Ok(self.subscribers()?.into_iter().find(|s| s.id == id))
    }

    /// Stores an inventory. Returns whether it differs from the stored one.
    pub fn set_inventory(&self, id: &str, inventory: &Inventory) -> DbResult<bool> {
        let json = serde_json::to_string(inventory).map_err(|e| DbError::Corrupt(e.to_string()))?;
        let hash = sha256_hex(json.as_bytes());
        let n = self.conn.execute(
            "UPDATE subscribers SET inventory = ?2, inventory_hash = ?3
             WHERE id = ?1 AND (inventory_hash IS NULL OR inventory_hash != ?3)",
            params![id, json, hash],
        )?;
        Ok(n > 0)
    }

    /// Removes a subscriber and its feed state. Returns whether it existed.
    pub fn remove_subscriber(&mut self, id: &str) -> DbResult<bool> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM subscriber_ready WHERE subscriber_id = ?1",
            [id],
        )?;
        let n = tx.execute("DELETE FROM subscribers WHERE id = ?1", [id])?;
        tx.commit()?;
        Ok(n > 0)
    }

    /// The subscriber's generation, if it exists.
    pub fn generation(&self, id: &str) -> DbResult<Option<u64>> {
        Ok(self
            .conn
            .prepare_cached("SELECT generation FROM subscribers WHERE id = ?1")?
            .query_row([id], |r| r.get::<_, i64>(0))
            .optional()?
            .map(to_u64))
    }

    /// The subscriber's ready set: offer id → the generation it became ready in.
    pub fn ready_set(&self, id: &str) -> DbResult<BTreeMap<String, u64>> {
        let mut q = self.conn.prepare_cached(
            "SELECT offer_id, since_generation FROM subscriber_ready WHERE subscriber_id = ?1",
        )?;
        let rows = q.query_map([id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (o, g) = row?;
            out.insert(o, to_u64(g));
        }
        Ok(out)
    }

    /// Replaces the ready set with `ready`. If it differs from the stored
    /// one, bumps the generation and stamps newly ready offers with it.
    /// Returns the generation now.
    pub fn update_ready_set(&mut self, id: &str, ready: &BTreeSet<String>) -> DbResult<u64> {
        let tx = self.conn.transaction()?;
        let generation: Option<i64> = tx
            .query_row(
                "SELECT generation FROM subscribers WHERE id = ?1",
                [id],
                |r| r.get(0),
            )
            .optional()?;
        let Some(generation) = generation.map(to_u64) else {
            return Ok(0);
        };
        let old: BTreeSet<String> = {
            let mut q =
                tx.prepare("SELECT offer_id FROM subscriber_ready WHERE subscriber_id = ?1")?;
            q.query_map([id], |r| r.get::<_, String>(0))?
                .collect::<Result<_, _>>()?
        };
        if &old == ready {
            return Ok(generation);
        }
        let next = generation + 1;
        for gone in old.difference(ready) {
            tx.execute(
                "DELETE FROM subscriber_ready WHERE subscriber_id = ?1 AND offer_id = ?2",
                params![id, gone],
            )?;
        }
        for new in ready.difference(&old) {
            tx.execute(
                "INSERT INTO subscriber_ready (subscriber_id, offer_id, since_generation)
                 VALUES (?1, ?2, ?3)",
                params![id, new, to_i64(next)],
            )?;
        }
        tx.execute(
            "UPDATE subscribers SET generation = ?2 WHERE id = ?1",
            params![id, to_i64(next)],
        )?;
        tx.commit()?;
        Ok(next)
    }

    // ---- pairing ----------------------------------------------------------

    /// Stores a pairing code (its hash) valid until `expires_at`.
    pub fn add_pair_code(&self, code_hash: &str, expires_at: i64) -> DbResult<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO pair_codes (code_hash, expires_at) VALUES (?1, ?2)",
            params![code_hash, expires_at],
        )?;
        Ok(())
    }

    /// Consumes a pairing code: true if it existed and had not expired. A
    /// code works once; expired codes are purged.
    pub fn take_pair_code(&self, code_hash: &str, now: i64) -> DbResult<bool> {
        self.conn
            .execute("DELETE FROM pair_codes WHERE expires_at <= ?1", [now])?;
        let n = self
            .conn
            .execute("DELETE FROM pair_codes WHERE code_hash = ?1", [code_hash])?;
        Ok(n > 0)
    }

    // ---- shelf ------------------------------------------------------------

    /// Records a finished bundle for `offer_id` (whose JSON hashed to
    /// `offer_hash` when it was fetched) and clears its fetch failures.
    pub fn add_bundle(
        &mut self,
        sha256: &str,
        size_bytes: u64,
        offer_id: &str,
        offer_hash: &str,
        now: i64,
    ) -> DbResult<()> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO bundles (sha256, size_bytes, offer_id, created_at, last_used)
             VALUES (?1, ?2, ?3, ?4, ?4)
             ON CONFLICT(sha256) DO UPDATE SET last_used = ?4",
            params![sha256, to_i64(size_bytes), offer_id, now],
        )?;
        tx.execute(
            "INSERT OR REPLACE INTO offer_bundles (offer_id, offer_hash, sha256) VALUES (?1, ?2, ?3)",
            params![offer_id, offer_hash, sha256],
        )?;
        tx.execute("DELETE FROM fetch_failures WHERE offer_id = ?1", [offer_id])?;
        tx.commit()?;
        Ok(())
    }

    /// The bundle serving `offer_id`, if it was fetched for the offer as it
    /// is now (`offer_hash`) and is still on the shelf.
    pub fn bundle_for_offer(
        &self,
        offer_id: &str,
        offer_hash: &str,
    ) -> DbResult<Option<BundleRow>> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT b.sha256, b.size_bytes, b.offer_id, b.last_used
                 FROM offer_bundles ob JOIN bundles b ON b.sha256 = ob.sha256
                 WHERE ob.offer_id = ?1 AND ob.offer_hash = ?2",
            )?
            .query_row(params![offer_id, offer_hash], Self::bundle_from_row)
            .optional()?)
    }

    fn bundle_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<BundleRow> {
        Ok(BundleRow {
            sha256: r.get(0)?,
            size_bytes: to_u64(r.get(1)?),
            offer_id: r.get(2)?,
            last_used: r.get(3)?,
        })
    }

    /// Records what a bundle's INF says.
    pub fn set_bundle_facts(&self, sha256: &str, facts: &InfFacts) -> DbResult<()> {
        let json = serde_json::to_string(facts).map_err(|e| DbError::Corrupt(e.to_string()))?;
        self.conn.execute(
            "INSERT OR REPLACE INTO bundle_facts (sha256, json) VALUES (?1, ?2)",
            params![sha256, json],
        )?;
        Ok(())
    }

    /// What the INF of the bundle serving `offer_id` (as it is now,
    /// `offer_hash`) says, if the depot has that bundle.
    pub fn facts_for_offer(&self, offer_id: &str, offer_hash: &str) -> DbResult<Option<InfFacts>> {
        let json: Option<String> = self
            .conn
            .prepare_cached(
                "SELECT f.json FROM offer_bundles ob JOIN bundle_facts f ON f.sha256 = ob.sha256
                 WHERE ob.offer_id = ?1 AND ob.offer_hash = ?2",
            )?
            .query_row(params![offer_id, offer_hash], |r| r.get(0))
            .optional()?;
        json.map(|j| {
            serde_json::from_str(&j).map_err(|e| DbError::Corrupt(format!("bundle facts: {e}")))
        })
        .transpose()
    }

    /// One bundle.
    pub fn bundle(&self, sha256: &str) -> DbResult<Option<BundleRow>> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT sha256, size_bytes, offer_id, last_used FROM bundles WHERE sha256 = ?1",
            )?
            .query_row([sha256], Self::bundle_from_row)
            .optional()?)
    }

    /// Every bundle.
    pub fn bundles(&self) -> DbResult<Vec<BundleRow>> {
        let mut q = self.conn.prepare(
            "SELECT sha256, size_bytes, offer_id, last_used FROM bundles ORDER BY sha256",
        )?;
        let rows = q.query_map([], Self::bundle_from_row)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Marks bundles as used now.
    pub fn touch_bundles<'a>(
        &mut self,
        sha256: impl IntoIterator<Item = &'a str>,
        now: i64,
    ) -> DbResult<()> {
        let tx = self.conn.transaction()?;
        {
            let mut q = tx.prepare_cached("UPDATE bundles SET last_used = ?2 WHERE sha256 = ?1")?;
            for s in sha256 {
                q.execute(params![s, now])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Forgets a bundle (its file is deleted by the caller).
    pub fn remove_bundle(&mut self, sha256: &str) -> DbResult<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM offer_bundles WHERE sha256 = ?1", [sha256])?;
        tx.execute("DELETE FROM bundle_facts WHERE sha256 = ?1", [sha256])?;
        tx.execute("DELETE FROM bundles WHERE sha256 = ?1", [sha256])?;
        tx.commit()?;
        Ok(())
    }

    /// Records a failed fetch (attempts count up while the offer is
    /// unchanged).
    pub fn add_fetch_failure(
        &self,
        offer_id: &str,
        offer_hash: &str,
        error: &str,
        now: i64,
    ) -> DbResult<()> {
        self.conn.execute(
            "INSERT INTO fetch_failures (offer_id, offer_hash, attempts, last_attempt, error)
             VALUES (?1, ?2, 1, ?3, ?4)
             ON CONFLICT(offer_id) DO UPDATE SET
               attempts = CASE WHEN offer_hash = ?2 THEN attempts + 1 ELSE 1 END,
               offer_hash = ?2, last_attempt = ?3, error = ?4",
            params![offer_id, offer_hash, now, error],
        )?;
        Ok(())
    }

    /// The offer's recorded fetch failure, if any.
    pub fn fetch_failure(&self, offer_id: &str) -> DbResult<Option<FetchFailure>> {
        Ok(self
            .conn
            .prepare_cached(
                "SELECT offer_hash, attempts, last_attempt, error FROM fetch_failures WHERE offer_id = ?1",
            )?
            .query_row([offer_id], |r| {
                Ok(FetchFailure {
                    offer_hash: r.get(0)?,
                    attempts: u32::try_from(r.get::<_, i64>(1)?).unwrap_or(u32::MAX),
                    last_attempt: r.get(2)?,
                    error: r.get(3)?,
                })
            })
            .optional()?)
    }

    // ---- requests from the CLI ---------------------------------------------

    /// Queues a request for the running server (`reindex:<upstream>`,
    /// `subscribers`).
    pub fn add_request(&self, what: &str) -> DbResult<()> {
        self.conn
            .execute("INSERT INTO requests (what) VALUES (?1)", [what])?;
        Ok(())
    }

    /// Takes every queued request, oldest first.
    pub fn take_requests(&mut self) -> DbResult<Vec<String>> {
        let tx = self.conn.transaction()?;
        let out: Vec<String> = {
            let mut q = tx.prepare("SELECT what FROM requests ORDER BY id")?;
            q.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
        };
        tx.execute("DELETE FROM requests", [])?;
        tx.commit()?;
        Ok(out)
    }
}

/// [`Store`] for async code: each call runs on the blocking pool.
#[derive(Debug, Clone)]
pub struct Db {
    store: Arc<Mutex<Store>>,
}

impl Db {
    /// Wraps a store.
    #[must_use]
    pub fn new(store: Store) -> Self {
        Self {
            store: Arc::new(Mutex::new(store)),
        }
    }

    /// Runs `f` with the store on Tokio's blocking pool.
    pub async fn call<R, F>(&self, f: F) -> DbResult<R>
    where
        R: Send + 'static,
        F: FnOnce(&mut Store) -> DbResult<R> + Send + 'static,
    {
        let store = Arc::clone(&self.store);
        tokio::task::spawn_blocking(move || {
            // A panic while holding the lock leaves SQLite consistent (every
            // write is a transaction), so a poisoned lock is still usable.
            let mut s = store
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            f(&mut s)
        })
        .await
        .map_err(|e| DbError::Task(e.to_string()))?
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::source::{OsRange, PayloadRef};
    use detent_core::ids::HardwareId;

    pub(crate) fn offer(
        id: &str,
        upstream: UpstreamKind,
        hwids: &[&str],
        version: &str,
    ) -> IndexedOffer {
        IndexedOffer {
            offer_id: id.into(),
            upstream,
            hardware_ids: hwids.iter().map(|h| HardwareId::new(*h).unwrap()).collect(),
            os: vec![OsRange {
                arch: "amd64".into(),
                min_build: 0,
                max_build: 0,
            }],
            version: Some(version.parse().unwrap()),
            date: Some(detent_core::version::DriverDate::parse("2026-01-01").unwrap()),
            provider: Some("Acme".into()),
            class_guid: None,
            title: format!("Acme {version}"),
            model_titles: Default::default(),
            firmware: false,
            effect: Default::default(),
            name_only_ids: Default::default(),
            score_hint: None,
            payload: PayloadRef {
                locator: serde_json::json!({ "id": id }),
                upstream_bytes: Some(1000),
                storable: true,
            },
        }
    }

    fn ids(s: &[&str]) -> BTreeSet<String> {
        s.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn index_reader_reads_without_writing() {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(&dir.path().join("depot.sqlite")).unwrap();
        store
            .put_offers(
                UpstreamKind::Sdio,
                &[offer(
                    "sdio:a",
                    UpstreamKind::Sdio,
                    &["PCI\\VEN_1&DEV_2"],
                    "1.0.0.0",
                )],
                true,
            )
            .unwrap();
        store
            .put_offers(
                UpstreamKind::Intel,
                &[offer(
                    "intel:b",
                    UpstreamKind::Intel,
                    &["PCI\\VEN_1&DEV_2"],
                    "2.0.0.0",
                )],
                false,
            )
            .unwrap();
        let before = std::fs::read(store.index_path(UpstreamKind::Sdio)).unwrap();
        let reader = IndexReader::open(dir.path()).unwrap();
        let found = reader
            .offers_for_hwids(&ids(&["PCI\\VEN_1&DEV_2", "PCI\\VEN_9"]))
            .unwrap();
        let found: Vec<&str> = found.iter().map(|o| o.offer_id.as_str()).collect();
        assert_eq!(found, ["intel:b", "sdio:a"]);
        assert!(reader.upstreams().contains(&UpstreamKind::Catalog));
        // Read-only: a write through the reader's connection fails.
        assert!(
            reader
                .conn
                .execute("DELETE FROM idx_sdio.offers", [])
                .is_err()
        );
        assert_eq!(
            std::fs::read(store.index_path(UpstreamKind::Sdio)).unwrap(),
            before
        );
        // A folder without index files reads as empty.
        let empty = tempfile::tempdir().unwrap();
        let reader = IndexReader::open(empty.path()).unwrap();
        assert!(reader.upstreams().is_empty());
        assert!(reader.offers_for_hwids(&ids(&["X"])).unwrap().is_empty());
    }

    #[test]
    fn a_version_1_database_rebuilds_its_index() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("depot.sqlite");
        {
            let c = Connection::open(&path).unwrap();
            c.execute_batch(
                "CREATE TABLE offers (offer_id TEXT PRIMARY KEY, upstream TEXT NOT NULL,
                   json TEXT NOT NULL, json_hash TEXT NOT NULL);
                 CREATE TABLE offer_hwids (hwid TEXT NOT NULL, offer_id TEXT NOT NULL,
                   PRIMARY KEY (hwid, offer_id)) WITHOUT ROWID;
                 CREATE TABLE upstream_status (upstream TEXT PRIMARY KEY,
                   last_indexed INTEGER, last_attempt INTEGER, last_error TEXT);
                 INSERT INTO offers VALUES ('sdio:a', 'sdio', '{}', 'h');
                 INSERT INTO upstream_status VALUES ('sdio', 1, 1, NULL);
                 CREATE TABLE subscribers (id TEXT PRIMARY KEY, name TEXT NOT NULL,
                   client_version TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
                   created_at INTEGER NOT NULL, last_seen INTEGER NOT NULL,
                   inventory TEXT, inventory_hash TEXT,
                   generation INTEGER NOT NULL DEFAULT 0);
                 INSERT INTO subscribers (id, name, client_version, token_hash, created_at,
                   last_seen) VALUES ('pc', 'PC', '1', 't', 1, 1);",
            )
            .unwrap();
        }
        let mut s = Store::open(&path).unwrap();
        assert!(s.upstream_rows().unwrap().is_empty());
        assert!(s.offer("sdio:a").unwrap().is_none());
        assert_eq!(s.subscribers().unwrap().len(), 1);
        let a = offer("sdio:a", UpstreamKind::Sdio, &["PCI\\VEN_1"], "1.0.0.0");
        s.put_offers(UpstreamKind::Sdio, &[a], true).unwrap();
        drop(s);
        // Opening it again changes nothing.
        let s = Store::open(&path).unwrap();
        assert!(s.offer("sdio:a").unwrap().is_some());
    }

    #[test]
    fn replace_all_replaces_one_upstream_only() {
        let mut s = Store::open_in_memory().unwrap();
        let a = offer(
            "sdio:a",
            UpstreamKind::Sdio,
            &["PCI\\VEN_1&DEV_1"],
            "1.0.0.0",
        );
        let b = offer(
            "sdio:b",
            UpstreamKind::Sdio,
            &["PCI\\VEN_1&DEV_2"],
            "1.0.0.0",
        );
        let c = offer(
            "catalog:c",
            UpstreamKind::Catalog,
            &["PCI\\VEN_1&DEV_1"],
            "2.0.0.0",
        );
        s.put_offers(UpstreamKind::Sdio, &[a.clone(), b], true)
            .unwrap();
        s.put_offers(UpstreamKind::Catalog, std::slice::from_ref(&c), false)
            .unwrap();
        let found = s.offers_for_hwids(&ids(&["PCI\\VEN_1&DEV_1"])).unwrap();
        assert_eq!(found, vec![c.clone(), a.clone()]);
        // A new full SDIO index without `a`.
        let a2 = offer(
            "sdio:a2",
            UpstreamKind::Sdio,
            &["PCI\\VEN_1&DEV_1"],
            "1.1.0.0",
        );
        s.put_offers(UpstreamKind::Sdio, std::slice::from_ref(&a2), true)
            .unwrap();
        let found = s
            .offers_for_hwids(&ids(&["PCI\\VEN_1&DEV_1", "PCI\\VEN_1&DEV_2"]))
            .unwrap();
        assert_eq!(found, vec![c, a2]);
        let rows = s.upstream_rows().unwrap();
        assert_eq!(rows[&UpstreamKind::Sdio].offers, 1);
        assert_eq!(rows[&UpstreamKind::Catalog].offers, 1);
    }

    #[test]
    fn merging_an_offer_replaces_its_hardware_ids() {
        let mut s = Store::open_in_memory().unwrap();
        let a = offer(
            "catalog:a",
            UpstreamKind::Catalog,
            &["PCI\\VEN_1&DEV_1"],
            "1.0.0.0",
        );
        s.put_offers(UpstreamKind::Catalog, &[a], false).unwrap();
        let a = offer(
            "catalog:a",
            UpstreamKind::Catalog,
            &["PCI\\VEN_1&DEV_9"],
            "1.0.0.0",
        );
        s.put_offers(UpstreamKind::Catalog, &[a], false).unwrap();
        assert!(
            s.offers_for_hwids(&ids(&["PCI\\VEN_1&DEV_1"]))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            s.offers_for_hwids(&ids(&["PCI\\VEN_1&DEV_9"]))
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn upstream_status_keeps_last_success() {
        let s = Store::open_in_memory().unwrap();
        s.set_upstream_result(UpstreamKind::Amd, 100, None).unwrap();
        s.set_upstream_result(UpstreamKind::Amd, 200, Some("boom"))
            .unwrap();
        let r = &s.upstream_rows().unwrap()[&UpstreamKind::Amd];
        assert_eq!(r.last_indexed, Some(100));
        assert_eq!(r.last_attempt, Some(200));
        assert_eq!(r.last_error.as_deref(), Some("boom"));
        s.set_upstream_result(UpstreamKind::Amd, 300, None).unwrap();
        let r = &s.upstream_rows().unwrap()[&UpstreamKind::Amd];
        assert_eq!((r.last_indexed, r.last_error.clone()), (Some(300), None));
    }

    #[test]
    fn pair_codes_work_once_and_expire() {
        let s = Store::open_in_memory().unwrap();
        s.add_pair_code("h1", 1000).unwrap();
        s.add_pair_code("h2", 1000).unwrap();
        assert!(s.take_pair_code("h1", 999).unwrap());
        assert!(!s.take_pair_code("h1", 999).unwrap(), "single use");
        assert!(!s.take_pair_code("h2", 1000).unwrap(), "expired");
        assert!(!s.take_pair_code("nope", 0).unwrap());
    }

    #[test]
    fn ready_set_bumps_generation_only_on_change() {
        let mut s = Store::open_in_memory().unwrap();
        s.add_subscriber("d1", "pc", "0.1", "th", 1).unwrap();
        assert_eq!(s.update_ready_set("d1", &ids(&[])).unwrap(), 0);
        assert_eq!(s.update_ready_set("d1", &ids(&["a"])).unwrap(), 1);
        assert_eq!(s.update_ready_set("d1", &ids(&["a"])).unwrap(), 1);
        assert_eq!(s.update_ready_set("d1", &ids(&["a", "b"])).unwrap(), 2);
        let r = s.ready_set("d1").unwrap();
        assert_eq!(r.get("a"), Some(&1));
        assert_eq!(r.get("b"), Some(&2));
        assert_eq!(s.update_ready_set("d1", &ids(&["b"])).unwrap(), 3);
        assert_eq!(s.ready_set("d1").unwrap().len(), 1);
        assert!(s.remove_subscriber("d1").unwrap());
        assert!(s.ready_set("d1").unwrap().is_empty());
        assert_eq!(s.update_ready_set("d1", &ids(&["x"])).unwrap(), 0);
    }

    #[test]
    fn bundles_follow_the_offer_hash() {
        let mut s = Store::open_in_memory().unwrap();
        s.add_bundle("aa", 10, "o", "h1", 5).unwrap();
        assert_eq!(s.bundle_for_offer("o", "h1").unwrap().unwrap().sha256, "aa");
        assert!(s.bundle_for_offer("o", "h2").unwrap().is_none());
        s.add_fetch_failure("p", "h", "x", 1).unwrap();
        s.add_fetch_failure("p", "h", "y", 2).unwrap();
        assert_eq!(s.fetch_failure("p").unwrap().unwrap().attempts, 2);
        s.add_fetch_failure("p", "h3", "z", 3).unwrap();
        assert_eq!(s.fetch_failure("p").unwrap().unwrap().attempts, 1);
        let facts = InfFacts {
            version: Some("1.2.3.4".parse().unwrap()),
            ..InfFacts::default()
        };
        s.set_bundle_facts("aa", &facts).unwrap();
        assert_eq!(s.facts_for_offer("o", "h1").unwrap(), Some(facts));
        assert_eq!(s.facts_for_offer("o", "h2").unwrap(), None);
        s.remove_bundle("aa").unwrap();
        assert!(s.bundle("aa").unwrap().is_none());
        assert_eq!(s.facts_for_offer("o", "h1").unwrap(), None);
        assert!(s.bundle_for_offer("o", "h1").unwrap().is_none());
    }

    #[test]
    fn inventory_change_detection() {
        let s = Store::open_in_memory().unwrap();
        s.add_subscriber("d1", "pc", "0.1", "th", 1).unwrap();
        let inv: Inventory = serde_json::from_value(serde_json::json!({
            "devices": [],
            "target": {"major":10,"minor":0,"build":22631,"arch":"amd64","laptop":false,"marker":""}
        }))
        .unwrap();
        assert!(s.set_inventory("d1", &inv).unwrap());
        assert!(!s.set_inventory("d1", &inv).unwrap());
        assert_eq!(s.subscriber("d1").unwrap().unwrap().inventory, Some(inv));
        assert_eq!(s.subscriber_by_token("th").unwrap().unwrap().0, "d1");
    }
}
