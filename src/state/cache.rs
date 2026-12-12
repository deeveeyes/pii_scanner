use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::{Connection, params};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheOutcome {
    Scanned {
        path: String,
        mtime_ns: i64,
        size: u64,
    },
    Skipped {
        path: String,
        reason: String,
    },
}

pub struct ScanCache {
    conn: Connection,
}

impl ScanCache {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             CREATE TABLE IF NOT EXISTS scanned_files (
                 path TEXT PRIMARY KEY,
                 mtime INTEGER NOT NULL,
                 size INTEGER NOT NULL,
                 last_scanned INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS skipped_files (
                 path TEXT PRIMARY KEY,
                 reason TEXT NOT NULL,
                 timestamp INTEGER NOT NULL
             );",
        )?;

        Ok(Self { conn })
    }

    pub fn load_scanned_index(&self) -> anyhow::Result<HashMap<String, (i64, u64)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT path, mtime, size FROM scanned_files")?;
        let rows = stmt.query_map([], |row| {
            let path: String = row.get(0)?;
            let mtime: i64 = row.get(1)?;
            let size: i64 = row.get(2)?;
            Ok((path, mtime, size))
        })?;

        let mut index = HashMap::new();
        for row in rows {
            let (path, mtime, size) = row?;
            if let Ok(size_u64) = u64::try_from(size) {
                index.insert(path, (mtime, size_u64));
            }
        }
        Ok(index)
    }

    pub fn load_skipped_index(&self) -> anyhow::Result<HashMap<String, (String, i64)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT path, reason, timestamp FROM skipped_files")?;
        let rows = stmt.query_map([], |row| {
            let path: String = row.get(0)?;
            let reason: String = row.get(1)?;
            let ts: i64 = row.get(2)?;
            Ok((path, reason, ts))
        })?;

        let mut index = HashMap::new();
        for row in rows {
            let (path, reason, ts) = row?;
            index.insert(path, (reason, ts));
        }
        Ok(index)
    }

    pub fn record_scanned(&mut self, path: &str, mtime_ns: i64, size: u64) -> anyhow::Result<()> {
        let outcome = [CacheOutcome::Scanned {
            path: path.to_string(),
            mtime_ns,
            size,
        }];
        self.flush_batch(&outcome)
    }

    pub fn record_skipped(&mut self, path: &str, reason: &str) -> anyhow::Result<()> {
        let outcome = [CacheOutcome::Skipped {
            path: path.to_string(),
            reason: reason.to_string(),
        }];
        self.flush_batch(&outcome)
    }

    pub fn flush_batch(&mut self, outcomes: &[CacheOutcome]) -> anyhow::Result<()> {
        if outcomes.is_empty() {
            return Ok(());
        }

        let now_secs = current_unix_secs();
        let tx = self.conn.transaction()?;
        {
            let mut upsert_scanned = tx.prepare_cached(
                "INSERT INTO scanned_files (path, mtime, size, last_scanned)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(path) DO UPDATE SET
                     mtime = excluded.mtime,
                     size = excluded.size,
                     last_scanned = excluded.last_scanned",
            )?;
            let mut delete_skipped =
                tx.prepare_cached("DELETE FROM skipped_files WHERE path = ?1")?;
            let mut upsert_skipped = tx.prepare_cached(
                "INSERT INTO skipped_files (path, reason, timestamp)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(path) DO UPDATE SET
                     reason = excluded.reason,
                     timestamp = excluded.timestamp",
            )?;

            for outcome in outcomes {
                match outcome {
                    CacheOutcome::Scanned {
                        path,
                        mtime_ns,
                        size,
                    } => {
                        let size_i64 = i64::try_from(*size).unwrap_or(i64::MAX);
                        upsert_scanned.execute(params![path, mtime_ns, size_i64, now_secs])?;
                        delete_skipped.execute(params![path])?;
                    }
                    CacheOutcome::Skipped { path, reason } => {
                        upsert_skipped.execute(params![path, reason, now_secs])?;
                    }
                }
            }
        }
        tx.commit()?;
        Ok(())
    }
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().min(i64::MAX as u64) as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn scan_cache_crud_subsecond_mtime_and_stale_skipped_cleanup() {
        let dir = TempDir::new().expect("temp dir");
        let db_path = dir.path().join("nested").join(".pii_scanner_cache.db");

        let mut cache = ScanCache::open(&db_path).expect("open cache");
        assert!(cache.load_scanned_index().expect("empty scanned").is_empty());
        assert!(cache.load_skipped_index().expect("empty skipped").is_empty());

        let file_a = "C:\\docs\\a.txt";
        let file_b = "C:\\docs\\b.pdf";

        // Sub-second mtime nanoseconds precision preserved
        let mtime_ns_1: i64 = 1_700_000_000_123_456_789;
        let mtime_ns_2: i64 = 1_700_000_000_987_654_321;

        cache
            .record_skipped(file_a, "locked")
            .expect("record skipped a");
        let skipped = cache.load_skipped_index().expect("load skipped");
        assert_eq!(skipped.get(file_a).map(|(r, _)| r.as_str()), Some("locked"));

        // Recording scanned clears stale skipped_files entry for file_a
        cache
            .record_scanned(file_a, mtime_ns_1, 4096)
            .expect("record scanned a");
        let scanned = cache.load_scanned_index().expect("load scanned");
        assert_eq!(scanned.get(file_a), Some(&(mtime_ns_1, 4096)));
        assert!(!cache.load_skipped_index().expect("load skipped").contains_key(file_a));

        // Update with sub-second mtime change + batch transaction with skipped file_b
        cache
            .flush_batch(&[
                CacheOutcome::Scanned {
                    path: file_a.to_string(),
                    mtime_ns: mtime_ns_2,
                    size: 4096,
                },
                CacheOutcome::Skipped {
                    path: file_b.to_string(),
                    reason: "corrupt pdf".to_string(),
                },
            ])
            .expect("flush batch");

        drop(cache);

        // Re-open from disk to verify persistence
        let reopened = ScanCache::open(&db_path).expect("reopen cache");
        let scanned2 = reopened.load_scanned_index().expect("reload scanned");
        assert_eq!(scanned2.get(file_a), Some(&(mtime_ns_2, 4096)));
        assert_ne!(scanned2.get(file_a), Some(&(mtime_ns_1, 4096)));

        let skipped2 = reopened.load_skipped_index().expect("reload skipped");
        assert_eq!(
            skipped2.get(file_b).map(|(r, _)| r.as_str()),
            Some("corrupt pdf")
        );
    }
}
