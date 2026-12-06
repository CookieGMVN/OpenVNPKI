use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use ovnp_core::LogEntry;
use time::{Duration, OffsetDateTime};

use crate::{StoreError, atomic_write};

/// JSON-Lines request log. Entries are kept in memory in file order.
pub struct RequestLog {
    path: PathBuf,
    entries: Vec<LogEntry>,
}

impl RequestLog {
    pub fn open(path: &Path) -> Result<RequestLog, StoreError> {
        let entries = match fs::read(path) {
            // Bytes, not a String: a torn write may leave invalid UTF-8.
            Ok(bytes) => bytes
                .split(|&b| b == b'\n')
                .filter_map(|l| serde_json::from_slice::<LogEntry>(l).ok())
                .collect(),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(RequestLog {
            path: path.to_path_buf(),
            entries,
        })
    }

    pub fn append(&mut self, e: &LogEntry) -> Result<(), StoreError> {
        let mut line = serde_json::to_vec(e)?;
        line.push(b'\n');
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(&line)?;
        self.entries.push(e.clone());
        Ok(())
    }

    /// Newest first.
    pub fn recent(&self, limit: usize) -> Vec<LogEntry> {
        self.entries.iter().rev().take(limit).cloned().collect()
    }

    /// Drops entries older than `keep_days`; returns how many were removed.
    pub fn prune(&mut self, now: OffsetDateTime, keep_days: i64) -> Result<usize, StoreError> {
        let cutoff = now - Duration::days(keep_days);
        let kept: Vec<&LogEntry> = self.entries.iter().filter(|e| e.at >= cutoff).collect();
        let removed = self.entries.len() - kept.len();
        if removed == 0 {
            return Ok(0);
        }
        let mut bytes = Vec::new();
        for e in &kept {
            bytes.extend(serde_json::to_vec(e)?);
            bytes.push(b'\n');
        }
        atomic_write(&self.path, &bytes)?;
        self.entries.retain(|e| e.at >= cutoff);
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ovnp_core::{Action, Outcome};

    fn entry(at: OffsetDateTime) -> LogEntry {
        LogEntry {
            at,
            origin: "https://a.vn".into(),
            action: Action::Sign,
            document: Some("hd.xml".into()),
            cert_label: Some("CONG TY A".into()),
            outcome: Outcome::Signed,
        }
    }

    #[test]
    fn log_prunes_after_90_days() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("requests.jsonl");
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(20000);
        let mut log = RequestLog::open(&p).unwrap();
        log.append(&entry(now - Duration::days(91))).unwrap();
        log.append(&entry(now - Duration::days(89))).unwrap();
        assert_eq!(log.prune(now, 90).unwrap(), 1);
        assert_eq!(log.recent(10).len(), 1);
        let reopened = RequestLog::open(&p).unwrap();
        assert_eq!(reopened.recent(10).len(), 1);
    }

    #[test]
    fn log_skips_malformed_lines_and_orders_newest_first() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("requests.jsonl");
        let t = OffsetDateTime::UNIX_EPOCH;
        let mut log = RequestLog::open(&p).unwrap();
        log.append(&entry(t)).unwrap();
        fs::OpenOptions::new()
            .append(true)
            .open(&p)
            .unwrap()
            .write_all(b"garbage\n")
            .unwrap();
        log.append(&entry(t + Duration::days(1))).unwrap();
        let log = RequestLog::open(&p).unwrap();
        let r = log.recent(10);
        assert_eq!(r.len(), 2);
        assert!(r[0].at > r[1].at);
        assert_eq!(log.recent(1).len(), 1);
    }

    #[test]
    fn log_survives_invalid_utf8_lines() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("requests.jsonl");
        let t = OffsetDateTime::UNIX_EPOCH;
        let line = |e: &LogEntry| {
            let mut v = serde_json::to_vec(e).unwrap();
            v.push(b'\n');
            v
        };
        let mut bytes = line(&entry(t));
        bytes.extend_from_slice(b"\xff\xfe\n");
        bytes.extend(line(&entry(t + Duration::days(1))));
        fs::write(&p, bytes).unwrap();
        let log = RequestLog::open(&p).unwrap();
        assert_eq!(log.recent(10).len(), 2);
    }

    fn keys_have_pin(v: &serde_json::Value) -> bool {
        match v {
            serde_json::Value::Object(m) => m
                .iter()
                .any(|(k, v)| k.to_lowercase().contains("pin") || keys_have_pin(v)),
            serde_json::Value::Array(a) => a.iter().any(keys_have_pin),
            _ => false,
        }
    }

    #[test]
    fn log_never_contains_pin_field() {
        let mut e = entry(OffsetDateTime::UNIX_EPOCH);
        e.outcome = Outcome::Error("x".into());
        let v = serde_json::to_value(&e).unwrap();
        assert!(!keys_have_pin(&v));
        e.outcome = Outcome::WrongPin;
        assert!(!keys_have_pin(&serde_json::to_value(&e).unwrap()));
    }
}
