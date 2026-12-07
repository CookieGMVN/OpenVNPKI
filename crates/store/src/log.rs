use std::collections::VecDeque;
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use ovnp_core::LogEntry;
use time::{Duration, OffsetDateTime};

use crate::{StoreError, atomic_write, owner_only, secure_dir, tighten_file};

/// How many of the newest entries are kept in memory for the app's lists.
/// The file keeps every entry until it is pruned.
pub const MEMORY_ENTRIES: usize = 5000;

/// JSON-Lines request log. The newest [`MEMORY_ENTRIES`] entries are kept
/// in memory, in file order.
pub struct RequestLog {
    path: PathBuf,
    entries: VecDeque<LogEntry>,
    memory_entries: usize,
}

/// Every entry in the file at `path` that parses; none if it is missing.
fn read_entries(path: &Path) -> Result<Vec<LogEntry>, StoreError> {
    match fs::read(path) {
        // Bytes, not a String: a torn write may leave invalid UTF-8.
        Ok(bytes) => Ok(bytes
            .split(|&b| b == b'\n')
            .filter_map(|l| serde_json::from_slice::<LogEntry>(l).ok())
            .collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// Whether `f` is empty or its last byte is a newline.
fn ends_with_newline(f: &mut fs::File) -> std::io::Result<bool> {
    if f.metadata()?.len() == 0 {
        return Ok(true);
    }
    let mut last = [0u8];
    f.seek(SeekFrom::End(-1))?;
    f.read_exact(&mut last)?;
    Ok(last[0] == b'\n')
}

impl RequestLog {
    pub fn open(path: &Path) -> Result<RequestLog, StoreError> {
        let all = read_entries(path)?;
        let skip = all.len().saturating_sub(MEMORY_ENTRIES);
        Ok(RequestLog {
            path: path.to_path_buf(),
            entries: all.into_iter().skip(skip).collect(),
            memory_entries: MEMORY_ENTRIES,
        })
    }

    pub fn append(&mut self, e: &LogEntry) -> Result<(), StoreError> {
        let mut line = serde_json::to_vec(e)?;
        line.push(b'\n');
        if let Some(dir) = self.path.parent() {
            secure_dir(dir)?;
        }
        let readable =
            owner_only(OpenOptions::new().create(true).read(true).append(true)).open(&self.path);
        let (mut f, ends_clean) = match readable {
            Ok(mut f) => {
                let clean = ends_with_newline(&mut f).unwrap_or(false);
                (f, clean)
            }
            // Cannot read it: append anyway.
            Err(_) => (
                owner_only(OpenOptions::new().create(true).append(true)).open(&self.path)?,
                false,
            ),
        };
        tighten_file(&f, &self.path);
        if !ends_clean {
            // Maybe a torn last line: start a new one, or this entry joins
            // it and is lost with it. An extra empty line is skipped on read.
            line.insert(0, b'\n');
        }
        f.write_all(&line)?;
        self.entries.push_back(e.clone());
        while self.entries.len() > self.memory_entries {
            self.entries.pop_front();
        }
        Ok(())
    }

    /// Newest first.
    pub fn recent(&self, limit: usize) -> Vec<LogEntry> {
        self.entries.iter().rev().take(limit).cloned().collect()
    }

    /// Drops entries older than `keep_days` from the file and from memory;
    /// returns how many were removed from the file. Reads the whole file,
    /// since older entries may no longer be in memory.
    pub fn prune(&mut self, now: OffsetDateTime, keep_days: i64) -> Result<usize, StoreError> {
        let cutoff = now - Duration::days(keep_days);
        self.entries.retain(|e| e.at >= cutoff);
        let all = read_entries(&self.path)?;
        let total = all.len();
        let kept: Vec<LogEntry> = all.into_iter().filter(|e| e.at >= cutoff).collect();
        let removed = total - kept.len();
        if removed == 0 {
            return Ok(0);
        }
        let mut bytes = Vec::new();
        for e in &kept {
            bytes.extend(serde_json::to_vec(e)?);
            bytes.push(b'\n');
        }
        atomic_write(&self.path, &bytes)?;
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

    /// Only the newest entries stay in memory; the file keeps them all.
    #[test]
    fn log_keeps_newest_entries_in_memory() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("requests.jsonl");
        let t = OffsetDateTime::UNIX_EPOCH + Duration::days(20000);
        let mut log = RequestLog::open(&p).unwrap();
        let total = MEMORY_ENTRIES + 3;
        for i in 0..total {
            log.append(&entry(t + Duration::seconds(i as i64))).unwrap();
        }
        let recent = log.recent(usize::MAX);
        assert_eq!(recent.len(), MEMORY_ENTRIES);
        assert_eq!(recent[0].at, t + Duration::seconds(total as i64 - 1));
        assert_eq!(
            recent.last().unwrap().at,
            t + Duration::seconds(3),
            "the oldest three left memory"
        );
        let reopened = RequestLog::open(&p).unwrap();
        assert_eq!(reopened.recent(usize::MAX).len(), MEMORY_ENTRIES);
        let lines = fs::read(&p)
            .unwrap()
            .split(|&b| b == b'\n')
            .filter(|l| !l.is_empty())
            .count();
        assert_eq!(lines, total);
    }

    /// Pruning works on the file, not on the in-memory window: entries that
    /// left memory but are younger than the cut-off stay on disk.
    #[test]
    fn prune_keeps_recent_entries_that_left_memory() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("requests.jsonl");
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(20000);
        let mut log = RequestLog::open(&p).unwrap();
        log.memory_entries = 2;
        for days in [91, 10, 1, 0] {
            log.append(&entry(now - Duration::days(days))).unwrap();
        }
        assert_eq!(log.recent(10).len(), 2);
        assert_eq!(log.prune(now, 90).unwrap(), 1);
        assert_eq!(log.recent(10).len(), 2);
        let reopened = RequestLog::open(&p).unwrap();
        assert_eq!(reopened.recent(10).len(), 3);
    }

    #[cfg(unix)]
    #[test]
    fn request_log_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("requests.jsonl");
        let t = OffsetDateTime::UNIX_EPOCH;
        let mut log = RequestLog::open(&p).unwrap();
        log.append(&entry(t)).unwrap();
        assert_eq!(mode(&p), 0o600);
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        log.append(&entry(t)).unwrap();
        assert_eq!(mode(&p), 0o600);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn append_works_when_the_file_cannot_be_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("requests.jsonl");
        fs::write(&p, "").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).unwrap();
        crate::tests::chflags("uappnd", &p);
        let mut log = RequestLog::open(&p).unwrap();
        let appended = log.append(&entry(OffsetDateTime::UNIX_EPOCH));
        crate::tests::chflags("nouappnd", &p);
        assert!(appended.is_ok(), "{:?}", appended.err());
        assert_eq!(RequestLog::open(&p).unwrap().recent(10).len(), 1);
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

    #[test]
    fn an_entry_after_a_torn_line_is_kept() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("requests.jsonl");
        let t = OffsetDateTime::UNIX_EPOCH;
        let mut bytes = serde_json::to_vec(&entry(t)).unwrap();
        bytes.extend_from_slice(b"\n{\"at\":\"1970-01-0");
        fs::write(&p, bytes).unwrap();
        let mut log = RequestLog::open(&p).unwrap();
        log.append(&entry(t + Duration::days(1))).unwrap();
        let reopened = RequestLog::open(&p).unwrap();
        assert_eq!(reopened.recent(10).len(), 2, "the new entry survives");
    }

    #[cfg(unix)]
    #[test]
    fn a_write_only_log_still_takes_entries() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("requests.jsonl");
        let t = OffsetDateTime::UNIX_EPOCH;
        let mut log = RequestLog::open(&p).unwrap();
        log.append(&entry(t)).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o200)).unwrap();
        let appended = log.append(&entry(t + Duration::days(1)));
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        appended.unwrap();
        assert_eq!(RequestLog::open(&p).unwrap().recent(10).len(), 2);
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
