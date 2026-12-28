use edr_common::Event;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Simple 1-second fixed-window rate limiter protecting disk and memory during event floods.
#[derive(Debug)]
pub struct RateLimiter {
    max_per_sec: u64,
    window_start: Instant,
    count_in_window: u64,
    pub dropped_total: u64,
}

impl RateLimiter {
    pub fn new(max_per_sec: u64) -> Self {
        Self {
            max_per_sec,
            window_start: Instant::now(),
            count_in_window: 0,
            dropped_total: 0,
        }
    }

    pub fn allow(&mut self) -> bool {
        if self.max_per_sec == 0 {
            return true;
        }
        let now = Instant::now();
        if now.duration_since(self.window_start) >= Duration::from_secs(1) {
            self.window_start = now;
            self.count_in_window = 0;
        }
        if self.count_in_window < self.max_per_sec {
            self.count_in_window += 1;
            true
        } else {
            self.dropped_total += 1;
            false
        }
    }
}

/// Buffered JSONL writer that avoids per-event `fsync` (preventing HDD iowait / WebRTC jitter)
/// and seamlessly reopens the file after `logrotate` moves it.
pub struct BufferedJsonlWriter {
    path: PathBuf,
    writer: BufWriter<File>,
    inode: u64,
    pending_lines: usize,
    flush_batch_size: usize,
    flush_interval: Duration,
    last_flush: Instant,
    pub total_written: u64,
}

impl BufferedJsonlWriter {
    pub fn open(
        path: PathBuf,
        flush_batch_size: usize,
        flush_interval: Duration,
    ) -> std::io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let (file, inode) = open_append(&path)?;
        Ok(Self {
            path,
            writer: BufWriter::with_capacity(32 * 1024, file),
            inode,
            pending_lines: 0,
            flush_batch_size: flush_batch_size.max(1),
            flush_interval,
            last_flush: Instant::now(),
            total_written: 0,
        })
    }

    pub fn write_event(&mut self, event: &Event) -> std::io::Result<()> {
        let line = event
            .to_jsonl_line()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        self.writer.write_all(line.as_bytes())?;
        self.writer.write_all(b"\n")?;
        self.pending_lines += 1;
        self.total_written += 1;

        if self.pending_lines >= self.flush_batch_size
            || self.last_flush.elapsed() >= self.flush_interval
        {
            self.flush()?;
        }
        Ok(())
    }

    pub fn flush(&mut self) -> std::io::Result<()> {
        if self.pending_lines > 0 {
            self.writer.flush()?;
            self.pending_lines = 0;
            self.last_flush = Instant::now();
        }
        self.reopen_if_rotated()?;
        Ok(())
    }

    pub fn reopen(&mut self) -> std::io::Result<()> {
        let _ = self.writer.flush();
        let (file, inode) = open_append(&self.path)?;
        self.writer = BufWriter::with_capacity(32 * 1024, file);
        self.inode = inode;
        self.pending_lines = 0;
        self.last_flush = Instant::now();
        Ok(())
    }

    fn reopen_if_rotated(&mut self) -> std::io::Result<()> {
        match fs::metadata(&self.path) {
            Ok(meta) if meta.ino() == self.inode => Ok(()),
            _ => self.reopen(),
        }
    }
}

fn open_append(path: &Path) -> std::io::Result<(File, u64)> {
    let file = OpenOptions::new().create(true).append(true).open(path)?;
    let ino = file.metadata()?.ino();
    Ok((file, ino))
}

#[cfg(test)]
mod tests {
    use super::*;
    use edr_common::{ContainerInfo, EventSource, EventType, ProcessInfo, TargetInfo};
    use serde_json::json;
    use tempfile::tempdir;

    #[test]
    fn rate_limiter_caps_burst_and_counts_drops() {
        let mut rl = RateLimiter::new(3);
        assert!(rl.allow());
        assert!(rl.allow());
        assert!(rl.allow());
        assert!(!rl.allow());
        assert!(!rl.allow());
        assert_eq!(rl.dropped_total, 2);
    }

    #[test]
    fn writer_survives_logrotate_rename() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        let rotated = dir.path().join("events.jsonl.1");

        let mut writer =
            BufferedJsonlWriter::open(path.clone(), 1, Duration::from_millis(50)).unwrap();

        let ev1 = Event::new(
            EventSource::Auditd,
            EventType::ProcessExec,
            "vds-test-01",
            ProcessInfo::default(),
            ContainerInfo::host_default(),
            TargetInfo::default(),
            json!({"seq": 1}),
        );
        writer.write_event(&ev1).unwrap();

        fs::rename(&path, &rotated).unwrap();
        writer.flush().unwrap();

        let ev2 = Event::new(
            EventSource::Auditd,
            EventType::ProcessExec,
            "vds-test-01",
            ProcessInfo::default(),
            ContainerInfo::host_default(),
            TargetInfo::default(),
            json!({"seq": 2}),
        );
        writer.write_event(&ev2).unwrap();
        writer.flush().unwrap();

        let old_content = fs::read_to_string(&rotated).unwrap();
        let new_content = fs::read_to_string(&path).unwrap();
        assert_eq!(old_content.lines().count(), 1);
        assert_eq!(new_content.lines().count(), 1);
    }
}
