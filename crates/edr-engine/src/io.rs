use edr_common::Alert;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Logrotate-safe JSONL line tailer for `/var/log/edr/events.jsonl`.
pub struct JsonlTailer {
    path: PathBuf,
    reader: Option<BufReader<File>>,
    inode: Option<u64>,
    offset: u64,
}

impl JsonlTailer {
    pub fn new(path: PathBuf, start_at_end: bool) -> std::io::Result<Self> {
        let mut tailer = Self {
            path,
            reader: None,
            inode: None,
            offset: 0,
        };
        tailer.open(start_at_end)?;
        Ok(tailer)
    }

    fn open(&mut self, start_at_end: bool) -> std::io::Result<()> {
        let mut file = File::open(&self.path)?;
        let meta = file.metadata()?;
        let offset = if start_at_end {
            file.seek(SeekFrom::End(0))?
        } else {
            0
        };
        self.inode = Some(meta.ino());
        self.offset = offset;
        self.reader = Some(BufReader::new(file));
        Ok(())
    }

    pub fn read_lines(&mut self, max_lines: usize) -> std::io::Result<Vec<String>> {
        if self.reader.is_none() {
            if Path::new(&self.path).exists() {
                self.open(false)?;
            } else {
                return Ok(Vec::new());
            }
        }

        if let Ok(meta) = fs::metadata(&self.path) {
            if self.inode != Some(meta.ino()) || meta.len() < self.offset {
                self.open(false)?;
            }
        }

        let mut lines = Vec::new();
        if let Some(reader) = self.reader.as_mut() {
            let mut buf = String::new();
            for _ in 0..max_lines {
                buf.clear();
                let n = reader.read_line(&mut buf)?;
                if n == 0 {
                    break;
                }
                self.offset += n as u64;
                if buf.ends_with('\n') {
                    lines.push(buf.trim_end_matches(['\r', '\n']).to_string());
                } else {
                    self.offset -= n as u64;
                    let _ = reader.seek(SeekFrom::Start(self.offset));
                    break;
                }
            }
        }
        Ok(lines)
    }
}

/// Append-only buffered JSONL writer for `/var/log/edr/alerts.jsonl`.
pub struct AlertWriter {
    path: PathBuf,
    writer: BufWriter<File>,
    inode: u64,
}

impl AlertWriter {
    pub fn open(path: PathBuf) -> std::io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let inode = file.metadata()?.ino();
        Ok(Self {
            path,
            writer: BufWriter::new(file),
            inode,
        })
    }

    pub fn write_alert(&mut self, alert: &Alert) -> std::io::Result<()> {
        if let Ok(meta) = fs::metadata(&self.path) {
            if meta.ino() != self.inode {
                self.reopen()?;
            }
        } else {
            self.reopen()?;
        }

        let line = alert
            .to_jsonl_line()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        self.writer.write_all(line.as_bytes())?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()?;
        Ok(())
    }

    pub fn reopen(&mut self) -> std::io::Result<()> {
        let _ = self.writer.flush();
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        self.inode = file.metadata()?.ino();
        self.writer = BufWriter::new(file);
        Ok(())
    }
}
