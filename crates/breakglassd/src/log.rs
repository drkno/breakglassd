//! Logging that can never block or kill a request worker.
//!
//! stderr usually leads to journald, which may hang when its disk dies. Lines go through
//! a bounded queue to one dedicated thread: if the reader stalls only that thread blocks
//! and further lines are dropped; if the reader is gone the write error is ignored.
//! (`eprintln!` would block every worker in the first case and panic in the second.)

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, OnceLock};
use std::time::Duration;

const QUEUE_LINES: usize = 256;
const LOGGER_STACK_BYTES: usize = 256 * 1024;
/// How long an exiting process waits for queued lines to be written.
const FLUSH_TIMEOUT: Duration = Duration::from_millis(500);
/// /dev/kmsg rejects records of about 1 KiB and more, so longer lines are split.
const MAX_RECORD_BYTES: usize = 900;
const PREFIX: &str = "breakglassd: ";

enum Entry {
    Line(String),
    Flush(mpsc::SyncSender<()>),
}

static LOG_TX: OnceLock<mpsc::SyncSender<Entry>> = OnceLock::new();
static PROBLEMS_ONLY: AtomicBool = AtomicBool::new(false);

/// Starts the logger thread and routes panic messages through it. Call once at startup.
pub fn init() -> std::io::Result<()> {
    let (tx, rx) = mpsc::sync_channel::<Entry>(QUEUE_LINES);
    std::thread::Builder::new()
        .name("bg-logger".to_string())
        .stack_size(LOGGER_STACK_BYTES)
        .spawn(move || {
            crate::sys::prefault_stack();
            while let Ok(entry) = rx.recv() {
                match entry {
                    Entry::Line(line) => write_stderr(&line),
                    Entry::Flush(done) => {
                        let _ = done.try_send(());
                    }
                }
            }
        })?;
    let _ = LOG_TX.set(tx);

    // The default hook writes to stderr directly and could hang instead of aborting.
    std::panic::set_hook(Box::new(|info| {
        error(&format!("panic: {}", info));
        flush();
    }));
    Ok(())
}

/// Keeps `info` lines (startup details and the request audit trail) off stderr, for when
/// stderr is the kernel log: that is often world-readable, and its space is precious.
pub fn set_problems_only() {
    PROBLEMS_ONLY.store(true, Ordering::Relaxed);
}

/// Startup details and the request audit trail.
pub fn info(msg: &str) {
    if !PROBLEMS_ONLY.load(Ordering::Relaxed) {
        enqueue("INFO", msg);
    }
}

/// Something is wrong with the daemon or its configuration.
pub fn warn(msg: &str) {
    enqueue("WARN", msg);
}

pub fn error(msg: &str) {
    enqueue("ERROR", msg);
}

/// Logs the reason for a startup failure and waits briefly until it, and everything
/// logged before it, has been written. Call right before exiting.
pub fn fatal(msg: &str) {
    if LOG_TX.get().is_some() {
        error(msg);
        flush();
    } else {
        write_stderr(&format!("ERROR: {}", msg));
    }
}

fn flush() {
    if let Some(tx) = LOG_TX.get() {
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        if tx.try_send(Entry::Flush(done_tx)).is_ok() {
            let _ = done_rx.recv_timeout(FLUSH_TIMEOUT);
        }
    }
}

fn enqueue(level: &str, msg: &str) {
    if let Some(tx) = LOG_TX.get() {
        let _ = tx.try_send(Entry::Line(format!("{}: {}", level, msg)));
    }
}

fn write_stderr(line: &str) {
    for part in split_record(line, MAX_RECORD_BYTES) {
        // One write per record, as /dev/kmsg requires.
        let _ = std::io::stderr().write_all(format!("{}{}\n", PREFIX, part).as_bytes());
    }
}

/// Splits text into pieces of at most `max` bytes without cutting a character in half.
fn split_record(mut s: &str, max: usize) -> Vec<&str> {
    let mut parts = Vec::new();
    while s.len() > max {
        let mut cut = max;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        let (head, tail) = s.split_at(cut);
        parts.push(head);
        s = tail;
    }
    parts.push(s);
    parts
}

#[cfg(test)]
mod tests {
    use super::split_record;

    #[test]
    fn long_lines_are_split_without_losing_text() {
        assert_eq!(split_record("short", 900), ["short"]);
        let long = "aé".repeat(1000);
        let parts = split_record(&long, 900);
        assert!(parts.len() > 1 && parts.iter().all(|p| p.len() <= 900));
        assert_eq!(parts.concat(), long);
    }
}
