#![no_std]

use core::cell::RefCell;
use core::fmt::Write;
use core::sync::atomic::{AtomicU32, Ordering};
use critical_section::Mutex;
use megabin::{TaskShareable, shared_static, task_tls};

/// Pinned per-task TLS header placed at the start of every task's `r9` frame.
#[repr(C)]
pub struct TaskHeader {
    pub task_id: AtomicU32,
    pub tick_count: AtomicU32,
}

#[task_tls]
pub static TASK_HEADER: TaskHeader = TaskHeader {
    task_id: AtomicU32::new(0xFFFF_FFFF),
    tick_count: AtomicU32::new(0),
};

/// Intentionally shared IPC mailbox across all tasks (NOT isolated).
#[repr(C)]
#[derive(TaskShareable)]
pub struct SharedMailbox {
    pub seq: AtomicU32,
    pub last_sender: AtomicU32,
    pub payload_hash: AtomicU32,
    pub status_flags: AtomicU32,
}

#[shared_static]
pub static IPC_MAILBOX: SharedMailbox = SharedMailbox {
    seq: AtomicU32::new(0),
    last_sender: AtomicU32::new(0),
    payload_hash: AtomicU32::new(0),
    status_flags: AtomicU32::new(0),
};

/// Shared deduplicated ring logger (used by 3 of 5 tasks -> partially shared!).
/// Each task that calls `log_event` must get its own isolated ring buffer at
/// the same `r9` offset, while tasks that never log pay 0 bytes for it.
struct RingLog {
    pos: usize,
    entries: u32,
    buf: [u8; 256],
}

impl RingLog {
    const fn new() -> Self {
        Self {
            pos: 0,
            entries: 0,
            buf: [0; 256],
        }
    }
}

static RING_LOG: Mutex<RefCell<RingLog>> = Mutex::new(RefCell::new(RingLog::new()));

struct RingWriter<'a>(&'a mut RingLog);

impl<'a> Write for RingWriter<'a> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for &b in s.as_bytes() {
            let idx = self.0.pos & 255;
            self.0.buf[idx] = b;
            self.0.pos = self.0.pos.wrapping_add(1);
        }
        Ok(())
    }
}

#[inline(never)]
pub fn log_event(tag: &str, code: u32) -> u32 {
    let tid = TASK_HEADER.task_id.load(Ordering::Relaxed);
    critical_section::with(|cs| {
        let mut log = RING_LOG.borrow_ref_mut(cs);
        log.entries = log.entries.wrapping_add(1);
        let n = log.entries;
        let _ = write!(RingWriter(&mut log), "[t{tid}:{tag}#{n}={code:x}]\n");
        let last = log.buf[log.pos.wrapping_sub(1) & 255] as u32;
        n.wrapping_add(last)
    })
}

#[inline(never)]
pub fn post_ipc(sender: u32, hash: u32) -> u32 {
    IPC_MAILBOX.last_sender.store(sender, Ordering::Relaxed);
    IPC_MAILBOX.payload_hash.store(hash, Ordering::Relaxed);
    IPC_MAILBOX.seq.fetch_add(1, Ordering::Release)
}

#[inline(never)]
pub fn poll_ipc() -> (u32, u32, u32) {
    let seq = IPC_MAILBOX.seq.load(Ordering::Acquire);
    let sender = IPC_MAILBOX.last_sender.load(Ordering::Relaxed);
    let hash = IPC_MAILBOX.payload_hash.load(Ordering::Relaxed);
    (seq, sender, hash)
}
