#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use cortex_m as _;
use core::cell::Cell;
use core::future::poll_fn;
use core::hint::black_box;
use core::mem::MaybeUninit;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use core::task::Poll;
use embedded_alloc::LlffHeap as Heap;
use heapless::String as HString;
use heapless::spsc::Queue;
use megabin::{entrypoint, shared_static};
use sha2::{Digest, Sha256};
use stress_ipc::{TASK_HEADER, log_event, poll_ipc, post_ipc};
use stress_protocol::{Command, FrameTransport, decode_command, encode_command, send_via_transport};

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    unsafe { qemu_fail(999) }
}

unsafe extern "C" {
    /// Provided by the QEMU runner to cooperatively switch between Task A / B / Runner.
    fn coop_yield();
    /// Provided by the QEMU runner to report a failure code and exit QEMU non-zero.
    fn qemu_fail(code: u32) -> !;
}

#[inline(always)]
fn check(cond: bool, code: u32) {
    if !cond {
        unsafe { qemu_fail(code) }
    }
}

#[inline(always)]
fn read_r9() -> usize {
    let val: usize;
    unsafe {
        core::arch::asm!("mov {}, r9", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

// ---------------------------------------------------------------------------
// Intentionally shared flags for observing interleaved task completion
// ---------------------------------------------------------------------------
#[shared_static]
#[unsafe(no_mangle)]
pub static COOP_STATUS: AtomicU32 = AtomicU32::new(0);

#[shared_static]
#[unsafe(no_mangle)]
pub static COOP_R9_A: AtomicU32 = AtomicU32::new(0);

#[shared_static]
#[unsafe(no_mangle)]
pub static COOP_R9_B: AtomicU32 = AtomicU32::new(0);

// ---------------------------------------------------------------------------
// Global Allocator (isolated per task that allocates!)
// ---------------------------------------------------------------------------
#[global_allocator]
static HEAP: Heap = Heap::empty();
static HEAP_INIT: AtomicBool = AtomicBool::new(false);
static mut HEAP_MEM: [MaybeUninit<u8>; 2048] = [MaybeUninit::uninit(); 2048];

#[inline(never)]
fn ensure_task_heap() {
    if !HEAP_INIT.swap(true, Ordering::AcqRel) {
        unsafe {
            let start = (&raw mut HEAP_MEM) as usize;
            HEAP.init(start, 2048);
        }
    }
}

// ---------------------------------------------------------------------------
// Shared deduplicated accumulator (each task gets its own isolated copy = 100)
// ---------------------------------------------------------------------------
static SHARED_ACCUM: AtomicU32 = AtomicU32::new(100);

#[inline(never)]
fn shared_add(delta: u32) -> u32 {
    SHARED_ACCUM.fetch_add(delta, Ordering::Relaxed).wrapping_add(delta)
}

#[inline(never)]
fn shared_get() -> u32 {
    SHARED_ACCUM.load(Ordering::Relaxed)
}

// ===========================================================================
// TASK 1: task_sensor (FPU f32/f64 + mixed .rodata + mid-array GEP fixups)
// ===========================================================================
static mut SENSOR_RING: [u8; 2048] = [0; 2048];
static mut FILTER_GAIN: f32 = 0.5;
static mut FILTER_ACC: f64 = 10.0;
static SENSOR_HITS_A: AtomicU32 = AtomicU32::new(10);
static SENSOR_HITS_B: AtomicU32 = AtomicU32::new(20);

#[inline(never)]
fn scale_linear(x: f32) -> f32 {
    x * 2.0 + 1.5
}

#[inline(never)]
fn scale_quad(x: f32) -> f32 {
    x * x + 0.25
}

#[repr(C)]
struct SensorChannel {
    name: &'static str,
    scale_fn: fn(f32) -> f32,
    hits: &'static AtomicU32,
    window_mid: *mut u8,
}
unsafe impl Sync for SensorChannel {}

static SENSOR_CHANNELS: [SensorChannel; 2] = [
    SensorChannel {
        name: "temp",
        scale_fn: scale_linear,
        hits: &SENSOR_HITS_A,
        window_mid: unsafe { (&raw mut SENSOR_RING as *mut u8).add(64) },
    },
    SensorChannel {
        name: "vsys",
        scale_fn: scale_quad,
        hits: &SENSOR_HITS_B,
        window_mid: unsafe { (&raw mut SENSOR_RING as *mut u8).add(512) },
    },
];

#[entrypoint]
pub fn task_sensor(raw_temp: f32) -> f32 {
    // TASK_HEADER must start freshly initialized to 0xFFFF_FFFF
    check(TASK_HEADER.task_id.swap(1, Ordering::Relaxed) == 0xFFFF_FFFF, 101);

    // Verify exact mid-array GEP pointer fixups relative to &SENSOR_RING
    let ring_base = (&raw mut SENSOR_RING) as usize;
    let ch0 = &SENSOR_CHANNELS[black_box(0)];
    let ch1 = &SENSOR_CHANNELS[black_box(1)];
    check(ch0.window_mid as usize == ring_base + 64, 102);
    check(ch1.window_mid as usize == ring_base + 512, 103);

    // Verify preserved .rodata strings and function pointers inside promoted struct
    check(ch0.name == "temp", 104);
    check(ch1.name == "vsys", 105);

    // Verify &AtomicU32 pointer fixups
    let h0 = ch0.hits.fetch_add(5, Ordering::Relaxed);
    let h1 = ch1.hits.fetch_add(7, Ordering::Relaxed);
    check(h0 == 10 && SENSOR_HITS_A.load(Ordering::Relaxed) == 15, 106);
    check(h1 == 20 && SENSOR_HITS_B.load(Ordering::Relaxed) == 27, 107);

    // Write via mid-array pointer and verify read-back via SENSOR_RING[64]
    unsafe {
        *ch0.window_mid = 0x5A;
        *ch1.window_mid = 0xA5;
        check(SENSOR_RING[64] == 0x5A, 108);
        check(SENSOR_RING[512] == 0xA5, 109);
    }

    // Hard-float FPU math + .data float initializers
    let scaled = (ch0.scale_fn)(raw_temp); // 20.0 * 2.0 + 1.5 = 41.5
    let out = unsafe {
        FILTER_ACC += (scaled as f64) * (FILTER_GAIN as f64); // 10.0 + 41.5 * 0.5 = 30.75
        FILTER_ACC as f32
    };

    // Postcard encode + ring_log
    let mut tag: HString<16> = HString::new();
    let _ = tag.push_str(SENSOR_CHANNELS[0].name);
    let cmd = Command::Telemetry {
        sensor_id: 42,
        temp_c: scaled,
        pressure_kpa: out,
        tag,
    };
    let enc_len = unsafe {
        let buf = &mut *(&raw mut SENSOR_RING);
        encode_command(&cmd, &mut buf[..64]).unwrap_or(0)
    };
    check(enc_len > 0, 110);
    let _ = log_event("sens", enc_len as u32);

    out // Expected: 30.75_f32
}

// ===========================================================================
// TASK 2: task_crypto (SHA-256 NIST vector + ChaCha20 round-trip +
//         cyclic NODE_A <-> NODE_B + isolated alloc Box<dyn CipherOp>)
// ===========================================================================
static mut CRYPTO_SCRATCH: [u8; 4096] = [0; 4096];
static CRYPTO_KEY: [u8; 32] = [0x42; 32];

#[repr(C)]
struct CyclicNode {
    visits: AtomicU32,
    next: *const CyclicNode,
}
unsafe impl Sync for CyclicNode {}

static NODE_A: CyclicNode = CyclicNode {
    visits: AtomicU32::new(100),
    next: &NODE_B,
};
static NODE_B: CyclicNode = CyclicNode {
    visits: AtomicU32::new(200),
    next: &NODE_A,
};

trait CipherOp {
    fn apply(&self, data: &mut [u8], key: &[u8; 32], nonce: &[u8; 12]);
}

struct ChaChaOp;
impl CipherOp for ChaChaOp {
    #[inline(never)]
    fn apply(&self, data: &mut [u8], key: &[u8; 32], nonce: &[u8; 12]) {
        let mut c = ChaCha20::new(key.into(), nonce.into());
        c.apply_keystream(data);
    }
}

#[inline(never)]
fn compute_sha256_shared(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

#[entrypoint]
pub fn task_crypto() -> u32 {
    check(TASK_HEADER.task_id.swap(2, Ordering::Relaxed) == 0xFFFF_FFFF, 201);
    ensure_task_heap();

    // 1. Verify cyclic static pointer graph NODE_A -> NODE_B -> NODE_A
    unsafe {
        check(NODE_A.next == &raw const NODE_B, 202);
        check(NODE_B.next == &raw const NODE_A, 203);
        let n1 = NODE_A.visits.fetch_add(1, Ordering::Relaxed);
        let n2 = (*NODE_A.next).visits.fetch_add(2, Ordering::Relaxed);
        let n3 = (*(*NODE_A.next).next).visits.load(Ordering::Relaxed);
        check(n1 == 100 && n2 == 200 && n3 == 101, 204);
    }

    // 2. Verify exact NIST SHA-256("abc") vector under Cortex-M33 +reserve-r9
    //    Expected: ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad
    let digest = compute_sha256_shared(b"abc");
    let expected: [u8; 32] = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    ];
    check(digest == expected, 205);

    // 3. Verify ChaCha20 encrypt -> decrypt round-trip via heap-allocated Box<dyn CipherOp> + Vec
    let plaintext = b"megabin-cortex-m33-chacha20-stress-vector!";
    let mut buf: Vec<u8> = Vec::with_capacity(plaintext.len());
    buf.extend_from_slice(plaintext);

    let op: Box<dyn CipherOp> = black_box(Box::new(ChaChaOp));
    let nonce = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    op.apply(&mut buf, &CRYPTO_KEY, &nonce);
    check(buf.as_slice() != plaintext, 206);
    op.apply(&mut buf, &CRYPTO_KEY, &nonce);
    check(buf.as_slice() == plaintext, 207);

    // Touch CRYPTO_SCRATCH to ensure 4KB buffer is live and usable on stack
    unsafe {
        CRYPTO_SCRATCH[0] = digest[0];
        CRYPTO_SCRATCH[4095] = digest[31];
        check(CRYPTO_SCRATCH[0] == 0xba && CRYPTO_SCRATCH[4095] == 0xad, 208);
    }

    let _ = log_event("cryp", 0xCAFE);
    0xC0DE_0002
}

// ===========================================================================
// TASK 3: task_comms (embassy-futures async + heapless Queue + postcard + dyn Trait)
// ===========================================================================
static mut RX_TX_BUF: [u8; 2048] = [0; 2048];
static mut COMMS_QUEUE: Queue<u32, 16> = Queue::new();

struct MemTransport {
    sent_bytes: u32,
}

impl FrameTransport for MemTransport {
    #[inline(never)]
    fn tx(&mut self, frame: &[u8]) -> u32 {
        self.sent_bytes += frame.len() as u32;
        frame.len() as u32
    }

    #[inline(never)]
    fn transport_name(&self) -> &'static str {
        "mem-tx"
    }
}

async fn yield_once() {
    let done = Cell::new(false);
    poll_fn(|cx| {
        if done.replace(true) {
            Poll::Ready(())
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

async fn async_roundtrip(seq: u32) -> u32 {
    yield_once().await;
    let cmd = Command::Ack { seq, ok: true };
    let mut tx = MemTransport { sent_bytes: 0 };
    let t: &mut dyn FrameTransport = black_box(&mut tx);
    let _ = unsafe {
        let buf = &mut *(&raw mut RX_TX_BUF);
        send_via_transport(t, &cmd, &mut buf[..64])
    };
    check(tx.sent_bytes > 0, 302);
    yield_once().await;

    let decoded = unsafe {
        let buf = &*(&raw const RX_TX_BUF);
        decode_command(&buf[..tx.sent_bytes as usize])
    };
    match decoded {
        Ok(Command::Ack { seq: s, ok: true }) => s,
        _ => unsafe { qemu_fail(303) },
    }
}

#[entrypoint]
pub fn task_comms(seq: u32) -> u32 {
    check(TASK_HEADER.task_id.swap(3, Ordering::Relaxed) == 0xFFFF_FFFF, 301);
    unsafe {
        let q = &mut *(&raw mut COMMS_QUEUE);
        check(q.enqueue(seq + 10).is_ok(), 304);
        check(q.enqueue(seq + 20).is_ok(), 305);
    }
    let rt_seq = embassy_futures::block_on(async_roundtrip(seq));
    check(rt_seq == seq, 306);
    unsafe {
        let q = &mut *(&raw mut COMMS_QUEUE);
        check(q.dequeue() == Some(seq + 10), 307);
        check(q.dequeue() == Some(seq + 20), 308);
    }
    let _ = log_event("comm", rt_seq);
    rt_seq + 100
}

// ===========================================================================
// TASKS 4 & 5: Interleaved Multi-Stack Isolation Test (task_coop_a & task_coop_b)
//   Both run concurrently on separate stacks via `coop_yield()`, exercising
//   isolated TASK_HEADER, isolated SHARED_ACCUM, isolated HEAP_MEM/Vec, and
//   shared IPC_MAILBOX!
// ===========================================================================
#[entrypoint]
pub fn task_coop_a() -> ! {
    // Fresh TLS & statics on STACK_A
    check(TASK_HEADER.task_id.swap(101, Ordering::Relaxed) == 0xFFFF_FFFF, 401);
    COOP_R9_A.store(read_r9() as u32, Ordering::Relaxed);

    // Isolated SHARED_ACCUM starts at 100 -> 1100
    check(shared_get() == 100, 402);
    check(shared_add(1000) == 1100, 403);

    // Isolated stack-resident heap
    ensure_task_heap();
    let mut v: Vec<u32> = Vec::with_capacity(8);
    v.extend_from_slice(&[11, 22, 33, 44]);

    // Send shared IPC message to Task B
    let _ = post_ipc(101, 0x1111_AAAA);

    // Yield mid-execution so Task B runs on STACK_B!
    unsafe { coop_yield() };

    // After Task B ran and mutated its own statics + heap, verify Task A is untouched!
    check(TASK_HEADER.task_id.load(Ordering::Relaxed) == 101, 404);
    check(shared_get() == 1100, 405);
    check(v.as_slice() == &[11, 22, 33, 44], 406);
    // Verify Task A's SHA-256 still matches and heap still works
    let d = compute_sha256_shared(b"abc");
    check(d[0] == 0xba && d[31] == 0xad, 407);
    // Verify shared IPC_MAILBOX carries Task B's reply!
    let (_seq, sender, hash) = poll_ipc();
    check(sender == 202 && hash == 0x2222_BBBB, 408);

    COOP_STATUS.fetch_or(0x1, Ordering::Release);
    loop {
        unsafe { coop_yield() };
    }
}

#[entrypoint]
pub fn task_coop_b() -> ! {
    // Fresh TLS & statics on STACK_B (even though Task A already ran!)
    check(TASK_HEADER.task_id.swap(202, Ordering::Relaxed) == 0xFFFF_FFFF, 501);
    COOP_R9_B.store(read_r9() as u32, Ordering::Relaxed);

    // Isolated SHARED_ACCUM must STILL start at 100 (NOT 1100 from Task A!)
    check(shared_get() == 100, 502);
    check(shared_add(2000) == 2100, 503);

    // Isolated stack-resident heap (HEAP_INIT must be false here even though Task A ran!)
    ensure_task_heap();
    let mut v: Vec<u32> = Vec::with_capacity(8);
    v.extend_from_slice(&[99, 88, 77, 66]);

    // Verify we received Task A's shared IPC message
    let (_seq, sender, hash) = poll_ipc();
    check(sender == 101 && hash == 0x1111_AAAA, 504);

    // Reply via shared IPC mailbox
    let _ = post_ipc(202, 0x2222_BBBB);

    // Yield back to Task A so Task A resumes and verifies its state
    unsafe { coop_yield() };

    // Verify Task B's isolated state survived Task A resuming!
    check(TASK_HEADER.task_id.load(Ordering::Relaxed) == 202, 505);
    check(shared_get() == 2100, 506);
    check(v.as_slice() == &[99, 88, 77, 66], 507);

    COOP_STATUS.fetch_or(0x2, Ordering::Release);
    loop {
        unsafe { coop_yield() };
    }
}
