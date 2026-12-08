#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use core::cell::Cell;
use core::future::poll_fn;
use core::hint::black_box;
use core::mem::MaybeUninit;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use core::task::Poll;
use embedded_alloc::LlffHeap as Heap;
use heapless::String as HString;
use heapless::Vec as HVec;
use heapless::spsc::Queue;
use megabin::{entrypoint, shared_static};
use rp235x_hal as hal;
use rp235x_hal::pac;
use sha2::{Digest, Sha256};
use stress_ipc::{IPC_MAILBOX, TASK_HEADER, log_event, poll_ipc, post_ipc};
use stress_protocol::{Command, FrameTransport, decode_command, encode_command, send_via_transport};

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    cortex_m::asm::udf();
}

// ---------------------------------------------------------------------------
// RP2350 Bootrom Metadata (custom sections -> MUST remain untouched by pass!)
// ---------------------------------------------------------------------------
#[unsafe(link_section = ".start_block")]
#[used]
pub static IMAGE_DEF: hal::block::ImageDef = hal::block::ImageDef::secure_exe();

#[unsafe(link_section = ".bi_entries")]
#[used]
pub static PROGRAM_INFO: [hal::binary_info::EntryAddr; 2] = [
    hal::binary_info::rp_program_name!(c"megabin-rp2350-stress"),
    hal::binary_info::rp_cargo_version!(),
];

// Intentionally shared hardware-DMA staging area in custom section
#[unsafe(link_section = ".dma_shared")]
static mut DMA_STAGING: [u32; 16] = [0; 16];

// Intentionally shared counter via escape hatch
#[shared_static]
static GLOBAL_WATCHDOG_KICKS: AtomicU32 = AtomicU32::new(0);

// ---------------------------------------------------------------------------
// Global Allocator (shared ONLY by task_crypto and task_storage!)
// Both tasks get isolated per-task heaps on their own stacks automatically,
// while task_sensor, task_comms, and task_supervisor pay 0 bytes for HEAP!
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

// ===========================================================================
// TASK 1: task_sensor
//   - Hard-float (f32 arg & return, f64 accumulator, FPU constants in .data)
//   - 2048 B SENSOR_RING buffer (must overlap COMMS/CRYPTO/STORAGE buffers)
//   - Mixed .rodata descriptor table combining:
//       * &'static str (pure .rodata -> stays R_ARM_ABS32)
//       * fn(f32) -> f32 (function pointer -> stays R_ARM_ABS32)
//       * &'static AtomicU32 (RW pointer -> promoted + fixed up!)
//       * mid-array *mut u8 = &raw mut SENSOR_RING[64] (non-zero GEP addend!)
//   - Real RP2350 TIMER0 PAC read + stress_ipc::log_event + postcard encode
// ===========================================================================
static mut SENSOR_RING: [u8; 2048] = [0; 2048];
static mut FILTER_GAIN: f32 = 0.875;
static mut FILTER_ACC: f64 = 25.0;
static SENSOR_HITS_A: AtomicU32 = AtomicU32::new(10);
static SENSOR_HITS_B: AtomicU32 = AtomicU32::new(20);

#[inline(never)]
fn scale_linear(x: f32) -> f32 {
    x * 1.125 + 0.5
}

#[inline(never)]
fn scale_quad(x: f32) -> f32 {
    x * x * 0.01 + x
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
        name: "rp2350-temp",
        scale_fn: scale_linear,
        hits: &SENSOR_HITS_A,
        window_mid: unsafe { (&raw mut SENSOR_RING as *mut u8).add(64) },
    },
    SensorChannel {
        name: "rp2350-vsys",
        scale_fn: scale_quad,
        hits: &SENSOR_HITS_B,
        window_mid: unsafe { (&raw mut SENSOR_RING as *mut u8).add(512) },
    },
];

#[entrypoint]
pub fn task_sensor(raw_temp: f32) -> f32 {
    TASK_HEADER.task_id.store(1, Ordering::Relaxed);
    TASK_HEADER.tick_count.fetch_add(1, Ordering::Relaxed);

    // Real RP2350 PAC MMIO access (TIMER0 raw low register)
    let timer_low = unsafe {
        let p = pac::Peripherals::steal();
        p.TIMER0.timerawl().read().bits()
    };

    let ch_idx = (timer_low & 1) as usize;
    let ch = &SENSOR_CHANNELS[ch_idx];
    let hits = ch.hits.fetch_add(1, Ordering::Relaxed);
    let scaled = (ch.scale_fn)(raw_temp);

    unsafe {
        FILTER_GAIN = FILTER_GAIN * 0.99 + 0.01;
        FILTER_ACC = FILTER_ACC * 0.9 + (scaled as f64) * (FILTER_GAIN as f64);
        // Write through mid-array fixed-up pointer into SENSOR_RING!
        *ch.window_mid.add((hits as usize) & 63) = (timer_low & 0xFF) as u8;
    }

    let mut tag: HString<16> = HString::new();
    let _ = tag.push_str(ch.name);
    let cmd = Command::Telemetry {
        sensor_id: (hits & 0xFFFF) as u16,
        temp_c: scaled,
        pressure_kpa: unsafe { FILTER_ACC as f32 },
        tag,
    };

    let encoded_len = unsafe {
        let buf = &mut *(&raw mut SENSOR_RING);
        encode_command(&cmd, &mut buf[..128]).unwrap_or(0)
    };
    let log_res = log_event("sens", (encoded_len as u32) ^ timer_low);
    let _ = post_ipc(1, log_res);

    unsafe { (FILTER_ACC as f32) + (*ch.window_mid as f32) }
}

// ===========================================================================
// TASK 2: task_crypto
//   - Heavy register pressure: Sha256 + ChaCha20
//   - Uses `alloc` (Vec + Box<dyn CipherOp>) -> isolated stack heap!
//   - 4096 B CRYPTO_SCRATCH (must overlap FLASH_PAGE_BUF, SENSOR_RING, RX_TX_BUF)
//   - Cyclic mutable static pointer graph: NODE_A <-> NODE_B!
//   - Uses stress_ipc::log_event + postcard
// ===========================================================================
static mut CRYPTO_SCRATCH: [u8; 4096] = [0; 4096];
static CRYPTO_KEY: [u8; 32] = [
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE,
    0x0F, 0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0x9A, 0xAB, 0xBC, 0xCD, 0xDE,
    0xEF, 0xF0,
];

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
    fn mix(&self, data: &mut [u8], key: &[u8; 32], nonce: &[u8; 12]);
}

struct ChaChaOp;
impl CipherOp for ChaChaOp {
    #[inline(never)]
    fn mix(&self, data: &mut [u8], key: &[u8; 32], nonce: &[u8; 12]) {
        let mut cipher = ChaCha20::new(key.into(), nonce.into());
        cipher.apply_keystream(data);
    }
}

#[inline(never)]
fn compute_sha256_shared(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

#[entrypoint]
pub fn task_crypto(seed: u32) -> u32 {
    TASK_HEADER.task_id.store(2, Ordering::Relaxed);
    ensure_task_heap();

    // Traverse cyclic static pointer graph NODE_A -> NODE_B -> NODE_A
    let cyc_sum = unsafe {
        let n1 = NODE_A.visits.fetch_add(1, Ordering::Relaxed);
        let n2 = (*NODE_A.next).visits.fetch_add(2, Ordering::Relaxed);
        let n3 = (*(*NODE_A.next).next).visits.load(Ordering::Relaxed);
        n1.wrapping_add(n2).wrapping_add(n3)
    };

    // Allocate Vec and Box<dyn CipherOp> on this task's isolated heap
    let mut dynamic_buf: Vec<u8> = Vec::with_capacity(64);
    for i in 0u8..48 {
        dynamic_buf.push(i.wrapping_add((seed & 0xFF) as u8));
    }

    let op: Box<dyn CipherOp> = black_box(Box::new(ChaChaOp));
    let nonce = [
        (seed & 0xFF) as u8,
        ((seed >> 8) & 0xFF) as u8,
        ((seed >> 16) & 0xFF) as u8,
        ((seed >> 24) & 0xFF) as u8,
        1,
        2,
        3,
        4,
        5,
        6,
        7,
        8,
    ];
    op.mix(&mut dynamic_buf, &CRYPTO_KEY, &nonce);

    let digest = compute_sha256_shared(&dynamic_buf);

    let mut payload: HVec<u8, 64> = HVec::new();
    let _ = payload.extend_from_slice(&dynamic_buf);
    let cmd = Command::CipherBlock {
        nonce,
        digest,
        payload,
    };

    let enc_len = unsafe {
        let scratch = &mut *(&raw mut CRYPTO_SCRATCH);
        scratch[0..32].copy_from_slice(&digest);
        encode_command(&cmd, &mut scratch[64..256]).unwrap_or(0)
    };

    let digest_word = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
    let log_val = log_event("cryp", digest_word ^ (enc_len as u32));
    let _ = post_ipc(2, digest_word);
    digest_word.wrapping_add(cyc_sum).wrapping_add(log_val)
}

// ===========================================================================
// TASK 3: task_comms
//   - embassy-futures `block_on` + multi-step `async fn` state machine
//   - heapless::spsc::Queue in a static (MaybeUninit + atomics)
//   - 2048 B RX_TX_BUF (must overlap SENSOR_RING / CRYPTO_SCRATCH / FLASH_PAGE_BUF)
//   - `dyn FrameTransport` vtables using real RP2350 UART0 PAC + Loopback
//   - stress_ipc::log_event + postcard encode/decode
// ===========================================================================
static mut RX_TX_BUF: [u8; 2048] = [0; 2048];
static mut COMMS_QUEUE: Queue<u32, 32> = Queue::new();
static COMMS_TX_COUNT: AtomicU32 = AtomicU32::new(0);

struct Rp2350UartTransport;
struct LoopbackTransport {
    checksum: u32,
}

impl FrameTransport for Rp2350UartTransport {
    #[inline(never)]
    fn tx(&mut self, frame: &[u8]) -> u32 {
        let uart = unsafe { &pac::Peripherals::steal().UART0 };
        let mut sum = 0u32;
        for &b in frame {
            // Write byte to UART0 data register when TX FIFO not full
            if uart.uartfr().read().txff().bit_is_clear() {
                uart.uartdr().write(|w| unsafe { w.data().bits(b) });
            }
            sum = sum.wrapping_add(b as u32);
        }
        COMMS_TX_COUNT.fetch_add(1, Ordering::Relaxed).wrapping_add(sum)
    }

    #[inline(never)]
    fn transport_name(&self) -> &'static str {
        "rp2350-uart0"
    }
}

impl FrameTransport for LoopbackTransport {
    #[inline(never)]
    fn tx(&mut self, frame: &[u8]) -> u32 {
        for &b in frame {
            self.checksum = self.checksum.rotate_left(3) ^ (b as u32);
        }
        self.checksum
    }

    #[inline(never)]
    fn transport_name(&self) -> &'static str {
        "loopback"
    }
}

async fn yield_once() {
    let yielded = Cell::new(false);
    poll_fn(|cx| {
        if yielded.replace(true) {
            Poll::Ready(())
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

async fn async_process_frame(pkt_seq: u32) -> u32 {
    yield_once().await;

    let cmd = Command::Ack {
        seq: pkt_seq,
        ok: (pkt_seq & 1) == 0,
    };

    let mut uart_tx = Rp2350UartTransport;
    let mut loop_tx = LoopbackTransport { checksum: pkt_seq };
    let transport: &mut dyn FrameTransport = if (pkt_seq & 1) == 0 {
        &mut uart_tx
    } else {
        &mut loop_tx
    };

    let tx_res = unsafe {
        let buf = &mut *(&raw mut RX_TX_BUF);
        send_via_transport(black_box(transport), &cmd, &mut buf[..128])
    };

    yield_once().await;

    // Decode back what we encoded into RX_TX_BUF to stress postcard::from_bytes
    let dec_val = unsafe {
        let buf = &*(&raw const RX_TX_BUF);
        match decode_command(&buf[..32]) {
            Ok(Command::Ack { seq, ok }) => seq.wrapping_add(ok as u32),
            _ => 0,
        }
    };

    tx_res.wrapping_add(dec_val)
}

#[entrypoint]
pub fn task_comms(pkt_seq: u32) -> u32 {
    TASK_HEADER.task_id.store(3, Ordering::Relaxed);
    unsafe {
        let q = &mut *(&raw mut COMMS_QUEUE);
        let _ = q.enqueue(pkt_seq);
    }
    let res = embassy_futures::block_on(async_process_frame(pkt_seq));
    let popped = unsafe { (&mut *(&raw mut COMMS_QUEUE)).dequeue().unwrap_or(0) };
    let log_val = log_event("comm", res ^ popped);
    res.wrapping_add(popped).wrapping_add(log_val)
}

// ===========================================================================
// TASK 4: task_storage
//   - Shares `Sha256` AND `alloc` (HEAP/HEAP_MEM) with task_crypto (2/5 tasks!)
//   - Does NOT call log_event (0 bytes for RING_LOG!)
//   - 4096 B FLASH_PAGE_BUF (must overlap CRYPTO_SCRATCH, SENSOR_RING, RX_TX_BUF)
//   - Touches RP2350 SHA256 peripheral PAC status + shared .dma_shared buffer
// ===========================================================================
static mut FLASH_PAGE_BUF: [u8; 4096] = [0; 4096];
static STORAGE_WRITES: AtomicU32 = AtomicU32::new(0);

#[entrypoint]
pub fn task_storage(page_id: u32) -> u32 {
    TASK_HEADER.task_id.store(4, Ordering::Relaxed);
    ensure_task_heap();

    // Read RP2350 hardware SHA256 CSR status + write/read shared DMA staging buffer
    let hw_sha_csr = unsafe { pac::Peripherals::steal().SHA256.csr().read().bits() };
    let dma_prev = unsafe {
        let slot = &raw mut DMA_STAGING[(page_id as usize) & 15];
        let prev = core::ptr::read_volatile(slot);
        core::ptr::write_volatile(slot, hw_sha_csr ^ page_id);
        prev
    };

    let writes = STORAGE_WRITES.fetch_add(1, Ordering::Relaxed);
    let mut page_vec: Vec<u8> = Vec::with_capacity(128);
    for i in 0u8..96 {
        page_vec.push(i.wrapping_add((page_id & 0xFF) as u8));
    }

    let digest = compute_sha256_shared(&page_vec);
    let page_byte = unsafe {
        let page = &mut *(&raw mut FLASH_PAGE_BUF);
        page[..32].copy_from_slice(&digest);
        page[32..128].copy_from_slice(&page_vec);
        let idx = ((page_id as usize).wrapping_mul(17)) & 4095;
        page[idx] = page[idx].wrapping_add(digest[0]);
        page[idx] as u32
    };

    let d0 = u32::from_le_bytes([digest[0], digest[1], digest[2], digest[3]]);
    let _ = post_ipc(4, d0);
    d0.wrapping_add(writes)
        .wrapping_add(hw_sha_csr)
        .wrapping_add(dma_prev)
        .wrapping_add(page_byte)
}

// ===========================================================================
// TASK 5: task_supervisor
//   - Tiny noreturn watchdog/supervisor task
//   - Uses ONLY TASK_HEADER (#[task_tls]), IPC_MAILBOX (#[shared_static]),
//     GLOBAL_WATCHDOG_KICKS (#[shared_static]), and RP2350 SIO/WATCHDOG PAC!
//   - Must have a TINY statics frame (<= 16 B) despite >14 KB of statics
//     across the other 4 tasks!
// ===========================================================================
static mut SUPERVISOR_LAST_SEQ: u32 = 0;

#[entrypoint(name = "task_supervisor_entry")]
pub fn supervisor_main() -> ! {
    TASK_HEADER.task_id.store(5, Ordering::Relaxed);
    let p = unsafe { pac::Peripherals::steal() };
    loop {
        let (seq, _sender, hash) = poll_ipc();
        unsafe {
            if seq != SUPERVISOR_LAST_SEQ {
                SUPERVISOR_LAST_SEQ = seq;
                IPC_MAILBOX.status_flags.store(hash, Ordering::Relaxed);
                // Real RP2350 SIO GPIO output toggle + Watchdog scratch0 update
                p.SIO.gpio_out_xor().write(|w| w.bits(1 << 25));
                p.WATCHDOG.scratch0().write(|w| w.bits(seq));
                GLOBAL_WATCHDOG_KICKS.fetch_add(1, Ordering::Relaxed);
            }
        }
        cortex_m::asm::dsb();
        cortex_m::asm::wfi();
    }
}
