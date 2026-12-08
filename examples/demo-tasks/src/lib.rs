#![no_std]

#[cfg(not(target_has_atomic = "32"))]
use core::cell::UnsafeCell;
use core::fmt::Write;
use core::hint::black_box;
use core::panic::PanicInfo;
use megabin::{TaskShareable, entrypoint, shared_static, task_tls};

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}

/// Portable 32-bit counter using `AtomicU32` on targets with 32-bit atomics
/// (ARMv7-M / ARMv8-M) and `UnsafeCell<u32>` on ARMv6-M (Cortex-M0/M0+).
#[repr(transparent)]
#[derive(TaskShareable)]
struct Counter {
    #[cfg(target_has_atomic = "32")]
    inner: core::sync::atomic::AtomicU32,
    #[cfg(not(target_has_atomic = "32"))]
    inner: UnsafeCell<u32>,
}

unsafe impl Sync for Counter {}

impl Counter {
    const fn new(v: u32) -> Self {
        Self {
            #[cfg(target_has_atomic = "32")]
            inner: core::sync::atomic::AtomicU32::new(v),
            #[cfg(not(target_has_atomic = "32"))]
            inner: UnsafeCell::new(v),
        }
    }

    #[inline(always)]
    fn load(&self) -> u32 {
        #[cfg(target_has_atomic = "32")]
        {
            self.inner.load(core::sync::atomic::Ordering::Relaxed)
        }
        #[cfg(not(target_has_atomic = "32"))]
        unsafe {
            core::ptr::read_volatile(self.inner.get())
        }
    }

    #[inline(always)]
    fn swap(&self, v: u32) -> u32 {
        #[cfg(target_has_atomic = "32")]
        {
            self.inner.swap(v, core::sync::atomic::Ordering::Relaxed)
        }
        #[cfg(not(target_has_atomic = "32"))]
        unsafe {
            let prev = core::ptr::read_volatile(self.inner.get());
            core::ptr::write_volatile(self.inner.get(), v);
            prev
        }
    }

    #[inline(always)]
    fn fetch_add(&self, delta: u32) -> u32 {
        #[cfg(target_has_atomic = "32")]
        {
            self.inner
                .fetch_add(delta, core::sync::atomic::Ordering::Relaxed)
        }
        #[cfg(not(target_has_atomic = "32"))]
        unsafe {
            let prev = core::ptr::read_volatile(self.inner.get());
            core::ptr::write_volatile(self.inner.get(), prev.wrapping_add(delta));
            prev
        }
    }
}

// ---------------------------------------------------------------------------
// 1. Pinned per-task TLS (placed at offset 0 of each task's r9 frame)
// ---------------------------------------------------------------------------
#[task_tls]
static TASK_TAG: Counter = Counter::new(0xDEAD);

// ---------------------------------------------------------------------------
// 2. Intentionally shared / MMIO statics (must NOT be isolated)
// ---------------------------------------------------------------------------
#[shared_static]
static SHARED_MAILBOX: Counter = Counter::new(0);

#[unsafe(link_section = ".mmio")]
static mut FAKE_UART_DR: u32 = 0;

// ---------------------------------------------------------------------------
// 3. Shared deduplicated library code with its own static
//    Both task_sensor and task_comms call this; each must get an isolated copy
//    of SHARED_ACCUM at the same r9 offset!
// ---------------------------------------------------------------------------
static SHARED_ACCUM: Counter = Counter::new(100);

#[inline(never)]
fn shared_accumulate(delta: u32) -> u32 {
    let prev = SHARED_ACCUM.fetch_add(delta);
    prev.wrapping_add(delta)
}

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> Write for SliceWriter<'a> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let bytes = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.pos);
        let n = bytes.len().min(avail);
        self.buf[self.pos..self.pos + n].copy_from_slice(&bytes[..n]);
        self.pos += n;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 4. Task-private statics for task_sensor (512B buffer + .data + RW-ref .rodata)
// ---------------------------------------------------------------------------
static mut SENSOR_BUF: [u8; 512] = [0; 512];
static mut SENSOR_CALIBRATION: u32 = 0x1234_5678;
static SENSOR_FLAG_A: Counter = Counter::new(7);
static SENSOR_FLAG_B: Counter = Counter::new(11);
// Constant table in .rodata holding pointers to mutable statics -> must be promoted!
static SENSOR_FLAG_TABLE: [&Counter; 2] = [&SENSOR_FLAG_A, &SENSOR_FLAG_B];

#[entrypoint]
pub fn task_sensor(sample: u32) -> u32 {
    let prev_tag = TASK_TAG.swap(1);
    unsafe {
        let idx = (sample as usize) & 511;
        let buf = &mut *(&raw mut SENSOR_BUF);
        buf[idx] = buf[idx].wrapping_add((sample & 0xFF) as u8);
        let mut w = SliceWriter { buf, pos: 0 };
        let _ = write!(w, "S={}", sample);
        SENSOR_CALIBRATION = SENSOR_CALIBRATION.wrapping_add(sample);
        core::ptr::write_volatile(&raw mut FAKE_UART_DR, sample);

        let flag_ref = SENSOR_FLAG_TABLE[(sample & 1) as usize];
        let flag = flag_ref.fetch_add(1);

        let acc = shared_accumulate(sample);
        let prev_mb = SHARED_MAILBOX.swap(acc);
        acc.wrapping_add(SENSOR_CALIBRATION)
            .wrapping_add(flag)
            .wrapping_add(prev_tag)
            .wrapping_add(prev_mb)
            .wrapping_add(buf[0] as u32)
            .wrapping_add(buf[idx] as u32)
    }
}

// ---------------------------------------------------------------------------
// 5. Task-private statics for task_comms (512B buffer that should OVERLAP
//    SENSOR_BUF in r9 offset space + fn ptr in .data + real dyn Trait vtable!)
// ---------------------------------------------------------------------------
static mut COMMS_BUF: [u8; 512] = [0; 512];
static COMMS_TRAIT_COUNTER: Counter = Counter::new(42);

trait PacketFilter {
    fn filter(&self, x: u32) -> u32;
}

struct XorFilter(u32);
struct AddFilter(u32);

impl PacketFilter for XorFilter {
    #[inline(never)]
    fn filter(&self, x: u32) -> u32 {
        let c = COMMS_TRAIT_COUNTER.fetch_add(1);
        (x ^ self.0).wrapping_add(c)
    }
}

impl PacketFilter for AddFilter {
    #[inline(never)]
    fn filter(&self, x: u32) -> u32 {
        x.wrapping_add(self.0)
    }
}

#[inline(never)]
fn apply_filter(f: &dyn PacketFilter, x: u32) -> u32 {
    f.filter(x)
}

#[inline(never)]
fn default_crc(x: u32) -> u32 {
    x.wrapping_mul(31)
}

#[inline(never)]
fn alt_crc(x: u32) -> u32 {
    x.wrapping_mul(17)
}

static mut COMMS_CRC_FN: fn(u32) -> u32 = default_crc;

#[entrypoint]
pub fn task_comms(pkt: u32) -> u32 {
    let prev_tag = TASK_TAG.swap(2);
    let xor_f = XorFilter(0xA5A5);
    let add_f = AddFilter(0x1234);
    let filt: &dyn PacketFilter = if (pkt & 1) == 0 { &xor_f } else { &add_f };
    let f_out = apply_filter(black_box(filt), pkt);
    unsafe {
        if pkt == 999 {
            COMMS_CRC_FN = alt_crc;
        }
        let idx = (pkt as usize) & 511;
        let buf = &mut *(&raw mut COMMS_BUF);
        buf[idx] = buf[idx].wrapping_add((f_out & 0xFF) as u8);
        let crc = COMMS_CRC_FN(f_out);
        let acc = shared_accumulate(crc);
        acc.wrapping_add(prev_tag)
            .wrapping_add(buf[idx] as u32)
            .wrapping_add(SHARED_MAILBOX.load())
    }
}

// ---------------------------------------------------------------------------
// 6. Tiny task_led (no 512B buffers, doesn't call shared_accumulate -> tiny frame!)
// ---------------------------------------------------------------------------
static mut LED_BLINKS: u32 = 0;

#[entrypoint(name = "task_led_entry")]
pub fn led_main() -> ! {
    let tag = TASK_TAG.swap(3);
    loop {
        unsafe {
            LED_BLINKS = LED_BLINKS.wrapping_add(1).wrapping_add(tag & 1);
            core::ptr::write_volatile(&raw mut FAKE_UART_DR, LED_BLINKS);
        }
    }
}
