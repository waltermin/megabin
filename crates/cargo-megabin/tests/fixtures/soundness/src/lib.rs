//! Fixture for `tests/soundness.rs`: each Cargo feature enables one scenario.
#![no_std]
#![allow(unused)]

use core::hint::black_box;
use core::sync::atomic::{AtomicPtr, AtomicU32, Ordering};
use megabin::{AssertTaskShareable, TaskShareable, entrypoint, shared_static};

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

static TASK_STATE: AtomicU32 = AtomicU32::new(0x1234);

#[entrypoint]
pub fn task_a() -> u32 {
    // load/store rather than fetch_add so the base fixture also builds for ARMv6-M.
    let mut r = TASK_STATE.load(Ordering::Relaxed);
    TASK_STATE.store(black_box(r + 1), Ordering::Relaxed);
    #[cfg(feature = "indirect_callback")]
    {
        r += call_registered();
    }
    #[cfg(feature = "aligned")]
    {
        r += touch_aligned();
    }
    #[cfg(feature = "r9_clobber")]
    {
        r += clobber_r9();
    }
    #[cfg(feature = "entry_call")]
    {
        r += call_other_entrypoints();
    }
    #[cfg(feature = "packed_fixup")]
    {
        r += read_packed();
    }
    #[cfg(feature = "tls_ptr")]
    {
        r += read_tls_ptr();
    }
    r
}

#[entrypoint]
pub fn task_b() -> u32 {
    #[cfg(feature = "indirect_callback")]
    register_callback();
    #[cfg(feature = "shared_ptr")]
    {
        // Keep SHARED_PTR a real mutable global (otherwise LLVM folds it away).
        SHARED_PTR.store(black_box(core::ptr::null_mut()), Ordering::Relaxed);
        return unsafe { (*black_box(SHARED_PTR.load(Ordering::Relaxed))).load(Ordering::Relaxed) };
    }
    #[allow(unreachable_code)]
    black_box(0)
}

// Exported non-entrypoint (e.g. an interrupt handler) touching a per-task static:
// must be rejected.
#[cfg(feature = "root_isolated")]
static ISR_COUNT: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "root_isolated")]
#[unsafe(no_mangle)]
pub extern "C" fn TIMER0_IRQ() {
    ISR_COUNT.fetch_add(1, Ordering::Relaxed);
}

// Same, but the static is shared: allowed.
#[cfg(feature = "root_shared")]
#[shared_static]
static ISR_SHARED_COUNT: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "root_shared")]
#[unsafe(no_mangle)]
pub extern "C" fn TIMER1_IRQ() {
    ISR_SHARED_COUNT.fetch_add(1, Ordering::Relaxed);
}

// Static in a shared section initialized with a pointer to a per-task static:
// must be rejected by the pass (a raw `link_section` bypasses the type check).
#[cfg(feature = "shared_ptr")]
static PRIVATE: AtomicU32 = AtomicU32::new(7);
#[cfg(feature = "shared_ptr")]
#[unsafe(link_section = ".megabin.shared")]
static SHARED_PTR: AtomicPtr<AtomicU32> = AtomicPtr::new(&PRIVATE as *const _ as *mut _);

// Callback registered by task_b through shared memory and invoked by task_a:
// CB_STATE must be laid out in task_a's frame too.
#[cfg(feature = "indirect_callback")]
static CB_STATE: AtomicU32 = AtomicU32::new(0);
#[cfg(feature = "indirect_callback")]
#[inline(never)]
fn callback() -> u32 {
    CB_STATE.fetch_add(1, Ordering::Relaxed)
}
// Only ever holds function (code) pointers, which every task shares.
#[cfg(feature = "indirect_callback")]
#[shared_static]
static CALLBACK: AssertTaskShareable<AtomicPtr<()>> =
    unsafe { AssertTaskShareable::new(AtomicPtr::new(core::ptr::null_mut())) };
#[cfg(feature = "indirect_callback")]
fn register_callback() {
    CALLBACK.store(black_box(callback as *mut ()), Ordering::Relaxed);
}
#[cfg(feature = "indirect_callback")]
fn call_registered() -> u32 {
    let f = CALLBACK.load(Ordering::Relaxed);
    if f.is_null() {
        return 0;
    }
    let f: fn() -> u32 = unsafe { core::mem::transmute(f) };
    f()
}

// Over-aligned static: the statics frame must honor its alignment.
#[cfg(feature = "aligned")]
#[repr(C, align(32))]
struct Aligned([u32; 8]);
#[cfg(feature = "aligned")]
static mut ALIGNED: Aligned = Aligned([1; 8]);
#[cfg(feature = "aligned")]
fn touch_aligned() -> u32 {
    let p = black_box(&raw mut ALIGNED);
    unsafe { (*p).0[0] }
}

// Inline asm declaring r9 as clobbered: must warn.
#[cfg(feature = "r9_clobber")]
fn clobber_r9() -> u32 {
    unsafe { core::arch::asm!("movs {t}, #0", "mov r9, {t}", t = out(reg) _, out("r9") _) };
    0
}

// Calling another entrypoint directly, through a function-pointer table, and
// through an `extern "C"` declaration: all must go through its wrapper.
#[cfg(feature = "entry_call")]
static B_ONLY: AtomicU32 = AtomicU32::new(5);
#[cfg(feature = "entry_call")]
#[entrypoint]
pub fn task_c() -> u32 {
    B_ONLY.fetch_add(1, Ordering::Relaxed)
}
#[cfg(feature = "entry_call")]
static TASK_TABLE: [extern "C" fn() -> u32; 1] = [task_c];
#[cfg(feature = "entry_call")]
mod ext {
    unsafe extern "C" {
        pub fn task_c() -> u32;
    }
}
#[cfg(feature = "entry_call")]
fn call_other_entrypoints() -> u32 {
    task_c() + black_box(&TASK_TABLE)[0]() + unsafe { ext::task_c() }
}

// Pointer stored at an unaligned offset of a packed static: its fixup store
// must not claim 4-byte alignment.
#[cfg(feature = "packed_fixup")]
#[repr(C, packed)]
struct Packed {
    tag: u8,
    ptr: &'static AtomicU32,
}
#[cfg(feature = "packed_fixup")]
static mut PACKED: Packed = Packed { tag: 1, ptr: &TASK_STATE };
#[cfg(feature = "packed_fixup")]
fn read_packed() -> u32 {
    let p = black_box(&raw mut PACKED);
    unsafe { (&raw const (*p).ptr).read_unaligned().load(Ordering::Relaxed) }
}

// Task-TLS static pointing at a static no task references directly: the target
// must exist in every task's frame.
#[cfg(feature = "tls_ptr")]
static TLS_TARGET: AtomicU32 = AtomicU32::new(9);
#[cfg(feature = "tls_ptr")]
#[megabin::task_tls]
static TLS_PTR: AtomicPtr<AtomicU32> = AtomicPtr::new(&TLS_TARGET as *const _ as *mut _);
#[cfg(feature = "tls_ptr")]
fn read_tls_ptr() -> u32 {
    TLS_PTR.store(black_box(TLS_PTR.load(Ordering::Relaxed)), Ordering::Relaxed);
    0
}

// Non-C ABIs / extension attributes must carry over to the exported wrapper.
#[cfg(feature = "abi")]
#[entrypoint]
pub extern "aapcs" fn task_aapcs(x: f32) -> f32 {
    x * black_box(2.0)
}
#[cfg(feature = "abi")]
#[entrypoint]
pub fn task_bool(x: bool) -> bool {
    !black_box(x)
}

// Entrypoint whose export name collides with an existing function: error.
#[cfg(feature = "name_conflict")]
#[unsafe(no_mangle)]
pub extern "C" fn task_dup() {}
#[cfg(feature = "name_conflict")]
#[entrypoint(name = "task_dup")]
pub fn other_name() -> u32 {
    black_box(1)
}

// Shared static whose type can carry pointers: must not compile.
#[cfg(feature = "reject_shared_ptr_type")]
#[shared_static]
static LEAKY: AtomicPtr<u32> = AtomicPtr::new(core::ptr::null_mut());

// Entrypoint returning a reference into its (dying) statics frame: must not compile.
#[cfg(feature = "reject_entry_ret")]
#[entrypoint]
pub fn task_ret() -> &'static AtomicU32 {
    &TASK_STATE
}

// Entrypoint that could write a task-local reference into its caller: must not compile.
#[cfg(feature = "reject_entry_arg")]
#[entrypoint]
pub fn task_arg(slot: &mut Option<&'static AtomicU32>) -> u32 {
    *slot = Some(&TASK_STATE);
    0
}

// Accepted: derived plain-data struct (with cfg'd fields), and entrypoint
// arguments that are shareable values, references to them, or raw pointers.
#[cfg(feature = "accept_shareable")]
#[repr(C)]
#[derive(TaskShareable)]
pub struct Mailbox {
    pub seq: AtomicU32,
    #[cfg(target_has_atomic = "32")]
    pub flags: core::sync::atomic::AtomicU16,
    #[cfg(not(target_has_atomic = "32"))]
    pub flags: core::cell::UnsafeCell<u16>,
    handlers: [Option<fn(u32) -> u32>; 2],
    pair: (u8, bool),
}
#[cfg(feature = "accept_shareable")]
unsafe impl Sync for Mailbox {}
#[cfg(feature = "accept_shareable")]
#[shared_static]
static MAILBOX: Mailbox = Mailbox {
    seq: AtomicU32::new(0),
    #[cfg(target_has_atomic = "32")]
    flags: core::sync::atomic::AtomicU16::new(0),
    #[cfg(not(target_has_atomic = "32"))]
    flags: core::cell::UnsafeCell::new(0),
    handlers: [None; 2],
    pair: (0, false),
};
#[cfg(feature = "accept_shareable")]
#[derive(TaskShareable)]
pub struct Unit;
#[cfg(feature = "accept_shareable")]
#[entrypoint]
pub fn task_args(n: u32, out: &mut [u8; 4], raw: *mut u32) -> u32 {
    MAILBOX.seq.store(n, Ordering::Relaxed);
    out[0] = n as u8;
    black_box((raw, Unit));
    n
}
