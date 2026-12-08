#![no_std]

use core::arch::{asm, naked_asm};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU32, Ordering};

#[panic_handler]
fn panic(_: &PanicInfo) -> ! {
    sh_puts("PANIC in qemu-stress-runner\n\0");
    sh_exit(1)
}

// ---------------------------------------------------------------------------
// ARM Semihosting (SYS_WRITE0 = 0x04, SYS_EXIT_EXTENDED = 0x20)
// ---------------------------------------------------------------------------
fn sh_puts(s_nul: &str) {
    unsafe {
        let mut r0: u32 = 0x04;
        asm!(
            "bkpt #0xAB",
            inout("r0") r0,
            in("r1") s_nul.as_ptr(),
            options(nostack)
        );
        let _ = r0;
    }
}

fn sh_exit(code: u32) -> ! {
    let args: [u32; 2] = [0x20026, code]; // ADP_Stopped_ApplicationExit
    unsafe {
        asm!(
            "bkpt #0xAB",
            in("r0") 0x20u32,
            in("r1") args.as_ptr(),
            options(noreturn)
        );
    }
}

fn sh_put_hex(mut val: u32) {
    let mut buf = [0u8; 12];
    buf[0] = b'0';
    buf[1] = b'x';
    for i in (0..8).rev() {
        let nib = (val & 0xF) as u8;
        buf[2 + i] = if nib < 10 { b'0' + nib } else { b'a' + (nib - 10) };
        val >>= 4;
    }
    buf[10] = b'\n';
    buf[11] = 0;
    sh_puts(unsafe { core::str::from_utf8_unchecked(&buf) });
}

#[unsafe(no_mangle)]
pub extern "C" fn qemu_fail(code: u32) -> ! {
    sh_puts("FAIL code=");
    sh_put_hex(code);
    sh_exit(1)
}

// ---------------------------------------------------------------------------
// Imported megabin entrypoints & shared statics from qemu_tasks.o
// ---------------------------------------------------------------------------
unsafe extern "C" {
    static __stack_top: u32;
    static mut __sbss: u32;
    static mut __ebss: u32;
    static mut __sdata: u32;
    static mut __edata: u32;
    static __sidata: u32;

    fn task_sensor(raw_temp: f32) -> f32;
    fn task_crypto() -> u32;
    fn task_comms(seq: u32) -> u32;
    fn task_coop_a() -> !;
    fn task_coop_b() -> !;

    static COOP_STATUS: AtomicU32;
    static COOP_R9_A: AtomicU32;
    static COOP_R9_B: AtomicU32;
}

// ---------------------------------------------------------------------------
// Cooperative 2-task context switcher (dedicated 16 KB stacks!)
// ---------------------------------------------------------------------------
#[repr(align(8))]
struct AlignedStack([u8; 16384]);

static mut STACK_A: AlignedStack = AlignedStack([0; 16384]);
static mut STACK_B: AlignedStack = AlignedStack([0; 16384]);

// Slot 0 = runner, 1 = Task A, 2 = Task B
static mut SAVED_SP: [usize; 3] = [0; 3];
static mut CUR_SLOT: usize = 0;
static mut YIELD_STEP: usize = 0;

#[unsafe(naked)]
unsafe extern "C" fn switch_context(old_sp_out: *mut usize, new_sp: usize) {
    naked_asm!(
        "push {{r4-r11, lr}}",
        "str sp, [r0]",
        "mov sp, r1",
        "pop {{r4-r11, pc}}",
    );
}

fn init_task_stack(stack: &mut AlignedStack, entry: unsafe extern "C" fn() -> !) -> usize {
    let top = (stack.0.as_mut_ptr() as usize + stack.0.len()) & !7;
    // Frame popped by `pop {r4-r11, pc}` = 9 words (36 bytes):
    // [r4, r5, r6, r7, r8, r9, r10, r11, pc]
    let sp = top - 36;
    unsafe {
        let words = sp as *mut u32;
        for i in 0..8 {
            words.add(i).write(0);
        }
        // Entry address with Thumb bit (bit 0 = 1)
        words.add(8).write((entry as usize as u32) | 1);
    }
    sp
}

#[unsafe(no_mangle)]
pub extern "C" fn coop_yield() {
    unsafe {
        let from = CUR_SLOT;
        let step = YIELD_STEP;
        YIELD_STEP = step + 1;
        // Schedule:
        //   step 0 (from A): -> B
        //   step 1 (from B): -> A
        //   step 2 (from A): -> B
        //   step 3 (from B): -> Runner (slot 0)
        let to = match step {
            0 => 2,
            1 => 1,
            2 => 2,
            _ => 0,
        };
        CUR_SLOT = to;
        switch_context(&raw mut SAVED_SP[from], SAVED_SP[to]);
    }
}

#[inline(never)]
fn set_r9_sentinel(v: u32) {
    unsafe {
        asm!("mov r9, {}", in(reg) v, options(nomem, nostack));
    }
}

#[inline(never)]
fn get_r9() -> u32 {
    let v: u32;
    unsafe {
        asm!("mov {}, r9", out(reg) v, options(nomem, nostack));
    }
    v
}

// ---------------------------------------------------------------------------
// Vector Table & Reset / Fault Handlers
// ---------------------------------------------------------------------------
#[unsafe(no_mangle)]
pub extern "C" fn fault_handler() -> ! {
    sh_puts("CPU FAULT (HardFault/UsageFault/BusFault)!\n\0");
    sh_exit(1)
}

#[unsafe(no_mangle)]
pub extern "C" fn Reset() -> ! {
    // 1. Enable Cortex-M33 FPU (CP10 & CP11 full access in SCB->CPACR)
    unsafe {
        let cpacr = 0xE000_ED88 as *mut u32;
        cpacr.write_volatile(cpacr.read_volatile() | (0xF << 20));
        asm!("dsb", "isb", options(nomem, nostack));
    }

    // 2. Zero .bss + .megabin.shared and initialize .data
    unsafe {
        let mut p = &raw mut __sbss;
        let end = &raw mut __ebss;
        while p < end {
            p.write_volatile(0);
            p = p.add(1);
        }
        let mut src = &raw const __sidata;
        let mut dst = &raw mut __sdata;
        let dend = &raw mut __edata;
        while dst < dend {
            dst.write_volatile(src.read());
            src = src.add(1);
            dst = dst.add(1);
        }
    }

    sh_puts("=== megabin Cortex-M33 QEMU execution test ===\n\0");

    // -----------------------------------------------------------------------
    // Test 1: task_sensor (FPU f32/f64, mixed .rodata, mid-array GEP fixups)
    // -----------------------------------------------------------------------
    set_r9_sentinel(0xCAFE_BABE);
    let sensor_out = unsafe { task_sensor(20.0_f32) };
    if get_r9() != 0xCAFE_BABE {
        qemu_fail(10);
    }
    if sensor_out != 30.75_f32 {
        qemu_fail(11);
    }
    sh_puts("[PASS] task_sensor (FPU, mid-array GEP fixups, postcard, r9 preserved)\n\0");

    // -----------------------------------------------------------------------
    // Test 2: task_crypto (NIST SHA-256, ChaCha20, cyclic pointers, alloc)
    // -----------------------------------------------------------------------
    set_r9_sentinel(0xDEAD_BEEF);
    let crypto_out = unsafe { task_crypto() };
    if get_r9() != 0xDEAD_BEEF {
        qemu_fail(20);
    }
    if crypto_out != 0xC0DE_0002 {
        qemu_fail(21);
    }
    sh_puts("[PASS] task_crypto (SHA-256 NIST, ChaCha20, cyclic NODE_A<->NODE_B, alloc heap)\n\0");

    // -----------------------------------------------------------------------
    // Test 3: task_comms (embassy-futures async, heapless Queue, dyn Trait)
    // -----------------------------------------------------------------------
    set_r9_sentinel(0x1337_C0DE);
    let comms_out = unsafe { task_comms(77) };
    if get_r9() != 0x1337_C0DE {
        qemu_fail(30);
    }
    if comms_out != 177 {
        qemu_fail(31);
    }
    sh_puts("[PASS] task_comms (embassy-futures async, heapless Queue, dyn Trait, postcard)\n\0");

    // -----------------------------------------------------------------------
    // Test 4: Interleaved multi-stack execution of task_coop_a & task_coop_b
    // -----------------------------------------------------------------------
    unsafe {
        SAVED_SP[1] = init_task_stack(&mut *(&raw mut STACK_A), task_coop_a);
        SAVED_SP[2] = init_task_stack(&mut *(&raw mut STACK_B), task_coop_b);
        CUR_SLOT = 1;
        YIELD_STEP = 0;
        switch_context(&raw mut SAVED_SP[0], SAVED_SP[1]);

        let status = COOP_STATUS.load(Ordering::Acquire);
        if status != 0x3 {
            qemu_fail(40);
        }

        // Verify r9 for Task A lived inside STACK_A, and r9 for Task B lived inside STACK_B!
        let a_lo = (&raw const STACK_A.0) as usize;
        let a_hi = a_lo + 16384;
        let b_lo = (&raw const STACK_B.0) as usize;
        let b_hi = b_lo + 16384;
        let r9_a = COOP_R9_A.load(Ordering::Relaxed) as usize;
        let r9_b = COOP_R9_B.load(Ordering::Relaxed) as usize;
        if !(r9_a >= a_lo && r9_a < a_hi) {
            qemu_fail(41);
        }
        if !(r9_b >= b_lo && r9_b < b_hi) {
            qemu_fail(42);
        }
    }
    sh_puts("[PASS] task_coop_a <-> task_coop_b (interleaved stacks, isolated heaps & statics, shared IPC)\n\0");

    sh_puts("=== ALL CORTEX-M33 QEMU TESTS PASSED ===\n\0");
    sh_exit(0)
}

#[repr(C)]
pub union Vector {
    handler: unsafe extern "C" fn() -> !,
    stack_top: *const u32,
}

unsafe impl Sync for Vector {}

#[unsafe(link_section = ".vector_table")]
#[used]
pub static VECTOR_TABLE: [Vector; 16] = [
    Vector {
        stack_top: &raw const __stack_top,
    },
    Vector { handler: Reset },
    Vector { handler: fault_handler }, // NMI
    Vector { handler: fault_handler }, // HardFault
    Vector { handler: fault_handler }, // MemManage
    Vector { handler: fault_handler }, // BusFault
    Vector { handler: fault_handler }, // UsageFault
    Vector { handler: fault_handler },
    Vector { handler: fault_handler },
    Vector { handler: fault_handler },
    Vector { handler: fault_handler },
    Vector { handler: fault_handler }, // SVCall
    Vector { handler: fault_handler },
    Vector { handler: fault_handler },
    Vector { handler: fault_handler }, // PendSV
    Vector { handler: fault_handler }, // SysTick
];
