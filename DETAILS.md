# How It Works

1. Annotate each entrypoint with `#[megabin::entrypoint]` (or `#[entrypoint(name = "...")]`).
2. `cargo-megabin` extracts the merged fat-LTO LLVM bitcode module (including pulled-in `core` / `alloc` / ecosystem crates).
3. The LLVM C-API pass (dynamically loaded from `rustc`'s own `libLLVM`):
   - Reserves register `r9` (`+reserve-r9`) across all defined functions.
   - Runs transitive reachability across calls, vtables, closures, async futures, and constant initializers from each entrypoint. Any indirect call conservatively reaches every address-taken function.
   - Rejects non-entrypoint roots (exported functions, handlers in custom-section tables, `llvm.used`/ctor entries) that reach per-task statics, and shared statics initialized with pointers to per-task statics.
   - Promotes `.rodata` constants that hold pointers to mutable statics into per-entrypoint statics with startup pointer fixups (while preserving pure `.rodata` and function pointer relocations).
   - Packs isolated statics using weighted interval graph coloring so disjoint buffers overlap in `r9` offset space while shared deduplicated code accesses each entrypoint's private copy at the same constant `[r9, #offset]`.
   - Leaves `#[shared_static]`, custom-section (`.mmio`, `.start_block`, `.bi_entries`, `.dma*`, etc.), `--shared <PATTERN>`, and `extern` globals untouched at fixed addresses.
   - Redirects every other reference to an entrypoint (direct calls, function pointers, `extern` declarations) to its wrapper, so it always runs in its own statics frame.
   - Synthesizes an exported C-ABI wrapper for each entrypoint that allocates its exact statics frame (aligned to its strictest static) on its top-level stack, initializes `.bss`/`.data` and static-to-static pointers, points `r9` at the frame, and invokes the body.
   - Emits a single ARM ELF `.o` with per-function `.text.<name>` sections, zero-cost `SHN_ABS` `__megabin_statics_size_<name>` linker symbols, a non-`SHF_ALLOC` `.megabin.meta` JSON metadata section, and an optional `--manifest` JSON file.

## Crates & Examples

- `crates/megabin` — `#![no_std]` crate re-exporting `#[entrypoint]`, `#[shared_static]`, `#[task_tls]`, and `#[derive(TaskShareable)]`, and defining the `TaskShareable` marker trait required for values that cross between tasks.
- `crates/megabin-macros` — Zero-dependency proc-macro crate.
- `crates/cargo-megabin` — CLI driver & LLVM bitcode isolation pass.
- `examples/demo-tasks` — Portable ARMv6-M / v7E-M / v8-M multi-entrypoint example.
- `examples/rp2350-stress` — Multi-crate RP2350 stress firmware (`rp235x-hal`, `rp235x-pac`, `sha2`, `chacha20`, `serde`, `postcard`, `heapless`, `embedded-alloc`, `embassy-futures`).
- `examples/qemu-stress` — Bare-metal Cortex-M33 QEMU (`mps2-an505`) runtime execution test verifying FPU, SHA-256 NIST vectors, ChaCha20, pointer fixups, per-entrypoint heaps, and interleaved multi-stack isolation.

## Running Tests

```sh
cargo test -- --test-threads=1
```

## Sharing values between tasks

Per-task statics, stacks, and heaps (the global allocator is a per-task static too) are only valid inside their own task, and only until its frame is re-initialized. Rust has no notion of this: a `&'static` or `Box` is `Send`, so any value that can carry such a pointer must not reach another task or outlive the frame. `megabin::TaskShareable` marks the types that can't: plain data, atomics of plain data, arrays/tuples/`Option`/cells of those, and function pointers (code is shared). It is required for:

- the type of every `#[shared_static]`,
- entrypoint return types and arguments (for `&T`/`&mut T` arguments, `T`; raw pointer arguments are exempt since using them is already `unsafe`).

Use `#[derive(TaskShareable)]` on non-generic plain-data structs (every field is checked), and `AssertTaskShareable::new` (unsafe) to vouch for a foreign type, e.g. an `AtomicPtr` that only ever holds function pointers. The `critical-section` feature adds an impl for `critical_section::Mutex<T>`. When the macros are re-exported through another crate, pass the path to `megabin` with `crate = path` (or `#[task_shareable(crate = path)]` for the derive). Statics shared via `--shared` or a custom `link_section` bypass this check; megabin still rejects them if their initializer points at a per-task static.
