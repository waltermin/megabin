# megabin

Compile a Rust library as a single, multi-entrypoint ELF binary. Automatically moves statics onto the stack. Works on all ARM Cortex-M microcontrollers (ARMv6-M, ARMv7-M/v7E-M, ARMv8-M).

## What? Why?

The inspiration for this came from a frustration I had when using the [Hubris RTOS](https://github.com/oxidecomputer/hubris). The default build system compiles each task independently, before gluing them all together to create a single firmware image. This works, and is quite simple, but unfortunately it duplicates large swaths of code across every single task. This includes shared helpers and tools (e.g. for serialization and IPC), and also less intuitive things like Rust's string formatting utilities, which can be [unexpectedly heavy](https://jamesmunns.com/blog/fmt-unreasonably-expensive/). On a large project, these bytes can add up fast.

I realized that I could save a lot of space by compiling all my tasks as a single crate, thereby allowing the compiler to reuse, inline, and deduplicate functions. All I would need to do is map this new mega-binary into every task, and point the kernel at a different entrypoint for each one. Sounds great, right?

It turns out that there are these pesky little things called static variables. If two functions use the same static variable, then the compiler will pick a single arbitrary address for it, and reference it in both functions. This is no good on a system like Hubris, where each task is confined to an isolated block of memory.

So, what megabin does is move every static variable onto the stack. Each task gets its own isolated stack set up for it by the kernel, so this is a convenient place to stow them. At compile time, megabin checks each function marked with `#[megabin::entrypoint]` and tries to figure out every static variable it can reach. Then, it emits a wrapper for each function that allocates a region for static data on the stack, and initializes anything if needed. Finally, it rewrites every instruction that references a static variable to point to that region instead. This means that the kernel (or any other code, for that matter) can call directly into an entrypoint, and as long as the stack is set up and has enough space, everything will work fine!

## Caveats

- megabin *requires* `lto = "fat"` and `codegen-units = 1` (injected automatically in Cargo mode), so the whole program can be analyzed as one LLVM module.
- `r9` is reserved for the base of the current task's statics. Inline asm, naked functions, and foreign code must not clobber it while calling back into megabin code.
- Code that can run without going through an entrypoint (exported functions, interrupt/exception handlers, other entries in custom-section tables) may only use shared statics, since it runs with whatever `r9` its caller has.
- Every entry into an entrypoint starts with freshly initialized statics, so they do not persist across entrypoint returns.
- Library statics are per-task too, e.g. `cortex_m::Peripherals::take()`'s flag or a PAC's `DEVICE_PERIPHERALS`, so each task can take the peripherals once. Mark them `--shared` if your tasks can share one address space and need them global.
- Values that cross between tasks (`#[shared_static]` types, entrypoint arguments and return values) must implement `megabin::TaskShareable`. See [Sharing values between tasks](https://github.com/waltermin/megabin/blob/main/DETAILS.md#sharing-values-between-tasks).
- Shared static sections are not handled by megabin. Your linker script and startup code (or loader) must place them in RAM, initialize them, and make them accessible to every task that needs them.

## Usage

Add `megabin` to your crate:

```toml
[dependencies]
megabin = "0.1"
```

Install `cargo-megabin`, and then:

```
cargo install cargo-megabin
cargo megabin --help
```

`megabin` can either take in an LLVM bitcode file, or it can build a project via Cargo. It outputs an object file where each entrypoint is exported unmangled. It also exports `__megabin_statics_size_<entrypoint>`, for each entrypoint, describing how many bytes of stack its statics take. Additional metadata for JSON in the `.megabin.meta` section.

By default, megabin will only stackify symbols in the `.data.*`, `.bss.*`, and `.rodata.*` sections. All other sections will be left untouched. If you want to force a specific static to be shared, you can do one of the following:
- Annotate it with `#[shared_static]`, which will move it to `.megabin.shared`. Moving to any other section works too, megabin will ignore it.
- Use `--shared <pattern>` on the command line, which will move matching statics to `.megabin.shared.<symbol_name>`. Useful if you don't want to edit the crate itself. A pattern is matched exactly (or as a `*` glob) against the raw symbol name, the demangled path, and the path's last segment.

A C function can be marked as an entrypoint by specifying `__attribute__((used, section(".megabin.entrypoints")))`.

## License

Licensed under either of

 * Apache License, Version 2.0
   ([LICENSE-APACHE](https://github.com/waltermin/megabin/blob/main/LICENSE-APACHE) or http://www.apache.org/licenses/LICENSE-2.0)
 * MIT license
   ([LICENSE-MIT](https://github.com/waltermin/megabin/blob/main/LICENSE-MIT) or http://opensource.org/licenses/MIT)

at your option.

## Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.
