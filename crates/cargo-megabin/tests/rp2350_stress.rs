//! Deep static, relocation, register-allocation, coloring, deduplication, and
//! `rust-lld` link verification on the multi-crate RP2350 stress firmware.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn rustc_nightly_sysroot() -> (PathBuf, String) {
    let out = Command::new("rustc")
        .args(["+nightly", "--print", "sysroot"])
        .output()
        .expect("rustc +nightly --print sysroot");
    assert!(out.status.success());
    let sysroot = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    let v_out = Command::new("rustc")
        .args(["+nightly", "-vV"])
        .output()
        .expect("rustc +nightly -vV");
    let v_str = String::from_utf8_lossy(&v_out.stdout);
    let host = v_str
        .lines()
        .find_map(|l| l.strip_prefix("host: "))
        .expect("host triple")
        .trim()
        .to_string();
    (sysroot, host)
}

#[test]
fn rp2350_multicrate_stress_audit_and_link() {
    let root = workspace_root();
    let stress_root = root.join("examples/rp2350-stress");
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_cargo-megabin"));
    let out_dir = root.join("target/test-out/rp2350-stress");
    std::fs::create_dir_all(&out_dir).unwrap();

    let obj = out_dir.join("rp2350_stress.o");
    let asm = out_dir.join("rp2350_stress.s");
    let ir = out_dir.join("rp2350_stress.ll");
    let manifest = out_dir.join("rp2350_stress.json");
    let linked_elf = out_dir.join("rp2350_stress.elf");

    let status = Command::new(&bin)
        .args([
            "--toolchain",
            "nightly",
            "--offline",
            "--manifest-path",
            stress_root.join("Cargo.toml").to_str().unwrap(),
            "-p",
            "rp2350-stress-firmware",
            "--target",
            "thumbv8m.main-none-eabihf",
            "--cpu",
            "cortex-m33",
            "--shared",
            "*LOCK_OWNER*",
            "-o",
            obj.to_str().unwrap(),
            "--emit-asm",
            asm.to_str().unwrap(),
            "--emit-ir",
            ir.to_str().unwrap(),
            "--manifest",
            manifest.to_str().unwrap(),
            "-v",
        ])
        .status()
        .expect("run cargo-megabin");
    assert!(status.success(), "megabin failed on rp2350-stress");

    let (sysroot, host) = rustc_nightly_sysroot();
    let tools = sysroot.join("lib/rustlib").join(&host).join("bin");

    // -----------------------------------------------------------------------
    // 1. Exported symbol check: all 5 entrypoints present as global T symbols
    // -----------------------------------------------------------------------
    let nm_out = Command::new(tools.join("llvm-nm"))
        .args(["--defined-only", "--extern-only", obj.to_str().unwrap()])
        .output()
        .expect("llvm-nm");
    assert!(nm_out.status.success());
    let nm_str = String::from_utf8_lossy(&nm_out.stdout);
    let globals: HashSet<&str> = nm_str
        .lines()
        .filter_map(|l| l.split_whitespace().last())
        .collect();
    for expected in [
        "task_sensor",
        "task_crypto",
        "task_comms",
        "task_storage",
        "task_supervisor_entry",
    ] {
        assert!(
            globals.contains(expected),
            "missing exported entrypoint `{expected}` in:\n{nm_str}"
        );
    }

    // -----------------------------------------------------------------------
    // 2. Section audit: ZERO leftover .data/.bss, custom RP2350 sections kept,
    //    per-function .text.<name> sections emitted
    // -----------------------------------------------------------------------
    let ro_out = Command::new(tools.join("llvm-readobj"))
        .args(["--sections", obj.to_str().unwrap()])
        .output()
        .expect("llvm-readobj --sections");
    assert!(ro_out.status.success());
    let ro_str = String::from_utf8_lossy(&ro_out.stdout);

    for must_have in [
        ".start_block",
        ".bi_entries",
        ".dma_shared",
        ".megabin.shared",
        ".text.task_sensor",
        ".text.task_crypto",
        ".text.task_comms",
        ".text.task_storage",
        ".text.task_supervisor_entry",
    ] {
        assert!(
            ro_str.contains(must_have),
            "expected section `{must_have}` missing from ELF"
        );
    }

    let mut text_sections = 0usize;
    for line in ro_str.lines() {
        if let Some(rest) = line.trim().strip_prefix("Name: ") {
            let sec = rest.split_whitespace().next().unwrap_or("");
            if sec.starts_with(".text.") {
                text_sections += 1;
            }
            assert!(
                sec != ".bss"
                    && !sec.starts_with(".bss.")
                    && sec != ".data"
                    && !sec.starts_with(".data."),
                "unexpected leftover writable section `{sec}`!"
            );
        }
    }
    assert!(
        text_sections >= 15,
        "expected many per-function .text.* sections, got only {text_sections}"
    );

    // -----------------------------------------------------------------------
    // 3. Disassembly r9 audit across EVERY function (including sha2, chacha20,
    //    postcard, embedded-alloc, embassy-futures, core::fmt!)
    // -----------------------------------------------------------------------
    let asm_str = std::fs::read_to_string(&asm).unwrap();
    for (lineno, line) in asm_str.lines().enumerate() {
        let t = line.trim();
        if t.starts_with('.') || t.starts_with('@') || t.ends_with(':') {
            continue;
        }
        let has_r9_reg = t
            .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
            .any(|tok| tok == "r9");
        if has_r9_reg {
            assert!(
                t.starts_with("mov\t") || t.starts_with("mov "),
                "unexpected r9 use at line {}: `{t}`",
                lineno + 1
            );
        }
    }

    // -----------------------------------------------------------------------
    // 4. Deduplication check: shared library routines appear ONCE
    // -----------------------------------------------------------------------
    let mut sha_defs = 0usize;
    let mut log_defs = 0usize;
    for line in asm_str.lines() {
        if line.contains(".type\t") && line.contains(",%function") {
            if line.contains("compute_sha256_shared") {
                sha_defs += 1;
            }
            if line.contains("9log_event") {
                log_defs += 1;
            }
        }
    }
    assert_eq!(sha_defs, 1, "compute_sha256_shared should be deduplicated to 1 definition");
    assert_eq!(log_defs, 1, "stress_ipc::log_event should be deduplicated to 1 definition");

    // -----------------------------------------------------------------------
    // 5. Manifest & graph-coloring audit
    // -----------------------------------------------------------------------
    let m_str = std::fs::read_to_string(&manifest).unwrap();
    // Extract statics_bytes per entrypoint
    let mut ep_sizes: BTreeMap<String, u64> = BTreeMap::new();
    for line in m_str.lines() {
        if let Some(rest) = line.trim().strip_prefix("{ \"name\": \"") {
            if let Some((name, after)) = rest.split_once("\", \"statics_bytes\": ") {
                if let Some((num_s, _)) = after.split_once(',') {
                    ep_sizes.insert(name.to_string(), num_s.parse::<u64>().unwrap());
                }
            }
        }
    }
    assert_eq!(ep_sizes.len(), 5, "expected 5 entrypoints in manifest: {ep_sizes:?}");
    assert!(
        ep_sizes["task_supervisor_entry"] <= 16,
        "task_supervisor_entry should stay tiny (<=16 B), got {} B",
        ep_sizes["task_supervisor_entry"]
    );
    // task_sensor and task_comms do NOT use alloc -> must be smaller than task_crypto/task_storage (which have 2KB heap + 4KB buf)
    assert!(
        ep_sizes["task_sensor"] < 3000,
        "task_sensor should not pay for HEAP or 4KB buffers, got {} B",
        ep_sizes["task_sensor"]
    );
    assert!(
        ep_sizes["task_comms"] < 3000,
        "task_comms should not pay for HEAP or 4KB buffers, got {} B",
        ep_sizes["task_comms"]
    );

    // -----------------------------------------------------------------------
    // 6. Real RP2350 link with rust-lld + libcompiler_builtins
    // -----------------------------------------------------------------------
    let target_lib_dir = sysroot.join("lib/rustlib/thumbv8m.main-none-eabihf/lib");
    let compiler_builtins_rlib = std::fs::read_dir(&target_lib_dir)
        .expect("read target rustlib")
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            p.file_name()
                .map(|n| {
                    let s = n.to_string_lossy();
                    s.starts_with("libcompiler_builtins-") && s.ends_with(".rlib")
                })
                .unwrap_or(false)
        })
        .expect("find libcompiler_builtins*.rlib");

    let lld_out = Command::new(tools.join("rust-lld"))
        .args([
            "-flavor",
            "gnu",
            "-T",
            stress_root.join("firmware/rp2350.ld").to_str().unwrap(),
            "--gc-sections",
            "-u",
            "task_sensor",
            "-u",
            "task_crypto",
            "-u",
            "task_comms",
            "-u",
            "task_storage",
            "-u",
            "task_supervisor_entry",
            "-e",
            "task_supervisor_entry",
            obj.to_str().unwrap(),
            compiler_builtins_rlib.to_str().unwrap(),
            "-o",
            linked_elf.to_str().unwrap(),
        ])
        .output()
        .expect("run rust-lld");
    assert!(
        lld_out.status.success(),
        "rust-lld link failed!\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&lld_out.stdout),
        String::from_utf8_lossy(&lld_out.stderr)
    );

    // Verify linked ELF has zero .data/.bss AND exact linker-script-computed stack sizes!
    let size_out = Command::new(tools.join("llvm-size"))
        .args(["-A", linked_elf.to_str().unwrap()])
        .output()
        .expect("llvm-size");
    assert!(size_out.status.success());
    let size_str = String::from_utf8_lossy(&size_out.stdout);
    eprintln!("=== Linked RP2350 ELF Section Sizes ===\n{size_str}");
    let mut stack_sensor_sz = None;
    let mut stack_sup_sz = None;
    for line in size_str.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(sec), Some(sz)) = (parts.next(), parts.next()) {
            if sec == ".data" || sec == ".bss" {
                assert_eq!(sz, "0", "linked RP2350 ELF has non-empty {sec}: {line}");
            }
            if sec == ".stack_sensor" {
                stack_sensor_sz = Some(sz.parse::<u64>().unwrap());
            }
            if sec == ".stack_supervisor" {
                stack_sup_sz = Some(sz.parse::<u64>().unwrap());
            }
        }
    }
    let expected_sensor_stack = (1024 + ep_sizes["task_sensor"] + 31) & !31;
    let expected_sup_stack = (512 + ep_sizes["task_supervisor_entry"] + 31) & !31;
    assert_eq!(
        stack_sensor_sz,
        Some(expected_sensor_stack),
        "linker script .stack_sensor mismatch"
    );
    assert_eq!(
        stack_sup_sz,
        Some(expected_sup_stack),
        "linker script .stack_supervisor mismatch"
    );

    // Verify embedded non-ALLOC .megabin.meta matches --manifest JSON byte-for-byte
    let dumped_meta = out_dir.join("dumped_meta.json");
    let objcopy = Command::new(tools.join("llvm-objcopy"))
        .args([
            &format!("--dump-section=.megabin.meta={}", dumped_meta.display()),
            obj.to_str().unwrap(),
        ])
        .output()
        .expect("llvm-objcopy");
    assert!(objcopy.status.success());
    assert_eq!(
        std::fs::read_to_string(&dumped_meta).unwrap(),
        m_str,
        "embedded .megabin.meta did not match sidecar manifest"
    );
}
