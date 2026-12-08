//! End-to-end Cortex-M33 execution test in QEMU (`mps2-an505`).
//!
//! Builds `examples/qemu-stress/tasks` through `cargo-megabin`,
//! links it with the bare-metal Cortex-M33 runner, boots it in `qemu-system-arm`,
//! and verifies real runtime static isolation, FPU math, SHA-256 NIST vectors,
//! ChaCha20 round-trip, cyclic & mid-array pointer fixups, `alloc` per-task heaps,
//! `async` futures, and interleaved multi-stack execution.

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
fn qemu_cortex_m33_runtime_execution() {
    let root = workspace_root();
    let qemu_root = root.join("examples/qemu-stress");
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_cargo-megabin"));
    let out_dir = root.join("target/test-out/qemu-m33");
    std::fs::create_dir_all(&out_dir).unwrap();

    let tasks_obj = out_dir.join("qemu_tasks.o");
    let runner_obj = out_dir.join("qemu_runner.o");
    let linked_elf = out_dir.join("qemu_stress.elf");
    let manifest = out_dir.join("qemu_tasks.json");

    // 1. Build multi-entrypoint tasks via cargo-megabin
    let status = Command::new(&bin)
        .args([
            "--toolchain",
            "nightly",
            "--offline",
            "--manifest-path",
            qemu_root.join("Cargo.toml").to_str().unwrap(),
            "-p",
            "qemu-stress-tasks",
            "--target",
            "thumbv8m.main-none-eabihf",
            "--cpu",
            "cortex-m33",
            "-o",
            tasks_obj.to_str().unwrap(),
            "--manifest",
            manifest.to_str().unwrap(),
            "-v",
        ])
        .status()
        .expect("run cargo-megabin on qemu-stress-tasks");
    assert!(status.success(), "cargo-megabin failed");

    // 2. Build bare-metal Cortex-M33 runner object file
    let runner_status = Command::new("cargo")
        .args([
            "+nightly",
            "rustc",
            "--offline",
            "--manifest-path",
            qemu_root.join("Cargo.toml").to_str().unwrap(),
            "-p",
            "qemu-stress-runner",
            "--release",
            "--target",
            "thumbv8m.main-none-eabihf",
            "--config",
            "profile.release.lto=\"fat\"",
            "--config",
            "profile.release.codegen-units=1",
            "--",
            &format!("--emit=obj={}", runner_obj.display()),
        ])
        .status()
        .expect("build qemu-stress-runner");
    assert!(runner_status.success(), "failed to compile qemu-stress-runner");
    assert!(runner_obj.exists(), "runner object file missing");

    // 3. Link runner.o + qemu_tasks.o + libcompiler_builtins with rust-lld
    let (sysroot, host) = rustc_nightly_sysroot();
    let tools = sysroot.join("lib/rustlib").join(&host).join("bin");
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
            qemu_root.join("runner/mps2_an505.ld").to_str().unwrap(),
            "--gc-sections",
            "-e",
            "Reset",
            runner_obj.to_str().unwrap(),
            tasks_obj.to_str().unwrap(),
            compiler_builtins_rlib.to_str().unwrap(),
            "-o",
            linked_elf.to_str().unwrap(),
        ])
        .output()
        .expect("run rust-lld");
    assert!(
        lld_out.status.success(),
        "rust-lld failed:\n{}",
        String::from_utf8_lossy(&lld_out.stderr)
    );

    // 4. Execute linked Cortex-M33 ELF in QEMU mps2-an505!
    let qemu_out = Command::new("qemu-system-arm")
        .args([
            "-machine",
            "mps2-an505",
            "-cpu",
            "cortex-m33",
            "-nographic",
            "-monitor",
            "none",
            "-semihosting-config",
            "enable=on,target=native",
            "-kernel",
            linked_elf.to_str().unwrap(),
        ])
        .output()
        .expect("spawn qemu-system-arm");

    let stdout = String::from_utf8_lossy(&qemu_out.stdout);
    let stderr = String::from_utf8_lossy(&qemu_out.stderr);
    let combined = format!("{stdout}{stderr}");
    eprintln!("=== QEMU Cortex-M33 Output ===\n{combined}");

    assert!(
        qemu_out.status.success(),
        "QEMU Cortex-M33 test exited with {:?}\noutput:\n{combined}",
        qemu_out.status
    );
    assert!(combined.contains("[PASS] task_sensor"));
    assert!(combined.contains("[PASS] task_crypto"));
    assert!(combined.contains("[PASS] task_comms"));
    assert!(combined.contains("[PASS] task_coop_a <-> task_coop_b"));
    assert!(combined.contains("ALL CORTEX-M33 QEMU TESTS PASSED"));
}
