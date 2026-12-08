//! Regression tests for soundness checks, driven by the feature-gated
//! `tests/fixtures/soundness` crate (one Cargo feature per scenario).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fixture_manifest() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/soundness/Cargo.toml")
}

struct Run {
    output: Output,
    stderr: String,
    ir: String,
    manifest: String,
}

fn run_fixture(feature: &str, target: &str, cpu: &str) -> Run {
    run_fixture_with(feature, target, cpu, &[])
}

/// Runs from the workspace root with *relative* output paths, which also covers
/// cargo mode resolving `-o` correctly while `rustc` runs elsewhere.
fn run_fixture_with(feature: &str, target: &str, cpu: &str, extra: &[&str]) -> Run {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap();
    let rel_dir = PathBuf::from("target/test-out/soundness").join(format!("{feature}_{target}"));
    std::fs::create_dir_all(root.join(&rel_dir)).unwrap();
    let ir = rel_dir.join("out.ll");
    let manifest = rel_dir.join("out.json");
    let _ = std::fs::remove_file(root.join(&ir));
    let _ = std::fs::remove_file(root.join(&manifest));

    let output = Command::new(env!("CARGO_BIN_EXE_cargo-megabin"))
        .current_dir(root)
        .args(["--toolchain", "nightly", "--offline", "--manifest-path"])
        .arg(fixture_manifest())
        .args(["--target", target, "--cpu", cpu, "--features", feature, "-o"])
        .arg(rel_dir.join("out.o"))
        .arg("--emit-ir")
        .arg(&ir)
        .arg("--manifest")
        .arg(&manifest)
        .args(extra)
        .output()
        .expect("run cargo-megabin");
    Run {
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        ir: std::fs::read_to_string(root.join(&ir)).unwrap_or_default(),
        manifest: std::fs::read_to_string(root.join(&manifest)).unwrap_or_default(),
        output,
    }
}

fn run_v8m(feature: &str) -> Run {
    run_fixture(feature, "thumbv8m.main-none-eabihf", "cortex-m33")
}

/// Task names listed for the placement of the static whose name ends in `suffix`.
fn placement_tasks(manifest: &str, suffix: &str) -> String {
    let line = manifest
        .lines()
        .find(|l| l.contains(&format!("{suffix}\", \"offset\"")))
        .unwrap_or_else(|| panic!("no placement for {suffix}:\n{manifest}"));
    line.split("\"tasks\": [").nth(1).unwrap().split(']').next().unwrap().to_string()
}

#[test]
fn exported_non_entrypoint_cannot_use_per_task_static() {
    let r = run_v8m("root_isolated");
    assert!(!r.output.status.success(), "expected failure:\n{}", r.stderr);
    assert!(
        r.stderr.contains("`TIMER0_IRQ` (exported symbol) can run outside any entrypoint")
            && r.stderr.contains("ISR_COUNT"),
        "unexpected error:\n{}",
        r.stderr
    );
}

#[test]
fn exported_non_entrypoint_may_use_shared_static() {
    let r = run_v8m("root_shared");
    assert!(r.output.status.success(), "{}", r.stderr);
    assert!(
        !r.ir.contains("atomicrmw add ptr null"),
        "shared static access was nulled:\n{}",
        r.ir
    );
}

#[test]
fn shared_static_cannot_point_at_per_task_static() {
    let r = run_v8m("shared_ptr");
    assert!(!r.output.status.success(), "expected failure:\n{}", r.stderr);
    assert!(
        r.stderr.contains("SHARED_PTR") && r.stderr.contains("PRIVATE"),
        "unexpected error:\n{}",
        r.stderr
    );
}

#[test]
fn indirect_callee_statics_are_placed_in_calling_task() {
    let r = run_v8m("indirect_callback");
    assert!(r.output.status.success(), "{}", r.stderr);
    let tasks = placement_tasks(&r.manifest, "CB_STATE");
    assert!(
        tasks.contains("task_a") && tasks.contains("task_b"),
        "CB_STATE must be in both tasks, got [{tasks}]"
    );
}

#[test]
fn over_aligned_static_gets_aligned_frame() {
    for (target, cpu) in [
        ("thumbv8m.main-none-eabihf", "cortex-m33"),
        ("thumbv6m-none-eabi", "cortex-m0plus"),
    ] {
        let r = run_fixture("aligned", target, cpu);
        assert!(r.output.status.success(), "{target}: {}", r.stderr);
        assert!(
            r.ir.contains("%task.statics = alloca [40 x i8], align 32"),
            "{target}: statics frame not 32-byte aligned:\n{}",
            r.ir
        );
        // 40-byte frame + up to 24 bytes of padding to realign an 8-aligned stack.
        assert!(
            r.manifest.contains("\"name\": \"task_a\", \"statics_bytes\": 64,"),
            "{target}: statics_bytes must include realignment slack:\n{}",
            r.manifest
        );
        assert!(
            r.manifest.contains("\"statics_align\": 32"),
            "{target}: manifest missing statics_align:\n{}",
            r.manifest
        );
    }
}

#[test]
fn r9_clobber_in_inline_asm_warns() {
    let r = run_v8m("r9_clobber");
    assert!(r.output.status.success(), "{}", r.stderr);
    assert!(
        r.stderr.contains("declares `r9` as an output/clobber"),
        "missing r9 warning:\n{}",
        r.stderr
    );
}

#[test]
fn calls_to_entrypoints_go_through_their_wrapper() {
    let r = run_v8m("entry_call");
    assert!(r.output.status.success(), "{}", r.stderr);
    // Only the wrapper may call the body; everything else (direct call,
    // `extern "C"` declaration, function-pointer table) targets the wrapper.
    assert_eq!(r.ir.matches("@__megabin_body__task_c(").count(), 2, "{}", r.ir);
    assert!(r.ir.contains("call noundef i32 @task_c()"), "{}", r.ir);
    assert!(r.ir.contains("constant ptr @task_c"), "{}", r.ir);
    assert!(!r.ir.contains("task_c.1"), "wrapper was renamed:\n{}", r.ir);
    assert_eq!(placement_tasks(&r.manifest, "B_ONLY"), "\"task_c\"");
}

#[test]
fn unaligned_pointer_fixup_store_is_not_overaligned() {
    let r = run_v8m("packed_fixup");
    assert!(r.output.status.success(), "{}", r.stderr);
    assert!(r.manifest.contains("\"ptr_fixups\": 1"), "{}", r.manifest);
    assert!(
        r.ir.lines().any(|l| l.trim_start().starts_with("store ptr") && l.ends_with("align 1")),
        "expected an align-1 pointer fixup store:\n{}",
        r.ir
    );
}

#[test]
fn tls_initializer_targets_exist_in_every_task() {
    let r = run_v8m("tls_ptr");
    assert!(r.output.status.success(), "{}", r.stderr);
    assert_eq!(placement_tasks(&r.manifest, "TLS_TARGET"), "\"task_a\", \"task_b\"");
}

#[test]
fn wrapper_preserves_calling_convention_and_abi_attributes() {
    let r = run_v8m("abi");
    assert!(r.output.status.success(), "{}", r.stderr);
    for needle in [
        "define arm_aapcscc float @task_aapcs(",
        "call arm_aapcscc float @__megabin_body__task_aapcs(",
        "define zeroext i1 @task_bool(i1 zeroext %0)",
        "call zeroext i1 @__megabin_body__task_bool(i1 zeroext %0)",
    ] {
        assert!(r.ir.contains(needle), "missing `{needle}`:\n{}", r.ir);
    }
}

#[test]
fn entrypoint_name_conflict_is_an_error() {
    let r = run_v8m("name_conflict");
    assert!(!r.output.status.success(), "expected failure:\n{}", r.stderr);
    assert!(r.stderr.contains("entrypoint symbol `task_dup` conflicts"), "{}", r.stderr);
}

#[test]
fn shared_pattern_matches_demangled_names_and_warns_when_unused() {
    let r = run_fixture_with(
        "root_isolated",
        "thumbv8m.main-none-eabihf",
        "cortex-m33",
        &["--shared", "ISR_COUNT", "--shared", "soundness_fixture::TASK_STATE", "--shared", "NO_SUCH_STATIC"],
    );
    // `ISR_COUNT` (last segment) is now shared, so the exported ISR is allowed.
    assert!(r.output.status.success(), "{}", r.stderr);
    assert!(!r.manifest.contains("ISR_COUNT"), "{}", r.manifest);
    assert!(!r.manifest.contains("TASK_STATE"), "{}", r.manifest);
    assert!(r.stderr.contains("`--shared NO_SUCH_STATIC` did not match any static"), "{}", r.stderr);
    assert!(!r.stderr.contains("`--shared ISR_COUNT` did not match"), "{}", r.stderr);
}

const NOT_SHAREABLE: &str = "may carry pointers into task-local memory, so it cannot be shared between megabin tasks";

#[test]
fn shared_static_type_must_be_task_shareable() {
    let r = run_v8m("reject_shared_ptr_type");
    assert!(!r.output.status.success(), "expected compile failure:\n{}", r.stderr);
    assert!(r.stderr.contains(NOT_SHAREABLE) && r.stderr.contains("Atomic<*mut u32>"), "{}", r.stderr);
}

#[test]
fn entrypoint_return_type_must_be_task_shareable() {
    let r = run_v8m("reject_entry_ret");
    assert!(!r.output.status.success(), "expected compile failure:\n{}", r.stderr);
    assert!(r.stderr.contains(NOT_SHAREABLE), "{}", r.stderr);
}

#[test]
fn entrypoint_reference_argument_must_point_at_task_shareable() {
    let r = run_v8m("reject_entry_arg");
    assert!(!r.output.status.success(), "expected compile failure:\n{}", r.stderr);
    assert!(r.stderr.contains(NOT_SHAREABLE), "{}", r.stderr);
}

#[test]
fn derived_and_builtin_shareable_types_are_accepted() {
    for (target, cpu) in [
        ("thumbv8m.main-none-eabihf", "cortex-m33"),
        ("thumbv6m-none-eabi", "cortex-m0plus"),
    ] {
        let r = run_fixture("accept_shareable", target, cpu);
        assert!(r.output.status.success(), "{target}: {}", r.stderr);
        assert!(!r.manifest.contains("MAILBOX"), "MAILBOX must stay shared:\n{}", r.manifest);
    }
}
