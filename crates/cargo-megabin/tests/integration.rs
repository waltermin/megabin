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

fn llvm_tools_bin() -> PathBuf {
    let out = Command::new("rustc")
        .args(["+nightly", "--print", "sysroot"])
        .output()
        .expect("rustc +nightly --print sysroot");
    assert!(out.status.success());
    let sysroot = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    let host_out = Command::new("rustc")
        .args(["+nightly", "-vV"])
        .output()
        .expect("rustc +nightly -vV");
    let v_str = String::from_utf8_lossy(&host_out.stdout);
    let host = v_str
        .lines()
        .find_map(|l| l.strip_prefix("host: "))
        .expect("host triple")
        .trim();
    sysroot.join("lib/rustlib").join(host).join("bin")
}

fn verify_target(target: &str, cpu: &str, reserve_prefix: u64) {
    let root = workspace_root();
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_cargo-megabin"));
    let out_dir = root.join("target/test-out").join(format!("{target}_p{reserve_prefix}"));
    std::fs::create_dir_all(&out_dir).unwrap();

    let obj = out_dir.join("demo.o");
    let asm = out_dir.join("demo.s");
    let manifest = out_dir.join("demo.json");

    let status = Command::new(&bin)
        .args([
            "--toolchain",
            "nightly",
            "--offline",
            "--manifest-path",
            root.join("examples/demo-tasks/Cargo.toml").to_str().unwrap(),
            "--target",
            target,
            "--cpu",
            cpu,
            "--reserve-prefix",
            &reserve_prefix.to_string(),
            "-o",
            obj.to_str().unwrap(),
            "--emit-asm",
            asm.to_str().unwrap(),
            "--manifest",
            manifest.to_str().unwrap(),
        ])
        .status()
        .expect("run cargo-megabin");
    assert!(status.success(), "megabin failed for {target}");

    let tools = llvm_tools_bin();

    // 1. Verify exported T symbols (entrypoints) and A symbols (SHN_ABS statics sizes).
    let nm_out = Command::new(tools.join("llvm-nm"))
        .args(["--defined-only", "--extern-only", obj.to_str().unwrap()])
        .output()
        .expect("llvm-nm");
    assert!(nm_out.status.success());
    let nm_str = String::from_utf8_lossy(&nm_out.stdout);
    let mut text_exports: Vec<&str> = Vec::new();
    let mut abs_exports: std::collections::BTreeMap<&str, u64> = std::collections::BTreeMap::new();
    for line in nm_str.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() == 3 {
            let val = u64::from_str_radix(parts[0], 16).unwrap();
            match parts[1] {
                "T" => text_exports.push(parts[2]),
                "A" => {
                    abs_exports.insert(parts[2], val);
                }
                other => panic!("unexpected exported symbol kind `{other}`: {line}"),
            }
        }
    }
    text_exports.sort();
    assert_eq!(
        text_exports,
        vec!["task_comms", "task_led_entry", "task_sensor"],
        "unexpected global function exports for {target}: {nm_str}"
    );
    let expected_led = (reserve_prefix + 8 + 7) & !7;
    assert_eq!(
        abs_exports.get("__megabin_statics_size_task_led_entry"),
        Some(&expected_led),
        "unexpected SHN_ABS size for task_led_entry: {abs_exports:?}"
    );
    assert!(abs_exports.contains_key("__megabin_statics_size_task_comms"));
    assert!(abs_exports.contains_key("__megabin_statics_size_task_sensor"));

    // 1b. Verify embedded non-ALLOC `.megabin.meta` matches `--manifest` byte-for-byte.
    let dumped_meta = out_dir.join("dumped_meta.json");
    let objcopy = Command::new(tools.join("llvm-objcopy"))
        .args([
            &format!("--dump-section=.megabin.meta={}", dumped_meta.display()),
            obj.to_str().unwrap(),
        ])
        .output()
        .expect("llvm-objcopy");
    assert!(
        objcopy.status.success(),
        "failed to dump .megabin.meta: {}",
        String::from_utf8_lossy(&objcopy.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&dumped_meta).unwrap(),
        std::fs::read_to_string(&manifest).unwrap(),
        "embedded .megabin.meta does not match --manifest JSON"
    );

    // 2. Verify per-function sections and ZERO leftover user .data/.bss sections.
    let readobj = Command::new(tools.join("llvm-readobj"))
        .args(["--sections", obj.to_str().unwrap()])
        .output()
        .expect("llvm-readobj");
    assert!(readobj.status.success());
    let ro_str = String::from_utf8_lossy(&readobj.stdout);
    assert!(ro_str.contains(".text.task_comms"), "missing .text.task_comms");
    assert!(ro_str.contains(".text.task_sensor"), "missing .text.task_sensor");
    assert!(ro_str.contains(".text.task_led_entry"), "missing .text.task_led_entry");
    assert!(ro_str.contains(".mmio"), "missing untouched .mmio section");
    assert!(
        ro_str.contains(".megabin.shared"),
        "missing untouched .megabin.shared section"
    );
    for line in ro_str.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Name: ") {
            let sec_name = rest.split_whitespace().next().unwrap_or("");
            assert!(
                sec_name != ".bss"
                    && !sec_name.starts_with(".bss.")
                    && sec_name != ".data"
                    && !sec_name.starts_with(".data."),
                "unexpected leftover writable section `{sec_name}` in {target}"
            );
        }
    }

    // 3. Verify r9 is NEVER pushed/popped or used by the register allocator
    //    (only our `mov rX, r9` / `mov r9, rX` inline asm instructions).
    let asm_str = std::fs::read_to_string(&asm).unwrap();
    for line in asm_str.lines() {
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
                "unexpected r9 instruction in {target}: `{t}`"
            );
        }
    }

    // 4. Verify manifest values: overlap of 512B buffers, tiny task_led_entry, reserve_prefix honored.
    let m_str = std::fs::read_to_string(&manifest).unwrap();
    let expected_led = (reserve_prefix + 8 + 7) & !7;
    assert!(
        m_str.contains(&format!(
            "\"name\": \"task_led_entry\", \"statics_bytes\": {expected_led}"
        )),
        "unexpected task_led_entry size in manifest for {target}:\n{m_str}"
    );
    let buf_offset = |name: &str| -> u64 {
        let key = format!("{name}\", \"offset\": ");
        let rest = &m_str[m_str.find(&key).unwrap_or_else(|| panic!("missing {name}:\n{m_str}")) + key.len()..];
        let (off, rest) = rest.split_once(',').unwrap();
        assert!(rest.starts_with(" \"size\": 512"), "unexpected {name} size:\n{m_str}");
        off.parse().unwrap()
    };
    let sensor_off = buf_offset("SENSOR_BUF");
    assert!(sensor_off >= reserve_prefix + 8, "SENSOR_BUF overlaps prefix/TLS:\n{m_str}");
    assert_eq!(
        sensor_off,
        buf_offset("COMMS_BUF"),
        "expected SENSOR_BUF and COMMS_BUF to overlap:\n{m_str}"
    );
    assert!(
        m_str.contains("\"promoted_rodata\": true"),
        "expected SENSOR_FLAG_TABLE to be promoted from rodata:\n{m_str}"
    );
}

#[test]
fn megabin_armv8m_cortex_m33() {
    verify_target("thumbv8m.main-none-eabihf", "cortex-m33", 0);
}

#[test]
fn megabin_armv8m_with_reserve_prefix() {
    verify_target("thumbv8m.main-none-eabihf", "cortex-m33", 16);
}

#[test]
fn megabin_armv7em_cortex_m4() {
    verify_target("thumbv7em-none-eabihf", "cortex-m4", 0);
}

#[test]
fn megabin_armv6m_cortex_m0plus() {
    verify_target("thumbv6m-none-eabi", "cortex-m0plus", 0);
}

#[test]
fn megabin_armv8m_dev_profile() {
    let root = workspace_root();
    let out_dir = root.join("target/test-out/thumbv8m-dev");
    let _ = std::fs::create_dir_all(&out_dir);
    let obj = out_dir.join("demo_dev.o");
    let manifest = out_dir.join("demo_dev.json");

    let status = Command::new(env!("CARGO_BIN_EXE_cargo-megabin"))
        .args([
            "--toolchain",
            "nightly",
            "--profile",
            "dev",
            "--manifest-path",
            root.join("examples/demo-tasks/Cargo.toml").to_str().unwrap(),
            "--target",
            "thumbv8m.main-none-eabihf",
            "--cpu",
            "cortex-m33",
            "--manifest",
            manifest.to_str().unwrap(),
            "-o",
            obj.to_str().unwrap(),
        ])
        .status()
        .expect("failed to invoke cargo-megabin with --profile dev");
    assert!(status.success(), "cargo-megabin --profile dev failed");
    assert!(obj.exists(), "expected dev object file at {}", obj.display());
    let m_str = std::fs::read_to_string(&manifest).unwrap();
    assert!(
        m_str.contains("\"name\": \"task_led_entry\""),
        "unexpected dev manifest:\n{m_str}"
    );
}
