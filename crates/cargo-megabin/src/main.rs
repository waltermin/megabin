mod cargo_driver;
mod llvm;
#[cfg(windows)]
mod llvm_download;
mod pass;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use cargo_driver::CargoBuildArgs;
use llvm::LlvmApi;
use pass::{PassConfig, PassReport};

fn print_usage() {
    eprintln!(
        "\
megabin — Whole-program multi-entrypoint static isolator for Cortex-M

USAGE:
  # Cargo mode (builds crate with fat-LTO and emits isolated .o):
  cargo megabin --target <TRIPLE> -o <OUT.o> [OPTIONS]

  # Direct bitcode mode (works with Rust, C/Clang, Zig merged .bc):
  cargo-megabin --input <IN.bc> -o <OUT.o> [OPTIONS]

OPTIONS:
  --input <FILE.bc>         Process an existing LLVM bitcode file directly
  -o, --output <FILE.o>     Output ELF relocatable object file (required)
  --manifest <FILE.json>    Write JSON manifest with per-entrypoint statics sizes & layout
  --target <TRIPLE>         Target triple for cargo mode (e.g. thumbv8m.main-none-eabihf,
                            thumbv7em-none-eabihf, thumbv6m-none-eabi)
  --cpu <CPU>               Target CPU (e.g. cortex-m33, cortex-m4, cortex-m0plus)
  --toolchain <NAME>        Rustup toolchain to use (e.g. nightly, stable)
  --manifest-path <PATH>    Path to Cargo.toml (cargo mode)
  -p, --package <NAME>      Package to build (cargo mode)
  --profile <NAME>          Cargo profile (default: release)
  --features <LIST>         Cargo features
  --no-default-features     Disable default Cargo features
  --offline                 Pass --offline to cargo
  --build-std <CRATES>      Pass -Z build-std=<CRATES> to cargo (requires nightly)
  --entry <SYMBOL>          Additional entrypoint symbol name (repeatable)
  --shared <PATTERN>        Keep matching static(s) shared/untouched (supports `*` wildcards, repeatable)
  --reserve-prefix <BYTES>  Reserve N bytes at [r9, #0..N) for OS/runtime TLS header (default: 0)
  --emit-ir <FILE.ll>       Dump transformed LLVM IR to file
  --emit-bc <FILE.bc>       Dump transformed LLVM bitcode to file
  --emit-asm <FILE.s>       Dump target assembly to file
  -v, --verbose             Print detailed static layout and placement map
  -h, --help                Show this help"
    );
}

struct Cli {
    input_bc: Option<PathBuf>,
    output_obj: PathBuf,
    manifest_out: Option<PathBuf>,
    target: Option<String>,
    cpu: Option<String>,
    toolchain: Option<String>,
    manifest_path: Option<PathBuf>,
    package: Option<String>,
    profile: String,
    features: Option<String>,
    no_default_features: bool,
    offline: bool,
    build_std: Option<String>,
    extra_entrypoints: Vec<String>,
    shared_patterns: Vec<String>,
    reserve_prefix: u64,
    emit_ir: Option<PathBuf>,
    emit_bc: Option<PathBuf>,
    emit_asm: Option<PathBuf>,
    verbose: bool,
}

fn parse_cli() -> Result<Option<Cli>, String> {
    let mut args = std::env::args().skip(1).peekable();
    // When invoked as `cargo megabin ...`, cargo passes "megabin" as argv[1].
    if args.peek().map(|s| s.as_str()) == Some("megabin") {
        args.next();
    }

    let mut input_bc = None;
    let mut output_obj = None;
    let mut manifest_out = None;
    let mut target = None;
    let mut cpu = None;
    let mut toolchain = None;
    let mut manifest_path = None;
    let mut package = None;
    let mut profile = "release".to_string();
    let mut features = None;
    let mut no_default_features = false;
    let mut offline = false;
    let mut build_std = None;
    let mut extra_entrypoints = Vec::new();
    let mut shared_patterns = Vec::new();
    let mut reserve_prefix = 0u64;
    let mut emit_ir = None;
    let mut emit_bc = None;
    let mut emit_asm = None;
    let mut verbose = false;

    while let Some(arg) = args.next() {
        let mut next_val = |flag: &str| -> Result<String, String> {
            args.next()
                .ok_or_else(|| format!("missing value for `{flag}`"))
        };
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                return Ok(None);
            }
            "--input" => input_bc = Some(PathBuf::from(next_val("--input")?)),
            "-o" | "--output" => output_obj = Some(PathBuf::from(next_val("--output")?)),
            "--manifest" => manifest_out = Some(PathBuf::from(next_val("--manifest")?)),
            "--target" => target = Some(next_val("--target")?),
            "--cpu" => cpu = Some(next_val("--cpu")?),
            "--toolchain" => toolchain = Some(next_val("--toolchain")?),
            "--manifest-path" => manifest_path = Some(PathBuf::from(next_val("--manifest-path")?)),
            "-p" | "--package" => package = Some(next_val("--package")?),
            "--profile" => profile = next_val("--profile")?,
            "--features" => features = Some(next_val("--features")?),
            "--no-default-features" => no_default_features = true,
            "--offline" => offline = true,
            "--build-std" => build_std = Some(next_val("--build-std")?),
            "--entry" => extra_entrypoints.push(next_val("--entry")?),
            "--shared" => shared_patterns.push(next_val("--shared")?),
            "--reserve-prefix" => {
                let raw = next_val("--reserve-prefix")?;
                reserve_prefix = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid integer for --reserve-prefix: `{raw}`"))?;
            }
            "--emit-ir" => emit_ir = Some(PathBuf::from(next_val("--emit-ir")?)),
            "--emit-bc" => emit_bc = Some(PathBuf::from(next_val("--emit-bc")?)),
            "--emit-asm" => emit_asm = Some(PathBuf::from(next_val("--emit-asm")?)),
            "-v" | "--verbose" => verbose = true,
            other => return Err(format!("unknown argument: `{other}` (use --help)")),
        }
    }

    let output_obj = output_obj.ok_or_else(|| "missing required `-o / --output <FILE.o>`".to_string())?;
    if input_bc.is_none() && target.is_none() {
        return Err("specify either `--input <FILE.bc>` or `--target <TRIPLE>` for cargo mode".into());
    }

    Ok(Some(Cli {
        input_bc,
        output_obj,
        manifest_out,
        target,
        cpu,
        toolchain,
        manifest_path,
        package,
        profile,
        features,
        no_default_features,
        offline,
        build_std,
        extra_entrypoints,
        shared_patterns,
        reserve_prefix,
        emit_ir,
        emit_bc,
        emit_asm,
        verbose,
    }))
}

fn write_manifest(path: &Path, report: &PassReport) -> Result<(), String> {
    let s = pass::format_manifest_json(report);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    std::fs::write(path, s)
        .map_err(|e| format!("failed to write manifest {}: {e}", path.display()))
}

fn print_report(report: &PassReport, output_obj: &Path, verbose: bool) {
    println!(
        "megabin: emitted {} ({})",
        output_obj.display(),
        report.target_triple
    );
    println!(
        "  entrypoints ({}):",
        report.entrypoints.len()
    );
    for ep in &report.entrypoints {
        let kind = if ep.noreturn { "noreturn" } else { "returns" };
        println!(
            "    - {:<24} statics = {:>5} B  (init copies: {}, ptr fixups: {}, {})",
            ep.name, ep.statics_bytes, ep.init_copies, ep.ptr_fixups, kind
        );
    }
    if report.naive_total_bytes > 0 {
        let saved = report.naive_total_bytes.saturating_sub(report.colored_total_bytes);
        let pct = (saved as f64 * 100.0) / (report.naive_total_bytes as f64);
        println!(
            "  statics RAM: {} B total across tasks (vs {} B naive, saved {} B / {:.1}%)",
            report.colored_total_bytes, report.naive_total_bytes, saved, pct
        );
    }

    if verbose {
        println!("  colored r9 layout ({} isolated globals):", report.placements.len());
        for p in &report.placements {
            let mut tags = Vec::new();
            if p.is_tls {
                tags.push("tls");
            }
            if p.promoted_rodata {
                tags.push("promoted-rodata");
            }
            let tag_str = if tags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", tags.join(", "))
            };
            println!(
                "    [r9 + {:>4}..{:<4}] ({:>4} B, align {:>2}) {}{}  tasks=[{}]",
                p.offset,
                p.offset + p.size,
                p.size,
                p.align,
                pass::display_name(&p.name),
                tag_str,
                p.tasks.join(", ")
            );
        }
        if !report.untouched_globals.is_empty() {
            println!("  untouched globals (shared / MMIO / extern):");
            for (name, sec) in &report.untouched_globals {
                println!("    - {}  (section: {sec})", pass::display_name(name));
            }
        }
    }
}

fn run() -> Result<(), String> {
    let Some(cli) = parse_cli()? else {
        return Ok(());
    };

    // Determine bitcode input path (either user-supplied or built via cargo)
    let temp_bc;
    let bc_path = if let Some(ref p) = cli.input_bc {
        p.as_path()
    } else {
        // Absolute: `rustc` runs from the target crate's directory, not ours.
        temp_bc = std::path::absolute(&cli.output_obj)
            .map_err(|e| format!("invalid output path {}: {e}", cli.output_obj.display()))?
            .with_extension(format!("megabin.{}.tmp.bc", std::process::id()));
        let build_args = CargoBuildArgs {
            toolchain: cli.toolchain.clone(),
            manifest_path: cli.manifest_path.clone(),
            package: cli.package.clone(),
            target: cli.target.clone().unwrap(),
            profile: cli.profile.clone(),
            features: cli.features.clone(),
            no_default_features: cli.no_default_features,
            offline: cli.offline,
            build_std: cli.build_std.clone(),
        };
        cargo_driver::emit_merged_bitcode(&build_args, &temp_bc)?;
        temp_bc.as_path()
    };

    let lib_path = LlvmApi::find_libllvm(cli.toolchain.as_deref())?;
    let llvm = LlvmApi::load(&lib_path)?;
    llvm.check_version(cli.toolchain.as_deref())?;

    let config = PassConfig {
        reserve_prefix: cli.reserve_prefix,
        extra_entrypoints: cli.extra_entrypoints,
        shared_patterns: cli.shared_patterns,
        cpu: cli.cpu,
        emit_ir: cli.emit_ir,
        emit_bc: cli.emit_bc,
        emit_asm: cli.emit_asm,
    };

    let report = pass::run_pass(&llvm, bc_path, &cli.output_obj, &config)?;

    if cli.input_bc.is_none() {
        let _ = std::fs::remove_file(bc_path);
    }

    if let Some(ref mpath) = cli.manifest_out {
        write_manifest(mpath, &report)?;
    }
    print_report(&report, &cli.output_obj, cli.verbose);
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
