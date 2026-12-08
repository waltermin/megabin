//! Cargo driver that invokes `cargo rustc` with fat-LTO to extract a single
//! whole-program LLVM bitcode module for `megabin`.

use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone)]
pub struct CargoBuildArgs {
    pub toolchain: Option<String>,
    pub manifest_path: Option<PathBuf>,
    pub package: Option<String>,
    pub target: String,
    pub profile: String,
    pub features: Option<String>,
    pub no_default_features: bool,
    pub offline: bool,
    pub build_std: Option<String>,
}

/// Find the workspace root `Cargo.toml` (if any) via `cargo locate-project --workspace`.
fn locate_workspace_manifest(args: &CargoBuildArgs) -> Option<PathBuf> {
    let mut cmd = Command::new("cargo");
    if let Some(tc) = &args.toolchain {
        cmd.arg(format!("+{tc}"));
    }
    cmd.args(["locate-project", "--workspace", "--message-format", "plain"]);
    if let Some(mp) = &args.manifest_path {
        cmd.arg("--manifest-path").arg(mp);
    }
    let out = cmd.output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(PathBuf::from(s))
    }
}

/// Validate that `[profile.<profile>]` (and any inherited profile) in `toml_str` does
/// not explicitly override `lto` or `codegen-units` to values incompatible with `megabin`.
fn validate_profile_toml(toml_str: &str, path_label: &str, profile: &str) -> Result<(), String> {
    let doc: toml::Table = toml_str
        .parse()
        .map_err(|e| format!("failed to parse {path_label}: {e}"))?;
    let Some(profiles) = doc.get("profile").and_then(|v| v.as_table()) else {
        return Ok(());
    };

    // Walk profile -> inherits chain (bounded to avoid cycles)
    let mut cur_name = profile.to_string();
    let mut checked_lto = false;
    let mut checked_cgu = false;
    for _ in 0..8 {
        let Some(prof) = profiles.get(&cur_name).and_then(|v| v.as_table()) else {
            break;
        };

        if !checked_lto {
            if let Some(lto_val) = prof.get("lto") {
                checked_lto = true;
                let ok = match lto_val {
                    toml::Value::Boolean(true) => true,
                    toml::Value::String(s) if s == "fat" => true,
                    _ => false,
                };
                if !ok {
                    return Err(format!(
                        "`[profile.{cur_name}].lto = {lto_val}` in {path_label} conflicts with megabin \
                         (megabin requires `lto = \"fat\"` and injects it automatically; remove this setting)"
                    ));
                }
            }
        }

        if !checked_cgu {
            if let Some(cgu_val) = prof.get("codegen-units") {
                checked_cgu = true;
                let ok = matches!(cgu_val, toml::Value::Integer(1));
                if !ok {
                    return Err(format!(
                        "`[profile.{cur_name}].codegen-units = {cgu_val}` in {path_label} conflicts with megabin \
                         (megabin requires `codegen-units = 1` and injects it automatically; remove this setting)"
                    ));
                }
            }
        }

        if checked_lto && checked_cgu {
            break;
        }
        match prof.get("inherits").and_then(|v| v.as_str()) {
            Some(parent) if parent != cur_name => cur_name = parent.to_string(),
            _ => break,
        }
    }
    Ok(())
}

fn validate_manifests(args: &CargoBuildArgs) -> Result<(), String> {
    let mut paths: Vec<PathBuf> = Vec::new();
    if let Some(mp) = &args.manifest_path {
        paths.push(mp.clone());
    } else if Path::new("Cargo.toml").exists() {
        paths.push(PathBuf::from("Cargo.toml"));
    }
    if let Some(ws) = locate_workspace_manifest(args) {
        let ws_canon = ws.canonicalize().unwrap_or(ws);
        let already = paths
            .iter()
            .any(|p| p.canonicalize().unwrap_or_else(|_| p.clone()) == ws_canon);
        if !already {
            paths.push(ws_canon);
        }
    }

    for p in paths {
        let src = std::fs::read_to_string(&p)
            .map_err(|e| format!("failed to read {}: {e}", p.display()))?;
        validate_profile_toml(&src, &p.display().to_string(), &args.profile)?;
    }
    Ok(())
}

/// Runs `cargo rustc` to emit a single merged fat-LTO bitcode file at `bc_out`.
pub fn emit_merged_bitcode(args: &CargoBuildArgs, bc_out: &Path) -> Result<(), String> {
    validate_manifests(args)?;

    if let Some(parent) = bc_out.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
        }
    }

    let mut cmd = Command::new("cargo");
    if let Some(tc) = &args.toolchain {
        cmd.arg(format!("+{tc}"));
    }
    cmd.arg("rustc");
    cmd.args(["--lib", "--crate-type", "staticlib"]);

    if let Some(mp) = &args.manifest_path {
        cmd.arg("--manifest-path").arg(mp);
    }
    if let Some(pkg) = &args.package {
        cmd.arg("-p").arg(pkg);
    }
    if args.profile == "release" {
        cmd.arg("--release");
    } else if args.profile != "dev" {
        cmd.arg("--profile").arg(&args.profile);
    }
    cmd.arg("--target").arg(&args.target);

    // Inject required fat LTO + single codegen unit through Cargo config so both
    // `dev`, `release`, and custom profiles embed bitcode across all dependencies
    // without requiring users to duplicate these settings in Cargo.toml.
    cmd.arg("--config")
        .arg(format!("profile.{}.lto=\"fat\"", args.profile));
    cmd.arg("--config")
        .arg(format!("profile.{}.codegen-units=1", args.profile));

    if let Some(feats) = &args.features {
        cmd.arg("--features").arg(feats);
    }
    if args.no_default_features {
        cmd.arg("--no-default-features");
    }
    if args.offline {
        cmd.arg("--offline");
    }
    if let Some(bs) = &args.build_std {
        cmd.arg("-Z").arg(format!("build-std={bs}"));
    }

    cmd.arg("--");
    cmd.arg(format!("--emit=llvm-bc={}", bc_out.display()));

    let status = cmd
        .status()
        .map_err(|e| format!("failed to spawn `cargo rustc`: {e}"))?;
    if !status.success() {
        return Err(format!("`cargo rustc` exited with status {status}"));
    }
    if !bc_out.exists() {
        return Err(format!(
            "`cargo rustc` succeeded but expected bitcode file was not created: {}",
            bc_out.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_absent_or_compatible_profile_settings() {
        validate_profile_toml("[package]\nname = \"a\"\n", "Cargo.toml", "dev").unwrap();
        validate_profile_toml(
            "[profile.release]\nopt-level = \"s\"\ndebug = 2\n",
            "Cargo.toml",
            "release",
        )
        .unwrap();
        validate_profile_toml(
            "[profile.release]\nlto = \"fat\"\ncodegen-units = 1\n",
            "Cargo.toml",
            "release",
        )
        .unwrap();
        validate_profile_toml(
            "[profile.release]\nlto = true\ncodegen-units = 1\n",
            "Cargo.toml",
            "release",
        )
        .unwrap();
    }

    #[test]
    fn rejects_conflicting_lto_or_codegen_units() {
        for bad in [
            "[profile.release]\nlto = false\n",
            "[profile.release]\nlto = \"off\"\n",
            "[profile.release]\nlto = \"thin\"\n",
        ] {
            let err = validate_profile_toml(bad, "Cargo.toml", "release").unwrap_err();
            assert!(err.contains("lto"), "unexpected error: {err}");
        }

        let err = validate_profile_toml(
            "[profile.dev]\ncodegen-units = 16\n",
            "Cargo.toml",
            "dev",
        )
        .unwrap_err();
        assert!(err.contains("codegen-units"), "unexpected error: {err}");
    }

    #[test]
    fn rejects_inherited_conflict_unless_overridden() {
        let toml = r#"
[profile.release]
lto = "thin"

[profile.firmware]
inherits = "release"
"#;
        let err = validate_profile_toml(toml, "Cargo.toml", "firmware").unwrap_err();
        assert!(err.contains("lto"), "unexpected error: {err}");

        let ok_toml = r#"
[profile.release]
lto = "thin"

[profile.firmware]
inherits = "release"
lto = "fat"
"#;
        validate_profile_toml(ok_toml, "Cargo.toml", "firmware").unwrap();
    }
}
