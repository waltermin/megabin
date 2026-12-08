//! Fetches `LLVM-C.dll` from the official LLVM release on Windows.
//!
//! Rust's Windows toolchain links LLVM into `rustc_driver.dll` without exporting
//! the C API, so the DLL is pulled out of the upstream `clang+llvm` archive on
//! first use and cached per LLVM major version. The archive is streamed through
//! `curl` -> zstd/xz -> tar, and the download is cut off once the DLL has been
//! extracted. LLVM 23+ publishes `.tar.zst` (~150 MB read before the DLL, ~1 GB
//! RAM to decode); older releases only have `.tar.xz` (~550 MB, ~150 MB RAM).

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const RELEASES: &str = "https://github.com/llvm/llvm-project/releases";
const RELEASES_API: &str = "https://api.github.com/repos/llvm/llvm-project/releases?per_page=100";

/// Upstream `.tar.zst` archives are compressed with a 1 GiB zstd window.
const MAX_WINDOW_SIZE: u64 = 1 << 30;

const ARCH: &str = if cfg!(target_arch = "aarch64") { "aarch64" } else { "x86_64" };

#[derive(Clone, Copy)]
enum Format {
    Zst,
    Xz,
}

impl Format {
    /// Smallest download first.
    const ALL: [Format; 2] = [Format::Zst, Format::Xz];

    fn extension(self) -> &'static str {
        match self {
            Format::Zst => "tar.zst",
            Format::Xz => "tar.xz",
        }
    }
}

enum FetchError {
    /// The release or its Windows archive doesn't exist.
    NotFound,
    Other(String),
}

/// Return a cached `LLVM-C.dll` with the same major version as `rustc_llvm`
/// (e.g. `23.1.5`), downloading it first if needed.
pub fn fetch_llvm_c(rustc_llvm: &str) -> Result<PathBuf, String> {
    let major = rustc_llvm.split('.').next().unwrap_or(rustc_llvm);
    let local_app_data = std::env::var_os("LOCALAPPDATA")
        .ok_or("LOCALAPPDATA is not set (set MEGABIN_LLVM_LIB to an LLVM-C.dll instead)")?;
    let cache_dir = PathBuf::from(local_app_data).join("megabin").join("llvm").join(major);
    let dll = cache_dir.join("LLVM-C.dll");
    if dll.exists() {
        return Ok(dll);
    }
    std::fs::create_dir_all(&cache_dir)
        .map_err(|e| format!("failed to create {}: {e}", cache_dir.display()))?;

    let size = if major.parse::<u32>().is_ok_and(|m| m >= 23) { "~150 MB" } else { "~550 MB" };
    eprintln!("megabin: fetching LLVM-C.dll from the LLVM {major}.x release (one-time, {size})");
    let try_version = |version: &str| -> Result<Option<PathBuf>, String> {
        for format in Format::ALL {
            let url = format!(
                "{RELEASES}/download/llvmorg-{version}/clang+llvm-{version}-{ARCH}-pc-windows-msvc.{}",
                format.extension()
            );
            match extract_dll(&url, format, &cache_dir) {
                Ok(tmp) => return install(&tmp, &dll, version).map(Some),
                Err(FetchError::NotFound) => continue,
                Err(FetchError::Other(e)) => return Err(format!("{e} (set MEGABIN_LLVM_LIB to skip)")),
            }
        }
        Ok(None)
    };

    // Prefer rustc's exact version, then the newest upstream release of the same major.
    if let Some(path) = try_version(rustc_llvm)? {
        return Ok(path);
    }
    let not_found = format!(
        "no LLVM {major}.x release with a Windows {ARCH} build found for rustc's LLVM \
         {rustc_llvm}; install a matching LLVM and set MEGABIN_LLVM_LIB to its LLVM-C.dll"
    );
    let versions = same_major_releases(major)
        .map_err(|e| format!("{not_found} (listing releases failed: {e})"))?;
    for version in versions.iter().filter(|v| *v != rustc_llvm) {
        if let Some(path) = try_version(version)? {
            return Ok(path);
        }
    }
    Err(not_found)
}

/// Move a finished download into place. Another process may have won the race.
fn install(tmp: &Path, dll: &Path, version: &str) -> Result<PathBuf, String> {
    if let Err(e) = std::fs::rename(tmp, dll) {
        let _ = std::fs::remove_file(tmp);
        if !dll.exists() {
            return Err(format!("failed to write {}: {e}", dll.display()));
        }
    }
    eprintln!("megabin: cached LLVM {version}'s LLVM-C.dll at {}", dll.display());
    Ok(dll.to_path_buf())
}

/// Stream `url` and write its `bin/LLVM-C.dll` entry to a temp file in `dir`.
fn extract_dll(url: &str, format: Format, dir: &Path) -> Result<PathBuf, FetchError> {
    let mut curl = Command::new("curl")
        .args(["-sSfL", url])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| FetchError::Other(format!("failed to run curl: {e}")))?;
    let stdout = BufReader::new(curl.stdout.take().unwrap());

    let tmp = dir.join(format!("LLVM-C.dll.{}.tmp", std::process::id()));
    let result = match format {
        Format::Zst => ruzstd::decoding::StreamingDecoder::new_with_max_window_size(stdout, MAX_WINDOW_SIZE)
            .map_err(|e| e.to_string())
            .and_then(|decoder| extract_entry(decoder, &tmp)),
        Format::Xz => extract_entry(lzma_rust2::XzReader::new(stdout, false), &tmp),
    };

    // Stop the download as soon as the DLL is out; nothing after it is needed.
    if result.is_ok() {
        let _ = curl.kill();
        let _ = curl.wait();
        return Ok(tmp);
    }
    let _ = std::fs::remove_file(&tmp);

    // A failed download surfaces as a decode error, so report curl's error first.
    let _ = curl.kill();
    let _ = curl.wait();
    let mut stderr = String::new();
    let _ = curl.stderr.take().unwrap().read_to_string(&mut stderr);
    // GitHub answers 404 for missing releases/assets. curl's exit code for this
    // varies (22, or 56 if the body was already being streamed), so match the message.
    if stderr.contains("returned error: 404") {
        return Err(FetchError::NotFound);
    }
    if !stderr.trim().is_empty() {
        return Err(FetchError::Other(format!("downloading {url} failed: {}", stderr.trim())));
    }
    Err(FetchError::Other(format!("extracting LLVM-C.dll from {url} failed: {}", result.unwrap_err())))
}

fn extract_entry(tarball: impl Read, out: &Path) -> Result<(), String> {
    let mut tar = tar::Archive::new(tarball);
    for entry in tar.entries().map_err(|e| e.to_string())? {
        let mut entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path().map_err(|e| e.to_string())?;
        if path.ends_with("bin/LLVM-C.dll") {
            let mut file = File::create(out).map_err(|e| format!("{}: {e}", out.display()))?;
            std::io::copy(&mut entry, &mut file).map_err(|e| e.to_string())?;
            return Ok(());
        }
    }
    Err("archive has no bin/LLVM-C.dll".to_string())
}

/// Final `major.x.y` releases from GitHub, newest first.
fn same_major_releases(major: &str) -> Result<Vec<String>, String> {
    let out = Command::new("curl")
        .args(["-sSfL", RELEASES_API])
        .output()
        .map_err(|e| format!("failed to run curl: {e}"))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let body = String::from_utf8_lossy(&out.stdout);

    // Tags appear as `"tag_name": "llvmorg-23.1.5"`; no JSON parser needed.
    let mut versions: Vec<(Vec<u32>, String)> = body
        .split("\"llvmorg-")
        .skip(1)
        .filter_map(|rest| rest.split('"').next())
        .filter_map(|v| {
            let parts: Vec<u32> = v.split('.').map(|p| p.parse().ok()).collect::<Option<_>>()?;
            (parts.len() == 3 && parts[0].to_string() == major).then(|| (parts, v.to_string()))
        })
        .collect();
    versions.sort_by(|a, b| b.0.cmp(&a.0));
    versions.dedup_by(|a, b| a.1 == b.1);
    Ok(versions.into_iter().map(|(_, v)| v).collect())
}
