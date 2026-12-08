//! Whole-program multi-entrypoint static isolation pass.
//!
//! Transforms a merged LLVM bitcode module (from Rust fat-LTO or Clang/C LTO)
//! so that:
//! 1. Every `#[entrypoint]` (from `.megabin.entrypoints` or `--entry`) becomes
//!    an exported C-ABI wrapper that allocates its exact isolated static frame
//!    on its own stack, initializes `.bss`/`.data` and static-to-static pointers,
//!    points `r9` at that frame, and invokes the real body.
//! 2. All task-isolated statics are graph-colored across entrypoints so disjoint
//!    tasks overlap in `r9` offset space while shared deduplicated code accesses
//!    each task's isolated copy at the same constant `r9` offset.
//! 3. All `#[shared_static]`, custom-section (e.g. `.mmio`, `.noinit`, `.dma`),
//!    and `extern` globals remain untouched at fixed static addresses.
//! 4. All defined functions reserve `r9` (`+reserve-r9`) and are emitted with
//!    per-function `.text.<name>` and `.rodata.<name>` sections for `--gc-sections`
//!    and downstream linking.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::ffi::{CStr, CString, c_char, c_uint};
use std::path::{Path, PathBuf};
use std::sync::Once;

use crate::llvm::*;

static LLVM_INIT_ONCE: Once = Once::new();

#[derive(Debug, Clone)]
pub struct PassConfig {
    /// Bytes reserved at `[r9, #0..reserve_prefix)` before any task statics/TLS.
    pub reserve_prefix: u64,
    /// Additional entrypoint function names (besides `.megabin.entrypoints`).
    pub extra_entrypoints: Vec<String>,
    /// Patterns of global names to keep shared/untouched (useful for upstream HAL
    /// statics such as `LOCK_OWNER` or `DEVICE_PERIPHERALS`). Each is matched
    /// exactly, or as a `*` glob, against the raw symbol, its demangled path
    /// (e.g. `rp235x_hal::critical_section_impl::LOCK_OWNER`), and the path's
    /// last segment (e.g. `LOCK_OWNER`).
    pub shared_patterns: Vec<String>,
    /// Target CPU override (e.g. "cortex-m33", "cortex-m0plus"). Defaults to module/generic.
    pub cpu: Option<String>,
    /// Optional path to write transformed LLVM IR (.ll).
    pub emit_ir: Option<PathBuf>,
    /// Optional path to write transformed LLVM bitcode (.bc).
    pub emit_bc: Option<PathBuf>,
    /// Optional path to write target assembly (.s).
    pub emit_asm: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct EntrypointReport {
    pub name: String,
    pub statics_bytes: u64,
    pub statics_align: u64,
    pub init_copies: usize,
    pub ptr_fixups: usize,
    pub noreturn: bool,
}

#[derive(Debug, Clone)]
pub struct GlobalPlacement {
    pub name: String,
    pub offset: u64,
    pub size: u64,
    pub align: u64,
    pub is_tls: bool,
    pub promoted_rodata: bool,
    pub tasks: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct PassReport {
    pub target_triple: String,
    pub reserve_prefix: u64,
    pub entrypoints: Vec<EntrypointReport>,
    pub placements: Vec<GlobalPlacement>,
    pub untouched_globals: Vec<(String, String)>,
    pub naive_total_bytes: u64,
    pub colored_total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TaskBitSet {
    words: Vec<u64>,
}

impl TaskBitSet {
    fn new(num_tasks: usize) -> Self {
        Self {
            words: vec![0; num_tasks.div_ceil(64).max(1)],
        }
    }

    fn all(num_tasks: usize) -> Self {
        let mut s = Self::new(num_tasks);
        for i in 0..num_tasks {
            s.set(i);
        }
        s
    }

    fn set(&mut self, idx: usize) {
        self.words[idx / 64] |= 1u64 << (idx % 64);
    }

    fn contains(&self, idx: usize) -> bool {
        (self.words[idx / 64] & (1u64 << (idx % 64))) != 0
    }

    fn intersects(&self, other: &Self) -> bool {
        self.words
            .iter()
            .zip(&other.words)
            .any(|(a, b)| (a & b) != 0)
    }

    fn count(&self) -> u32 {
        self.words.iter().map(|w| w.count_ones()).sum()
    }

    fn is_empty(&self) -> bool {
        self.words.iter().all(|&w| w == 0)
    }
}

fn align_up(val: u64, align: u64) -> u64 {
    let a = align.max(1);
    (val + a - 1) & !(a - 1)
}

/// Human-readable form of a symbol: the demangled Rust path without its hash,
/// or the raw name for non-Rust symbols.
pub fn display_name(raw: &str) -> String {
    format!("{:#}", rustc_demangle::demangle(raw))
}

/// Names a `--shared` pattern is matched against: the raw symbol, its demangled
/// path, and the path's last segment (the latter two without LLVM `.N` suffixes).
fn pattern_candidates(raw: &str) -> [String; 3] {
    let mut path = display_name(raw);
    while let Some((head, tail)) = path.rsplit_once('.') {
        if tail.is_empty() || !tail.bytes().all(|b| b.is_ascii_digit()) {
            break;
        }
        path.truncate(head.len());
    }
    let last = path.rsplit("::").next().unwrap_or(&path).to_string();
    [raw.to_string(), path, last]
}

/// Whether `name` matches any pattern, marking every matching pattern in `used`.
fn match_shared_patterns(name: &str, patterns: &[String], used: &mut [bool]) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let candidates = pattern_candidates(name);
    let mut any = false;
    for (pat, used) in patterns.iter().zip(used.iter_mut()) {
        let hit = candidates.iter().any(|c| {
            if pat.contains('*') {
                glob_match(pat, c)
            } else {
                c == pat
            }
        });
        if hit {
            *used = true;
            any = true;
        }
    }
    any
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_p = Some(pi);
            star_t = ti;
            pi += 1;
        } else if let Some(sp) = star_p {
            pi = sp + 1;
            star_t += 1;
            ti = star_t;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn is_default_section(sec: &str) -> bool {
    sec.is_empty()
        || sec == ".data"
        || sec == ".bss"
        || sec == ".rodata"
        || sec.starts_with(".data.")
        || sec.starts_with(".bss.")
        || sec.starts_with(".rodata.")
}

struct RwGlobalInfo {
    val: LLVMValueRef,
    name: String,
    size: u64,
    align: u64,
    is_tls: bool,
    promoted_rodata: bool,
    tasks: TaskBitSet,
    offset: u64,
}

struct InitCopy {
    dst_off: u64,
    src_global: LLVMValueRef,
    size: u64,
    align: u32,
}

#[derive(Debug, Clone, Copy)]
struct PtrFixup {
    dst_off: u64,
    target_off: u64,
}

struct EntrypointInfo {
    export_name: String,
    body_fn: LLVMValueRef,
    frame_size: u64,
    frame_align: u64,
    init_copies: Vec<InitCopy>,
    ptr_fixups: Vec<PtrFixup>,
    is_noreturn: bool,
}

impl EntrypointInfo {
    /// Stack bytes the wrapper needs for the statics frame: the frame itself plus
    /// worst-case padding when realigning the (8-byte aligned) stack for it.
    fn stack_bytes(&self) -> u64 {
        self.frame_size + self.frame_align.saturating_sub(8)
    }
}

/// Result of a transitive reachability walk from a single root function.
struct Reach {
    fns: HashSet<LLVMValueRef>,
    globals: HashSet<LLVMValueRef>,
    /// Predecessor of every visited function/global (for diagnostic paths).
    parent: HashMap<LLVMValueRef, LLVMValueRef>,
    /// Functions first reached through the conservative indirect-call edge.
    via_indirect: HashSet<LLVMValueRef>,
}

impl Reach {
    unsafe fn path_to(&self, llvm: &LlvmApi, target: LLVMValueRef) -> String {
        let mut chain = vec![target];
        let mut cur = target;
        while let Some(&p) = self.parent.get(&cur) {
            chain.push(p);
            cur = p;
        }
        chain.reverse();
        chain
            .iter()
            .map(|&v| {
                let name = display_name(&unsafe { llvm.value_name(v) });
                if self.via_indirect.contains(&v) {
                    format!("(indirect call) {name}")
                } else {
                    name
                }
            })
            .collect::<Vec<_>>()
            .join("\n      -> ")
    }
}

pub fn run_pass(
    llvm: &LlvmApi,
    input_bc: &Path,
    output_obj: &Path,
    config: &PassConfig,
) -> Result<PassReport, String> {
    LLVM_INIT_ONCE.call_once(|| unsafe {
        (llvm.LLVMInitializeARMTargetInfo)();
        (llvm.LLVMInitializeARMTarget)();
        (llvm.LLVMInitializeARMTargetMC)();
        (llvm.LLVMInitializeARMAsmPrinter)();
        (llvm.LLVMInitializeARMAsmParser)();
    });

    unsafe {
        let ctx = (llvm.LLVMContextCreate)();
        let res = run_pass_in_ctx(llvm, ctx, input_bc, output_obj, config);
        (llvm.LLVMContextDispose)(ctx);
        res
    }
}

unsafe fn run_pass_in_ctx(
    llvm: &LlvmApi,
    ctx: LLVMContextRef,
    input_bc: &Path,
    output_obj: &Path,
    config: &PassConfig,
) -> Result<PassReport, String> {
    // -----------------------------------------------------------------------
    // 0. Load bitcode module
    // -----------------------------------------------------------------------
    let c_in = CString::new(input_bc.to_string_lossy().as_bytes())
        .map_err(|e| format!("invalid input path: {e}"))?;
    let mut mem_buf: LLVMMemoryBufferRef = std::ptr::null_mut();
    let mut err_msg: *mut c_char = std::ptr::null_mut();
    if unsafe {
        (llvm.LLVMCreateMemoryBufferWithContentsOfFile)(c_in.as_ptr(), &mut mem_buf, &mut err_msg)
    } != 0
    {
        let msg = unsafe { llvm.take_message(err_msg) };
        return Err(format!("failed to read {}: {msg}", input_bc.display()));
    }

    let mut module: LLVMModuleRef = std::ptr::null_mut();
    let parse_failed = unsafe { (llvm.LLVMParseBitcodeInContext2)(ctx, mem_buf, &mut module) };
    unsafe { (llvm.LLVMDisposeMemoryBuffer)(mem_buf) };
    if parse_failed != 0 || module.is_null() {
        return Err(format!(
            "failed to parse LLVM bitcode {} (check LLVM version match with rustc)",
            input_bc.display()
        ));
    }

    let result = unsafe { transform_and_emit(llvm, ctx, module, output_obj, config) };
    unsafe { (llvm.LLVMDisposeModule)(module) };
    result
}

unsafe fn transform_and_emit(
    llvm: &LlvmApi,
    ctx: LLVMContextRef,
    module: LLVMModuleRef,
    output_obj: &Path,
    config: &PassConfig,
) -> Result<PassReport, String> {
    let td = unsafe { (llvm.LLVMGetModuleDataLayout)(module) };
    let triple_ptr = unsafe { (llvm.LLVMGetTarget)(module) };
    let target_triple = if triple_ptr.is_null() {
        return Err("LLVM module has no target triple".into());
    } else {
        unsafe { CStr::from_ptr(triple_ptr) }
            .to_string_lossy()
            .into_owned()
    };

    // -----------------------------------------------------------------------
    // 1. Discover entrypoints from `.megabin.entrypoints` and CLI `--entry`
    // -----------------------------------------------------------------------
    let mut entrypoints: Vec<EntrypointInfo> = Vec::new();
    let mut seen_export_names: HashSet<String> = HashSet::new();
    let mut meta_globals: HashSet<LLVMValueRef> = HashSet::new();

    let mut g = unsafe { (llvm.LLVMGetFirstGlobal)(module) };
    while !g.is_null() {
        let next = unsafe { (llvm.LLVMGetNextGlobal)(g) };
        let sec = unsafe { llvm.global_section(g) };
        if sec == ".megabin.entrypoints" {
            meta_globals.insert(g);
            let init = unsafe { (llvm.LLVMGetInitializer)(g) };
            if !init.is_null() {
                if let Some(body_fn) = unsafe { extract_entrypoint_fn(llvm, init) } {
                    let raw_name = unsafe { llvm.value_name(body_fn) };
                    let export_name = raw_name
                        .strip_prefix("__megabin_ep__")
                        .unwrap_or(&raw_name)
                        .to_string();
                    if !seen_export_names.insert(export_name.clone()) {
                        return Err(format!("duplicate entrypoint symbol `{export_name}`"));
                    }
                    let is_noreturn = unsafe { llvm.has_enum_attr(body_fn, "noreturn") };
                    entrypoints.push(EntrypointInfo {
                        export_name,
                        body_fn,
                        frame_size: 0,
                        frame_align: 8,
                        init_copies: Vec::new(),
                        ptr_fixups: Vec::new(),
                        is_noreturn,
                    });
                } else {
                    let gname = unsafe { llvm.value_name(g) };
                    return Err(format!(
                        "global `{gname}` in `.megabin.entrypoints` does not reference a function"
                    ));
                }
            }
        }
        g = next;
    }

    // Add CLI `--entry` functions if specified
    for name in &config.extra_entrypoints {
        let mut f = unsafe { (llvm.LLVMGetFirstFunction)(module) };
        let mut found = None;
        while !f.is_null() {
            let fname = unsafe { llvm.value_name(f) };
            if fname == *name || fname == format!("__megabin_ep__{name}") {
                found = Some(f);
                break;
            }
            f = unsafe { (llvm.LLVMGetNextFunction)(f) };
        }
        let Some(body_fn) = found else {
            return Err(format!("CLI `--entry {name}` not found in bitcode module"));
        };
        if seen_export_names.insert(name.clone()) {
            let is_noreturn = unsafe { llvm.has_enum_attr(body_fn, "noreturn") };
            entrypoints.push(EntrypointInfo {
                export_name: name.clone(),
                body_fn,
                frame_size: 0,
                frame_align: 8,
                init_copies: Vec::new(),
                ptr_fixups: Vec::new(),
                is_noreturn,
            });
        }
    }

    if entrypoints.is_empty() {
        return Err(
            "no entrypoints found (annotate functions with `#[megabin::entrypoint]` or pass `--entry <name>`)"
                .into(),
        );
    }

    // Deterministic order by export_name
    entrypoints.sort_by(|a, b| a.export_name.cmp(&b.export_name));

    // Remove `.megabin.entrypoints` metadata globals cleanly from @llvm.used / module
    unsafe { remove_globals_from_llvm_used(llvm, ctx, module, &meta_globals) };
    for &mg in &meta_globals {
        unsafe {
            (llvm.LLVMSetInitializer)(mg, std::ptr::null_mut());
            (llvm.LLVMDeleteGlobal)(mg);
        }
    }

    // -----------------------------------------------------------------------
    // 2. Classify globals & promote RW-referencing .rodata constants
    // -----------------------------------------------------------------------
    let mut rw_set: HashSet<LLVMValueRef> = HashSet::new();
    let mut tls_set: HashSet<LLVMValueRef> = HashSet::new();
    let mut promoted_set: HashSet<LLVMValueRef> = HashSet::new();
    let mut candidate_rodata: Vec<LLVMValueRef> = Vec::new();
    let mut untouched_globals: Vec<(String, String)> = Vec::new();
    let mut untouched_defs: Vec<LLVMValueRef> = Vec::new();
    let mut pattern_used = vec![false; config.shared_patterns.len()];

    let mut g = unsafe { (llvm.LLVMGetFirstGlobal)(module) };
    while !g.is_null() {
        let name = unsafe { llvm.value_name(g) };
        let sec = unsafe { llvm.global_section(g) };

        if name.starts_with("llvm.") {
            g = unsafe { (llvm.LLVMGetNextGlobal)(g) };
            continue;
        }
        if unsafe { (llvm.LLVMIsDeclaration)(g) } != 0 {
            untouched_globals.push((name, "<extern>".into()));
            g = unsafe { (llvm.LLVMGetNextGlobal)(g) };
            continue;
        }

        if sec == ".megabin.tls" {
            rw_set.insert(g);
            tls_set.insert(g);
        } else if match_shared_patterns(&name, &config.shared_patterns, &mut pattern_used) {
            if sec.is_empty() {
                if let Ok(c_sec) = CString::new(format!(".megabin.shared.{name}")) {
                    unsafe { (llvm.LLVMSetSection)(g, c_sec.as_ptr()) };
                }
            }
            untouched_globals.push((name, "<--shared>".into()));
            untouched_defs.push(g);
        } else if !is_default_section(&sec) {
            // Custom section (.mmio, .megabin.shared, .noinit, .dma, .vector_table, etc.)
            untouched_globals.push((name, sec));
            untouched_defs.push(g);
        } else if unsafe { (llvm.LLVMIsGlobalConstant)(g) } != 0 {
            candidate_rodata.push(g);
        } else {
            // Normal mutable static in default section -> isolate per task!
            if unsafe { is_volatile_only_global(llvm, g) } {
                eprintln!(
                    "warning: static `{}` is accessed exclusively via volatile operations; \
                     if it represents MMIO/hardware, annotate it with `#[shared_static]` or a custom `#[link_section]`",
                    display_name(&name)
                );
            }
            rw_set.insert(g);
        }

        g = unsafe { (llvm.LLVMGetNextGlobal)(g) };
    }
    for (pat, used) in config.shared_patterns.iter().zip(&pattern_used) {
        if !used {
            eprintln!("warning: `--shared {pat}` did not match any static");
        }
    }

    // Fixed-point promotion: any default/.rodata constant whose initializer
    // references an RW global must also become per-task (because its pointer
    // target depends on `r9`).
    loop {
        let mut changed = false;
        for &c in &candidate_rodata {
            if rw_set.contains(&c) {
                continue;
            }
            let init = unsafe { (llvm.LLVMGetInitializer)(c) };
            if !init.is_null() && unsafe { const_references_any(llvm, init, &rw_set) } {
                rw_set.insert(c);
                promoted_set.insert(c);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Untouched globals live at one fixed address shared by every task, so they
    // cannot hold a pointer to a per-task static (there is no single value to
    // store there).
    let mut errors: Vec<String> = Vec::new();
    for &ug in &untouched_defs {
        let init = unsafe { (llvm.LLVMGetInitializer)(ug) };
        if init.is_null() {
            continue;
        }
        let mut targets: Vec<String> = Vec::new();
        unsafe {
            for_each_const_ref(llvm, init, &mut |v| {
                if rw_set.contains(&v) {
                    targets.push(format!("`{}`", display_name(&llvm.value_name(v))));
                }
            });
        }
        if !targets.is_empty() {
            targets.sort();
            targets.dedup();
            errors.push(format!(
                "shared static `{}` (section `{}`) is initialized with a pointer to per-task static(s) {}; \
                 mark the target(s) `#[shared_static]` as well",
                display_name(&unsafe { llvm.value_name(ug) }),
                unsafe { llvm.global_section(ug) },
                targets.join(", ")
            ));
        }
    }
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }

    // -----------------------------------------------------------------------
    // 3. Transitive reachability analysis per entrypoint
    // -----------------------------------------------------------------------
    let body_fns: HashSet<LLVMValueRef> = entrypoints.iter().map(|ep| ep.body_fn).collect();
    // Entrypoint bodies are excluded: pointers to them are redirected to their
    // wrappers, which set up their own frame.
    let address_taken: Vec<LLVMValueRef> = unsafe { scan_functions(llvm, module) }
        .into_iter()
        .filter(|f| !body_fns.contains(f))
        .collect();
    let roots = unsafe { collect_non_entrypoint_roots(llvm, module, &body_fns, &untouched_defs) };

    // Pointers in a task-TLS initializer are fixed up in every task's frame, so
    // whatever they point at must exist in every frame too.
    let mut in_all_tasks: HashSet<LLVMValueRef> = tls_set.clone();
    let mut tls_queue: Vec<LLVMValueRef> = tls_set.iter().copied().collect();
    while let Some(t) = tls_queue.pop() {
        let init = unsafe { (llvm.LLVMGetInitializer)(t) };
        unsafe {
            for_each_const_ref(llvm, init, &mut |v| {
                if rw_set.contains(&v) && in_all_tasks.insert(v) {
                    tls_queue.push(v);
                }
            });
        }
    }

    let num_tasks = entrypoints.len();
    let mut rw_tasks: HashMap<LLVMValueRef, TaskBitSet> = HashMap::new();
    for &rg in &rw_set {
        let bs = if in_all_tasks.contains(&rg) {
            TaskBitSet::all(num_tasks)
        } else {
            TaskBitSet::new(num_tasks)
        };
        rw_tasks.insert(rg, bs);
    }

    // Every function that can run: reachable from an entrypoint or root, or
    // address-taken (and thus callable from outside via an escaped pointer).
    let mut runnable_fns: HashSet<LLVMValueRef> = address_taken.iter().copied().collect();

    for (task_idx, ep) in entrypoints.iter().enumerate() {
        let reach = unsafe { compute_reach(llvm, ep.body_fn, &address_taken, &body_fns) };
        for gv in &reach.globals {
            if let Some(bs) = rw_tasks.get_mut(gv) {
                bs.set(task_idx);
            }
        }
        runnable_fns.extend(reach.fns);
    }

    // Non-entrypoint roots run with whatever `r9` their caller has, so they may
    // only use shared statics.
    for (root, why) in &roots {
        let reach = unsafe { compute_reach(llvm, *root, &address_taken, &body_fns) };
        let mut bad: Vec<(String, LLVMValueRef)> = reach
            .globals
            .iter()
            .filter(|g| rw_set.contains(g))
            .map(|&g| (display_name(&unsafe { llvm.value_name(g) }), g))
            .collect();
        if bad.is_empty() {
            runnable_fns.extend(reach.fns);
            continue;
        }
        bad.sort();
        let more = if bad.len() > 1 {
            format!(" (and {} more)", bad.len() - 1)
        } else {
            String::new()
        };
        errors.push(format!(
            "`{}` ({why}) can run outside any entrypoint, but reaches per-task static `{}`{more}:\n      {}\n  \
             non-entrypoint code may only use shared statics; mark the static `#[shared_static]` \
             (or `--shared`), or only reach it from entrypoints",
            display_name(&unsafe { llvm.value_name(*root) }),
            bad[0].0,
            unsafe { reach.path_to(llvm, bad[0].1) }
        ));
    }
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }

    // -----------------------------------------------------------------------
    // 4. Weighted interval coloring of live RW globals into r9 offsets
    // -----------------------------------------------------------------------
    let mut live_rw: Vec<RwGlobalInfo> = Vec::new();
    let mut dead_rw: HashSet<LLVMValueRef> = HashSet::new();

    for (&rg, bs) in &rw_tasks {
        if bs.is_empty() {
            dead_rw.insert(rg);
            continue;
        }
        let val_ty = unsafe { (llvm.LLVMGlobalGetValueType)(rg) };
        let size = unsafe { (llvm.LLVMABISizeOfType)(td, val_ty) };
        let explicit_align = unsafe { (llvm.LLVMGetAlignment)(rg) } as u64;
        let abi_align = unsafe { (llvm.LLVMABIAlignmentOfType)(td, val_ty) } as u64;
        let align = if explicit_align > 0 {
            explicit_align
        } else {
            abi_align.max(1)
        };
        live_rw.push(RwGlobalInfo {
            val: rg,
            name: unsafe { llvm.value_name(rg) },
            size,
            align,
            is_tls: tls_set.contains(&rg),
            promoted_rodata: promoted_set.contains(&rg),
            tasks: bs.clone(),
            offset: 0,
        });
    }

    // Sort: pinned TLS first (deterministic by name), then by (num_tasks desc, size desc, align desc, name asc)
    live_rw.sort_by(|a, b| {
        b.is_tls
            .cmp(&a.is_tls)
            .then_with(|| {
                if a.is_tls {
                    a.name.cmp(&b.name)
                } else {
                    b.tasks
                        .count()
                        .cmp(&a.tasks.count())
                        .then_with(|| b.size.cmp(&a.size))
                        .then_with(|| b.align.cmp(&a.align))
                        .then_with(|| a.name.cmp(&b.name))
                }
            })
    });

    let mut placed_indices: Vec<usize> = Vec::with_capacity(live_rw.len());
    let mut tls_cursor = config.reserve_prefix;

    for idx in 0..live_rw.len() {
        let (size, align, is_tls) = (live_rw[idx].size, live_rw[idx].align, live_rw[idx].is_tls);
        let off = if is_tls {
            let aligned = align_up(tls_cursor, align);
            tls_cursor = aligned + size;
            aligned
        } else {
            let mut conflicts: Vec<(u64, u64)> = Vec::new();
            for &p_idx in &placed_indices {
                if live_rw[p_idx].tasks.intersects(&live_rw[idx].tasks) {
                    let s = live_rw[p_idx].offset;
                    let e = s + live_rw[p_idx].size;
                    if e > s {
                        conflicts.push((s, e));
                    }
                }
            }
            conflicts.sort_unstable();
            let mut cand = align_up(config.reserve_prefix, align);
            for (s, e) in conflicts {
                if cand + size <= s {
                    break;
                }
                if cand < e {
                    cand = align_up(e, align);
                }
            }
            cand
        };

        live_rw[idx].offset = off;
        placed_indices.push(idx);
    }

    let rw_offsets: HashMap<LLVMValueRef, u64> =
        live_rw.iter().map(|info| (info.val, info.offset)).collect();

    // Compute per-task frame sizes (8-byte aligned for AAPCS). Offsets are only
    // aligned relative to the frame base, so the frame itself must be aligned to
    // the strictest static it holds.
    for (task_idx, ep) in entrypoints.iter_mut().enumerate() {
        let mut max_end = config.reserve_prefix;
        let mut max_align = 8;
        for info in &live_rw {
            if info.tasks.contains(task_idx) {
                max_end = max_end.max(info.offset + info.size);
                max_align = max_align.max(info.align);
            }
        }
        ep.frame_size = align_up(max_end, 8);
        ep.frame_align = max_align;
    }

    // -----------------------------------------------------------------------
    // 5. Extract sanitized .rodata init templates & RW pointer fixups
    // -----------------------------------------------------------------------
    let ptr_ty = unsafe { (llvm.LLVMPointerTypeInContext)(ctx, 0) };
    for (idx, info) in live_rw.iter().enumerate() {
        let init = unsafe { (llvm.LLVMGetInitializer)(info.val) };
        if init.is_null() {
            continue;
        }
        let mut fixups: Vec<PtrFixup> = Vec::new();
        let sanitized = unsafe {
            sanitize_const_and_extract_fixups(
                llvm,
                ctx,
                td,
                ptr_ty,
                init,
                info.offset,
                &rw_offsets,
                &mut fixups,
            )?
        };

        let needs_copy = info.size > 0 && !unsafe { is_all_zero_const(llvm, sanitized) };
        let src_global = if needs_copy {
            let init_name = CString::new(format!("__megabin_init_{idx}")).unwrap();
            let init_ty = unsafe { (llvm.LLVMTypeOf)(sanitized) };
            let g_init = unsafe { (llvm.LLVMAddGlobal)(module, init_ty, init_name.as_ptr()) };
            unsafe {
                (llvm.LLVMSetInitializer)(g_init, sanitized);
                (llvm.LLVMSetGlobalConstant)(g_init, 1);
                (llvm.LLVMSetLinkage)(g_init, LLVM_PRIVATE_LINKAGE);
                (llvm.LLVMSetAlignment)(g_init, info.align as c_uint);
            }
            Some(g_init)
        } else {
            None
        };

        for (task_idx, ep) in entrypoints.iter_mut().enumerate() {
            if info.tasks.contains(task_idx) {
                if let Some(sg) = src_global {
                    ep.init_copies.push(InitCopy {
                        dst_off: info.offset,
                        src_global: sg,
                        size: info.size,
                        align: info.align as u32,
                    });
                }
                ep.ptr_fixups.extend_from_slice(&fixups);
            }
        }
    }

    // -----------------------------------------------------------------------
    // 6. Rewrite every function: reserve r9 + rewrite RW global accesses
    // -----------------------------------------------------------------------
    let i8_ty = unsafe { (llvm.LLVMInt8TypeInContext)(ctx) };
    let i32_ty = unsafe { (llvm.LLVMInt32TypeInContext)(ctx) };
    let void_ty = unsafe { (llvm.LLVMVoidTypeInContext)(ctx) };
    let read_r9_fn_ty = unsafe { (llvm.LLVMFunctionType)(ptr_ty, std::ptr::null_mut(), 0, 0) };
    let read_r9_pure_asm = unsafe {
        (llvm.LLVMGetInlineAsm)(
            read_r9_fn_ty,
            b"mov $0, r9".as_ptr() as *const c_char,
            10,
            b"=r".as_ptr() as *const c_char,
            2,
            0, // pure (no sideeffect) -> LLVM folds GEP offsets into [r9, #imm] / CSEs cleanly!
            0,
            0,
            0,
        )
    };

    let builder = unsafe { (llvm.LLVMCreateBuilderInContext)(ctx) };

    let mut f = unsafe { (llvm.LLVMGetFirstFunction)(module) };
    while !f.is_null() {
        if unsafe { (llvm.LLVMIsDeclaration)(f) } == 0 {
            unsafe { ensure_reserve_r9_attr(llvm, ctx, f) };

            if unsafe { function_uses_any_rw(llvm, f, &rw_offsets) } {
                unsafe {
                    rewrite_function_rw_uses(
                        llvm,
                        td,
                        builder,
                        f,
                        i8_ty,
                        i32_ty,
                        read_r9_fn_ty,
                        read_r9_pure_asm,
                        &rw_offsets,
                    )?;
                }
            }
        }
        f = unsafe { (llvm.LLVMGetNextFunction)(f) };
    }

    // Cleanly delete all isolated & dead RW globals (nulling initializers and
    // detaching any remaining uses in unreachable/unoptimized functions first
    // avoids dangling-use crashes in `dev` / `opt-level = 0` bitcode).
    let all_removed_rw: HashSet<LLVMValueRef> = live_rw
        .iter()
        .map(|i| i.val)
        .chain(dead_rw.iter().copied())
        .collect();
    // Backstop: by construction no runnable function still references a removed
    // static at this point. If one did, the reference would be silently turned
    // into `null` below, so fail loudly instead.
    for &rg in &all_removed_rw {
        for f in unsafe { instruction_user_fns(llvm, rg) } {
            if !runnable_fns.contains(&f) {
                continue;
            }
            let (fname, sname) = unsafe { (display_name(&llvm.value_name(f)), display_name(&llvm.value_name(rg))) };
            errors.push(if address_taken.contains(&f) {
                format!(
                    "`{fname}` uses per-task static `{sname}` and its address is taken, but no entrypoint \
                     can call it; if it is called from outside (e.g. a callback handed to the kernel), it \
                     would run without a statics frame. Mark `{sname}` `#[shared_static]`"
                )
            } else {
                format!("internal error: runnable function `{fname}` still references removed static `{sname}`")
            });
        }
    }
    if !errors.is_empty() {
        return Err(errors.join("\n"));
    }

    unsafe { remove_globals_from_llvm_used(llvm, ctx, module, &all_removed_rw) };
    let null_ptr = unsafe { (llvm.LLVMConstPointerNull)(ptr_ty) };
    for &rg in &all_removed_rw {
        unsafe { (llvm.LLVMSetInitializer)(rg, std::ptr::null_mut()) };
    }
    for &rg in &all_removed_rw {
        unsafe { (llvm.LLVMReplaceAllUsesWith)(rg, null_ptr) };
    }
    for &rg in &all_removed_rw {
        unsafe { (llvm.LLVMDeleteGlobal)(rg) };
    }

    // -----------------------------------------------------------------------
    // 7. Synthesize exported entrypoint wrappers
    // -----------------------------------------------------------------------
    let read_r9_sideeff_asm = unsafe {
        (llvm.LLVMGetInlineAsm)(
            read_r9_fn_ty,
            b"mov $0, r9".as_ptr() as *const c_char,
            10,
            b"=r".as_ptr() as *const c_char,
            2,
            1, // sideeffect so save stays ordered before write
            0,
            0,
            0,
        )
    };
    let mut write_r9_params = [ptr_ty];
    let write_r9_fn_ty = unsafe { (llvm.LLVMFunctionType)(void_ty, write_r9_params.as_mut_ptr(), 1, 0) };
    let write_r9_asm = unsafe {
        (llvm.LLVMGetInlineAsm)(
            write_r9_fn_ty,
            b"mov r9, $0".as_ptr() as *const c_char,
            10,
            b"r,~{memory}".as_ptr() as *const c_char,
            11,
            1, // sideeffect + memory clobber barrier
            0,
            0,
            0,
        )
    };

    for ep in &entrypoints {
        unsafe {
            synthesize_entrypoint_wrapper(
                llvm,
                ctx,
                module,
                builder,
                ep,
                i8_ty,
                i32_ty,
                read_r9_fn_ty,
                read_r9_sideeff_asm,
                write_r9_fn_ty,
                write_r9_asm,
            )?;
        }
    }

    unsafe { (llvm.LLVMDisposeBuilder)(builder) };

    // Assign per-function `.text.<name>` and per-data `.rodata.<name>` sections
    // for all defined items without an explicit custom section, so the output `.o`
    // feeds cleanly into `lld --gc-sections` and downstream build tools.
    unsafe { assign_per_symbol_sections(llvm, module) };

    // Build report early so we can embed zero-cost `SHN_ABS` size symbols and
    // the non-ALLOC `.megabin.meta` JSON section directly into the `.o` file.
    let report = build_report(
        &target_triple,
        config.reserve_prefix,
        &entrypoints,
        &live_rw,
        untouched_globals,
    );
    unsafe { embed_metadata_in_module(llvm, module, &report) };

    // -----------------------------------------------------------------------
    // 8. Verify transformed LLVM module
    // -----------------------------------------------------------------------
    let mut verify_msg: *mut c_char = std::ptr::null_mut();
    if unsafe { (llvm.LLVMVerifyModule)(module, LLVM_RETURN_STATUS_ACTION, &mut verify_msg) } != 0 {
        let msg = unsafe { llvm.take_message(verify_msg) };
        if let Some(ir_path) = &config.emit_ir {
            let c_ir = CString::new(ir_path.to_string_lossy().as_bytes()).unwrap();
            let mut dump_err: *mut c_char = std::ptr::null_mut();
            let _ = unsafe { (llvm.LLVMPrintModuleToFile)(module, c_ir.as_ptr(), &mut dump_err) };
            unsafe { llvm.take_message(dump_err) };
        }
        return Err(format!("LLVM module verification failed:\n{msg}"));
    }
    unsafe { llvm.take_message(verify_msg) };

    // Optional IR / bitcode dumps
    if let Some(ir_path) = &config.emit_ir {
        let c_ir = CString::new(ir_path.to_string_lossy().as_bytes())
            .map_err(|e| format!("invalid --emit-ir path: {e}"))?;
        let mut msg: *mut c_char = std::ptr::null_mut();
        if unsafe { (llvm.LLVMPrintModuleToFile)(module, c_ir.as_ptr(), &mut msg) } != 0 {
            return Err(format!(
                "failed to write IR to {}: {}",
                ir_path.display(),
                unsafe { llvm.take_message(msg) }
            ));
        }
    }
    if let Some(bc_path) = &config.emit_bc {
        let c_bc = CString::new(bc_path.to_string_lossy().as_bytes())
            .map_err(|e| format!("invalid --emit-bc path: {e}"))?;
        if unsafe { (llvm.LLVMWriteBitcodeToFile)(module, c_bc.as_ptr()) } != 0 {
            return Err(format!("failed to write bitcode to {}", bc_path.display()));
        }
    }

    // -----------------------------------------------------------------------
    // 9. Emit target ELF object file (and optional assembly)
    // -----------------------------------------------------------------------
    let c_triple = CString::new(target_triple.as_str()).unwrap();
    let mut target: LLVMTargetRef = std::ptr::null_mut();
    let mut t_err: *mut c_char = std::ptr::null_mut();
    if unsafe { (llvm.LLVMGetTargetFromTriple)(c_triple.as_ptr(), &mut target, &mut t_err) } != 0 {
        return Err(format!(
            "failed to find LLVM target for `{target_triple}`: {}",
            unsafe { llvm.take_message(t_err) }
        ));
    }

    let opts = unsafe { (llvm.LLVMCreateTargetMachineOptions)() };
    let cpu_str = config.cpu.as_deref().unwrap_or("generic");
    let c_cpu = CString::new(cpu_str).unwrap();
    let c_feats = CString::new("+reserve-r9").unwrap();
    unsafe {
        (llvm.LLVMTargetMachineOptionsSetCPU)(opts, c_cpu.as_ptr());
        (llvm.LLVMTargetMachineOptionsSetFeatures)(opts, c_feats.as_ptr());
        (llvm.LLVMTargetMachineOptionsSetCodeGenOptLevel)(opts, LLVM_CODEGEN_LEVEL_DEFAULT);
        (llvm.LLVMTargetMachineOptionsSetRelocMode)(opts, LLVM_RELOC_STATIC);
        (llvm.LLVMTargetMachineOptionsSetCodeModel)(opts, LLVM_CODE_MODEL_DEFAULT);
    }

    let tm = unsafe { (llvm.LLVMCreateTargetMachineWithOptions)(target, c_triple.as_ptr(), opts) };
    unsafe { (llvm.LLVMDisposeTargetMachineOptions)(opts) };
    if tm.is_null() {
        return Err(format!(
            "failed to create LLVM TargetMachine for `{target_triple}`"
        ));
    }

    if let Some(parent) = output_obj.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    let c_obj = CString::new(output_obj.to_string_lossy().as_bytes())
        .map_err(|e| format!("invalid output path: {e}"))?;
    let mut emit_err: *mut c_char = std::ptr::null_mut();
    let emit_rc = unsafe {
        (llvm.LLVMTargetMachineEmitToFile)(
            tm,
            module,
            c_obj.as_ptr(),
            LLVM_OBJECT_FILE,
            &mut emit_err,
        )
    };
    if emit_rc != 0 {
        unsafe { (llvm.LLVMDisposeTargetMachine)(tm) };
        return Err(format!(
            "LLVM object emission failed for {}: {}",
            output_obj.display(),
            unsafe { llvm.take_message(emit_err) }
        ));
    }

    if let Some(asm_path) = &config.emit_asm {
        let c_asm = CString::new(asm_path.to_string_lossy().as_bytes())
            .map_err(|e| format!("invalid --emit-asm path: {e}"))?;
        let mut asm_err: *mut c_char = std::ptr::null_mut();
        if unsafe {
            (llvm.LLVMTargetMachineEmitToFile)(
                tm,
                module,
                c_asm.as_ptr(),
                LLVM_ASSEMBLY_FILE,
                &mut asm_err,
            )
        } != 0
        {
            unsafe { (llvm.LLVMDisposeTargetMachine)(tm) };
            return Err(format!(
                "LLVM asm emission failed for {}: {}",
                asm_path.display(),
                unsafe { llvm.take_message(asm_err) }
            ));
        }
    }

    unsafe { (llvm.LLVMDisposeTargetMachine)(tm) };

    Ok(report)
}

fn build_report(
    target_triple: &str,
    reserve_prefix: u64,
    entrypoints: &[EntrypointInfo],
    live_rw: &[RwGlobalInfo],
    untouched_globals: Vec<(String, String)>,
) -> PassReport {
    let num_tasks = entrypoints.len();
    let sum_all_rw: u64 = live_rw.iter().map(|i| i.size).sum();
    let naive_total_bytes = align_up(reserve_prefix + sum_all_rw, 8) * (num_tasks as u64);
    let colored_total_bytes: u64 = entrypoints.iter().map(|e| e.stack_bytes()).sum();

    let ep_reports = entrypoints
        .iter()
        .map(|ep| EntrypointReport {
            name: ep.export_name.clone(),
            statics_bytes: ep.stack_bytes(),
            statics_align: ep.frame_align,
            init_copies: ep.init_copies.len(),
            ptr_fixups: ep.ptr_fixups.len(),
            noreturn: ep.is_noreturn,
        })
        .collect();

    let placements = live_rw
        .iter()
        .map(|info| {
            let tasks = entrypoints
                .iter()
                .enumerate()
                .filter(|(idx, _)| info.tasks.contains(*idx))
                .map(|(_, ep)| ep.export_name.clone())
                .collect();
            GlobalPlacement {
                name: info.name.clone(),
                offset: info.offset,
                size: info.size,
                align: info.align,
                is_tls: info.is_tls,
                promoted_rodata: info.promoted_rodata,
                tasks,
            }
        })
        .collect();

    PassReport {
        target_triple: target_triple.to_string(),
        reserve_prefix,
        entrypoints: ep_reports,
        placements,
        untouched_globals,
        naive_total_bytes,
        colored_total_bytes,
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn format_manifest_json(report: &PassReport) -> String {
    let mut s = String::new();
    s.push_str("{\n");
    s.push_str(&format!("  \"target\": {},\n", json_escape(&report.target_triple)));
    s.push_str(&format!("  \"reserve_prefix\": {},\n", report.reserve_prefix));
    s.push_str(&format!("  \"naive_total_bytes\": {},\n", report.naive_total_bytes));
    s.push_str(&format!("  \"colored_total_bytes\": {},\n", report.colored_total_bytes));
    s.push_str("  \"entrypoints\": [\n");
    for (i, ep) in report.entrypoints.iter().enumerate() {
        let comma = if i + 1 < report.entrypoints.len() { "," } else { "" };
        s.push_str(&format!(
            "    {{ \"name\": {}, \"statics_bytes\": {}, \"init_copies\": {}, \"ptr_fixups\": {}, \"noreturn\": {}, \"statics_align\": {} }}{comma}\n",
            json_escape(&ep.name),
            ep.statics_bytes,
            ep.init_copies,
            ep.ptr_fixups,
            ep.noreturn,
            ep.statics_align
        ));
    }
    s.push_str("  ],\n");
    s.push_str("  \"placements\": [\n");
    for (i, p) in report.placements.iter().enumerate() {
        let comma = if i + 1 < report.placements.len() { "," } else { "" };
        let tasks_json: Vec<String> = p.tasks.iter().map(|t| json_escape(t)).collect();
        s.push_str(&format!(
            "    {{ \"name\": {}, \"offset\": {}, \"size\": {}, \"align\": {}, \"is_tls\": {}, \"promoted_rodata\": {}, \"tasks\": [{}] }}{comma}\n",
            json_escape(&p.name),
            p.offset,
            p.size,
            p.align,
            p.is_tls,
            p.promoted_rodata,
            tasks_json.join(", ")
        ));
    }
    s.push_str("  ]\n");
    s.push_str("}\n");
    s
}

/// Embed zero-Flash/zero-RAM build metadata directly into the output `.o`:
/// 1. `SHN_ABS` global symbol `__megabin_statics_size_<name>` per entrypoint
///    (usable directly in linker scripts and `extern "C"`).
/// 2. Non-`SHF_ALLOC` section `.megabin.meta` carrying the full JSON manifest.
unsafe fn embed_metadata_in_module(llvm: &LlvmApi, module: LLVMModuleRef, report: &PassReport) {
    let mut asm = String::new();
    for ep in &report.entrypoints {
        asm.push_str(&format!(
            ".globl __megabin_statics_size_{name}\n.set __megabin_statics_size_{name}, {size}\n",
            name = ep.name,
            size = ep.statics_bytes
        ));
    }

    let json = format_manifest_json(report);
    asm.push_str(".pushsection .megabin.meta,\"\",%progbits\n");
    for chunk in json.as_bytes().chunks(96) {
        asm.push_str(".ascii \"");
        for &b in chunk {
            match b {
                b'\\' => asm.push_str("\\\\"),
                b'"' => asm.push_str("\\\""),
                0x20..=0x7E => asm.push(b as char),
                other => asm.push_str(&format!("\\{other:03o}")),
            }
        }
        asm.push_str("\"\n");
    }
    asm.push_str(".popsection\n");

    unsafe {
        (llvm.LLVMAppendModuleInlineAsm)(module, asm.as_ptr() as *const c_char, asm.len());
    }
}

// ===========================================================================
// Helper routines
// ===========================================================================

unsafe fn assign_per_symbol_sections(llvm: &LlvmApi, module: LLVMModuleRef) {
    let mut f = unsafe { (llvm.LLVMGetFirstFunction)(module) };
    while !f.is_null() {
        if unsafe { (llvm.LLVMIsDeclaration)(f) } == 0 {
            let sec = unsafe { llvm.global_section(f) };
            if sec.is_empty() {
                let name = unsafe { llvm.value_name(f) };
                if !name.is_empty() {
                    if let Ok(c_sec) = CString::new(format!(".text.{name}")) {
                        unsafe { (llvm.LLVMSetSection)(f, c_sec.as_ptr()) };
                    }
                }
            }
        }
        f = unsafe { (llvm.LLVMGetNextFunction)(f) };
    }

    let mut g = unsafe { (llvm.LLVMGetFirstGlobal)(module) };
    while !g.is_null() {
        if unsafe { (llvm.LLVMIsDeclaration)(g) } == 0 {
            let name = unsafe { llvm.value_name(g) };
            let sec = unsafe { llvm.global_section(g) };
            if !name.starts_with("llvm.") && sec.is_empty() {
                let prefix = if unsafe { (llvm.LLVMIsGlobalConstant)(g) } != 0 {
                    ".rodata"
                } else {
                    ".data"
                };
                if let Ok(c_sec) = CString::new(format!("{prefix}.{name}")) {
                    unsafe { (llvm.LLVMSetSection)(g, c_sec.as_ptr()) };
                }
            }
        }
        g = unsafe { (llvm.LLVMGetNextGlobal)(g) };
    }
}

unsafe fn extract_entrypoint_fn(llvm: &LlvmApi, val: LLVMValueRef) -> Option<LLVMValueRef> {
    if !unsafe { (llvm.LLVMIsAFunction)(val) }.is_null() {
        return Some(val);
    }
    if !unsafe { (llvm.LLVMIsAGlobalAlias)(val) }.is_null() {
        let aliasee = unsafe { (llvm.LLVMAliasGetAliasee)(val) };
        return unsafe { extract_entrypoint_fn(llvm, aliasee) };
    }
    if !unsafe { (llvm.LLVMIsAConstantStruct)(val) }.is_null()
        && unsafe { (llvm.LLVMGetNumOperands)(val) } >= 1
    {
        let op0 = unsafe { (llvm.LLVMGetOperand)(val, 0) };
        return unsafe { extract_entrypoint_fn(llvm, op0) };
    }
    if !unsafe { (llvm.LLVMIsAConstantExpr)(val) }.is_null()
        && unsafe { (llvm.LLVMGetNumOperands)(val) } >= 1
    {
        let op0 = unsafe { (llvm.LLVMGetOperand)(val, 0) };
        return unsafe { extract_entrypoint_fn(llvm, op0) };
    }
    None
}

unsafe fn remove_globals_from_llvm_used(
    llvm: &LlvmApi,
    ctx: LLVMContextRef,
    module: LLVMModuleRef,
    to_remove: &HashSet<LLVMValueRef>,
) {
    if to_remove.is_empty() {
        return;
    }
    let ptr_ty = unsafe { (llvm.LLVMPointerTypeInContext)(ctx, 0) };
    for used_name in ["llvm.used", "llvm.compiler.used"] {
        let c_name = CString::new(used_name).unwrap();
        let used_gv = unsafe { (llvm.LLVMGetNamedGlobal)(module, c_name.as_ptr()) };
        if used_gv.is_null() {
            continue;
        }
        let init = unsafe { (llvm.LLVMGetInitializer)(used_gv) };
        if init.is_null() {
            continue;
        }
        let n = unsafe { (llvm.LLVMGetNumOperands)(init) };
        let mut kept: Vec<LLVMValueRef> = Vec::new();
        let mut removed_any = false;
        for i in 0..n {
            let elem = unsafe { (llvm.LLVMGetOperand)(init, i as c_uint) };
            let root = unsafe { strip_const_casts(llvm, elem) };
            if to_remove.contains(&root) {
                removed_any = true;
            } else {
                kept.push(elem);
            }
        }
        if !removed_any {
            continue;
        }
        let linkage = unsafe { (llvm.LLVMGetLinkage)(used_gv) };
        let sec = unsafe { llvm.global_section(used_gv) };
        unsafe {
            (llvm.LLVMSetInitializer)(used_gv, std::ptr::null_mut());
            (llvm.LLVMDeleteGlobal)(used_gv);
        }
        if !kept.is_empty() {
            let arr_ty = unsafe { (llvm.LLVMArrayType2)(ptr_ty, kept.len() as u64) };
            let new_gv = unsafe { (llvm.LLVMAddGlobal)(module, arr_ty, c_name.as_ptr()) };
            let new_init =
                unsafe { (llvm.LLVMConstArray2)(ptr_ty, kept.as_mut_ptr(), kept.len() as u64) };
            unsafe {
                (llvm.LLVMSetInitializer)(new_gv, new_init);
                (llvm.LLVMSetLinkage)(new_gv, linkage);
                if !sec.is_empty() {
                    let c_sec = CString::new(sec).unwrap();
                    (llvm.LLVMSetSection)(new_gv, c_sec.as_ptr());
                }
            }
        }
    }
}

unsafe fn strip_const_casts(llvm: &LlvmApi, mut val: LLVMValueRef) -> LLVMValueRef {
    while !unsafe { (llvm.LLVMIsAConstantExpr)(val) }.is_null() {
        let op = unsafe { (llvm.LLVMGetConstOpcode)(val) };
        if op == LLVM_OP_BITCAST || op == LLVM_OP_ADDRSPACECAST {
            val = unsafe { (llvm.LLVMGetOperand)(val, 0) };
        } else {
            break;
        }
    }
    val
}

unsafe fn is_volatile_only_global(llvm: &LlvmApi, g: LLVMValueRef) -> bool {
    let mut mem_uses = 0usize;
    let mut non_volatile_or_escaped = false;
    let mut queue = VecDeque::new();
    let mut visited = HashSet::new();
    queue.push_back(g);
    visited.insert(g);

    while let Some(v) = queue.pop_front() {
        let mut u = unsafe { (llvm.LLVMGetFirstUse)(v) };
        while !u.is_null() {
            let user = unsafe { (llvm.LLVMGetUser)(u) };
            if !unsafe { (llvm.LLVMIsAConstantExpr)(user) }.is_null() {
                if visited.insert(user) {
                    queue.push_back(user);
                }
            } else if !unsafe { (llvm.LLVMIsALoadInst)(user) }.is_null()
                || !unsafe { (llvm.LLVMIsAStoreInst)(user) }.is_null()
                || !unsafe { (llvm.LLVMIsAAtomicRMWInst)(user) }.is_null()
                || !unsafe { (llvm.LLVMIsAAtomicCmpXchgInst)(user) }.is_null()
            {
                mem_uses += 1;
                if unsafe { (llvm.LLVMGetVolatile)(user) } == 0 {
                    non_volatile_or_escaped = true;
                }
            } else if !unsafe { (llvm.LLVMIsAInstruction)(user) }.is_null() {
                non_volatile_or_escaped = true;
            }
            u = unsafe { (llvm.LLVMGetNextUse)(u) };
        }
    }
    mem_uses > 0 && !non_volatile_or_escaped
}

unsafe fn const_references_any(
    llvm: &LlvmApi,
    val: LLVMValueRef,
    targets: &HashSet<LLVMValueRef>,
) -> bool {
    if val.is_null() {
        return false;
    }
    if !unsafe { (llvm.LLVMIsAGlobalVariable)(val) }.is_null() {
        return targets.contains(&val);
    }
    if !unsafe { (llvm.LLVMIsAGlobalAlias)(val) }.is_null() {
        let aliasee = unsafe { (llvm.LLVMAliasGetAliasee)(val) };
        return unsafe { const_references_any(llvm, aliasee, targets) };
    }
    if !unsafe { (llvm.LLVMIsAConstantDataSequential)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAConstantInt)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAConstantFP)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAConstantAggregateZero)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAConstantPointerNull)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAUndefValue)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAPoisonValue)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAFunction)(val) }.is_null()
    {
        return false;
    }
    let n = unsafe { (llvm.LLVMGetNumOperands)(val) };
    for i in 0..n {
        let op = unsafe { (llvm.LLVMGetOperand)(val, i as c_uint) };
        if unsafe { const_references_any(llvm, op, targets) } {
            return true;
        }
    }
    false
}

/// Visit every function / global variable leaf referenced by `val`, looking
/// through aliases and constant expressions/aggregates (but not into other
/// globals' initializers). Non-constant values (instructions, arguments,
/// metadata) are ignored.
unsafe fn for_each_const_ref(llvm: &LlvmApi, val: LLVMValueRef, f: &mut dyn FnMut(LLVMValueRef)) {
    if val.is_null() {
        return;
    }
    if !unsafe { (llvm.LLVMIsAFunction)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAGlobalVariable)(val) }.is_null()
    {
        f(val);
        return;
    }
    if !unsafe { (llvm.LLVMIsAGlobalAlias)(val) }.is_null() {
        let aliasee = unsafe { (llvm.LLVMAliasGetAliasee)(val) };
        unsafe { for_each_const_ref(llvm, aliasee, f) };
        return;
    }
    if unsafe { (llvm.LLVMIsAConstant)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAConstantDataSequential)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAConstantInt)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAConstantFP)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAConstantAggregateZero)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAConstantPointerNull)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAUndefValue)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAPoisonValue)(val) }.is_null()
    {
        return;
    }
    let n = unsafe { (llvm.LLVMGetNumOperands)(val) };
    for i in 0..n {
        let op = unsafe { (llvm.LLVMGetOperand)(val, i as c_uint) };
        unsafe { for_each_const_ref(llvm, op, f) };
    }
}

/// Transitive reachability from `root` across direct calls, function/global
/// references, and global initializers. Any indirect call is conservatively
/// assumed to reach every function in `indirect_targets` (the module's
/// address-taken functions), since function pointers can arrive through shared
/// memory from code this walk never sees. Other entrypoints are boundaries:
/// references to them are redirected to their wrappers, which run them in
/// their own statics frame.
unsafe fn compute_reach(
    llvm: &LlvmApi,
    root: LLVMValueRef,
    indirect_targets: &[LLVMValueRef],
    entry_bodies: &HashSet<LLVMValueRef>,
) -> Reach {
    let mut reach = Reach {
        fns: HashSet::new(),
        globals: HashSet::new(),
        parent: HashMap::new(),
        via_indirect: HashSet::new(),
    };
    let mut fn_queue: VecDeque<LLVMValueRef> = VecDeque::new();
    let mut glob_queue: VecDeque<LLVMValueRef> = VecDeque::new();
    let mut indirect_expanded = false;

    reach.fns.insert(root);
    fn_queue.push_back(root);

    while !fn_queue.is_empty() || !glob_queue.is_empty() {
        while let Some(f) = fn_queue.pop_front() {
            if unsafe { (llvm.LLVMIsDeclaration)(f) } != 0 {
                continue;
            }
            let mut bb = unsafe { (llvm.LLVMGetFirstBasicBlock)(f) };
            while !bb.is_null() {
                let mut inst = unsafe { (llvm.LLVMGetFirstInstruction)(bb) };
                while !inst.is_null() {
                    if !indirect_expanded && unsafe { is_indirect_call(llvm, inst) } {
                        indirect_expanded = true;
                        for &t in indirect_targets {
                            if reach.fns.insert(t) {
                                reach.parent.insert(t, f);
                                reach.via_indirect.insert(t);
                                fn_queue.push_back(t);
                            }
                        }
                    }
                    let nops = unsafe { (llvm.LLVMGetNumOperands)(inst) };
                    for i in 0..nops {
                        let op = unsafe { (llvm.LLVMGetOperand)(inst, i as c_uint) };
                        unsafe {
                            for_each_const_ref(llvm, op, &mut |v| {
                                reach_visit(llvm, &mut reach, v, f, entry_bodies, &mut fn_queue, &mut glob_queue)
                            });
                        }
                    }
                    inst = unsafe { (llvm.LLVMGetNextInstruction)(inst) };
                }
                bb = unsafe { (llvm.LLVMGetNextBasicBlock)(bb) };
            }
        }

        while let Some(gv) = glob_queue.pop_front() {
            if unsafe { (llvm.LLVMIsDeclaration)(gv) } != 0 {
                continue;
            }
            let init = unsafe { (llvm.LLVMGetInitializer)(gv) };
            unsafe {
                for_each_const_ref(llvm, init, &mut |v| {
                    reach_visit(llvm, &mut reach, v, gv, entry_bodies, &mut fn_queue, &mut glob_queue)
                });
            }
        }
    }
    reach
}

unsafe fn reach_visit(
    llvm: &LlvmApi,
    reach: &mut Reach,
    v: LLVMValueRef,
    from: LLVMValueRef,
    entry_bodies: &HashSet<LLVMValueRef>,
    fn_queue: &mut VecDeque<LLVMValueRef>,
    glob_queue: &mut VecDeque<LLVMValueRef>,
) {
    if entry_bodies.contains(&v) {
        return;
    }
    let is_fn = !unsafe { (llvm.LLVMIsAFunction)(v) }.is_null();
    let newly = if is_fn {
        reach.fns.insert(v)
    } else {
        reach.globals.insert(v)
    };
    if newly {
        reach.parent.insert(v, from);
        if is_fn {
            fn_queue.push_back(v);
        } else {
            glob_queue.push_back(v);
        }
    }
}

/// The callee of a call-like instruction is always its last operand.
unsafe fn call_callee(llvm: &LlvmApi, inst: LLVMValueRef) -> Option<LLVMValueRef> {
    if unsafe { (llvm.LLVMIsACallInst)(inst) }.is_null()
        && unsafe { (llvm.LLVMIsAInvokeInst)(inst) }.is_null()
        && unsafe { (llvm.LLVMIsACallBrInst)(inst) }.is_null()
    {
        return None;
    }
    let n = unsafe { (llvm.LLVMGetNumOperands)(inst) };
    Some(unsafe { (llvm.LLVMGetOperand)(inst, (n - 1) as c_uint) })
}

unsafe fn is_indirect_call(llvm: &LlvmApi, inst: LLVMValueRef) -> bool {
    let Some(mut callee) = (unsafe { call_callee(llvm, inst) }) else {
        return false;
    };
    loop {
        callee = unsafe { strip_const_casts(llvm, callee) };
        if unsafe { (llvm.LLVMIsAGlobalAlias)(callee) }.is_null() {
            break;
        }
        callee = unsafe { (llvm.LLVMAliasGetAliasee)(callee) };
    }
    unsafe { (llvm.LLVMIsAFunction)(callee) }.is_null()
        && unsafe { (llvm.LLVMIsAInlineAsm)(callee) }.is_null()
}

/// Whether an inline asm constraint string declares `r9` as an output or clobber.
fn asm_clobbers_r9(constraints: &str) -> bool {
    constraints
        .split(',')
        .any(|c| (c.starts_with('=') || c.starts_with('~')) && c.contains("{r9}"))
}

/// Scan every defined function once, before any rewriting:
/// - returns the defined functions whose address is taken (used other than as
///   a direct callee, or referenced from a global initializer), in module order;
/// - warns about inline asm that declares `r9` as an output/clobber.
unsafe fn scan_functions(llvm: &LlvmApi, module: LLVMModuleRef) -> Vec<LLVMValueRef> {
    let mut taken: HashSet<LLVMValueRef> = HashSet::new();
    let mut note_taken = |v: LLVMValueRef| {
        if !unsafe { (llvm.LLVMIsAFunction)(v) }.is_null()
            && unsafe { (llvm.LLVMIsDeclaration)(v) } == 0
        {
            taken.insert(v);
        }
    };

    let mut f = unsafe { (llvm.LLVMGetFirstFunction)(module) };
    while !f.is_null() {
        let mut warned_r9 = false;
        let mut bb = unsafe { (llvm.LLVMGetFirstBasicBlock)(f) };
        while !bb.is_null() {
            let mut inst = unsafe { (llvm.LLVMGetFirstInstruction)(bb) };
            while !inst.is_null() {
                let callee = unsafe { call_callee(llvm, inst) };
                if let Some(c) = callee {
                    if !warned_r9
                        && !unsafe { (llvm.LLVMIsAInlineAsm)(c) }.is_null()
                        && asm_clobbers_r9(&unsafe { llvm.inline_asm_constraints(c) })
                    {
                        warned_r9 = true;
                        eprintln!(
                            "warning: inline asm in `{}` declares `r9` as an output/clobber; megabin reserves \
                             r9 as the per-task statics base. It is restored on return, but any call made \
                             before then sees a corrupt base",
                            display_name(&unsafe { llvm.value_name(f) })
                        );
                    }
                }
                let nops = unsafe { (llvm.LLVMGetNumOperands)(inst) };
                let callee_idx = callee.map(|_| nops - 1);
                for i in 0..nops {
                    if Some(i) == callee_idx {
                        continue;
                    }
                    let op = unsafe { (llvm.LLVMGetOperand)(inst, i as c_uint) };
                    unsafe { for_each_const_ref(llvm, op, &mut note_taken) };
                }
                inst = unsafe { (llvm.LLVMGetNextInstruction)(inst) };
            }
            bb = unsafe { (llvm.LLVMGetNextBasicBlock)(bb) };
        }
        f = unsafe { (llvm.LLVMGetNextFunction)(f) };
    }

    let mut g = unsafe { (llvm.LLVMGetFirstGlobal)(module) };
    while !g.is_null() {
        if !unsafe { llvm.value_name(g) }.starts_with("llvm.") {
            let init = unsafe { (llvm.LLVMGetInitializer)(g) };
            unsafe { for_each_const_ref(llvm, init, &mut note_taken) };
        }
        g = unsafe { (llvm.LLVMGetNextGlobal)(g) };
    }

    let mut ordered = Vec::with_capacity(taken.len());
    let mut f = unsafe { (llvm.LLVMGetFirstFunction)(module) };
    while !f.is_null() {
        if taken.contains(&f) {
            ordered.push(f);
        }
        f = unsafe { (llvm.LLVMGetNextFunction)(f) };
    }
    ordered
}

/// Functions that can be entered without going through an entrypoint wrapper,
/// paired with the reason: externally visible definitions, handlers referenced
/// from untouched tables (e.g. vector tables), and `llvm.used` / ctor entries.
unsafe fn collect_non_entrypoint_roots(
    llvm: &LlvmApi,
    module: LLVMModuleRef,
    body_fns: &HashSet<LLVMValueRef>,
    untouched_defs: &[LLVMValueRef],
) -> Vec<(LLVMValueRef, String)> {
    let mut roots: Vec<(LLVMValueRef, String)> = Vec::new();
    let mut seen: HashSet<LLVMValueRef> = body_fns.clone();

    let mut f = unsafe { (llvm.LLVMGetFirstFunction)(module) };
    while !f.is_null() {
        let linkage = unsafe { (llvm.LLVMGetLinkage)(f) };
        if unsafe { (llvm.LLVMIsDeclaration)(f) } == 0
            && linkage != LLVM_INTERNAL_LINKAGE
            && linkage != LLVM_PRIVATE_LINKAGE
            && seen.insert(f)
        {
            roots.push((f, "exported symbol".into()));
        }
        f = unsafe { (llvm.LLVMGetNextFunction)(f) };
    }

    let mut referencing: Vec<(LLVMValueRef, String)> = untouched_defs
        .iter()
        .map(|&g| {
            let why = unsafe {
                format!(
                    "referenced from `{}` in section `{}`",
                    llvm.value_name(g),
                    llvm.global_section(g)
                )
            };
            (g, why)
        })
        .collect();
    for special in ["llvm.used", "llvm.compiler.used", "llvm.global_ctors", "llvm.global_dtors"] {
        let c_name = CString::new(special).unwrap();
        let g = unsafe { (llvm.LLVMGetNamedGlobal)(module, c_name.as_ptr()) };
        if !g.is_null() {
            referencing.push((g, format!("listed in `{special}`")));
        }
    }
    for (g, why) in referencing {
        let init = unsafe { (llvm.LLVMGetInitializer)(g) };
        unsafe {
            for_each_const_ref(llvm, init, &mut |v| {
                if !(llvm.LLVMIsAFunction)(v).is_null()
                    && (llvm.LLVMIsDeclaration)(v) == 0
                    && seen.insert(v)
                {
                    roots.push((v, why.clone()));
                }
            });
        }
    }
    roots
}

/// Functions containing an instruction that uses `g` (directly or through
/// constant expressions).
unsafe fn instruction_user_fns(llvm: &LlvmApi, g: LLVMValueRef) -> Vec<LLVMValueRef> {
    let mut fns: Vec<LLVMValueRef> = Vec::new();
    let mut queue = VecDeque::from([g]);
    let mut visited = HashSet::from([g]);
    while let Some(v) = queue.pop_front() {
        let mut u = unsafe { (llvm.LLVMGetFirstUse)(v) };
        while !u.is_null() {
            let user = unsafe { (llvm.LLVMGetUser)(u) };
            if !unsafe { (llvm.LLVMIsAInstruction)(user) }.is_null() {
                let bb = unsafe { (llvm.LLVMGetInstructionParent)(user) };
                let f = unsafe { (llvm.LLVMGetBasicBlockParent)(bb) };
                if !fns.contains(&f) {
                    fns.push(f);
                }
            } else if !unsafe { (llvm.LLVMIsAConstantExpr)(user) }.is_null() && visited.insert(user) {
                queue.push_back(user);
            }
            u = unsafe { (llvm.LLVMGetNextUse)(u) };
        }
    }
    fns
}

/// Evaluate a constant pointer expression rooted at an RW global to `(target_r9_offset)`.
unsafe fn eval_const_rw_ptr(
    llvm: &LlvmApi,
    td: LLVMTargetDataRef,
    val: LLVMValueRef,
    rw_offsets: &HashMap<LLVMValueRef, u64>,
) -> Result<Option<u64>, String> {
    if !unsafe { (llvm.LLVMIsAGlobalVariable)(val) }.is_null() {
        return Ok(rw_offsets.get(&val).copied());
    }
    if !unsafe { (llvm.LLVMIsAGlobalAlias)(val) }.is_null() {
        let aliasee = unsafe { (llvm.LLVMAliasGetAliasee)(val) };
        return unsafe { eval_const_rw_ptr(llvm, td, aliasee, rw_offsets) };
    }
    if !unsafe { (llvm.LLVMIsAConstantExpr)(val) }.is_null() {
        let op = unsafe { (llvm.LLVMGetConstOpcode)(val) };
        match op {
            LLVM_OP_BITCAST | LLVM_OP_ADDRSPACECAST => {
                let base = unsafe { (llvm.LLVMGetOperand)(val, 0) };
                return unsafe { eval_const_rw_ptr(llvm, td, base, rw_offsets) };
            }
            LLVM_OP_GETELEMENTPTR => {
                let base = unsafe { (llvm.LLVMGetOperand)(val, 0) };
                if let Some(base_off) = unsafe { eval_const_rw_ptr(llvm, td, base, rw_offsets)? } {
                    let delta = unsafe { compute_const_gep_byte_offset(llvm, td, val)? };
                    let target = (base_off as i64)
                        .checked_add(delta)
                        .ok_or_else(|| "constant GEP offset overflow".to_string())?;
                    if target < 0 {
                        return Err(format!("negative r9 offset in static initializer: {target}"));
                    }
                    return Ok(Some(target as u64));
                }
            }
            _ => {}
        }
    }
    Ok(None)
}

unsafe fn compute_const_gep_byte_offset(
    llvm: &LlvmApi,
    td: LLVMTargetDataRef,
    gep: LLVMValueRef,
) -> Result<i64, String> {
    let nops = unsafe { (llvm.LLVMGetNumOperands)(gep) };
    if nops < 2 {
        return Ok(0);
    }
    let mut cur_ty = unsafe { (llvm.LLVMGetGEPSourceElementType)(gep) };
    let mut total: i64 = 0;

    // First index steps by source element type ABI size
    let idx0 = unsafe { (llvm.LLVMGetOperand)(gep, 1) };
    if unsafe { (llvm.LLVMIsAConstantInt)(idx0) }.is_null() {
        return Err("non-constant GEP index in static initializer".into());
    }
    let idx0_val = unsafe { (llvm.LLVMConstIntGetSExtValue)(idx0) };
    let stride0 = unsafe { (llvm.LLVMABISizeOfType)(td, cur_ty) } as i64;
    total += idx0_val * stride0;

    for i in 2..nops {
        let idx = unsafe { (llvm.LLVMGetOperand)(gep, i as c_uint) };
        if unsafe { (llvm.LLVMIsAConstantInt)(idx) }.is_null() {
            return Err("non-constant GEP index in static initializer".into());
        }
        let idx_val = unsafe { (llvm.LLVMConstIntGetSExtValue)(idx) };
        let kind = unsafe { (llvm.LLVMGetTypeKind)(cur_ty) };
        match kind {
            LLVM_STRUCT_TYPE_KIND => {
                let field_off =
                    unsafe { (llvm.LLVMOffsetOfElement)(td, cur_ty, idx_val as c_uint) } as i64;
                total += field_off;
                let count = unsafe { (llvm.LLVMCountStructElementTypes)(cur_ty) } as usize;
                let mut elem_tys = vec![std::ptr::null_mut(); count];
                unsafe { (llvm.LLVMGetStructElementTypes)(cur_ty, elem_tys.as_mut_ptr()) };
                cur_ty = elem_tys[idx_val as usize];
            }
            LLVM_ARRAY_TYPE_KIND | LLVM_VECTOR_TYPE_KIND => {
                cur_ty = unsafe { (llvm.LLVMGetElementType)(cur_ty) };
                let stride = unsafe { (llvm.LLVMABISizeOfType)(td, cur_ty) } as i64;
                total += idx_val * stride;
            }
            _ => {
                return Err(format!("unexpected GEP type kind {kind} in constant initializer"));
            }
        }
    }
    Ok(total)
}

/// Clone a constant initializer replacing any RW-global pointer leaves with `null`
/// and recording `(dst_off, target_off)` fixups.
#[allow(clippy::too_many_arguments)]
unsafe fn sanitize_const_and_extract_fixups(
    llvm: &LlvmApi,
    ctx: LLVMContextRef,
    td: LLVMTargetDataRef,
    ptr_ty: LLVMTypeRef,
    val: LLVMValueRef,
    cur_off: u64,
    rw_offsets: &HashMap<LLVMValueRef, u64>,
    fixups: &mut Vec<PtrFixup>,
) -> Result<LLVMValueRef, String> {
    if !unsafe { (llvm.LLVMIsAConstantDataSequential)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAConstantInt)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAConstantFP)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAConstantAggregateZero)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAConstantPointerNull)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAUndefValue)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAPoisonValue)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAFunction)(val) }.is_null()
    {
        return Ok(val);
    }

    if let Some(target_off) = unsafe { eval_const_rw_ptr(llvm, td, val, rw_offsets)? } {
        fixups.push(PtrFixup {
            dst_off: cur_off,
            target_off,
        });
        return Ok(unsafe { (llvm.LLVMConstPointerNull)(ptr_ty) });
    }

    if !unsafe { (llvm.LLVMIsAConstantStruct)(val) }.is_null() {
        let struct_ty = unsafe { (llvm.LLVMTypeOf)(val) };
        let n = unsafe { (llvm.LLVMGetNumOperands)(val) } as usize;
        let mut elems = Vec::with_capacity(n);
        let mut changed = false;
        for i in 0..n {
            let field_off = unsafe { (llvm.LLVMOffsetOfElement)(td, struct_ty, i as c_uint) };
            let orig = unsafe { (llvm.LLVMGetOperand)(val, i as c_uint) };
            let new_e = unsafe {
                sanitize_const_and_extract_fixups(
                    llvm,
                    ctx,
                    td,
                    ptr_ty,
                    orig,
                    cur_off + field_off,
                    rw_offsets,
                    fixups,
                )?
            };
            if new_e != orig {
                changed = true;
            }
            elems.push(new_e);
        }
        if !changed {
            return Ok(val);
        }
        return if unsafe { (llvm.LLVMIsLiteralStruct)(struct_ty) } != 0 {
            let packed = unsafe { (llvm.LLVMIsPackedStruct)(struct_ty) };
            Ok(unsafe {
                (llvm.LLVMConstStructInContext)(ctx, elems.as_mut_ptr(), elems.len() as c_uint, packed)
            })
        } else {
            Ok(unsafe {
                (llvm.LLVMConstNamedStruct)(struct_ty, elems.as_mut_ptr(), elems.len() as c_uint)
            })
        };
    }

    if !unsafe { (llvm.LLVMIsAConstantArray)(val) }.is_null() {
        let arr_ty = unsafe { (llvm.LLVMTypeOf)(val) };
        let elem_ty = unsafe { (llvm.LLVMGetElementType)(arr_ty) };
        let stride = unsafe { (llvm.LLVMABISizeOfType)(td, elem_ty) };
        let n = unsafe { (llvm.LLVMGetNumOperands)(val) } as usize;
        let mut elems = Vec::with_capacity(n);
        let mut changed = false;
        for i in 0..n {
            let orig = unsafe { (llvm.LLVMGetOperand)(val, i as c_uint) };
            let new_e = unsafe {
                sanitize_const_and_extract_fixups(
                    llvm,
                    ctx,
                    td,
                    ptr_ty,
                    orig,
                    cur_off + (i as u64) * stride,
                    rw_offsets,
                    fixups,
                )?
            };
            if new_e != orig {
                changed = true;
            }
            elems.push(new_e);
        }
        if !changed {
            return Ok(val);
        }
        return Ok(unsafe { (llvm.LLVMConstArray2)(elem_ty, elems.as_mut_ptr(), elems.len() as u64) });
    }

    // Any remaining constant (e.g. pointer to .rodata or shared global) must not reference RW globals
    let rw_keys: HashSet<LLVMValueRef> = rw_offsets.keys().copied().collect();
    if unsafe { const_references_any(llvm, val, &rw_keys) } {
        return Err(
            "unsupported complex constant expression referencing an isolated static inside a static initializer"
                .into(),
        );
    }
    Ok(val)
}

unsafe fn is_all_zero_const(llvm: &LlvmApi, val: LLVMValueRef) -> bool {
    if unsafe { (llvm.LLVMIsNull)(val) } != 0
        || !unsafe { (llvm.LLVMIsAConstantAggregateZero)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAConstantPointerNull)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAUndefValue)(val) }.is_null()
    {
        return true;
    }
    if !unsafe { (llvm.LLVMIsAConstantStruct)(val) }.is_null()
        || !unsafe { (llvm.LLVMIsAConstantArray)(val) }.is_null()
    {
        let n = unsafe { (llvm.LLVMGetNumOperands)(val) };
        for i in 0..n {
            let op = unsafe { (llvm.LLVMGetOperand)(val, i as c_uint) };
            if !unsafe { is_all_zero_const(llvm, op) } {
                return false;
            }
        }
        return true;
    }
    false
}

unsafe fn ensure_reserve_r9_attr(llvm: &LlvmApi, ctx: LLVMContextRef, f: LLVMValueRef) {
    let existing = unsafe { llvm.string_attr(f, "target-features") }.unwrap_or_default();
    if existing.split(',').any(|tok| tok == "+reserve-r9") {
        return;
    }
    let updated = if existing.is_empty() {
        "+reserve-r9".to_string()
    } else {
        format!("{existing},+reserve-r9")
    };
    unsafe { llvm.set_string_attr(ctx, f, "target-features", &updated) };
}

unsafe fn value_uses_any_rw(
    llvm: &LlvmApi,
    val: LLVMValueRef,
    rw_offsets: &HashMap<LLVMValueRef, u64>,
) -> bool {
    if val.is_null() {
        return false;
    }
    if !unsafe { (llvm.LLVMIsAGlobalVariable)(val) }.is_null() {
        return rw_offsets.contains_key(&val);
    }
    if !unsafe { (llvm.LLVMIsAGlobalAlias)(val) }.is_null() {
        let aliasee = unsafe { (llvm.LLVMAliasGetAliasee)(val) };
        return unsafe { value_uses_any_rw(llvm, aliasee, rw_offsets) };
    }
    if !unsafe { (llvm.LLVMIsAConstantExpr)(val) }.is_null() {
        let n = unsafe { (llvm.LLVMGetNumOperands)(val) };
        for i in 0..n {
            let op = unsafe { (llvm.LLVMGetOperand)(val, i as c_uint) };
            if unsafe { value_uses_any_rw(llvm, op, rw_offsets) } {
                return true;
            }
        }
    }
    false
}

unsafe fn function_uses_any_rw(
    llvm: &LlvmApi,
    f: LLVMValueRef,
    rw_offsets: &HashMap<LLVMValueRef, u64>,
) -> bool {
    let mut bb = unsafe { (llvm.LLVMGetFirstBasicBlock)(f) };
    while !bb.is_null() {
        let mut inst = unsafe { (llvm.LLVMGetFirstInstruction)(bb) };
        while !inst.is_null() {
            let nops = unsafe { (llvm.LLVMGetNumOperands)(inst) };
            for i in 0..nops {
                let op = unsafe { (llvm.LLVMGetOperand)(inst, i as c_uint) };
                if unsafe { value_uses_any_rw(llvm, op, rw_offsets) } {
                    return true;
                }
            }
            inst = unsafe { (llvm.LLVMGetNextInstruction)(inst) };
        }
        bb = unsafe { (llvm.LLVMGetNextBasicBlock)(bb) };
    }
    false
}

#[allow(clippy::too_many_arguments)]
unsafe fn rewrite_function_rw_uses(
    llvm: &LlvmApi,
    td: LLVMTargetDataRef,
    builder: LLVMBuilderRef,
    f: LLVMValueRef,
    i8_ty: LLVMTypeRef,
    i32_ty: LLVMTypeRef,
    read_r9_fn_ty: LLVMTypeRef,
    read_r9_pure_asm: LLVMValueRef,
    rw_offsets: &HashMap<LLVMValueRef, u64>,
) -> Result<(), String> {
    // Position right after leading allocas in entry block so materialized
    // `%r9_base` + GEPs dominate every basic block and PHI node in `f`.
    let entry_bb = unsafe { (llvm.LLVMGetFirstBasicBlock)(f) };
    let mut insert_pt = unsafe { (llvm.LLVMGetFirstInstruction)(entry_bb) };
    while !insert_pt.is_null() && !unsafe { (llvm.LLVMIsAAllocaInst)(insert_pt) }.is_null() {
        insert_pt = unsafe { (llvm.LLVMGetNextInstruction)(insert_pt) };
    }
    unsafe { (llvm.LLVMPositionBuilderBefore)(builder, insert_pt) };

    let c_r9 = CString::new("r9.base").unwrap();
    let r9_base = unsafe {
        (llvm.LLVMBuildCall2)(
            builder,
            read_r9_fn_ty,
            read_r9_pure_asm,
            std::ptr::null_mut(),
            0,
            c_r9.as_ptr(),
        )
    };

    let mut gep_cache: BTreeMap<u64, LLVMValueRef> = BTreeMap::new();
    gep_cache.insert(0, r9_base);

    let mut bb = entry_bb;
    while !bb.is_null() {
        let mut inst = unsafe { (llvm.LLVMGetFirstInstruction)(bb) };
        while !inst.is_null() {
            let nops = unsafe { (llvm.LLVMGetNumOperands)(inst) };
            for i in 0..nops {
                let op = unsafe { (llvm.LLVMGetOperand)(inst, i as c_uint) };
                if unsafe { value_uses_any_rw(llvm, op, rw_offsets) } {
                    let replacement = unsafe {
                        materialize_rw_value(
                            llvm,
                            td,
                            builder,
                            insert_pt,
                            i8_ty,
                            i32_ty,
                            r9_base,
                            op,
                            rw_offsets,
                            &mut gep_cache,
                        )?
                    };
                    unsafe { (llvm.LLVMSetOperand)(inst, i as c_uint, replacement) };
                }
            }
            inst = unsafe { (llvm.LLVMGetNextInstruction)(inst) };
        }
        bb = unsafe { (llvm.LLVMGetNextBasicBlock)(bb) };
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
unsafe fn materialize_rw_value(
    llvm: &LlvmApi,
    td: LLVMTargetDataRef,
    builder: LLVMBuilderRef,
    insert_pt: LLVMValueRef,
    i8_ty: LLVMTypeRef,
    i32_ty: LLVMTypeRef,
    r9_base: LLVMValueRef,
    val: LLVMValueRef,
    rw_offsets: &HashMap<LLVMValueRef, u64>,
    gep_cache: &mut BTreeMap<u64, LLVMValueRef>,
) -> Result<LLVMValueRef, String> {
    // Fast path: direct RW global or constant GEP/bitcast off an RW global
    if let Some(off) = unsafe { eval_const_rw_ptr(llvm, td, val, rw_offsets)? } {
        if let Some(&cached) = gep_cache.get(&off) {
            return Ok(cached);
        }
        unsafe { (llvm.LLVMPositionBuilderBefore)(builder, insert_pt) };
        let mut idx = [unsafe { (llvm.LLVMConstInt)(i32_ty, off, 0) }];
        let name = CString::new(format!("r9.off.{off}")).unwrap();
        let ptr = unsafe {
            (llvm.LLVMBuildInBoundsGEP2)(
                builder,
                i8_ty,
                r9_base,
                idx.as_mut_ptr(),
                1,
                name.as_ptr(),
            )
        };
        gep_cache.insert(off, ptr);
        return Ok(ptr);
    }

    // General path: recursively lower ConstantExpr containing an RW global
    if !unsafe { (llvm.LLVMIsAConstantExpr)(val) }.is_null() {
        let op = unsafe { (llvm.LLVMGetConstOpcode)(val) };
        let dest_ty = unsafe { (llvm.LLVMTypeOf)(val) };
        let nops = unsafe { (llvm.LLVMGetNumOperands)(val) } as usize;
        let mut lowered = Vec::with_capacity(nops);
        for i in 0..nops {
            let sub = unsafe { (llvm.LLVMGetOperand)(val, i as c_uint) };
            if unsafe { value_uses_any_rw(llvm, sub, rw_offsets) } {
                lowered.push(unsafe {
                    materialize_rw_value(
                        llvm, td, builder, insert_pt, i8_ty, i32_ty, r9_base, sub, rw_offsets,
                        gep_cache,
                    )?
                });
            } else {
                lowered.push(sub);
            }
        }

        unsafe { (llvm.LLVMPositionBuilderBefore)(builder, insert_pt) };
        let empty = CString::new("").unwrap();
        return match op {
            LLVM_OP_BITCAST | LLVM_OP_ADDRSPACECAST => Ok(lowered[0]),
            LLVM_OP_PTRTOINT => Ok(unsafe {
                (llvm.LLVMBuildPtrToInt)(builder, lowered[0], dest_ty, empty.as_ptr())
            }),
            LLVM_OP_INTTOPTR => Ok(unsafe {
                (llvm.LLVMBuildIntToPtr)(builder, lowered[0], dest_ty, empty.as_ptr())
            }),
            LLVM_OP_TRUNC | LLVM_OP_ZEXT | LLVM_OP_SEXT => Ok(unsafe {
                (llvm.LLVMBuildCast)(builder, op, lowered[0], dest_ty, empty.as_ptr())
            }),
            LLVM_OP_GETELEMENTPTR => {
                let src_ty = unsafe { (llvm.LLVMGetGEPSourceElementType)(val) };
                let mut indices = lowered[1..].to_vec();
                Ok(unsafe {
                    (llvm.LLVMBuildGEP2)(
                        builder,
                        src_ty,
                        lowered[0],
                        indices.as_mut_ptr(),
                        indices.len() as c_uint,
                        empty.as_ptr(),
                    )
                })
            }
            LLVM_OP_ADD | LLVM_OP_SUB | LLVM_OP_MUL | LLVM_OP_SHL | LLVM_OP_LSHR
            | LLVM_OP_ASHR | LLVM_OP_AND | LLVM_OP_OR | LLVM_OP_XOR => Ok(unsafe {
                (llvm.LLVMBuildBinOp)(builder, op, lowered[0], lowered[1], empty.as_ptr())
            }),
            other => Err(format!(
                "unsupported ConstantExpr opcode {other} referencing an isolated static"
            )),
        };
    }

    Ok(val)
}

#[allow(clippy::too_many_arguments)]
unsafe fn synthesize_entrypoint_wrapper(
    llvm: &LlvmApi,
    ctx: LLVMContextRef,
    module: LLVMModuleRef,
    builder: LLVMBuilderRef,
    ep: &EntrypointInfo,
    i8_ty: LLVMTypeRef,
    i32_ty: LLVMTypeRef,
    read_r9_fn_ty: LLVMTypeRef,
    read_r9_sideeff_asm: LLVMValueRef,
    write_r9_fn_ty: LLVMTypeRef,
    write_r9_asm: LLVMValueRef,
) -> Result<(), String> {
    let body_fn = ep.body_fn;
    let body_name = format!("__megabin_body__{}", ep.export_name);
    unsafe {
        llvm.set_value_name(body_fn, &body_name);
        (llvm.LLVMSetLinkage)(body_fn, LLVM_INTERNAL_LINKAGE);
        llvm.add_enum_attr(ctx, body_fn, "noinline");
    }

    // An existing *declaration* with the export name (e.g. an `extern "C"` block
    // in the crate calling the entrypoint) is folded into the wrapper below; any
    // other symbol with that name is a hard conflict.
    let c_export = CString::new(ep.export_name.as_str()).unwrap();
    let existing_decl = unsafe { (llvm.LLVMGetNamedFunction)(module, c_export.as_ptr()) };
    if !existing_decl.is_null() && unsafe { (llvm.LLVMIsDeclaration)(existing_decl) } == 0 {
        return Err(format!(
            "entrypoint symbol `{}` conflicts with an existing function of the same name",
            ep.export_name
        ));
    }
    if !unsafe { (llvm.LLVMGetNamedGlobal)(module, c_export.as_ptr()) }.is_null() {
        return Err(format!(
            "entrypoint symbol `{}` conflicts with an existing static of the same name",
            ep.export_name
        ));
    }

    let fn_ty = unsafe { (llvm.LLVMGlobalGetValueType)(body_fn) };
    let body_cc = unsafe { (llvm.LLVMGetFunctionCallConv)(body_fn) };
    let wrapper = unsafe { (llvm.LLVMAddFunction)(module, c_export.as_ptr(), fn_ty) };
    unsafe {
        (llvm.LLVMSetLinkage)(wrapper, LLVM_EXTERNAL_LINKAGE);
        (llvm.LLVMSetFunctionCallConv)(wrapper, body_cc);
        llvm.add_enum_attr(ctx, wrapper, "nounwind");
        if ep.is_noreturn {
            llvm.add_enum_attr(ctx, wrapper, "noreturn");
        }
        if let Some(cpu) = llvm.string_attr(body_fn, "target-cpu") {
            llvm.set_string_attr(ctx, wrapper, "target-cpu", &cpu);
        }
        if let Some(feats) = llvm.string_attr(body_fn, "target-features") {
            llvm.set_string_attr(ctx, wrapper, "target-features", &feats);
        }
        ensure_reserve_r9_attr(llvm, ctx, wrapper);
    }

    let c_entry = CString::new("entry").unwrap();
    let bb = unsafe { (llvm.LLVMAppendBasicBlockInContext)(ctx, wrapper, c_entry.as_ptr()) };
    unsafe { (llvm.LLVMPositionBuilderAtEnd)(builder, bb) };

    let mut old_r9: Option<LLVMValueRef> = None;

    if ep.frame_size > 0 {
        // 1. Allocate task statics frame on top-level stack (at least 8-byte aligned
        //    for AAPCS; more if a static demands it, which realigns the stack)
        let frame_align = ep.frame_align as c_uint;
        let frame_ty = unsafe { (llvm.LLVMArrayType2)(i8_ty, ep.frame_size) };
        let c_statics = CString::new("task.statics").unwrap();
        let statics = unsafe { (llvm.LLVMBuildAlloca)(builder, frame_ty, c_statics.as_ptr()) };
        unsafe { (llvm.LLVMSetAlignment)(statics, frame_align) };

        // 2. Zero-initialize entire statics frame (.bss + padding)
        let zero_u8 = unsafe { (llvm.LLVMConstInt)(i8_ty, 0, 0) };
        let len_i32 = unsafe { (llvm.LLVMConstInt)(i32_ty, ep.frame_size, 0) };
        unsafe { (llvm.LLVMBuildMemSet)(builder, statics, zero_u8, len_i32, frame_align) };

        // 3. Copy non-zero .data initializers from .rodata templates
        let empty = CString::new("").unwrap();
        for copy in &ep.init_copies {
            let dst = if copy.dst_off == 0 {
                statics
            } else {
                let mut idx = [unsafe { (llvm.LLVMConstInt)(i32_ty, copy.dst_off, 0) }];
                unsafe {
                    (llvm.LLVMBuildInBoundsGEP2)(
                        builder,
                        i8_ty,
                        statics,
                        idx.as_mut_ptr(),
                        1,
                        empty.as_ptr(),
                    )
                }
            };
            let copy_len = unsafe { (llvm.LLVMConstInt)(i32_ty, copy.size, 0) };
            unsafe {
                (llvm.LLVMBuildMemCpy)(
                    builder,
                    dst,
                    copy.align.max(1),
                    copy.src_global,
                    copy.align.max(1),
                    copy_len,
                );
            }
        }

        // 4. Patch static-to-static pointer fixups relative to this task's stack frame
        for fixup in &ep.ptr_fixups {
            let mut dst_idx = [unsafe { (llvm.LLVMConstInt)(i32_ty, fixup.dst_off, 0) }];
            let dst_ptr = unsafe {
                (llvm.LLVMBuildInBoundsGEP2)(
                    builder,
                    i8_ty,
                    statics,
                    dst_idx.as_mut_ptr(),
                    1,
                    empty.as_ptr(),
                )
            };
            let mut tgt_idx = [unsafe { (llvm.LLVMConstInt)(i32_ty, fixup.target_off, 0) }];
            let tgt_ptr = unsafe {
                (llvm.LLVMBuildInBoundsGEP2)(
                    builder,
                    i8_ty,
                    statics,
                    tgt_idx.as_mut_ptr(),
                    1,
                    empty.as_ptr(),
                )
            };
            // The frame base is at least 8-aligned, so the offset alone determines
            // the slot's alignment (pointers inside packed structs may be unaligned).
            let st = unsafe { (llvm.LLVMBuildStore)(builder, tgt_ptr, dst_ptr) };
            let st_align = 1u32 << fixup.dst_off.trailing_zeros().min(2);
            unsafe { (llvm.LLVMSetAlignment)(st, st_align) };
        }

        // 5. Save previous r9 if the entrypoint can return (Thumb-1/v6-M safe!)
        if !ep.is_noreturn {
            let c_old = CString::new("old.r9").unwrap();
            let saved = unsafe {
                (llvm.LLVMBuildCall2)(
                    builder,
                    read_r9_fn_ty,
                    read_r9_sideeff_asm,
                    std::ptr::null_mut(),
                    0,
                    c_old.as_ptr(),
                )
            };
            old_r9 = Some(saved);
        }

        // 6. Activate task static base register `r9 = %task.statics`
        let mut args = [statics];
        unsafe {
            (llvm.LLVMBuildCall2)(
                builder,
                write_r9_fn_ty,
                write_r9_asm,
                args.as_mut_ptr(),
                1,
                empty.as_ptr(),
            );
        }
    }

    // 7. Forward all parameters to the non-inlined body (strictly non-tail call!)
    let n_params = unsafe { (llvm.LLVMCountParamTypes)(fn_ty) };
    let mut call_args: Vec<LLVMValueRef> = (0..n_params)
        .map(|i| unsafe { (llvm.LLVMGetParam)(wrapper, i) })
        .collect();
    let empty = CString::new("").unwrap();
    let ret_ty = unsafe { (llvm.LLVMGetReturnType)(fn_ty) };
    let is_void = unsafe { (llvm.LLVMGetTypeKind)(ret_ty) } == LLVM_VOID_TYPE_KIND;
    let call_name = if is_void {
        empty.as_ptr()
    } else {
        CString::new("res").unwrap().into_raw()
    };
    let call_inst = unsafe {
        (llvm.LLVMBuildCall2)(
            builder,
            fn_ty,
            body_fn,
            call_args.as_mut_ptr(),
            call_args.len() as c_uint,
            call_name,
        )
    };
    if !is_void {
        let _ = unsafe { CString::from_raw(call_name as *mut c_char) };
    }
    unsafe { (llvm.LLVMSetInstructionCallConv)(call_inst, body_cc) };
    unsafe { copy_abi_attrs(llvm, body_fn, wrapper, call_inst, n_params) };

    if ep.is_noreturn {
        unsafe { (llvm.LLVMBuildUnreachable)(builder) };
    } else {
        if let Some(saved) = old_r9 {
            let mut restore_args = [saved];
            unsafe {
                (llvm.LLVMBuildCall2)(
                    builder,
                    write_r9_fn_ty,
                    write_r9_asm,
                    restore_args.as_mut_ptr(),
                    1,
                    empty.as_ptr(),
                );
            }
        }
        if is_void {
            unsafe { (llvm.LLVMBuildRetVoid)(builder) };
        } else {
            unsafe { (llvm.LLVMBuildRet)(builder, call_inst) };
        }
    }

    // Route every other reference to the entrypoint (direct calls from other
    // code, function pointers, task tables) through the wrapper so it always
    // runs with its own statics frame; only the wrapper calls the body.
    unsafe {
        if !existing_decl.is_null() {
            (llvm.LLVMReplaceAllUsesWith)(existing_decl, wrapper);
            (llvm.LLVMDeleteFunction)(existing_decl);
            llvm.set_value_name(wrapper, &ep.export_name);
        }
        (llvm.LLVMReplaceAllUsesWith)(body_fn, wrapper);
        let callee_idx = (llvm.LLVMGetNumOperands)(call_inst) - 1;
        (llvm.LLVMSetOperand)(call_inst, callee_idx as c_uint, body_fn);
    }
    Ok(())
}

/// Copy the ABI-affecting return/parameter attributes of `body` onto the
/// wrapper's signature and its call to the body, so both sides of each call
/// agree on argument passing.
unsafe fn copy_abi_attrs(
    llvm: &LlvmApi,
    body: LLVMValueRef,
    wrapper: LLVMValueRef,
    call_inst: LLVMValueRef,
    n_params: c_uint,
) {
    let abi_kinds: Vec<c_uint> = ["zeroext", "signext", "inreg", "sret", "byval", "byref", "inalloca", "preallocated"]
        .iter()
        .map(|n| unsafe { (llvm.LLVMGetEnumAttributeKindForName)(n.as_ptr() as *const c_char, n.len()) })
        .filter(|&k| k != 0)
        .collect();
    // Attribute index 0 is the return value; 1..=n are the parameters.
    for idx in 0..=n_params {
        let count = unsafe { (llvm.LLVMGetAttributeCountAtIndex)(body, idx) } as usize;
        if count == 0 {
            continue;
        }
        let mut attrs = vec![std::ptr::null_mut(); count];
        unsafe { (llvm.LLVMGetAttributesAtIndex)(body, idx, attrs.as_mut_ptr()) };
        for a in attrs {
            if unsafe { (llvm.LLVMIsStringAttribute)(a) } == 0
                && abi_kinds.contains(&unsafe { (llvm.LLVMGetEnumAttributeKind)(a) })
            {
                unsafe {
                    (llvm.LLVMAddAttributeAtIndex)(wrapper, idx, a);
                    (llvm.LLVMAddCallSiteAttribute)(call_inst, idx, a);
                }
            }
        }
    }
}
