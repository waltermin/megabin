//! Thin dynamically-loaded LLVM C-API bindings.
//!
//! Loads `libLLVM` directly from the active `rustc` sysroot (or `MEGABIN_LLVM_LIB`)
//! via `dlopen`/`dlsym`, guaranteeing an exact bitcode version match with `rustc`
//! and zero external crate dependencies.
//!
//! On Windows the sysroot has no usable LLVM, so `LLVM-C.dll` from the upstream
//! release with the same major version is loaded via `LoadLibraryW` instead (see
//! `llvm_download`).

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use std::ffi::{CStr, c_char, c_int, c_uint, c_void};
use std::path::{Path, PathBuf};
use std::process::Command;

pub type LLVMBool = c_int;
pub type LLVMContextRef = *mut c_void;
pub type LLVMModuleRef = *mut c_void;
pub type LLVMValueRef = *mut c_void;
pub type LLVMTypeRef = *mut c_void;
pub type LLVMBasicBlockRef = *mut c_void;
pub type LLVMBuilderRef = *mut c_void;
pub type LLVMUseRef = *mut c_void;
pub type LLVMMemoryBufferRef = *mut c_void;
pub type LLVMTargetRef = *mut c_void;
pub type LLVMTargetMachineRef = *mut c_void;
pub type LLVMTargetMachineOptionsRef = *mut c_void;
pub type LLVMTargetDataRef = *mut c_void;
pub type LLVMAttributeRef = *mut c_void;
pub type LLVMAttributeIndex = c_uint;

pub const LLVM_ATTRIBUTE_FUNCTION_INDEX: LLVMAttributeIndex = u32::MAX;

// LLVMLinkage
pub const LLVM_EXTERNAL_LINKAGE: c_int = 0;
pub const LLVM_INTERNAL_LINKAGE: c_int = 8;
pub const LLVM_PRIVATE_LINKAGE: c_int = 9;

// LLVMRelocMode
pub const LLVM_RELOC_STATIC: c_int = 1;
pub const LLVM_RELOC_RWPI: c_int = 5;

// LLVMCodeGenOptLevel
pub const LLVM_CODEGEN_LEVEL_DEFAULT: c_int = 2;
pub const LLVM_CODEGEN_LEVEL_AGGRESSIVE: c_int = 3;

// LLVMCodeModel
pub const LLVM_CODE_MODEL_DEFAULT: c_int = 0;

// LLVMCodeGenFileType
pub const LLVM_ASSEMBLY_FILE: c_int = 0;
pub const LLVM_OBJECT_FILE: c_int = 1;

// LLVMVerifierFailureAction
pub const LLVM_RETURN_STATUS_ACTION: c_int = 2;

// LLVMTypeKind
pub const LLVM_VOID_TYPE_KIND: c_int = 0;
pub const LLVM_INTEGER_TYPE_KIND: c_int = 8;
pub const LLVM_FUNCTION_TYPE_KIND: c_int = 9;
pub const LLVM_STRUCT_TYPE_KIND: c_int = 10;
pub const LLVM_ARRAY_TYPE_KIND: c_int = 11;
pub const LLVM_POINTER_TYPE_KIND: c_int = 12;
pub const LLVM_VECTOR_TYPE_KIND: c_int = 13;

// LLVMOpcode (stable values from llvm-c/Core.h)
pub const LLVM_OP_ADD: c_int = 8;
pub const LLVM_OP_SUB: c_int = 10;
pub const LLVM_OP_MUL: c_int = 12;
pub const LLVM_OP_SHL: c_int = 20;
pub const LLVM_OP_LSHR: c_int = 21;
pub const LLVM_OP_ASHR: c_int = 22;
pub const LLVM_OP_AND: c_int = 23;
pub const LLVM_OP_OR: c_int = 24;
pub const LLVM_OP_XOR: c_int = 25;
pub const LLVM_OP_GETELEMENTPTR: c_int = 29;
pub const LLVM_OP_TRUNC: c_int = 30;
pub const LLVM_OP_ZEXT: c_int = 31;
pub const LLVM_OP_SEXT: c_int = 32;
pub const LLVM_OP_PTRTOINT: c_int = 39;
pub const LLVM_OP_INTTOPTR: c_int = 40;
pub const LLVM_OP_BITCAST: c_int = 41;
pub const LLVM_OP_ADDRSPACECAST: c_int = 60;

// POSIX dlopen / dlsym
#[cfg(unix)]
mod sys {
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    use std::path::Path;

    const RTLD_NOW: c_int = 2;
    #[cfg(target_os = "macos")]
    const RTLD_LOCAL: c_int = 4;
    #[cfg(not(target_os = "macos"))]
    const RTLD_LOCAL: c_int = 0;

    unsafe extern "C" {
        fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
        fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
        fn dlerror() -> *const c_char;
    }

    pub fn open(lib_path: &Path) -> Result<*mut c_void, String> {
        let c_path = CString::new(lib_path.to_string_lossy().as_bytes())
            .map_err(|e| format!("invalid library path: {e}"))?;
        let handle = unsafe { dlopen(c_path.as_ptr(), RTLD_NOW | RTLD_LOCAL) };
        if handle.is_null() {
            let err = unsafe {
                let p = dlerror();
                if p.is_null() { "unknown dlopen error".into() }
                else { CStr::from_ptr(p).to_string_lossy().into_owned() }
            };
            return Err(format!("failed to dlopen {}: {err}", lib_path.display()));
        }
        Ok(handle)
    }

    pub unsafe fn symbol(handle: *mut c_void, name: &CStr) -> *mut c_void {
        unsafe { dlsym(handle, name.as_ptr()) }
    }
}

// Win32 LoadLibraryW / GetProcAddress
#[cfg(windows)]
mod sys {
    use std::ffi::{CStr, c_char, c_void};
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(filename: *const u16) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *mut c_void;
    }

    pub fn open(lib_path: &Path) -> Result<*mut c_void, String> {
        let wide: Vec<u16> = lib_path.as_os_str().encode_wide().chain([0]).collect();
        let handle = unsafe { LoadLibraryW(wide.as_ptr()) };
        if handle.is_null() {
            let err = std::io::Error::last_os_error();
            return Err(format!("failed to load {}: {err}", lib_path.display()));
        }
        Ok(handle)
    }

    pub unsafe fn symbol(handle: *mut c_void, name: &CStr) -> *mut c_void {
        unsafe { GetProcAddress(handle, name.as_ptr()) }
    }
}

macro_rules! llvm_api {
    (
        $(
            pub $name:ident : unsafe extern "C" fn( $( $arg:ident : $aty:ty ),* $(,)? ) $( -> $ret:ty )?;
        )*
    ) => {
        pub struct LlvmApi {
            _handle: *mut c_void,
            $(
                pub $name: unsafe extern "C" fn( $( $arg : $aty ),* ) $( -> $ret )?,
            )*
        }

        impl LlvmApi {
            pub fn load(lib_path: &Path) -> Result<Self, String> {
                let handle = sys::open(lib_path)?;

                $(
                    let sym_name = concat!(stringify!($name), "\0");
                    let sym_name = CStr::from_bytes_with_nul(sym_name.as_bytes()).unwrap();
                    let ptr = unsafe { sys::symbol(handle, sym_name) };
                    if ptr.is_null() {
                        return Err(format!(
                            "missing LLVM C-API symbol `{}` in {}",
                            stringify!($name),
                            lib_path.display()
                        ));
                    }
                    let $name: unsafe extern "C" fn( $( $arg : $aty ),* ) $( -> $ret )? =
                        unsafe { std::mem::transmute(ptr) };
                )*

                Ok(Self {
                    _handle: handle,
                    $( $name, )*
                })
            }
        }
    };
}

llvm_api! {
    // Context & Module
    pub LLVMContextCreate: unsafe extern "C" fn() -> LLVMContextRef;
    pub LLVMContextDispose: unsafe extern "C" fn(c: LLVMContextRef);
    pub LLVMDisposeModule: unsafe extern "C" fn(m: LLVMModuleRef);
    pub LLVMDisposeMessage: unsafe extern "C" fn(msg: *mut c_char);
    pub LLVMParseCommandLineOptions: unsafe extern "C" fn(argc: c_int, argv: *const *const c_char, overview: *const c_char);
    pub LLVMAppendModuleInlineAsm: unsafe extern "C" fn(m: LLVMModuleRef, asm: *const c_char, len: usize);
    pub LLVMGetVersion: unsafe extern "C" fn(major: *mut c_uint, minor: *mut c_uint, patch: *mut c_uint);

    // Bitcode & IR I/O
    pub LLVMCreateMemoryBufferWithContentsOfFile: unsafe extern "C" fn(path: *const c_char, out_buf: *mut LLVMMemoryBufferRef, out_msg: *mut *mut c_char) -> LLVMBool;
    pub LLVMDisposeMemoryBuffer: unsafe extern "C" fn(buf: LLVMMemoryBufferRef);
    pub LLVMParseBitcodeInContext2: unsafe extern "C" fn(c: LLVMContextRef, buf: LLVMMemoryBufferRef, out_m: *mut LLVMModuleRef) -> LLVMBool;
    pub LLVMWriteBitcodeToFile: unsafe extern "C" fn(m: LLVMModuleRef, path: *const c_char) -> c_int;
    pub LLVMPrintModuleToFile: unsafe extern "C" fn(m: LLVMModuleRef, path: *const c_char, out_msg: *mut *mut c_char) -> LLVMBool;
    pub LLVMVerifyModule: unsafe extern "C" fn(m: LLVMModuleRef, action: c_int, out_msg: *mut *mut c_char) -> LLVMBool;

    // Target & DataLayout
    pub LLVMInitializeARMTargetInfo: unsafe extern "C" fn();
    pub LLVMInitializeARMTarget: unsafe extern "C" fn();
    pub LLVMInitializeARMTargetMC: unsafe extern "C" fn();
    pub LLVMInitializeARMAsmPrinter: unsafe extern "C" fn();
    pub LLVMInitializeARMAsmParser: unsafe extern "C" fn();
    pub LLVMGetTarget: unsafe extern "C" fn(m: LLVMModuleRef) -> *const c_char;
    pub LLVMGetModuleDataLayout: unsafe extern "C" fn(m: LLVMModuleRef) -> LLVMTargetDataRef;
    pub LLVMABISizeOfType: unsafe extern "C" fn(td: LLVMTargetDataRef, ty: LLVMTypeRef) -> u64;
    pub LLVMABIAlignmentOfType: unsafe extern "C" fn(td: LLVMTargetDataRef, ty: LLVMTypeRef) -> c_uint;
    pub LLVMOffsetOfElement: unsafe extern "C" fn(td: LLVMTargetDataRef, struct_ty: LLVMTypeRef, elem: c_uint) -> u64;
    pub LLVMGetTargetFromTriple: unsafe extern "C" fn(triple: *const c_char, out_t: *mut LLVMTargetRef, out_msg: *mut *mut c_char) -> LLVMBool;
    pub LLVMCreateTargetMachineOptions: unsafe extern "C" fn() -> LLVMTargetMachineOptionsRef;
    pub LLVMDisposeTargetMachineOptions: unsafe extern "C" fn(opts: LLVMTargetMachineOptionsRef);
    pub LLVMTargetMachineOptionsSetCPU: unsafe extern "C" fn(opts: LLVMTargetMachineOptionsRef, cpu: *const c_char);
    pub LLVMTargetMachineOptionsSetFeatures: unsafe extern "C" fn(opts: LLVMTargetMachineOptionsRef, features: *const c_char);
    pub LLVMTargetMachineOptionsSetCodeGenOptLevel: unsafe extern "C" fn(opts: LLVMTargetMachineOptionsRef, level: c_int);
    pub LLVMTargetMachineOptionsSetRelocMode: unsafe extern "C" fn(opts: LLVMTargetMachineOptionsRef, reloc: c_int);
    pub LLVMTargetMachineOptionsSetCodeModel: unsafe extern "C" fn(opts: LLVMTargetMachineOptionsRef, cm: c_int);
    pub LLVMCreateTargetMachineWithOptions: unsafe extern "C" fn(t: LLVMTargetRef, triple: *const c_char, opts: LLVMTargetMachineOptionsRef) -> LLVMTargetMachineRef;
    pub LLVMDisposeTargetMachine: unsafe extern "C" fn(tm: LLVMTargetMachineRef);
    pub LLVMTargetMachineEmitToFile: unsafe extern "C" fn(tm: LLVMTargetMachineRef, m: LLVMModuleRef, filename: *const c_char, codegen: c_int, out_msg: *mut *mut c_char) -> LLVMBool;

    // Types
    pub LLVMTypeOf: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMTypeRef;
    pub LLVMGetTypeKind: unsafe extern "C" fn(ty: LLVMTypeRef) -> c_int;
    pub LLVMGlobalGetValueType: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMTypeRef;
    pub LLVMVoidTypeInContext: unsafe extern "C" fn(c: LLVMContextRef) -> LLVMTypeRef;
    pub LLVMInt8TypeInContext: unsafe extern "C" fn(c: LLVMContextRef) -> LLVMTypeRef;
    pub LLVMInt32TypeInContext: unsafe extern "C" fn(c: LLVMContextRef) -> LLVMTypeRef;
    pub LLVMPointerTypeInContext: unsafe extern "C" fn(c: LLVMContextRef, addr_space: c_uint) -> LLVMTypeRef;
    pub LLVMArrayType2: unsafe extern "C" fn(elem_ty: LLVMTypeRef, elem_count: u64) -> LLVMTypeRef;
    pub LLVMFunctionType: unsafe extern "C" fn(ret_ty: LLVMTypeRef, param_tys: *mut LLVMTypeRef, param_count: c_uint, is_var_arg: LLVMBool) -> LLVMTypeRef;
    pub LLVMGetReturnType: unsafe extern "C" fn(fn_ty: LLVMTypeRef) -> LLVMTypeRef;
    pub LLVMCountParamTypes: unsafe extern "C" fn(fn_ty: LLVMTypeRef) -> c_uint;
    pub LLVMGetParamTypes: unsafe extern "C" fn(fn_ty: LLVMTypeRef, dest: *mut LLVMTypeRef);
    pub LLVMGetElementType: unsafe extern "C" fn(ty: LLVMTypeRef) -> LLVMTypeRef;
    pub LLVMGetArrayLength2: unsafe extern "C" fn(ty: LLVMTypeRef) -> u64;
    pub LLVMCountStructElementTypes: unsafe extern "C" fn(ty: LLVMTypeRef) -> c_uint;
    pub LLVMGetStructElementTypes: unsafe extern "C" fn(ty: LLVMTypeRef, dest: *mut LLVMTypeRef);
    pub LLVMIsPackedStruct: unsafe extern "C" fn(ty: LLVMTypeRef) -> LLVMBool;
    pub LLVMIsLiteralStruct: unsafe extern "C" fn(ty: LLVMTypeRef) -> LLVMBool;

    // Values, Globals, Functions
    pub LLVMGetValueName2: unsafe extern "C" fn(val: LLVMValueRef, len: *mut usize) -> *const c_char;
    pub LLVMSetValueName2: unsafe extern "C" fn(val: LLVMValueRef, name: *const c_char, len: usize);
    pub LLVMGetFirstGlobal: unsafe extern "C" fn(m: LLVMModuleRef) -> LLVMValueRef;
    pub LLVMGetNextGlobal: unsafe extern "C" fn(g: LLVMValueRef) -> LLVMValueRef;
    pub LLVMGetNamedGlobal: unsafe extern "C" fn(m: LLVMModuleRef, name: *const c_char) -> LLVMValueRef;
    pub LLVMAddGlobal: unsafe extern "C" fn(m: LLVMModuleRef, ty: LLVMTypeRef, name: *const c_char) -> LLVMValueRef;
    pub LLVMDeleteGlobal: unsafe extern "C" fn(g: LLVMValueRef);
    pub LLVMGetInitializer: unsafe extern "C" fn(g: LLVMValueRef) -> LLVMValueRef;
    pub LLVMSetInitializer: unsafe extern "C" fn(g: LLVMValueRef, val: LLVMValueRef);
    pub LLVMIsGlobalConstant: unsafe extern "C" fn(g: LLVMValueRef) -> LLVMBool;
    pub LLVMSetGlobalConstant: unsafe extern "C" fn(g: LLVMValueRef, is_const: LLVMBool);
    pub LLVMIsDeclaration: unsafe extern "C" fn(g: LLVMValueRef) -> LLVMBool;
    pub LLVMGetSection: unsafe extern "C" fn(g: LLVMValueRef) -> *const c_char;
    pub LLVMSetSection: unsafe extern "C" fn(g: LLVMValueRef, section: *const c_char);
    pub LLVMGetAlignment: unsafe extern "C" fn(val: LLVMValueRef) -> c_uint;
    pub LLVMSetAlignment: unsafe extern "C" fn(val: LLVMValueRef, bytes: c_uint);
    pub LLVMGetLinkage: unsafe extern "C" fn(g: LLVMValueRef) -> c_int;
    pub LLVMSetLinkage: unsafe extern "C" fn(g: LLVMValueRef, linkage: c_int);
    pub LLVMReplaceAllUsesWith: unsafe extern "C" fn(old_val: LLVMValueRef, new_val: LLVMValueRef);
    pub LLVMGetFirstUse: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMUseRef;
    pub LLVMGetNextUse: unsafe extern "C" fn(u: LLVMUseRef) -> LLVMUseRef;
    pub LLVMGetUser: unsafe extern "C" fn(u: LLVMUseRef) -> LLVMValueRef;
    pub LLVMGetNumOperands: unsafe extern "C" fn(val: LLVMValueRef) -> c_int;
    pub LLVMGetOperand: unsafe extern "C" fn(val: LLVMValueRef, idx: c_uint) -> LLVMValueRef;
    pub LLVMSetOperand: unsafe extern "C" fn(val: LLVMValueRef, idx: c_uint, op: LLVMValueRef);
    pub LLVMAliasGetAliasee: unsafe extern "C" fn(alias: LLVMValueRef) -> LLVMValueRef;

    // Type/Value Predicates (ABI-safe across LLVM versions)
    pub LLVMIsNull: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMBool;
    pub LLVMIsAGlobalVariable: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAFunction: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAGlobalAlias: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAConstant: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAConstantInt: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAConstantFP: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAConstantAggregateZero: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAConstantDataSequential: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAConstantArray: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAConstantStruct: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAConstantVector: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAConstantExpr: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAConstantPointerNull: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAUndefValue: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAPoisonValue: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAInstruction: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAAllocaInst: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsALoadInst: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAStoreInst: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAAtomicRMWInst: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAAtomicCmpXchgInst: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsACallInst: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAInvokeInst: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsACallBrInst: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMIsAInlineAsm: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMValueRef;
    pub LLVMGetVolatile: unsafe extern "C" fn(inst: LLVMValueRef) -> LLVMBool;
    pub LLVMGetInlineAsmConstraintString: unsafe extern "C" fn(inline_asm: LLVMValueRef, len: *mut usize) -> *const c_char;
    pub LLVMGetInstructionParent: unsafe extern "C" fn(inst: LLVMValueRef) -> LLVMBasicBlockRef;
    pub LLVMGetBasicBlockParent: unsafe extern "C" fn(bb: LLVMBasicBlockRef) -> LLVMValueRef;

    // Constants
    pub LLVMConstInt: unsafe extern "C" fn(ty: LLVMTypeRef, n: u64, sign_extend: LLVMBool) -> LLVMValueRef;
    pub LLVMConstIntGetSExtValue: unsafe extern "C" fn(val: LLVMValueRef) -> i64;
    pub LLVMConstPointerNull: unsafe extern "C" fn(ty: LLVMTypeRef) -> LLVMValueRef;
    pub LLVMConstStructInContext: unsafe extern "C" fn(c: LLVMContextRef, vals: *mut LLVMValueRef, count: c_uint, packed: LLVMBool) -> LLVMValueRef;
    pub LLVMConstNamedStruct: unsafe extern "C" fn(struct_ty: LLVMTypeRef, vals: *mut LLVMValueRef, count: c_uint) -> LLVMValueRef;
    pub LLVMConstArray2: unsafe extern "C" fn(elem_ty: LLVMTypeRef, vals: *mut LLVMValueRef, count: u64) -> LLVMValueRef;
    pub LLVMGetConstOpcode: unsafe extern "C" fn(val: LLVMValueRef) -> c_int;
    pub LLVMGetGEPSourceElementType: unsafe extern "C" fn(val: LLVMValueRef) -> LLVMTypeRef;

    // Functions, BasicBlocks, Attributes
    pub LLVMGetFirstFunction: unsafe extern "C" fn(m: LLVMModuleRef) -> LLVMValueRef;
    pub LLVMGetNextFunction: unsafe extern "C" fn(f: LLVMValueRef) -> LLVMValueRef;
    pub LLVMAddFunction: unsafe extern "C" fn(m: LLVMModuleRef, name: *const c_char, fn_ty: LLVMTypeRef) -> LLVMValueRef;
    pub LLVMGetParam: unsafe extern "C" fn(f: LLVMValueRef, idx: c_uint) -> LLVMValueRef;
    pub LLVMGetFunctionCallConv: unsafe extern "C" fn(f: LLVMValueRef) -> c_uint;
    pub LLVMSetFunctionCallConv: unsafe extern "C" fn(f: LLVMValueRef, cc: c_uint);
    pub LLVMGetNamedFunction: unsafe extern "C" fn(m: LLVMModuleRef, name: *const c_char) -> LLVMValueRef;
    pub LLVMDeleteFunction: unsafe extern "C" fn(f: LLVMValueRef);
    pub LLVMGetAttributeCountAtIndex: unsafe extern "C" fn(f: LLVMValueRef, idx: LLVMAttributeIndex) -> c_uint;
    pub LLVMGetAttributesAtIndex: unsafe extern "C" fn(f: LLVMValueRef, idx: LLVMAttributeIndex, attrs: *mut LLVMAttributeRef);
    pub LLVMIsStringAttribute: unsafe extern "C" fn(a: LLVMAttributeRef) -> LLVMBool;
    pub LLVMGetEnumAttributeKind: unsafe extern "C" fn(a: LLVMAttributeRef) -> c_uint;
    pub LLVMAddCallSiteAttribute: unsafe extern "C" fn(call: LLVMValueRef, idx: LLVMAttributeIndex, a: LLVMAttributeRef);
    pub LLVMSetInstructionCallConv: unsafe extern "C" fn(inst: LLVMValueRef, cc: c_uint);
    pub LLVMGetFirstBasicBlock: unsafe extern "C" fn(f: LLVMValueRef) -> LLVMBasicBlockRef;
    pub LLVMGetNextBasicBlock: unsafe extern "C" fn(bb: LLVMBasicBlockRef) -> LLVMBasicBlockRef;
    pub LLVMGetFirstInstruction: unsafe extern "C" fn(bb: LLVMBasicBlockRef) -> LLVMValueRef;
    pub LLVMGetNextInstruction: unsafe extern "C" fn(inst: LLVMValueRef) -> LLVMValueRef;
    pub LLVMAppendBasicBlockInContext: unsafe extern "C" fn(c: LLVMContextRef, f: LLVMValueRef, name: *const c_char) -> LLVMBasicBlockRef;
    pub LLVMGetEnumAttributeKindForName: unsafe extern "C" fn(name: *const c_char, slen: usize) -> c_uint;
    pub LLVMCreateEnumAttribute: unsafe extern "C" fn(c: LLVMContextRef, kind_id: c_uint, val: u64) -> LLVMAttributeRef;
    pub LLVMGetEnumAttributeAtIndex: unsafe extern "C" fn(f: LLVMValueRef, idx: LLVMAttributeIndex, kind_id: c_uint) -> LLVMAttributeRef;
    pub LLVMCreateStringAttribute: unsafe extern "C" fn(c: LLVMContextRef, k: *const c_char, klen: c_uint, v: *const c_char, vlen: c_uint) -> LLVMAttributeRef;
    pub LLVMGetStringAttributeAtIndex: unsafe extern "C" fn(f: LLVMValueRef, idx: LLVMAttributeIndex, k: *const c_char, klen: c_uint) -> LLVMAttributeRef;
    pub LLVMGetStringAttributeValue: unsafe extern "C" fn(a: LLVMAttributeRef, len: *mut c_uint) -> *const c_char;
    pub LLVMAddAttributeAtIndex: unsafe extern "C" fn(f: LLVMValueRef, idx: LLVMAttributeIndex, a: LLVMAttributeRef);
    pub LLVMRemoveStringAttributeAtIndex: unsafe extern "C" fn(f: LLVMValueRef, idx: LLVMAttributeIndex, k: *const c_char, klen: c_uint);
    pub LLVMGetInlineAsm: unsafe extern "C" fn(
        ty: LLVMTypeRef,
        asm_str: *const c_char,
        asm_len: usize,
        constraints: *const c_char,
        constraints_len: usize,
        has_side_effects: LLVMBool,
        is_align_stack: LLVMBool,
        dialect: c_int,
        can_throw: LLVMBool,
    ) -> LLVMValueRef;

    // IR Builder
    pub LLVMCreateBuilderInContext: unsafe extern "C" fn(c: LLVMContextRef) -> LLVMBuilderRef;
    pub LLVMDisposeBuilder: unsafe extern "C" fn(b: LLVMBuilderRef);
    pub LLVMPositionBuilderAtEnd: unsafe extern "C" fn(b: LLVMBuilderRef, bb: LLVMBasicBlockRef);
    pub LLVMPositionBuilderBefore: unsafe extern "C" fn(b: LLVMBuilderRef, inst: LLVMValueRef);
    pub LLVMBuildAlloca: unsafe extern "C" fn(b: LLVMBuilderRef, ty: LLVMTypeRef, name: *const c_char) -> LLVMValueRef;
    pub LLVMBuildGEP2: unsafe extern "C" fn(b: LLVMBuilderRef, ty: LLVMTypeRef, ptr: LLVMValueRef, indices: *mut LLVMValueRef, num_indices: c_uint, name: *const c_char) -> LLVMValueRef;
    pub LLVMBuildInBoundsGEP2: unsafe extern "C" fn(b: LLVMBuilderRef, ty: LLVMTypeRef, ptr: LLVMValueRef, indices: *mut LLVMValueRef, num_indices: c_uint, name: *const c_char) -> LLVMValueRef;
    pub LLVMBuildMemSet: unsafe extern "C" fn(b: LLVMBuilderRef, ptr: LLVMValueRef, val: LLVMValueRef, len: LLVMValueRef, align: c_uint) -> LLVMValueRef;
    pub LLVMBuildMemCpy: unsafe extern "C" fn(b: LLVMBuilderRef, dst: LLVMValueRef, dst_align: c_uint, src: LLVMValueRef, src_align: c_uint, size: LLVMValueRef) -> LLVMValueRef;
    pub LLVMBuildStore: unsafe extern "C" fn(b: LLVMBuilderRef, val: LLVMValueRef, ptr: LLVMValueRef) -> LLVMValueRef;
    pub LLVMBuildCall2: unsafe extern "C" fn(b: LLVMBuilderRef, fn_ty: LLVMTypeRef, callee: LLVMValueRef, args: *mut LLVMValueRef, num_args: c_uint, name: *const c_char) -> LLVMValueRef;
    pub LLVMBuildRet: unsafe extern "C" fn(b: LLVMBuilderRef, v: LLVMValueRef) -> LLVMValueRef;
    pub LLVMBuildRetVoid: unsafe extern "C" fn(b: LLVMBuilderRef) -> LLVMValueRef;
    pub LLVMBuildUnreachable: unsafe extern "C" fn(b: LLVMBuilderRef) -> LLVMValueRef;
    pub LLVMBuildPtrToInt: unsafe extern "C" fn(b: LLVMBuilderRef, val: LLVMValueRef, dest_ty: LLVMTypeRef, name: *const c_char) -> LLVMValueRef;
    pub LLVMBuildIntToPtr: unsafe extern "C" fn(b: LLVMBuilderRef, val: LLVMValueRef, dest_ty: LLVMTypeRef, name: *const c_char) -> LLVMValueRef;
    pub LLVMBuildBinOp: unsafe extern "C" fn(b: LLVMBuilderRef, op: c_int, lhs: LLVMValueRef, rhs: LLVMValueRef, name: *const c_char) -> LLVMValueRef;
    pub LLVMBuildCast: unsafe extern "C" fn(b: LLVMBuilderRef, op: c_int, val: LLVMValueRef, dest_ty: LLVMTypeRef, name: *const c_char) -> LLVMValueRef;
}

impl LlvmApi {
    /// Locate `libLLVM` from `MEGABIN_LLVM_LIB` or the `rustc` sysroot for `toolchain`.
    ///
    /// On Windows, `rustc` links LLVM statically and doesn't export the C API, so
    /// `LLVM-C.dll` is fetched from the matching upstream LLVM release instead.
    pub fn find_libllvm(toolchain: Option<&str>) -> Result<PathBuf, String> {
        if let Ok(env_path) = std::env::var("MEGABIN_LLVM_LIB") {
            let p = PathBuf::from(env_path);
            if p.exists() {
                return Ok(p);
            }
            return Err(format!("MEGABIN_LLVM_LIB points to missing file: {}", p.display()));
        }

        #[cfg(windows)]
        return crate::llvm_download::fetch_llvm_c(&rustc_llvm_version(toolchain)?);

        #[cfg(not(windows))]
        Self::find_in_sysroot(toolchain)
    }

    #[cfg(not(windows))]
    fn find_in_sysroot(toolchain: Option<&str>) -> Result<PathBuf, String> {
        let sysroot = PathBuf::from(rustc_output(toolchain, &["--print", "sysroot"])?.trim());
        let lib_dir = sysroot.join("lib");

        // macOS: libLLVM.dylib; Linux: libLLVM.so / libLLVM-<ver>-rust-*.so
        let direct = if cfg!(target_os = "macos") {
            lib_dir.join("libLLVM.dylib")
        } else {
            lib_dir.join("libLLVM.so")
        };
        if direct.exists() {
            return Ok(direct);
        }

        let entries = std::fs::read_dir(&lib_dir)
            .map_err(|e| format!("failed to read {}: {e}", lib_dir.display()))?;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if s.starts_with("libLLVM") && (s.ends_with(".dylib") || s.contains(".so")) {
                return Ok(entry.path());
            }
        }

        Err(format!(
            "could not find libLLVM in {} (set MEGABIN_LLVM_LIB to override)",
            lib_dir.display()
        ))
    }

    /// Reject a loaded LLVM older than `rustc`'s, which can't read its bitcode.
    pub fn check_version(&self, toolchain: Option<&str>) -> Result<(), String> {
        let rustc_version = rustc_llvm_version(toolchain)?;
        let rustc_major: c_uint = rustc_version
            .split('.')
            .next()
            .and_then(|m| m.parse().ok())
            .ok_or_else(|| format!("unrecognized rustc LLVM version `{rustc_version}`"))?;
        let (mut major, mut minor, mut patch) = (0, 0, 0);
        unsafe { (self.LLVMGetVersion)(&mut major, &mut minor, &mut patch) };
        if major < rustc_major {
            return Err(format!(
                "loaded LLVM {major}.{minor}.{patch} is older than rustc's LLVM {rustc_version} \
                 and cannot read its bitcode (check MEGABIN_LLVM_LIB)"
            ));
        }
        Ok(())
    }

    pub unsafe fn value_name(&self, val: LLVMValueRef) -> String {
        let mut len = 0usize;
        let ptr = unsafe { (self.LLVMGetValueName2)(val, &mut len) };
        if ptr.is_null() || len == 0 {
            return String::new();
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr as *const u8, len) };
        String::from_utf8_lossy(slice).into_owned()
    }

    pub unsafe fn set_value_name(&self, val: LLVMValueRef, name: &str) {
        unsafe { (self.LLVMSetValueName2)(val, name.as_ptr() as *const c_char, name.len()) };
    }

    pub unsafe fn inline_asm_constraints(&self, inline_asm: LLVMValueRef) -> String {
        let mut len = 0usize;
        let ptr = unsafe { (self.LLVMGetInlineAsmConstraintString)(inline_asm, &mut len) };
        if ptr.is_null() || len == 0 {
            return String::new();
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr as *const u8, len) };
        String::from_utf8_lossy(slice).into_owned()
    }

    pub unsafe fn global_section(&self, g: LLVMValueRef) -> String {
        let ptr = unsafe { (self.LLVMGetSection)(g) };
        if ptr.is_null() {
            return String::new();
        }
        unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned()
    }

    pub unsafe fn string_attr(&self, f: LLVMValueRef, key: &str) -> Option<String> {
        let attr = unsafe {
            (self.LLVMGetStringAttributeAtIndex)(
                f,
                LLVM_ATTRIBUTE_FUNCTION_INDEX,
                key.as_ptr() as *const c_char,
                key.len() as c_uint,
            )
        };
        if attr.is_null() {
            return None;
        }
        let mut len = 0u32;
        let ptr = unsafe { (self.LLVMGetStringAttributeValue)(attr, &mut len) };
        if ptr.is_null() {
            return None;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) };
        Some(String::from_utf8_lossy(slice).into_owned())
    }

    pub unsafe fn set_string_attr(&self, ctx: LLVMContextRef, f: LLVMValueRef, key: &str, val: &str) {
        unsafe {
            (self.LLVMRemoveStringAttributeAtIndex)(
                f,
                LLVM_ATTRIBUTE_FUNCTION_INDEX,
                key.as_ptr() as *const c_char,
                key.len() as c_uint,
            );
            let attr = (self.LLVMCreateStringAttribute)(
                ctx,
                key.as_ptr() as *const c_char,
                key.len() as c_uint,
                val.as_ptr() as *const c_char,
                val.len() as c_uint,
            );
            (self.LLVMAddAttributeAtIndex)(f, LLVM_ATTRIBUTE_FUNCTION_INDEX, attr);
        }
    }

    pub unsafe fn has_enum_attr(&self, f: LLVMValueRef, name: &str) -> bool {
        let kind = unsafe {
            (self.LLVMGetEnumAttributeKindForName)(name.as_ptr() as *const c_char, name.len())
        };
        if kind == 0 {
            return false;
        }
        let attr = unsafe { (self.LLVMGetEnumAttributeAtIndex)(f, LLVM_ATTRIBUTE_FUNCTION_INDEX, kind) };
        !attr.is_null()
    }

    pub unsafe fn add_enum_attr(&self, ctx: LLVMContextRef, f: LLVMValueRef, name: &str) {
        let kind = unsafe {
            (self.LLVMGetEnumAttributeKindForName)(name.as_ptr() as *const c_char, name.len())
        };
        if kind != 0 {
            let attr = unsafe { (self.LLVMCreateEnumAttribute)(ctx, kind, 0) };
            unsafe { (self.LLVMAddAttributeAtIndex)(f, LLVM_ATTRIBUTE_FUNCTION_INDEX, attr) };
        }
    }

    pub unsafe fn take_message(&self, msg: *mut c_char) -> String {
        if msg.is_null() {
            return String::new();
        }
        let s = unsafe { CStr::from_ptr(msg) }.to_string_lossy().into_owned();
        unsafe { (self.LLVMDisposeMessage)(msg) };
        s
    }
}

/// Run `rustc [+toolchain] <args>` and return its stdout.
fn rustc_output(toolchain: Option<&str>, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new("rustc");
    if let Some(tc) = toolchain {
        cmd.arg(format!("+{tc}"));
    }
    cmd.args(args);
    let shown = args.join(" ");
    let out = cmd
        .output()
        .map_err(|e| format!("failed to run `rustc {shown}`: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "`rustc {shown}` failed: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// The LLVM version `rustc` was built with, e.g. `23.1.5`.
fn rustc_llvm_version(toolchain: Option<&str>) -> Result<String, String> {
    let out = rustc_output(toolchain, &["-vV"])?;
    out.lines()
        .find_map(|l| l.strip_prefix("LLVM version: "))
        .map(|v| v.trim().to_string())
        .ok_or_else(|| "`rustc -vV` did not report an LLVM version".to_string())
}
