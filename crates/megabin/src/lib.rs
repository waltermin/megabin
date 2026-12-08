#![no_std]

pub use megabin_macros::{TaskShareable, entrypoint, shared_static, task_tls};

/// Types whose values may cross between entrypoints (tasks).
///
/// Under megabin, ordinary statics are per-task: each lives in its entrypoint's
/// stack frame, and the global allocator's heap is one of them. A `&'static`
/// reference (or `Box`, raw pointer, ...) to such memory is only valid inside
/// that task, and only until the task's frame is re-initialized (on restart, or
/// when a returning entrypoint returns). Rust has no notion of this, so a value
/// that can carry such a pointer must not reach another task or outlive the
/// frame.
///
/// This trait marks types that cannot: plain data, atomics of plain data,
/// containers of those, and function pointers (code is shared by all tasks).
/// It is required for `#[shared_static]` types and for entrypoint arguments and
/// return values.
///
/// Derive it with `#[derive(TaskShareable)]`, which checks every field; wrap
/// foreign types in [`AssertTaskShareable`].
///
/// # Safety
///
/// Values of the type must not contain pointers or references to memory that
/// may be task-local (per-task statics, a task's stack or heap), nor allow
/// storing such pointers through shared access (e.g. via interior mutability).
#[diagnostic::on_unimplemented(
    message = "`{Self}` may carry pointers into task-local memory, so it cannot be shared between megabin tasks",
    note = "per-task statics, stacks and heaps are only valid inside their own task",
    note = "use `#[derive(megabin::TaskShareable)]` on plain-data types, or `megabin::AssertTaskShareable` after checking a foreign type"
)]
pub unsafe trait TaskShareable {}

macro_rules! impl_task_shareable {
    ($($t:ty),* $(,)?) => { $( unsafe impl TaskShareable for $t {} )* };
}

impl_task_shareable!(
    (), bool, char, f32, f64,
    u8, u16, u32, u64, u128, usize,
    i8, i16, i32, i64, i128, isize,
    core::num::NonZeroU8, core::num::NonZeroU16, core::num::NonZeroU32,
    core::num::NonZeroU64, core::num::NonZeroU128, core::num::NonZeroUsize,
    core::num::NonZeroI8, core::num::NonZeroI16, core::num::NonZeroI32,
    core::num::NonZeroI64, core::num::NonZeroI128, core::num::NonZeroIsize,
);

// Load/store atomics up to 32 bits exist on every ARM target, including
// ARMv6-M (which lacks read-modify-write and so `target_has_atomic`).
#[cfg(any(target_has_atomic = "32", target_arch = "arm"))]
impl_task_shareable!(
    core::sync::atomic::AtomicBool,
    core::sync::atomic::AtomicU8, core::sync::atomic::AtomicU16,
    core::sync::atomic::AtomicU32, core::sync::atomic::AtomicUsize,
    core::sync::atomic::AtomicI8, core::sync::atomic::AtomicI16,
    core::sync::atomic::AtomicI32, core::sync::atomic::AtomicIsize,
);
#[cfg(target_has_atomic = "64")]
impl_task_shareable!(core::sync::atomic::AtomicU64, core::sync::atomic::AtomicI64);

unsafe impl<T: TaskShareable, const N: usize> TaskShareable for [T; N] {}
unsafe impl<T: ?Sized> TaskShareable for core::marker::PhantomData<T> {}
unsafe impl<T: TaskShareable> TaskShareable for Option<T> {}
unsafe impl<T: TaskShareable> TaskShareable for core::cell::Cell<T> {}
unsafe impl<T: TaskShareable> TaskShareable for core::cell::UnsafeCell<T> {}
unsafe impl<T: TaskShareable> TaskShareable for core::cell::RefCell<T> {}
unsafe impl<T: TaskShareable> TaskShareable for core::cell::OnceCell<T> {}
unsafe impl<T: TaskShareable> TaskShareable for core::mem::MaybeUninit<T> {}
unsafe impl<T: TaskShareable> TaskShareable for core::mem::ManuallyDrop<T> {}
unsafe impl<T: TaskShareable> TaskShareable for core::num::Wrapping<T> {}
unsafe impl<T: TaskShareable> TaskShareable for core::num::Saturating<T> {}

#[cfg(feature = "critical-section")]
unsafe impl<T: TaskShareable> TaskShareable for critical_section::Mutex<T> {}

macro_rules! impl_task_shareable_tuples {
    () => {};
    ($head:ident $($rest:ident)*) => {
        unsafe impl<$head: TaskShareable, $($rest: TaskShareable),*> TaskShareable for ($head, $($rest,)*) {}
        impl_task_shareable_tuples!($($rest)*);
    };
}
impl_task_shareable_tuples!(A B C D E F G H I J K L);

// Function pointers point at code, which every task shares.
macro_rules! impl_task_shareable_fns {
    ($($arg:ident)*) => {
        unsafe impl<Ret, $($arg),*> TaskShareable for fn($($arg),*) -> Ret {}
        unsafe impl<Ret, $($arg),*> TaskShareable for unsafe fn($($arg),*) -> Ret {}
        unsafe impl<Ret, $($arg),*> TaskShareable for extern "C" fn($($arg),*) -> Ret {}
        unsafe impl<Ret, $($arg),*> TaskShareable for unsafe extern "C" fn($($arg),*) -> Ret {}
    };
}
impl_task_shareable_fns!();
impl_task_shareable_fns!(A1);
impl_task_shareable_fns!(A1 A2);
impl_task_shareable_fns!(A1 A2 A3);
impl_task_shareable_fns!(A1 A2 A3 A4);
impl_task_shareable_fns!(A1 A2 A3 A4 A5);
impl_task_shareable_fns!(A1 A2 A3 A4 A5 A6);

/// Asserts that a value is [`TaskShareable`] even though its type does not
/// implement the trait (e.g. a foreign type, or an `AtomicPtr` that only ever
/// holds pointers to shared memory or code).
#[repr(transparent)]
pub struct AssertTaskShareable<T: ?Sized>(T);

impl<T> AssertTaskShareable<T> {
    /// # Safety
    ///
    /// `value`, and anything later stored into it, must uphold the
    /// [`TaskShareable`] contract.
    pub const unsafe fn new(value: T) -> Self {
        Self(value)
    }

    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T: ?Sized> core::ops::Deref for AssertTaskShareable<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

unsafe impl<T: ?Sized> TaskShareable for AssertTaskShareable<T> {}

#[doc(hidden)]
pub mod __private {
    /// Compile-time check emitted by the megabin macros.
    pub const fn assert_task_shareable<T: ?Sized + super::TaskShareable>() {}
}
