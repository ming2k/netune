//! Memory-hygiene primitives for secret-bearing TLS buffers.
//!
//! Ordinary `slice.fill(0)` inside `Drop` can be eliminated as a dead store by
//! optimizing compilers when the buffer is about to be deallocated. Every
//! secret-bearing wipe in this crate delegates to [`crate::ffi::volatile_zeroize`].

use core::ops::{Deref, DerefMut};

/// Overwrite `bytes` with zeros in a way the optimizer cannot elide.
pub(crate) fn wipe(bytes: &mut [u8]) {
    crate::ffi::volatile_zeroize(bytes);
}

/// Overwrite an `Option<Vec<u8>>` with zeros before discarding it.
pub(crate) fn wipe_option(opt: &mut Option<Vec<u8>>) {
    if let Some(mut buf) = opt.take() {
        wipe(&mut buf);
    }
}

/// RAII wrapper around `Vec<u8>` that wipes its contents via [`wipe`] on drop,
/// ensuring early returns (`?`) never leave ephemeral secrets in heap memory.
pub(crate) struct ZeroizingVec(Vec<u8>);

impl ZeroizingVec {
    /// Wrap a secret-bearing buffer so it is wiped when dropped.
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Transfer ownership of the underlying `Vec<u8>` to a caller that takes
    /// over zeroization responsibility (for example a `Drop`-wiping struct).
    pub(crate) fn into_inner(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl Deref for ZeroizingVec {
    type Target = Vec<u8>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ZeroizingVec {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ZeroizingVec {
    fn drop(&mut self) {
        wipe(&mut self.0);
    }
}
