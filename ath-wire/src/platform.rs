//! Platform-injection traits.
//!
//! The crate never touches real I/O. A host kernel supplies these
//! implementations; host tests supply mocks. Implementations must:
//!
//! - use **volatile** accesses for [`Mmio`] (the compiler must not cache or
//!   reorder register reads/writes),
//! - serialise PCI config accesses as required by the host bridge,
//! - make [`Delay::delay_us`] actually wait (the probe's bounded loops rely on
//!   it), and
//! - implement [`RxDma`] with volatile descriptor access, cache-correct
//!   barriers and 4 KiB-aligned buffers. F2 defines the RX subset only; TX
//!   will get its own trait so implementors are not forced to grow one
//!   oversized interface.

/// 32-bit memory-mapped register access.
///
/// Offsets are byte offsets into the device's BAR, exactly as written in
/// `ath9k/reg.h`. The implementation must use volatile reads/writes.
pub trait Mmio {
    fn read32(&mut self, offset: u32) -> u32;
    fn write32(&mut self, offset: u32, value: u32);
}

/// Microsecond delay source.
///
/// The probe uses it for the RTC reset settle time and for bounded polling.
/// A kernel implementation can busy-wait on the TSC; a test implementation
/// just records the requested delay.
pub trait Delay {
    fn delay_us(&mut self, micros: u32);
}

/// PCI configuration-space access (mechanism #1 or ECAM — the crate does not
/// care). Only the handful of registers F1 needs are exposed.
pub trait PciConfig {
    fn read_u16(&mut self, offset: u8) -> u16;
    fn read_u32(&mut self, offset: u8) -> u32;
    fn write_u16(&mut self, offset: u8, value: u16);
    fn write_u32(&mut self, offset: u8, value: u32);
}

/// Direction of a DMA ownership hand-off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmaDir {
    /// CPU finished writing descriptors/buffers; make them visible to the
    /// device before it is told to use them.
    ToDevice,
    /// Device signalled completion; make its writes visible to the CPU before
    /// the descriptor or buffer is read.
    FromDevice,
}

/// RX descriptor ring and packet-buffer memory for the AR5416 non-EDMA engine.
///
/// The kernel allocates one 96-byte descriptor per slot (Linux
/// `sizeof(struct ath_desc)`, `mac.h:236-243`), one buffer per slot, both
/// 4 KiB-aligned, maps them for DMA and owns every `unsafe` operation. This
/// crate only ever goes through these methods.
///
/// Contract:
///
/// - `desc_phys(slot)` and `buf_phys(slot)` must be stable for the lifetime
///   of the ring and must fit in 32 bits: the AR5416 descriptor fields are
///   `u32` (`mac.h:276-281`).
/// - `read_desc`/`write_desc` are volatile accesses to word `word` of
///   descriptor `slot`; `word` 0..=12 is used for RX (`mac.h:293-305`).
/// - `read_buf` copies from the packet buffer after the device wrote it.
/// - `sync` must issue the barrier appropriate for `dir`; on x86 this is
///   normally a compiler barrier plus the DMA API's ownership call, but the
///   kernel decides.
pub trait RxDma {
    /// Physical (bus) address of descriptor `slot`.
    fn desc_phys(&self, slot: usize) -> u64;
    /// Physical (bus) address of the packet buffer for `slot`.
    fn buf_phys(&self, slot: usize) -> u64;
    /// Capacity of every packet buffer in bytes.
    fn buf_len(&self) -> usize;
    /// Volatile read of descriptor word `word`.
    fn read_desc(&mut self, slot: usize, word: usize) -> u32;
    /// Volatile write of descriptor word `word`.
    fn write_desc(&mut self, slot: usize, word: usize, value: u32);
    /// Copy bytes from the packet buffer of `slot` starting at `offset`.
    /// Returns the number of bytes copied; a short copy means the kernel
    /// implementation is inconsistent with [`RxDma::buf_len`].
    fn read_buf(&mut self, slot: usize, offset: usize, dst: &mut [u8]) -> usize;
    /// Issue the ownership barrier for `dir`.
    fn sync(&mut self, dir: DmaDir);
}
