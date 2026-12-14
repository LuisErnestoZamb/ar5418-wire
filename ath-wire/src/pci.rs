//! PCI identity, command register and BAR decoding for the AR5418.
//!
//! The AR5418 is the PCIe member of the AR5416 family: vendor `0x168c`,
//! device `0x0024` (`pci.c:28`), class `0280` (network / other). Its PCI
//! sibling is `0x0023`. The kernel owns the actual config-space access; this
//! module only defines the offsets, the decode rules and the pure BAR math.

use crate::platform::PciConfig;

/// Atheros Communications vendor ID (`PCI_VENDOR_ID_ATHEROS`).
pub const ATHEROS_VENDOR: u16 = 0x168C;
/// `AR5416_DEVID_PCIE` — the AR5418 this crate drives (`pci.c:28`).
pub const AR5416_DEVID_PCIE: u16 = 0x0024;
/// `AR5416_DEVID_PCI` — the non-PCIe AR5416 sibling (`pci.c:27`).
pub const AR5416_DEVID_PCI: u16 = 0x0023;
/// Alias that names the target card explicitly.
pub const AR5418_DEVICE: u16 = AR5416_DEVID_PCIE;

/// PCI class code for network controllers (class byte `0x02`).
pub const PCI_CLASS_NETWORK: u8 = 0x02;
/// PCI subclass "other network controller" (`0x80`); AR5418 reports `0280`.
pub const PCI_SUBCLASS_OTHER_NETWORK: u8 = 0x80;

/// PCI vendor/device register (offset `0x00`).
pub const PCI_VENDOR_ID: u8 = 0x00;
/// PCI command register (offset `0x04`).
pub const PCI_COMMAND: u8 = 0x04;
/// Command bit 1: decode memory space (needed before touching the BAR).
pub const PCI_COMMAND_MEMORY_SPACE: u16 = 1 << 1;
/// Command bit 2: bus master (needed for DMA in F2+; harmless in F1).
pub const PCI_COMMAND_BUS_MASTER: u16 = 1 << 2;
/// Revision ID / class-code register (offset `0x08`).
pub const PCI_REVISION_ID: u8 = 0x08;
/// BAR0 (offset `0x10`).
pub const PCI_BAR0: u8 = 0x10;
/// BAR1 (offset `0x14`), the upper half of a 64-bit BAR0.
pub const PCI_BAR1: u8 = 0x14;

/// True only for the card this crate targets.
pub const fn is_target(vendor: u16, device: u16) -> bool {
    vendor == ATHEROS_VENDOR && device == AR5418_DEVICE
}

/// Decoded identity of the PCI function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciId {
    pub vendor: u16,
    pub device: u16,
    /// PCI revision ID (config byte `0x08`), distinct from the SREV revision.
    pub revision: u8,
}

impl core::fmt::Display for PciId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:04x}:{:04x}", self.vendor, self.device)
    }
}

/// Read and decode the PCI identity. Revision is the low byte of config
/// offset `0x08`; the class code is the upper 24 bits of the same dword.
pub fn read_id<P: PciConfig>(pci: &mut P) -> PciId {
    let id = pci.read_u32(PCI_VENDOR_ID);
    let reg08 = pci.read_u32(PCI_REVISION_ID);
    PciId {
        vendor: id as u16,
        device: (id >> 16) as u16,
        revision: revision_id(reg08),
    }
}

/// Revision ID from the dword at config offset `0x08`.
pub const fn revision_id(reg08: u32) -> u8 {
    reg08 as u8
}

/// 24-bit class code from the dword at config offset `0x08`.
pub const fn class_code(reg08: u32) -> u32 {
    reg08 >> 8
}

/// True for class `02xxxx` (network controller), without requiring the
/// `0280` subclass — some AR5416 variants report a different subclass.
pub const fn is_network_class(class_code: u32) -> bool {
    (class_code >> 16) as u8 == PCI_CLASS_NETWORK
}

/// Enable memory-space decoding and bus mastering.
///
/// Reads the command register first so the host bridge's other bits are
/// preserved. F1 needs memory space; bus master is set now because F2's RX
/// rings will need it and setting it early matches `pci.c:948` (`pci_set_master`).
pub fn enable_memory_and_bus_master<P: PciConfig>(pci: &mut P) {
    let command = pci.read_u16(PCI_COMMAND);
    pci.write_u16(
        PCI_COMMAND,
        command | PCI_COMMAND_MEMORY_SPACE | PCI_COMMAND_BUS_MASTER,
    );
}

/// Enable memory-space decoding **only** (`pci.c:948` sets both bits; this is
/// the staged-probe half).
///
/// The staged F1 identity step performs no DMA, so bus mastering stays clear
/// until F2 allocates the RX rings. Keeping the two bits in separate helpers
/// means the identity stage cannot grant bus mastering by accident — it never
/// calls the function that does.
pub fn enable_memory_space<P: PciConfig>(pci: &mut P) {
    let command = pci.read_u16(PCI_COMMAND);
    pci.write_u16(PCI_COMMAND, command | PCI_COMMAND_MEMORY_SPACE);
}

/// Write a 16-bit value to PCI config space at an arbitrary byte offset.
///
/// PCI config space accesses (mechanism #1 and ECAM) are **dword-granular**:
/// the hardware does not provide byte enables for config writes. To write a
/// `u16` at an arbitrary offset, the caller must read the containing dword,
/// modify the relevant half, and write the full dword back.
///
/// This helper performs that read-modify-write correctly for any `offset`:
/// it reads the dword at `offset & !3`, preserves the other half, and writes
/// the updated dword. Offsets 0 and 2 within the dword map to the low and
/// high half respectively.
///
/// The trait method [`PciConfig::write_u16`] is **not** required to do this
/// — a kernel implementation may have byte enables (e.g., ECAM) or may
/// delegate to this helper. The default [`MockPci`] in `test_support`
/// only models the command register at offset 0x04; this helper is tested
/// via a dedicated mock that exposes the full dword behavior.
pub fn write_u16<P: PciConfig>(pci: &mut P, offset: u8, value: u16) {
    let dword_offset = offset & !3;
    let dword = pci.read_u32(dword_offset);
    let new_dword = if (offset & 2) == 0 {
        // Low half (bits 0-15)
        (dword & 0xFFFF_0000) | (value as u32)
    } else {
        // High half (bits 16-31)
        (dword & 0x0000_FFFF) | ((value as u32) << 16)
    };
    pci.write_u32(dword_offset, new_dword);
}

/// Read BAR0 and BAR1 (the 64-bit BAR pair) with correct naming.
///
/// Returns `(bar0_low, bar0_high)` where:
/// - `bar0_low` is the value at config offset `0x10` (PCI_BAR0, the low 32 bits)
/// - `bar0_high` is the value at config offset `0x14` (PCI_BAR1, the high 32 bits)
///
/// The names `bar0_low`/`bar0_high` correspond to the PCI spec's "Base Address
/// Register 0" (low dword) and "Base Address Register 1" (high dword for 64-bit
/// BARs). This avoids the swapped-naming bug where `bar0_hi` was read from
/// `0x10` and `bar0_lo` from `0x14`.
pub fn read_bar0<P: PciConfig>(pci: &mut P) -> (u32, u32) {
    let bar0_low = pci.read_u32(PCI_BAR0);
    let bar0_high = pci.read_u32(PCI_BAR1);
    (bar0_low, bar0_high)
}

/// Decode a *memory* BAR address from BAR0 (+ BAR1 when the BAR is 64-bit).
///
/// PCI BAR low bits are flags: bit 0 = I/O space, bits 2:1 = type (`0b10`
/// means 64-bit), bit 3 = prefetchable. Linux masks them with
/// `PCI_BASE_ADDRESS_MEM_MASK = ~0x0f`. Returns `None` for I/O-space or
/// unassigned BARs.
pub const fn mem_bar_address(bar0: u32, bar1: u32) -> Option<u64> {
    if bar0 & 1 != 0 {
        return None; // I/O space
    }
    let is_64bit = (bar0 >> 1) & 0b11 == 0b10;
    let low = (bar0 & !0xF) as u64;
    let addr = if is_64bit {
        low | ((bar1 as u64) << 32)
    } else {
        low
    };
    if addr == 0 { None } else { Some(addr) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::MockPci;

    #[test]
    fn target_ids_are_exact() {
        assert!(is_target(0x168C, 0x0024));
        assert!(!is_target(0x168C, 0x0023));
        assert!(!is_target(0x8086, 0x0024));
        assert!(!is_target(0xFFFF, 0xFFFF));
    }

    #[test]
    fn class_and_revision_decode() {
        // class 0280, revision 3, little-endian dword.
        let reg08 = 0x0280_0003;
        assert_eq!(revision_id(reg08), 3);
        assert_eq!(class_code(reg08), 0x0002_8000);
        assert!(is_network_class(class_code(reg08)));

        // class 0200 (Ethernet) is still a network controller.
        assert!(is_network_class(0x0002_0000));
        // class 0600 (bridge) is not.
        assert!(!is_network_class(0x0006_0000));
    }

    #[test]
    fn bar_decoding_32bit() {
        // Memory BAR, 32-bit, non-prefetchable, address d0200000.
        assert_eq!(mem_bar_address(0xD020_0000, 0), Some(0xD020_0000));
        // Type/reserved flag bits are masked off (bit 0 stays clear: memory).
        assert_eq!(mem_bar_address(0xD020_0002, 0), Some(0xD020_0000));
        // Prefetchable (bit 3) is still the same address.
        assert_eq!(mem_bar_address(0xD020_0008, 0), Some(0xD020_0000));
    }

    #[test]
    fn bar_decoding_64bit() {
        // bits 2:1 = 0b10 -> 64-bit; upper half in BAR1.
        assert_eq!(
            mem_bar_address(0x0000_0004, 0x0000_0001),
            Some(0x1_0000_0000)
        );
        assert_eq!(mem_bar_address(0xD020_0004, 0x0000_0000), Some(0xD020_0000));
    }

    #[test]
    fn bar_rejects_io_and_unassigned() {
        assert_eq!(mem_bar_address(0x0000_1001, 0), None); // I/O space
        assert_eq!(mem_bar_address(0x0000_0000, 0), None); // unassigned
        assert_eq!(mem_bar_address(0x0000_0004, 0), None); // 64-bit, zero
    }

    #[test]
    fn enable_memory_space_leaves_bus_mastering_clear() {
        let mut pci = MockPci::ar5418();
        enable_memory_space(&mut pci);
        assert_eq!(pci.command & PCI_COMMAND_MEMORY_SPACE, 0x2);
        assert_eq!(
            pci.command & PCI_COMMAND_BUS_MASTER,
            0,
            "the staged identity probe must not grant bus mastering"
        );
    }

    #[test]
    fn id_display_is_pci_form() {
        let id = PciId {
            vendor: 0x168C,
            device: 0x0024,
            revision: 3,
        };
        assert_eq!(std::format!("{id}"), "168c:0024");
    }

    /// Mock PCI config space that exposes full dword-granular access for
    /// testing the `write_u16` helper.
    struct MockPciFull {
        config: [u32; 64], // 256 bytes of config space
    }

    impl MockPciFull {
        fn new() -> Self {
            MockPciFull { config: [0; 64] }
        }

        fn set_dword(&mut self, offset: u8, value: u32) {
            self.config[(offset >> 2) as usize] = value;
        }

        fn get_dword(&self, offset: u8) -> u32 {
            self.config[(offset >> 2) as usize]
        }
    }

    impl PciConfig for MockPciFull {
        fn read_u16(&mut self, offset: u8) -> u16 {
            let dword = self.config[(offset >> 2) as usize];
            if (offset & 2) == 0 {
                dword as u16
            } else {
                (dword >> 16) as u16
            }
        }

        fn read_u32(&mut self, offset: u8) -> u32 {
            self.config[(offset >> 2) as usize]
        }

        fn write_u16(&mut self, offset: u8, value: u16) {
            // This is the buggy implementation that writes at the unaligned offset
            // (what the kernel's ath.rs did). We don't use this in the test;
            // we test the `write_u16` helper directly.
            let dword = self.config[(offset >> 2) as usize];
            let new = (dword & 0xFFFF_0000) | (value as u32);
            self.config[(offset >> 2) as usize] = new;
        }

        fn write_u32(&mut self, offset: u8, value: u32) {
            self.config[(offset >> 2) as usize] = value;
        }
    }

    #[test]
    fn write_u16_low_half_at_dword_aligned_offset() {
        // Offset 0x04 (dword-aligned): low half of dword at 0x04
        let mut pci = MockPciFull::new();
        pci.set_dword(0x04, 0x1234_5678);
        write_u16(&mut pci, 0x04, 0xABCD);
        // Low half changed, high half preserved
        assert_eq!(pci.get_dword(0x04), 0x1234_ABCD);
    }

    #[test]
    fn write_u16_high_half_at_offset_2() {
        // Offset 0x06: high half of dword at 0x04
        let mut pci = MockPciFull::new();
        pci.set_dword(0x04, 0x1234_5678);
        write_u16(&mut pci, 0x06, 0xABCD);
        // High half changed, low half preserved (this is the latent bug fix:
        // the buggy implementation would read/write at 0x06 and clobber 0x04's low half)
        assert_eq!(pci.get_dword(0x04), 0xABCD_5678);
    }

    #[test]
    fn write_u16_low_half_at_offset_0() {
        // Offset 0x00: low half of dword at 0x00 (vendor/device)
        let mut pci = MockPciFull::new();
        pci.set_dword(0x00, 0x0024_168C);
        write_u16(&mut pci, 0x00, 0xABCD);
        assert_eq!(pci.get_dword(0x00), 0x0024_ABCD);
    }

    #[test]
    fn write_u16_high_half_at_offset_2_of_dword_0() {
        // Offset 0x02: high half of dword at 0x00 (device ID)
        let mut pci = MockPciFull::new();
        pci.set_dword(0x00, 0x0024_168C);
        write_u16(&mut pci, 0x02, 0xABCD);
        assert_eq!(pci.get_dword(0x00), 0xABCD_168C);
    }

    #[test]
    fn write_u16_at_offset_0x06_does_not_clobber_0x04_low_half() {
        // The latent defect: writing at 0x06 must modify the HIGH half of the
        // dword at 0x04, not the low half of a dword at 0x06 (which would be
        // a different dword entirely).
        let mut pci = MockPciFull::new();
        pci.set_dword(0x04, 0x1111_2222); // command register dword
        pci.set_dword(0x08, 0x3333_4444); // revision/class dword
        write_u16(&mut pci, 0x06, 0xABCD);
        // Dword at 0x04: high half changed, low half (0x2222) preserved
        assert_eq!(pci.get_dword(0x04), 0xABCD_2222);
        // Dword at 0x08: untouched
        assert_eq!(pci.get_dword(0x08), 0x3333_4444);
    }

    #[test]
    fn read_bar0_returns_low_then_high() {
        let mut pci = MockPciFull::new();
        pci.set_dword(0x10, 0xD020_0000); // BAR0 low
        pci.set_dword(0x14, 0x0000_0001); // BAR1 high
        let (bar0_low, bar0_high) = read_bar0(&mut pci);
        assert_eq!(bar0_low, 0xD020_0000);
        assert_eq!(bar0_high, 0x0000_0001);
    }

    #[test]
    fn read_bar0_names_match_pci_spec() {
        // The PCI spec calls 0x10 "Base Address Register 0" (low 32 bits)
        // and 0x14 "Base Address Register 1" (high 32 bits for 64-bit BARs).
        // Our function returns (bar0_low, bar0_high) to match this naming.
        let mut pci = MockPciFull::new();
        pci.set_dword(0x10, 0xAAAA_BBBB);
        pci.set_dword(0x14, 0xCCCC_DDDD);
        let (low, high) = read_bar0(&mut pci);
        assert_eq!(low, 0xAAAA_BBBB);
        assert_eq!(high, 0xCCCC_DDDD);
    }

    #[test]
    fn mem_bar_address_from_read_bar0_works() {
        let mut pci = MockPciFull::new();
        pci.set_dword(0x10, 0x0000_0004); // 64-bit BAR, low
        pci.set_dword(0x14, 0x0000_0001); // high
        let (bar0_low, bar0_high) = read_bar0(&mut pci);
        let addr = mem_bar_address(bar0_low, bar0_high);
        assert_eq!(addr, Some(0x1_0000_0000));
    }
}
