//! AR5416 **def** EEPROM reading, validation and base-header parsing.
//!
//! The AR5418 uses the def layout selected by `ath9k_hw_eeprom_init`
//! (`eeprom.c:676-680`): magic at word 0, struct starting at word `0x100`
//! (`eeprom_def.c:101`), XOR checksum over `length/2` words clamped to 1628
//! (`eeprom_def.c:281`). The base header is the first 64 bytes = 32 words
//! (`eeprom.h:283-313`).

use crate::error::Error;
use crate::platform::{Delay, Mmio};
use crate::regs::{
    AH_TIME_QUANTUM_US, AR_EEPROM_DEF_START, AR_EEPROM_MAGIC, AR_EEPROM_MAGIC_OFFSET,
    AR_EEPROM_MAGIC_SWAPPED, AR_EEPROM_OFFSET, AR_EEPROM_S, AR_EEPROM_STATUS_DATA,
    AR_EEPROM_STATUS_DATA_ABSENT_ACCESS, AR_EEPROM_STATUS_DATA_BUSY,
    AR_EEPROM_STATUS_DATA_PROT_ACCESS, AR_EEPROM_STATUS_DATA_VAL, DEF_EEPROM_WORDS_MAX,
};

/// `AR5416_EEP_VER` (`eeprom.h:133`) — required def-EEPROM major version.
pub const AR5416_EEP_VER: u16 = 0xE;
/// `AR5416_EEP_VER_MAJOR_SHIFT` (`eeprom.h:134`).
pub const AR5416_EEP_VER_MAJOR_SHIFT: u16 = 12;
/// `AR5416_EEP_VER_MINOR_MASK` (`eeprom.h:136`).
pub const AR5416_EEP_VER_MINOR_MASK: u16 = 0x0FFF;
/// `AR5416_EEP_NO_BACK_VER` (`eeprom.h:132`) — minimum minor revision.
pub const AR5416_EEP_NO_BACK_VER: u16 = 0x1;
/// `AR5416_OPFLAGS_11A` (`eeprom.h:125`) — 5 GHz capable.
pub const OPFLAGS_11A: u8 = 0x01;
/// `AR5416_OPFLAGS_11G` (`eeprom.h:126`) — 2 GHz capable.
pub const OPFLAGS_11G: u8 = 0x02;
/// `AR5416_OPFLAGS_N_5G_HT20` (`eeprom.h:129`).
pub const OPFLAGS_N_5G_HT20: u8 = 0x10;
/// `AR5416_OPFLAGS_N_2G_HT20` (`eeprom.h:130`).
pub const OPFLAGS_N_2G_HT20: u8 = 0x20;
/// `AR5416_EEPMISC_BIG_ENDIAN` (`eeprom.h:177`) — base-header misc bit.
pub const EEPMISC_BIG_ENDIAN: u8 = 0x01;

/// Base header word count (`sizeof(base_eep_header) == 64`, `eeprom.h:283`).
pub const BASE_HEADER_WORDS: usize = 32;
/// Base header size in bytes.
pub const BASE_HEADER_BYTES: u16 = BASE_HEADER_WORDS as u16 * 2;

/// `custData` size in the def image (`eeprom.h:570`).
pub const DEF_CUST_DATA_BYTES: usize = 64;
/// `sizeof(struct modal_eep_header)` (`eeprom.h:338-379`, packed) = 104 bytes.
pub const MODAL_HEADER_BYTES: usize = 104;
/// Byte offset of `ob` inside `modal_eep_header` (`eeprom.h:358`).
pub const MODAL_OB_OFFSET: usize = 47;
/// Byte offset of `db` inside `modal_eep_header` (`eeprom.h:359`).
pub const MODAL_DB_OFFSET: usize = 48;
/// Word offset of `ob` inside a modal header (`MODAL_OB_OFFSET / 2`).
pub const MODAL_OB_WORD: u16 = (MODAL_OB_OFFSET / 2) as u16;
/// Word offset of `db` inside a modal header (`MODAL_DB_OFFSET / 2`).
pub const MODAL_DB_WORD: u16 = (MODAL_DB_OFFSET / 2) as u16;
/// Word offset of `modalHeader[0]` (5 GHz) from the def base header start
/// (`eeprom.h:571` — the base header and `custData` precede it).
pub const DEF_MODAL_5G_WORD: u16 = ((BASE_HEADER_BYTES as usize + DEF_CUST_DATA_BYTES) / 2) as u16;
/// Word offset of `modalHeader[1]` (2 GHz) from the def base header start.
pub const DEF_MODAL_2G_WORD: u16 = DEF_MODAL_5G_WORD + (MODAL_HEADER_BYTES / 2) as u16;

/// Per-band analog calibration bits from the modal EEPROM headers.
///
/// `ob`/`db` are the "offset"/"delta" bias levels the RF calibration writes
/// into the analog bank 6 buffer (`eeprom_def.c:360-367`,
/// `ar5008_phy.c:549-565`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ModalCal {
    /// 5 GHz `ob` (`EEP_OB_5`, `eeprom_def.c:360-361`).
    pub ob_5g: u8,
    /// 5 GHz `db` (`EEP_DB_5`, `eeprom_def.c:362-363`).
    pub db_5g: u8,
    /// 2.4 GHz `ob` (`EEP_OB_2`, `eeprom_def.c:364-365`).
    pub ob_2g: u8,
    /// 2.4 GHz `db` (`EEP_DB_2`, `eeprom_def.c:366-367`).
    pub db_2g: u8,
}

impl ModalCal {
    /// `ob`/`db` for a band, in Linux order (`pModal[0]` is 5 GHz,
    /// `pModal[1]` is 2.4 GHz — `eeprom_def.c:360-367`).
    pub const fn for_band(&self, five_ghz: bool) -> (u8, u8) {
        if five_ghz {
            (self.ob_5g, self.db_5g)
        } else {
            (self.ob_2g, self.db_2g)
        }
    }
}

/// Parsed AR5416 def-EEPROM base header (64 bytes, `eeprom.h:283-313`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EepromBaseHeader {
    /// Header length in bytes (`length`).
    pub length_bytes: u16,
    /// Stored XOR checksum (must make the full XOR `0xffff`).
    pub checksum: u16,
    /// Packed version: major in bits 15:12, minor in bits 11:0.
    pub version: u16,
    /// `opCapFlags` — band capability bits ([`OPFLAGS_11A`], [`OPFLAGS_11G`]).
    pub op_cap_flags: u8,
    /// `eepMisc` ([`EEPMISC_BIG_ENDIAN`] is bit 0).
    pub eep_misc: u8,
    /// `regDmn[2]` — regulatory domain words.
    pub reg_domain: [u16; 2],
    /// Station MAC address (6 bytes, EEPROM byte order).
    pub mac: [u8; 6],
    /// `rxMask` — receive chain mask.
    pub rx_mask: u8,
    /// `txMask` — transmit chain mask.
    pub tx_mask: u8,
    /// `rfSilent` — RF silent GPIO config.
    pub rf_silent: u16,
    /// `blueToothOptions` — Bluetooth coexistence options.
    pub bluetooth_options: u16,
    /// `deviceCap` — device capability flags.
    pub device_cap: u16,
    /// `binBuildNumber` — calibration binary build.
    pub bin_build_number: u32,
    /// `deviceType`.
    pub device_type: u8,
    /// `pwr_table_offset` — power-table offset.
    pub pwr_table_offset: u8,
}

impl EepromBaseHeader {
    /// Major version (bits 15:12), `eeprom_def.c:80-85`.
    pub const fn version_major(&self) -> u16 {
        self.version >> AR5416_EEP_VER_MAJOR_SHIFT
    }

    /// Minor version (bits 11:0), `eeprom_def.c:88-92`.
    pub const fn version_minor(&self) -> u16 {
        self.version & AR5416_EEP_VER_MINOR_MASK
    }

    /// True when the base header advertises 2 GHz operation.
    pub const fn has_2ghz(&self) -> bool {
        self.op_cap_flags & OPFLAGS_11G != 0
    }

    /// True when the base header advertises 5 GHz operation.
    pub const fn has_5ghz(&self) -> bool {
        self.op_cap_flags & OPFLAGS_11A != 0
    }

    /// Same validity rule Linux applies (`is_valid_ether_addr`, `hw.c:494-507`):
    /// not all-zero and not multicast (first bit clear).
    pub const fn mac_is_valid(&self) -> bool {
        let mac = self.mac;
        if mac[0] & 1 != 0 {
            return false;
        }
        !(mac[0] == 0 && mac[1] == 0 && mac[2] == 0 && mac[3] == 0 && mac[4] == 0 && mac[5] == 0)
    }
}

/// Result of a successful def-EEPROM read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EepromInfo {
    /// Raw magic word at EEPROM offset 0 (`0xa55a` or `0x5aa5`).
    pub magic: u16,
    /// True when the magic required byte-swapping every word.
    pub byte_swapped: bool,
    /// Parsed base header.
    pub base: EepromBaseHeader,
    /// Per-band analog calibration bits (`ob`/`db`) from the modal headers.
    pub modal: ModalCal,
    /// Number of words covered by the checksum (`length/2`, clamped).
    pub checksum_words: u16,
}

/// Trigger an EEPROM word access by *reading* the EEPROM window
/// (`pci.c:805`, `eeprom.h:68`), wait for the access to finish and return
/// the 16-bit value.
///
/// Bounded: one deadline of `timeout_us`, 10 µs steps (`AH_TIME_QUANTUM`).
pub fn read_word<M: Mmio, D: Delay>(
    mmio: &mut M,
    delay: &mut D,
    offset: u16,
    timeout_us: u32,
) -> Result<u16, Error> {
    let addr = AR_EEPROM_OFFSET + (u32::from(offset) << AR_EEPROM_S);
    // A read (not a write) of the EEPROM window starts the access;
    // the returned dword is a scratch/status value and is discarded.
    let _ = mmio.read32(addr);
    wait_ready(mmio, delay, offset, timeout_us)?;
    let status = mmio.read32(AR_EEPROM_STATUS_DATA);
    if status & AR_EEPROM_STATUS_DATA_ABSENT_ACCESS != 0 {
        return Err(Error::EepromAbsent { offset });
    }
    Ok((status & AR_EEPROM_STATUS_DATA_VAL) as u16)
}

/// Wait until busy/protect access bits clear (`reg.h:1254,1256`;
/// `pci.c:806-812`).
fn wait_ready<M: Mmio, D: Delay>(
    mmio: &mut M,
    delay: &mut D,
    offset: u16,
    timeout_us: u32,
) -> Result<(), Error> {
    let mut waited = 0u32;
    loop {
        let status = mmio.read32(AR_EEPROM_STATUS_DATA);
        if status & (AR_EEPROM_STATUS_DATA_BUSY | AR_EEPROM_STATUS_DATA_PROT_ACCESS) == 0 {
            return Ok(());
        }
        if waited >= timeout_us {
            return Err(Error::EepromTimeout { offset });
        }
        delay.delay_us(AH_TIME_QUANTUM_US);
        waited = waited.saturating_add(AH_TIME_QUANTUM_US);
    }
}

/// Read, validate and parse the def-EEPROM base header.
///
/// Fails closed on absent EEPROM, bad magic, bad length, bad checksum or bad
/// version. The MAC itself is not validated here ([`Error::BadMac`] is raised
/// by the probe so the raw bytes can be reported).
pub fn read_def_eeprom<M: Mmio, D: Delay>(
    mmio: &mut M,
    delay: &mut D,
    timeout_us: u32,
) -> Result<EepromInfo, Error> {
    let magic = read_word(mmio, delay, AR_EEPROM_MAGIC_OFFSET, timeout_us)?;
    let byte_swapped = match magic {
        AR_EEPROM_MAGIC => false,
        AR_EEPROM_MAGIC_SWAPPED => true,
        _ => return Err(Error::BadEepromMagic { magic }),
    };

    let mut words = [0u16; BASE_HEADER_WORDS];
    for (i, word) in words.iter_mut().enumerate() {
        let raw = read_word(mmio, delay, AR_EEPROM_DEF_START + i as u16, timeout_us)?;
        *word = if byte_swapped { raw.swap_bytes() } else { raw };
    }

    let base = parse_def_base_header(&words);
    if base.length_bytes < BASE_HEADER_BYTES || !base.length_bytes.is_multiple_of(2) {
        return Err(Error::BadEepromLength {
            length: base.length_bytes,
        });
    }

    // Checksum covers length/2 words, clamped to SIZE_EEPROM_DEF
    // (eeprom_def.c:278-283).
    let mut count = base.length_bytes / 2;
    if count > DEF_EEPROM_WORDS_MAX {
        count = DEF_EEPROM_WORDS_MAX;
    }

    let mut sum = 0u16;
    for word in words.iter() {
        sum ^= *word;
    }
    for i in BASE_HEADER_WORDS as u16..count {
        let raw = read_word(mmio, delay, AR_EEPROM_DEF_START + i, timeout_us)?;
        sum ^= if byte_swapped { raw.swap_bytes() } else { raw };
    }
    if sum != u16::MAX {
        return Err(Error::BadEepromChecksum { sum });
    }

    if base.version_major() != AR5416_EEP_VER || base.version_minor() < AR5416_EEP_NO_BACK_VER {
        return Err(Error::BadEepromVersion {
            version: base.version,
        });
    }

    let modal = read_modal_cal(mmio, delay, timeout_us, byte_swapped)?;

    Ok(EepromInfo {
        magic,
        byte_swapped,
        base,
        modal,
        checksum_words: count,
    })
}

/// Read the per-band `ob`/`db` calibration bits from the modal headers.
///
/// Linux reads the whole def image (`__ath9k_hw_def_fill_eeprom`,
/// `eeprom_def.c:97-109`) and picks `pModal[0].ob` for 5 GHz and
/// `pModal[1].ob` for 2.4 GHz (`eeprom_def.c:360-367`). Only the two words
/// that hold those bytes are read here.
pub fn read_modal_cal<M: Mmio, D: Delay>(
    mmio: &mut M,
    delay: &mut D,
    timeout_us: u32,
    byte_swapped: bool,
) -> Result<ModalCal, Error> {
    let mut cal = ModalCal::default();

    for (base, five_ghz) in [(DEF_MODAL_5G_WORD, true), (DEF_MODAL_2G_WORD, false)] {
        let ob_raw = read_word(
            mmio,
            delay,
            AR_EEPROM_DEF_START + base + MODAL_OB_WORD,
            timeout_us,
        )?;
        let db_raw = read_word(
            mmio,
            delay,
            AR_EEPROM_DEF_START + base + MODAL_DB_WORD,
            timeout_us,
        )?;
        let ob = if byte_swapped {
            ob_raw.swap_bytes()
        } else {
            ob_raw
        };
        let db = if byte_swapped {
            db_raw.swap_bytes()
        } else {
            db_raw
        };
        // `ob` sits at byte 47 (the high byte of its word), `db` at byte 48
        // (the low byte of the next word).
        if five_ghz {
            cal.ob_5g = (ob >> 8) as u8;
            cal.db_5g = (db & 0xff) as u8;
        } else {
            cal.ob_2g = (ob >> 8) as u8;
            cal.db_2g = (db & 0xff) as u8;
        }
    }

    Ok(cal)
}

/// Parse the 32 base-header words (`eeprom.h:283`). Little-endian words are
/// reassembled into the EEPROM's byte order; the MAC is stored as bytes
/// `macAddr[0..6]` (`eeprom_def.c:346-352`).
pub fn parse_def_base_header(words: &[u16; BASE_HEADER_WORDS]) -> EepromBaseHeader {
    EepromBaseHeader {
        length_bytes: words[0],
        checksum: words[1],
        version: words[2],
        op_cap_flags: (words[3] & 0xFF) as u8,
        eep_misc: (words[3] >> 8) as u8,
        reg_domain: [words[4], words[5]],
        mac: [
            (words[6] & 0xFF) as u8,
            (words[6] >> 8) as u8,
            (words[7] & 0xFF) as u8,
            (words[7] >> 8) as u8,
            (words[8] & 0xFF) as u8,
            (words[8] >> 8) as u8,
        ],
        rx_mask: (words[9] & 0xFF) as u8,
        tx_mask: (words[9] >> 8) as u8,
        rf_silent: words[10],
        bluetooth_options: words[11],
        device_cap: words[12],
        bin_build_number: u32::from(words[13]) | (u32::from(words[14]) << 16),
        device_type: (words[15] & 0xFF) as u8,
        // pwdclkind lives in the high byte of word 15 and is not needed by F1.
        pwr_table_offset: (words[20] >> 8) as u8,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{MockDelay, MockMmio, sample_eeprom};
    use std::vec::Vec;

    #[test]
    fn parses_base_header_fields() {
        let mut words = [0u16; BASE_HEADER_WORDS];
        words[0] = 64; // length
        words[2] = (AR5416_EEP_VER << AR5416_EEP_VER_MAJOR_SHIFT) | 0x13;
        words[3] = 0x0003; // opCapFlags 11A|11G
        words[4] = 0x0010; // regDmn[0]
        words[5] = 0x0000; // regDmn[1]
        words[6] = u16::from_le_bytes([0x00, 0x19]);
        words[7] = u16::from_le_bytes([0xE3, 0x39]);
        words[8] = u16::from_le_bytes([0xF4, 0xA2]);
        words[9] = u16::from_le_bytes([0x07, 0x07]); // rx/tx masks
        words[12] = 0x0100; // deviceCap
        words[13] = 0x1234;
        words[14] = 0x5678; // binBuildNumber 0x56781234
        words[20] = u16::from_le_bytes([0x11, 0x25]); // pwrTableOffset 0x25

        let base = parse_def_base_header(&words);
        assert_eq!(base.length_bytes, 64);
        assert_eq!(base.version_major(), AR5416_EEP_VER);
        assert_eq!(base.version_minor(), 0x13);
        assert_eq!(base.op_cap_flags, 0x03);
        assert!(base.has_2ghz());
        assert!(base.has_5ghz());
        assert_eq!(base.reg_domain, [0x0010, 0x0000]);
        assert_eq!(base.mac, [0x00, 0x19, 0xE3, 0x39, 0xF4, 0xA2]);
        assert!(base.mac_is_valid());
        assert_eq!(base.rx_mask, 0x07);
        assert_eq!(base.tx_mask, 0x07);
        assert_eq!(base.device_cap, 0x0100);
        assert_eq!(base.bin_build_number, 0x5678_1234);
        assert_eq!(base.pwr_table_offset, 0x25);
    }

    #[test]
    fn rejects_zero_and_multicast_mac() {
        let mut words = [0u16; BASE_HEADER_WORDS];
        assert!(!parse_def_base_header(&words).mac_is_valid());

        words[6] = u16::from_le_bytes([0x01, 0x00]); // multicast
        let base = parse_def_base_header(&words);
        assert!(!base.mac_is_valid());

        words[6] = u16::from_le_bytes([0x00, 0x19]);
        words[7] = u16::from_le_bytes([0xE3, 0x39]);
        words[8] = u16::from_le_bytes([0xF4, 0xA2]);
        assert!(parse_def_base_header(&words).mac_is_valid());
    }

    #[test]
    fn reads_valid_eeprom() {
        let mut mmio = MockMmio::with_eeprom(sample_eeprom());
        let mut delay = MockDelay::default();
        let info = read_def_eeprom(&mut mmio, &mut delay, 1000).unwrap();
        assert_eq!(info.magic, AR_EEPROM_MAGIC);
        assert!(!info.byte_swapped);
        assert_eq!(info.checksum_words, 32);
        assert_eq!(info.base.mac, [0x00, 0x19, 0xE3, 0x39, 0xF4, 0xA2]);
        assert!(info.base.version_major() == AR5416_EEP_VER);
    }

    #[test]
    fn reads_the_modal_calibration_bytes() {
        let mut mmio = MockMmio::with_eeprom(sample_eeprom());
        let mut delay = MockDelay::default();
        let info = read_def_eeprom(&mut mmio, &mut delay, 1000).unwrap();
        // `pModal[0]` is the 5 GHz header and `pModal[1]` the 2.4 GHz one
        // (`eeprom_def.c:360-367`).
        assert_eq!(info.modal.ob_5g, 0x11);
        assert_eq!(info.modal.db_5g, 0x22);
        assert_eq!(info.modal.ob_2g, 0x33);
        assert_eq!(info.modal.db_2g, 0x44);
        assert_eq!(info.modal.for_band(true), (0x11, 0x22));
        assert_eq!(info.modal.for_band(false), (0x33, 0x44));
    }

    #[test]
    fn reads_the_modal_calibration_bytes_byte_swapped() {
        let words: Vec<u16> = sample_eeprom().iter().map(|w| w.swap_bytes()).collect();
        let mut mmio = MockMmio::with_eeprom(words);
        let mut delay = MockDelay::default();
        let info = read_def_eeprom(&mut mmio, &mut delay, 1000).unwrap();
        assert!(info.byte_swapped);
        assert_eq!(info.modal.ob_5g, 0x11);
        assert_eq!(info.modal.db_5g, 0x22);
        assert_eq!(info.modal.ob_2g, 0x33);
        assert_eq!(info.modal.db_2g, 0x44);
    }

    #[test]
    fn modal_header_offsets_match_the_c_layout() {
        // `struct modal_eep_header` is 104 bytes with `ob` at byte 47 and
        // `db` at byte 48 (`eeprom.h:338-379`).
        assert_eq!(MODAL_HEADER_BYTES, 104);
        assert_eq!(MODAL_OB_OFFSET, 47);
        assert_eq!(MODAL_DB_OFFSET, 48);
        // The base header (32 words) and the 64 bytes of `custData` precede
        // the modal headers (`eeprom.h:568-571`).
        assert_eq!(DEF_MODAL_5G_WORD, 0x40);
        assert_eq!(DEF_MODAL_2G_WORD, 0x74);
    }

    #[test]
    fn reads_byte_swapped_eeprom() {
        let words: Vec<u16> = sample_eeprom().iter().map(|w| w.swap_bytes()).collect();
        let mut mmio = MockMmio::with_eeprom(words);
        let mut delay = MockDelay::default();
        let info = read_def_eeprom(&mut mmio, &mut delay, 1000).unwrap();
        assert_eq!(info.magic, AR_EEPROM_MAGIC_SWAPPED);
        assert!(info.byte_swapped);
        assert_eq!(info.base.mac, [0x00, 0x19, 0xE3, 0x39, 0xF4, 0xA2]);
    }

    #[test]
    fn clamps_the_checksum_to_the_def_eeprom_size() {
        // `SIZE_EEPROM_DEF` (`eeprom_def.c:95`) is
        // `sizeof(struct ar5416_eeprom_def)/2` = 3256/2 = 1628 words, and
        // upstream clamps the checksum length to it (`eeprom_def.c:281`).
        assert_eq!(DEF_EEPROM_WORDS_MAX, 1628);

        let mut words = sample_eeprom();
        let base = AR_EEPROM_DEF_START as usize;
        let size = DEF_EEPROM_WORDS_MAX as usize;

        // A length field larger than the def image (3260 bytes = 1630 words)
        // must be clamped to 1628 checksummed words.
        words[base] = 3260;
        words[base + 1] = 0; // the checksum field itself

        // Fill the def image with a known pattern.
        for i in BASE_HEADER_WORDS..size {
            words[base + i] = 0x1234 ^ (i as u16);
        }
        // Poison everything *after* the def image: upstream never reads it,
        // so it must not take part in the checksum.
        for i in size..words.len() - base {
            words[base + i] = 0xFFFF;
        }

        let mut sum = 0u16;
        for word in words[base..base + size].iter() {
            sum ^= *word;
        }
        words[base + 1] = sum ^ 0xFFFF;

        let mut mmio = MockMmio::with_eeprom(words);
        let mut delay = MockDelay::default();
        let info = read_def_eeprom(&mut mmio, &mut delay, 1000).unwrap();
        assert_eq!(info.checksum_words, DEF_EEPROM_WORDS_MAX);
        assert_eq!(info.base.length_bytes, 3260);
    }

    #[test]
    fn rejects_bad_magic() {
        let mut words = sample_eeprom();
        words[0] = 0x1234;
        let mut mmio = MockMmio::with_eeprom(words);
        let mut delay = MockDelay::default();
        assert_eq!(
            read_def_eeprom(&mut mmio, &mut delay, 1000),
            Err(Error::BadEepromMagic { magic: 0x1234 })
        );
    }

    #[test]
    fn rejects_bad_checksum() {
        let mut words = sample_eeprom();
        words[AR_EEPROM_DEF_START as usize + 5] ^= 0x0001;
        let mut mmio = MockMmio::with_eeprom(words);
        let mut delay = MockDelay::default();
        assert!(matches!(
            read_def_eeprom(&mut mmio, &mut delay, 1000),
            Err(Error::BadEepromChecksum { .. })
        ));
    }

    #[test]
    fn rejects_bad_version() {
        let mut words = sample_eeprom();
        let base = AR_EEPROM_DEF_START as usize;
        words[base + 2] = (0xD << AR5416_EEP_VER_MAJOR_SHIFT) | 0x13;
        // Recompute the checksum so only the version is wrong.
        let mut sum = 0u16;
        for (i, word) in words[base..base + BASE_HEADER_WORDS].iter().enumerate() {
            if i != 1 {
                sum ^= *word;
            }
        }
        words[base + 1] = sum ^ 0xFFFF;
        let mut mmio = MockMmio::with_eeprom(words);
        let mut delay = MockDelay::default();
        assert_eq!(
            read_def_eeprom(&mut mmio, &mut delay, 1000),
            Err(Error::BadEepromVersion {
                version: (0xD << AR5416_EEP_VER_MAJOR_SHIFT) | 0x13
            })
        );
    }

    #[test]
    fn rejects_bad_length() {
        let mut words = sample_eeprom();
        words[AR_EEPROM_DEF_START as usize] = 31; // odd and < 64
        let mut mmio = MockMmio::with_eeprom(words);
        let mut delay = MockDelay::default();
        assert_eq!(
            read_def_eeprom(&mut mmio, &mut delay, 1000),
            Err(Error::BadEepromLength { length: 31 })
        );
    }

    #[test]
    fn reports_absent_eeprom() {
        let mut mmio = MockMmio::with_eeprom(sample_eeprom());
        mmio.absent = true;
        let mut delay = MockDelay::default();
        assert_eq!(
            read_def_eeprom(&mut mmio, &mut delay, 1000),
            Err(Error::EepromAbsent { offset: 0 })
        );
    }

    #[test]
    fn eeprom_wait_is_bounded() {
        let mut mmio = MockMmio::with_eeprom(sample_eeprom());
        mmio.busy_forever = true;
        let mut delay = MockDelay::default();
        assert_eq!(
            read_def_eeprom(&mut mmio, &mut delay, 50),
            Err(Error::EepromTimeout { offset: 0 })
        );
        assert!(delay.total_us >= 50);
    }
}
