//! Host-test mocks for the platform traits and a synthetic def-EEPROM image.

use std::collections::BTreeMap;
use std::vec;
use std::vec::Vec;

use crate::ani::AR_PHY_AGC_CONTROL_NF;
use crate::eeprom::{
    BASE_HEADER_WORDS, DEF_MODAL_2G_WORD, DEF_MODAL_5G_WORD, MODAL_DB_WORD, MODAL_OB_WORD,
};
use crate::platform::{Delay, DmaDir, Mmio, PciConfig, RxDma};
use crate::regs::{
    AR_CR, AR_CR_RXD, AR_CR_RXE, AR_DIAG_SW, AR_DMADBG_7, AR_EEPROM_DEF_START, AR_EEPROM_MAGIC,
    AR_EEPROM_MAX, AR_EEPROM_OFFSET, AR_EEPROM_S, AR_EEPROM_STATUS_DATA,
    AR_EEPROM_STATUS_DATA_ABSENT_ACCESS, AR_EEPROM_STATUS_DATA_BUSY, AR_INTR_ASYNC_CAUSE,
    AR_INTR_ASYNC_ENABLE, AR_INTR_ASYNC_MASK, AR_INTR_SYNC_CAUSE, AR_INTR_SYNC_ENABLE,
    AR_INTR_SYNC_MASK, AR_OBS_BUS_1, AR_PHY_AGC_CONTROL_CAL, AR_PHY_CHIP_ID, AR_PHY_ERR, AR_RC,
    AR_RTC_RC, AR_RTC_RESET, AR_RTC_STATUS, AR_RX_DONE, AR_RX_FILTER, AR_RX_FRAME_OK, AR_RX_RATE_S,
    AR_RX_RSSI_COMBINED_S, AR_RXCFG, AR_RXDP, AR_SREV, AR_STA_ID1, AR9002_PHY_AGC_CONTROL,
    RX_STATUS0, RX_STATUS1, RX_STATUS2, RX_STATUS4, RX_STATUS8,
};
use crate::rx::{RX_DESC_BYTES, RX_DESC_WORDS, RX_FCS_LEN};

/// Delay sink that only records elapsed microseconds.
#[derive(Debug, Default, Clone, Copy)]
pub struct MockDelay {
    pub total_us: u32,
}

impl Delay for MockDelay {
    fn delay_us(&mut self, micros: u32) {
        self.total_us = self.total_us.saturating_add(micros);
    }
}

/// Minimal PCI config space for a single function.
#[derive(Debug, Clone, Copy)]
pub struct MockPci {
    /// Dword at config offset 0: `vendor | device << 16`.
    pub id: u32,
    /// Dword at config offset 8: class code in bits 31:8, revision in 7:0.
    pub reg08: u32,
    /// Command register (offset 4).
    pub command: u16,
}

impl MockPci {
    /// An AR5418 function: `168c:0024`, class `0280`, revision 3.
    pub fn ar5418() -> Self {
        MockPci {
            id: 0x0024_168C,
            reg08: 0x0280_0003,
            command: 0,
        }
    }
}

impl PciConfig for MockPci {
    fn read_u16(&mut self, offset: u8) -> u16 {
        match offset {
            0x04 => self.command,
            _ => 0,
        }
    }

    fn read_u32(&mut self, offset: u8) -> u32 {
        match offset {
            0x00 => self.id,
            0x08 => self.reg08,
            _ => 0,
        }
    }

    fn write_u16(&mut self, offset: u8, value: u16) {
        if offset == 0x04 {
            self.command = value;
        }
    }

    fn write_u32(&mut self, offset: u8, value: u32) {
        if offset == 0x04 {
            self.command = value as u16;
        }
    }
}

/// MMIO mock: SREV, RTC reset state, MAC RX registers and a synthetic EEPROM
/// window.
#[derive(Debug, Clone)]
pub struct MockMmio {
    pub srev: u32,
    pub phy_rev: u32,
    pub rtc_reset: bool,
    /// When false, `AR_RTC_STATUS` never reports ON (reset-timeout test).
    pub rtc_wake_ok: bool,
    pub rtc_rc: u32,
    pub eeprom: Vec<u16>,
    pub status: u32,
    pub absent: bool,
    pub busy_forever: bool,
    pub rxdp: u32,
    pub rxcfg: u32,
    pub rx_filter: u32,
    pub cr: u32,
    pub diag_sw: u32,
    pub obs_bus_1: u32,
    pub phy_err: u32,
    /// MAC stuck detector: when non-zero, `AR_DMADBG_7` returns this value.
    /// Used for testing MAC-wedged detection. If `dmdbg_7_seq` is non-empty,
    /// it takes precedence and returns values from the sequence in order.
    pub dmdbg_7: u32,
    /// Scripted sequence of `AR_DMADBG_7` values for consecutive reads.
    /// Used to test the two-consecutive-0x1c0 detection logic.
    pub dmdbg_7_seq: Vec<u32>,
    /// Index into `dmdbg_7_seq` for the next read.
    pub dmdbg_7_seq_idx: usize,
    /// When set, the MAC ignores `AR_CR_RXD` and never clears `AR_CR_RXE`
    /// — the failure mode `ath9k_hw_stopdmarecv` detects via `AR_DMADBG_7`.
    pub mac_wedged: bool,
    /// Every MMIO write, in order, as `(offset, value)`.
    pub write_log: Vec<(u32, u32)>,
    /// Every MMIO read offset, in order — lets a test assert that a stage
    /// touches exactly the registers it claims to.
    pub read_log: Vec<u32>,
    /// Registers the mock does not model explicitly.
    pub regs: BTreeMap<u32, u32>,
    /// When true the AGC offset calibration never completes, so the bounded
    /// wait in the PHY calibration expires.
    pub agc_cal_stuck: bool,
}

impl MockMmio {
    pub fn with_eeprom(eeprom: Vec<u16>) -> Self {
        MockMmio {
            srev: 0x0000_00C2, // AR5418: version 0xC, revision 2
            phy_rev: 0x80,
            rtc_reset: false,
            rtc_wake_ok: true,
            rtc_rc: 0,
            eeprom,
            status: 0,
            absent: false,
            busy_forever: false,
            rxdp: 0,
            rxcfg: 0,
            rx_filter: 0,
            cr: 0,
            diag_sw: 0,
            obs_bus_1: 0,
            phy_err: 0,
            dmdbg_7: 0,
            dmdbg_7_seq: Vec::new(),
            dmdbg_7_seq_idx: 0,
            mac_wedged: false,
            write_log: Vec::new(),
            read_log: Vec::new(),
            regs: BTreeMap::new(),
            agc_cal_stuck: false,
        }
    }

    /// Every MMIO write performed so far, in order.
    pub fn writes(&self) -> &[(u32, u32)] {
        &self.write_log
    }

    /// Force a register value the mock does not model explicitly.
    pub fn set_reg(&mut self, offset: u32, value: u32) {
        self.regs.insert(offset, value);
    }
}

impl Default for MockMmio {
    fn default() -> Self {
        MockMmio::with_eeprom(Vec::new())
    }
}

impl Mmio for MockMmio {
    fn read32(&mut self, offset: u32) -> u32 {
        self.read_log.push(offset);
        match offset {
            AR_SREV => self.srev,
            AR_PHY_CHIP_ID => self.phy_rev,
            AR_RTC_STATUS => {
                if self.rtc_reset && self.rtc_wake_ok {
                    0x2 // AR_RTC_STATUS_ON
                } else {
                    0
                }
            }
            AR_RTC_RC => self.rtc_rc,
            AR_INTR_SYNC_CAUSE => self.regs.get(&AR_INTR_SYNC_CAUSE).copied().unwrap_or(0),
            // The interrupt cause/enable/mask registers (0x402c-0x403c) sit
            // inside the EEPROM window's numeric range on paper; they are
            // real MMIO registers, so they must not fall into the EEPROM arm.
            AR_INTR_SYNC_ENABLE | AR_INTR_SYNC_MASK | AR_INTR_ASYNC_CAUSE | AR_INTR_ASYNC_MASK
            | AR_INTR_ASYNC_ENABLE => self.regs.get(&offset).copied().unwrap_or(0),
            AR_STA_ID1 => self.regs.get(&AR_STA_ID1).copied().unwrap_or(0),
            AR_RC => 0,
            AR_RXDP => self.rxdp,
            AR_RXCFG => self.rxcfg,
            AR_RX_FILTER => self.rx_filter,
            AR_CR => self.cr,
            AR_DIAG_SW => self.diag_sw,
            AR_OBS_BUS_1 => self.obs_bus_1,
            AR_PHY_ERR => self.phy_err,
            AR_DMADBG_7 => {
                if !self.dmdbg_7_seq.is_empty() {
                    let val = self
                        .dmdbg_7_seq
                        .get(self.dmdbg_7_seq_idx)
                        .copied()
                        .unwrap_or(0);
                    if self.dmdbg_7_seq_idx < self.dmdbg_7_seq.len() {
                        self.dmdbg_7_seq_idx += 1;
                    }
                    val
                } else {
                    self.dmdbg_7
                }
            }
            AR_EEPROM_STATUS_DATA => self.status,
            // The EEPROM window is `AR_EEPROM_OFFSET` plus the word index
            // scaled by `AR_EEPROM_S`; the AR5416 def image is at most
            // `AR5416_EEPROM_MAX` words long, so the window ends before the
            // PHY registers at `0x9800`.
            _ if offset >= AR_EEPROM_OFFSET
                && offset < AR_EEPROM_OFFSET + (u32::from(AR_EEPROM_MAX) << AR_EEPROM_S) =>
            {
                if self.busy_forever {
                    self.status = AR_EEPROM_STATUS_DATA_BUSY;
                    return self.status;
                }
                if self.absent {
                    self.status = AR_EEPROM_STATUS_DATA_ABSENT_ACCESS;
                    return self.status;
                }
                let word = (offset - AR_EEPROM_OFFSET) >> AR_EEPROM_S;
                let value = self.eeprom.get(word as usize).copied().unwrap_or(0xFFFF);
                self.status = value as u32;
                self.status
            }
            _ => self.regs.get(&offset).copied().unwrap_or(0),
        }
    }

    fn write32(&mut self, offset: u32, value: u32) {
        self.write_log.push((offset, value));
        match offset {
            AR_RTC_RESET => self.rtc_reset = value & 1 != 0,
            AR_RTC_RC => self.rtc_rc = value,
            AR_RXDP => self.rxdp = value,
            AR_RXCFG => self.rxcfg = value,
            AR_RX_FILTER => self.rx_filter = value,
            AR_DIAG_SW => self.diag_sw = value,
            AR_OBS_BUS_1 => self.obs_bus_1 = value,
            AR_PHY_ERR => self.phy_err = value,
            // `AR_CR` is write-1-to-act: `AR_CR_RXE` enables RX and
            // `AR_CR_RXD` makes the MAC clear `AR_CR_RXE` (`reg.h:23-24`,
            // `mac.c:706-712`). A wedged MAC ignores `AR_CR_RXD`.
            AR_CR => {
                if value & AR_CR_RXD != 0 && !self.mac_wedged {
                    self.cr &= !AR_CR_RXE;
                } else if value & AR_CR_RXE != 0 {
                    self.cr |= AR_CR_RXE;
                }
            }
            // `AR_INTR_SYNC_CAUSE` is write-1-to-clear: read and clear
            // share the address (`reg.h:1041-1042`), `hw.c:988` clears all
            // latched causes with an all-ones write and `ath9k_hw_get_isr`
            // acks exactly the reported causes (`ar9002_mac.c:204-205`).
            // Written bits clear; latched bits outside the write stay.
            AR_INTR_SYNC_CAUSE => {
                let latched = self.regs.get(&AR_INTR_SYNC_CAUSE).copied().unwrap_or(0);
                self.regs.insert(AR_INTR_SYNC_CAUSE, latched & !value);
            }
            _ => {
                // The hardware clears the AGC calibration request
                // (`ar9002_calib.c:869-872`) and the noise-floor calibration
                // request (`calib.c:286-294,310-317`) by itself; the mock only
                // keeps them set when the test asks for a timeout.
                if offset == AR9002_PHY_AGC_CONTROL && !self.agc_cal_stuck {
                    self.regs.insert(
                        offset,
                        value & !(AR_PHY_AGC_CONTROL_CAL | AR_PHY_AGC_CONTROL_NF),
                    );
                } else {
                    self.regs.insert(offset, value);
                }
            }
        }
    }
}

/// `Mmio` for a shared mock, so a test callback can observe the write log
/// at delivery time (e.g. that the ISR ack landed before the first frame).
impl Mmio for std::rc::Rc<std::cell::RefCell<MockMmio>> {
    fn read32(&mut self, offset: u32) -> u32 {
        self.borrow_mut().read32(offset)
    }

    fn write32(&mut self, offset: u32, value: u32) {
        self.borrow_mut().write32(offset, value)
    }
}

/// Build a valid def-EEPROM image: magic at word 0, base header at `0x100`
/// with length 64 bytes (32 checksummed words), a valid MAC and a checksum
/// that XORs to `0xffff`.
pub fn sample_eeprom() -> Vec<u16> {
    let mut words = vec![0u16; 0xAE0 + 1];
    words[0] = AR_EEPROM_MAGIC;

    let base = AR_EEPROM_DEF_START as usize;
    words[base] = 64; // length: base header only
    words[base + 2] = 0xE013; // version 0xE.19
    words[base + 3] = 0x0003; // opCapFlags: 11A | 11G
    words[base + 4] = 0x0010; // regDmn[0]
    words[base + 5] = 0x0000; // regDmn[1]
    words[base + 6] = u16::from_le_bytes([0x00, 0x19]);
    words[base + 7] = u16::from_le_bytes([0xE3, 0x39]);
    words[base + 8] = u16::from_le_bytes([0xF4, 0xA2]);
    words[base + 9] = u16::from_le_bytes([0x07, 0x07]); // rx/tx masks

    let mut sum = 0u16;
    for word in words[base..base + BASE_HEADER_WORDS].iter() {
        sum ^= *word;
    }
    words[base + 1] = sum ^ 0xFFFF;

    // Modal headers (`eeprom.h:568-571`): the base header and the 64 bytes
    // of `custData` precede them. `ob` is byte 47 and `db` byte 48 of each
    // modal header (`eeprom.h:358-359`).
    let modal_5g = base + DEF_MODAL_5G_WORD as usize;
    words[modal_5g + MODAL_OB_WORD as usize] = 0x1100;
    words[modal_5g + MODAL_DB_WORD as usize] = 0x0022;
    let modal_2g = base + DEF_MODAL_2G_WORD as usize;
    words[modal_2g + MODAL_OB_WORD as usize] = 0x3300;
    words[modal_2g + MODAL_DB_WORD as usize] = 0x0044;

    words
}

/// Host-side stand-in for the kernel's RX DMA memory.
///
/// Descriptors live at `desc_base + slot * 96`, buffers at
/// `buf_base + slot * buf_len`. The mock does not emulate cache coherency:
/// it counts the ownership barriers so tests can assert they happen.
#[derive(Debug, Clone)]
pub struct MockDma {
    buf_len: usize,
    desc_base: u64,
    buf_base: u64,
    descs: Vec<u32>,
    bufs: Vec<Vec<u8>>,
    /// When true, every `read_buf` returns one byte less than requested.
    pub short_read: bool,
    pub to_device_syncs: u32,
    pub from_device_syncs: u32,
}

impl MockDma {
    pub fn new(entries: usize, buf_len: usize) -> Self {
        MockDma::with_bases(entries, buf_len, 0x1000, 0x2000_0000)
    }

    pub fn with_bases(entries: usize, buf_len: usize, desc_base: u64, buf_base: u64) -> Self {
        MockDma {
            buf_len,
            desc_base,
            buf_base,
            descs: vec![0u32; entries * RX_DESC_WORDS],
            bufs: vec![vec![0u8; buf_len]; entries],
            short_read: false,
            to_device_syncs: 0,
            from_device_syncs: 0,
        }
    }

    /// Descriptor word as currently stored (including device-written status).
    pub fn desc_word(&self, slot: usize, word: usize) -> u32 {
        self.descs[slot * RX_DESC_WORDS + word]
    }

    /// Overwrite one descriptor word, as the device would.
    pub fn set_status(&mut self, slot: usize, word: usize, value: u32) {
        self.descs[slot * RX_DESC_WORDS + word] = value;
    }

    /// Mark `slot` complete with a received frame. `rssi_raw` is the raw
    /// `AR_RxRSSICombined` byte, `tsf` the 32-bit timestamp.
    pub fn inject_frame(&mut self, slot: usize, payload: &[u8], rate: u8, rssi_raw: u8, tsf: u32) {
        assert!(payload.len() + RX_FCS_LEN <= self.buf_len);
        self.bufs[slot][..payload.len()].copy_from_slice(payload);
        self.set_status(slot, RX_STATUS0, u32::from(rate) << AR_RX_RATE_S);
        self.set_status(slot, RX_STATUS1, (payload.len() + RX_FCS_LEN) as u32);
        self.set_status(slot, RX_STATUS2, tsf);
        self.set_status(
            slot,
            RX_STATUS4,
            u32::from(rssi_raw) << AR_RX_RSSI_COMBINED_S,
        );
        self.set_status(slot, RX_STATUS8, AR_RX_DONE | AR_RX_FRAME_OK);
    }
}

impl RxDma for MockDma {
    fn desc_phys(&self, slot: usize) -> u64 {
        self.desc_base + (slot * RX_DESC_BYTES) as u64
    }

    fn buf_phys(&self, slot: usize) -> u64 {
        self.buf_base + (slot * self.buf_len) as u64
    }

    fn buf_len(&self) -> usize {
        self.buf_len
    }

    fn read_desc(&mut self, slot: usize, word: usize) -> u32 {
        self.descs[slot * RX_DESC_WORDS + word]
    }

    fn write_desc(&mut self, slot: usize, word: usize, value: u32) {
        self.descs[slot * RX_DESC_WORDS + word] = value;
    }

    fn read_buf(&mut self, slot: usize, offset: usize, dst: &mut [u8]) -> usize {
        let available = self.buf_len.saturating_sub(offset);
        let mut count = dst.len().min(available);
        if self.short_read && count > 0 {
            count -= 1;
        }
        dst[..count].copy_from_slice(&self.bufs[slot][offset..offset + count]);
        count
    }

    fn sync(&mut self, dir: DmaDir) {
        match dir {
            DmaDir::ToDevice => self.to_device_syncs = self.to_device_syncs.saturating_add(1),
            DmaDir::FromDevice => {
                self.from_device_syncs = self.from_device_syncs.saturating_add(1);
            }
        }
    }
}
