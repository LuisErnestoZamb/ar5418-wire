//! AR5416 non-EDMA TX ring: descriptor ownership, queue bring-up, frame
//! submission and completion (F3).
//!
//! Layout and sequencing come from Linux v6.6 ath9k:
//!
//! - descriptor: `struct ar5416_desc` TX side (`mac.h:276-317`, union
//!   `u.tx` at `mac.h:283-303`), 96 bytes;
//! - descriptor setup: `ar9002_set_txdesc` (`ar9002_mac.c:211-312`);
//! - completion: `ar9002_hw_proc_txdesc` (`ar9002_mac.c:316-390`) reading
//!   `ds_txstatus9` (`AR_TxDone`, `mac.h:504`) and `ds_txstatus1`
//!   (`AR_FrmXmitOK` and the error bits, `mac.h:468-481`);
//! - queue hand-off: `ath9k_hw_puttxbuf` (`mac.c:50-54`) and
//!   `ath9k_hw_txstart` (`mac.c:58-62`);
//! - pending count: `ath9k_hw_numtxpending` (`mac.c:66-76`);
//! - abort: `ath9k_hw_stop_dma_queue` (`mac.c:170-194`);
//! - queue programming: `ath9k_hw_resettxqueue` (`mac.c:367-522`) and the
//!   per-DCU mask in `ath9k_hw_init_queues` (`hw.c:1737-1747`);
//! - DMA burst size / trigger level: `ath9k_hw_set_dma` (`hw.c:1192-1218`).
//!
//! The ring is a chain of descriptors linked through `ds_link` (`mac.h:277`),
//! exactly like Linux's `axq_link`: [`TxRing::submit`] appends to the last
//! descriptor the hardware knows and kicks `AR_Q_TXE`; the head is handed over
//! with `AR_QTXDP` only when the chain was empty. A completed descriptor is
//! kept as the hardware's *holding descriptor* until its successor completes
//! (`ath_tx_processq`, `xmit.c:2650-2695`): recycling it earlier races with
//! the hardware re-loading the last descriptor after a new chain was written.
//!
//! There is no separate TX-status register on this MAC: `reg.h` has no `TXS`
//! register, and ath9k reads the status from descriptor word 23
//! (`ds_txstatus9`). Packet-duration fields (`ds_ctl4`/`ds_ctl5`) are left
//! zero; Linux computes them for NAV/performance and this slice defers that
//! with the hardware acceptance run.

use crate::frame::{FrameBuildError, ProbeRequest, WILDCARD_PROBE_LEN};
use crate::platform::{Delay, DmaDir, Mmio};
use crate::regs::{AH_TIME_QUANTUM_US, AH_WAIT_TIMEOUT_US, AR_BUF_LEN};
use crate::wlan::{MAX_SSID_LEN, Ssid};

// ---------------------------------------------------------------------------
// TX descriptor layout: AR5416 non-EDMA `struct ar5416_desc`, TX union
// (`mac.h:276-317`).
// ---------------------------------------------------------------------------

/// `sizeof(struct ar5416_desc)` (`mac.h:276-316`): one descriptor is 96 bytes
/// (24 words) and the kernel must allocate that stride per slot.
pub const TX_DESC_BYTES: usize = 96;
/// Words in one descriptor.
pub const TX_DESC_WORDS: usize = TX_DESC_BYTES / 4;

/// `ds_link` (`mac.h:277`) — next descriptor, or 0 for end of chain.
pub const TX_DESC_LINK: usize = 0;
/// `ds_data` (`mac.h:278`) — packet buffer physical address.
pub const TX_DESC_DATA: usize = 1;
/// `ds_ctl0` (`mac.h:279`).
pub const TX_DESC_CTL0: usize = 2;
/// `ds_ctl1` (`mac.h:280`) — buffer length / `AR_TxMore`.
pub const TX_DESC_CTL1: usize = 3;
/// `u.tx.ctl2` (`mac.h:283`) — rate-series tries.
pub const TX_DESC_CTL2: usize = 4;
/// `u.tx.ctl3` (`mac.h:284`) — rate-series rate codes.
pub const TX_DESC_CTL3: usize = 5;
/// `u.tx.ctl6` (`mac.h:287`) — encryption type / aggregation.
pub const TX_DESC_CTL6: usize = 8;
/// `u.tx.ctl7` (`mac.h:288`) — rate flags and chain selection.
pub const TX_DESC_CTL7: usize = 9;
/// `u.tx.ctl9` (`mac.h:290`) — series-1 transmit power.
pub const TX_DESC_CTL9: usize = 11;
/// `u.tx.ctl10` (`mac.h:291`) — series-2 transmit power.
pub const TX_DESC_CTL10: usize = 12;
/// `u.tx.ctl11` (`mac.h:292`) — series-3 transmit power.
pub const TX_DESC_CTL11: usize = 13;
/// `u.tx.status0` (`mac.h:293`) — first TX status word.
pub const TX_DESC_STATUS0: usize = 14;
/// `u.tx.status1` (`mac.h:294`) — `AR_FrmXmitOK` and error bits.
pub const TX_DESC_STATUS1: usize = 15;
/// `u.tx.status9` (`mac.h:302`) — `AR_TxDone` and final rate index.
pub const TX_DESC_STATUS9: usize = 23;

/// `AR_FrameLen` (`mac.h:353`) — frame length in `ds_ctl0`.
pub const AR_FRAME_LEN: u32 = 0x0000_0FFF;
/// `AR_XmitPower0` (`mac.h:356`) and its shift (`mac.h:357`) — series-0
/// transmit power, 0.5 dBm units.
pub const AR_XMIT_POWER0: u32 = 0x003F_0000;
/// Shift of [`AR_XMIT_POWER0`] (`mac.h:357`).
pub const AR_XMIT_POWER0_S: u32 = 16;
/// `AR_TxIntrReq` (`mac.h:368`) — request an interrupt for this descriptor.
/// F3 polls, so the ring leaves it clear.
pub const AR_TX_INTR_REQ: u32 = 0x2000_0000;
/// `AR_TxMore` (`mac.h:372`) — more descriptors belong to this frame.
pub const AR_TX_MORE: u32 = 0x0000_1000;
/// `AR_NoAck` (`mac.h:377` / `mac.h:383`) — do not wait for an acknowledgement
/// (broadcast). This is a **ctl1** field (bit 24 of `ds_ctl1`), not ctl0.
/// Upstream sets it in `ctl1` (`ar9002_mac.c:263`).
pub const AR_NO_ACK: u32 = 0x0100_0000;
/// `AR_XmitDataTries0` (`mac.h:388`) and its shift (`mac.h:389`).
pub const AR_XMIT_DATA_TRIES0: u32 = 0x000F_0000;
/// Shift of [`AR_XMIT_DATA_TRIES0`] (`mac.h:389`).
pub const AR_XMIT_DATA_TRIES0_S: u32 = 16;
/// `AR_XmitRate0` (`mac.h:397`) — series-0 hardware rate code.
pub const AR_XMIT_RATE0: u32 = 0x0000_00FF;
/// `AR_EncrType` (`mac.h:425`) and its shift (`mac.h:426`): 0 is no
/// encryption (F3 is open).
pub const AR_ENCR_TYPE: u32 = 0x0C00_0000;
/// Shift of [`AR_ENCR_TYPE`] (`mac.h:426`).
pub const AR_ENCR_TYPE_S: u32 = 26;
/// `AR_ChainSel0` (`mac.h:432`) and its shift (`mac.h:433`).
pub const AR_CHAIN_SEL0: u32 = 0x0000_001C;
/// Shift of [`AR_CHAIN_SEL0`] (`mac.h:433`).
pub const AR_CHAIN_SEL0_S: u32 = 2;

/// `AR_FrmXmitOK` (`mac.h:468`) — the frame was transmitted successfully.
pub const AR_FRM_XMIT_OK: u32 = 0x0000_0001;
/// `AR_ExcessiveRetries` (`mac.h:469`).
pub const AR_EXCESSIVE_RETRIES: u32 = 0x0000_0002;
/// `AR_FIFOUnderrun` (`mac.h:470`).
pub const AR_FIFO_UNDERRUN: u32 = 0x0000_0004;
/// `AR_Filtered` (`mac.h:471`).
pub const AR_FILTERED: u32 = 0x0000_0008;
/// `AR_RTSFailCnt` (`mac.h:472`) and its shift (`mac.h:473`).
pub const AR_RTS_FAIL_CNT: u32 = 0x0000_00F0;
/// Shift of [`AR_RTS_FAIL_CNT`] (`mac.h:473`).
pub const AR_RTS_FAIL_CNT_S: u32 = 4;
/// `AR_DataFailCnt` (`mac.h:474`) and its shift (`mac.h:475`).
pub const AR_DATA_FAIL_CNT: u32 = 0x0000_0F00;
/// Shift of [`AR_DATA_FAIL_CNT`] (`mac.h:475`).
pub const AR_DATA_FAIL_CNT_S: u32 = 8;
/// `AR_TxDelimUnderrun` (`mac.h:478`).
pub const AR_TX_DELIM_UNDERRUN: u32 = 0x0001_0000;
/// `AR_TxDataUnderrun` (`mac.h:479`).
pub const AR_TX_DATA_UNDERRUN: u32 = 0x0002_0000;
/// `AR_DescCfgErr` (`mac.h:480`).
pub const AR_DESC_CFG_ERR: u32 = 0x0004_0000;
/// `AR_TxTimerExpired` (`mac.h:481`).
pub const AR_TX_TIMER_EXPIRED: u32 = 0x0008_0000;
/// `AR_TxDone` (`mac.h:504`) — descriptor complete.
pub const AR_TX_DONE: u32 = 0x0000_0001;
/// `AR_SeqNum` (`mac.h:505`) and its shift (`mac.h:506`).
pub const AR_SEQ_NUM: u32 = 0x0000_1FFE;
/// Shift of [`AR_SEQ_NUM`] (`mac.h:506`).
pub const AR_SEQ_NUM_S: u32 = 1;
/// `AR_FinalTxIdx` (`mac.h:510`) and its shift (`mac.h:511`).
pub const AR_FINAL_TX_IDX: u32 = 0x0060_0000;
/// Shift of [`AR_FINAL_TX_IDX`] (`mac.h:511`).
pub const AR_FINAL_TX_IDX_S: u32 = 21;

// ---------------------------------------------------------------------------
// TX registers (`ath9k/reg.h` v6.6 line numbers).
// ---------------------------------------------------------------------------

/// Number of hardware TX queues, `AR_NUM_QCU` (`reg.h:368`).
pub const AR_NUM_QCU: u32 = 10;

/// `AR_TXCFG` (`reg.h:79`).
pub const AR_TXCFG: u32 = 0x0030;
/// `AR_TXCFG_DMASZ_MASK` (`reg.h:80`).
pub const AR_TXCFG_DMASZ_MASK: u32 = 0x0000_0007;
/// `AR_TXCFG_DMASZ_128B` (`reg.h:86`) — 128-byte DMA reads, programmed by
/// `ath9k_hw_set_dma` (`hw.c:1200-1202`).
pub const AR_TXCFG_DMASZ_128B: u32 = 5;
/// `AR_FTRIG` (`reg.h:89`) and its shift (`reg.h:90`) — PCU TX FIFO trigger
/// level.
pub const AR_FTRIG: u32 = 0x0000_03F0;
/// Shift of [`AR_FTRIG`] (`reg.h:90`).
pub const AR_FTRIG_S: u32 = 4;
/// `AR_FTRIG_512B` (`reg.h:96`) — default trigger for non-9285/9271 chips
/// (`hw.c:479-483`).
pub const AR_FTRIG_512B: u32 = 0x0000_0080;

/// `AR_AHB_MODE` (`reg.h:103`) — AHB mode control.
/// `ath9k_hw_set_dma` (`hw.c:1202-1203`) sets `AR_AHB_MODE | AR_AHB_PREFETCH_RD_EN`.
pub const AR_AHB_MODE: u32 = 0x0034;
/// `AR_AHB_MODE` value: enable AHB mode and prefetch read.
pub const AR_AHB_MODE_VAL: u32 = 0x0000_0003;
/// `AR_AHB_PREFETCH_RD_EN` (`reg.h:104`) — AHB prefetch read enable bit.
pub const AR_AHB_PREFETCH_RD_EN: u32 = 0x0000_0002;

/// `AR_QTXDP(_i)` (`reg.h:390`) — TX descriptor pointer of queue `queue`.
pub const fn ar_qtxdp(queue: u32) -> u32 {
    0x0800 + (queue << 2)
}
/// `AR_Q_TXE` (`reg.h:395`) — write `1 << queue` to start that queue.
pub const AR_Q_TXE: u32 = 0x0840;
/// `AR_Q_TXE_M` (`reg.h:396`).
pub const AR_Q_TXE_M: u32 = 0x0000_03FF;
/// `AR_Q_TXD` (`reg.h:398`) — write `1 << queue` to stop that queue.
pub const AR_Q_TXD: u32 = 0x0880;
/// `AR_Q_TXD_M` (`reg.h:399`).
pub const AR_Q_TXD_M: u32 = 0x0000_03FF;
/// `AR_QSTS(_i)` (`reg.h:478`) — queue status.
pub const fn ar_qsts(queue: u32) -> u32 {
    0x0A00 + (queue << 2)
}
/// `AR_Q_STS_PEND_FR_CNT` (`reg.h:479`) — pending frames in the queue.
pub const AR_Q_STS_PEND_FR_CNT: u32 = 0x0000_0003;
/// `AR_QMISC(_i)` (`reg.h:450`).
pub const fn ar_qmisc(queue: u32) -> u32 {
    0x09C0 + (queue << 2)
}
/// `AR_Q_MISC_DCU_EARLY_TERM_REQ` (`reg.h:465`) — written by
/// `ath9k_hw_resettxqueue` (`mac.c:400`).
pub const AR_Q_MISC_DCU_EARLY_TERM_REQ: u32 = 0x0000_0800;
/// `AR_DQCUMASK(_i)` (`reg.h:514`) — DCU-to-QCU mapping.
pub const fn ar_dqcumask(queue: u32) -> u32 {
    0x1000 + (queue << 2)
}
/// `AR_D_QCUMASK` (`reg.h:515`).
pub const AR_D_QCUMASK: u32 = 0x0000_03FF;
/// `AR_DLCL_IFS(_i)` (`reg.h:528`) — CWmin/CWmax/AIFS.
pub const fn ar_dlcl_ifs(queue: u32) -> u32 {
    0x1040 + (queue << 2)
}
/// `AR_D_LCL_IFS_CWMIN` (`reg.h:529`).
pub const AR_D_LCL_IFS_CWMIN: u32 = 0x0000_03FF;
/// `AR_D_LCL_IFS_CWMAX` (`reg.h:531`) and its shift (`reg.h:532`).
pub const AR_D_LCL_IFS_CWMAX: u32 = 0x000F_FC00;
/// Shift of [`AR_D_LCL_IFS_CWMAX`] (`reg.h:532`).
pub const AR_D_LCL_IFS_CWMAX_S: u32 = 10;
/// `AR_D_LCL_IFS_AIFS` (`reg.h:533`) and its shift (`reg.h:534`).
pub const AR_D_LCL_IFS_AIFS: u32 = 0x0FF0_0000;
/// Shift of [`AR_D_LCL_IFS_AIFS`] (`reg.h:534`).
pub const AR_D_LCL_IFS_AIFS_S: u32 = 20;
/// `AR_DRETRY_LIMIT(_i)` (`reg.h:548`).
pub const fn ar_dretry_limit(queue: u32) -> u32 {
    0x1080 + (queue << 2)
}
/// `AR_D_RETRY_LIMIT_FR_SH` (`reg.h:549`).
pub const AR_D_RETRY_LIMIT_FR_SH: u32 = 0x0000_000F;
/// `AR_D_RETRY_LIMIT_STA_SH` (`reg.h:551`) and its shift (`reg.h:552`).
pub const AR_D_RETRY_LIMIT_STA_SH: u32 = 0x0000_3F00;
/// Shift of [`AR_D_RETRY_LIMIT_STA_SH`] (`reg.h:552`).
pub const AR_D_RETRY_LIMIT_STA_SH_S: u32 = 8;
/// `AR_D_RETRY_LIMIT_STA_LG` (`reg.h:553`) and its shift (`reg.h:554`).
pub const AR_D_RETRY_LIMIT_STA_LG: u32 = 0x000F_C000;
/// Shift of [`AR_D_RETRY_LIMIT_STA_LG`] (`reg.h:554`).
pub const AR_D_RETRY_LIMIT_STA_LG_S: u32 = 14;
/// `AR_DCHNTIME(_i)` (`reg.h:567`).
pub const fn ar_dchntime(queue: u32) -> u32 {
    0x10C0 + (queue << 2)
}
/// `AR_DMISC(_i)` (`reg.h:583`).
pub const fn ar_dmisc(queue: u32) -> u32 {
    0x1100 + (queue << 2)
}
/// `AR_D_MISC_CW_BKOFF_EN` (`reg.h:589`).
pub const AR_D_MISC_CW_BKOFF_EN: u32 = 0x0000_1000;
/// `AR_D_MISC_FRAG_WAIT_EN` (`reg.h:587`).
pub const AR_D_MISC_FRAG_WAIT_EN: u32 = 0x0000_0100;
/// The literal backoff-threshold value Linux writes into `AR_DMISC`
/// (`mac.c:406-407`): field `AR_D_MISC_BKOFF_THRESH` (`reg.h:585`).
pub const AR_D_MISC_BKOFF_THRESH_2: u32 = 0x0000_0002;

// ---------------------------------------------------------------------------
// Queue parameters and rate codes.
// ---------------------------------------------------------------------------

/// `INIT_AIFS` (`mac.h:62`).
pub const INIT_AIFS: u32 = 2;
/// `INIT_CWMIN` (`mac.h:63`).
pub const INIT_CWMIN: u32 = 15;
/// `INIT_CWMAX` (`mac.h:65`).
pub const INIT_CWMAX: u32 = 1023;
/// `INIT_SH_RETRY` (`mac.h:66`) — short-retry limit for fragments.
pub const INIT_SH_RETRY: u32 = 10;
/// `INIT_LG_RETRY` (`mac.h:67`).
pub const INIT_LG_RETRY: u32 = 10;
/// `INIT_SSH_RETRY` (`mac.h:68`) — station short retry.
pub const INIT_SSH_RETRY: u32 = 32;
/// `INIT_SLG_RETRY` (`mac.h:69`) — station long retry.
pub const INIT_SLG_RETRY: u32 = 32;

/// `MAX_RATE_POWER` (`hw.h:175`): descriptor power when TPC is off
/// (`ah->tpc_enabled = false`, `hw.c:471`; `ath_get_rate_txpower`,
/// `xmit.c:1189-1190`).
pub const MAX_RATE_POWER: u8 = 63;
/// 1 Mbps CCK hardware rate code (`ath9k_legacy_rates`, `common-init.c:103`).
pub const RATE_CCK_1M: u8 = 0x1B;
/// 6 Mbps OFDM hardware rate code (`ath9k_legacy_rates`, `common-init.c:107`).
pub const RATE_OFDM_6M: u8 = 0x0B;

/// Ring size floor: a one-entry ring cannot hold a frame plus the hardware's
/// holding descriptor.
pub const MIN_TX_ENTRIES: usize = 2;
/// Ring size ceiling so a bad configuration cannot make ring setup unbounded.
pub const MAX_TX_ENTRIES: usize = 64;
/// Smallest packet buffer the ring accepts.
pub const MIN_TX_BUF_LEN: usize = 64;

/// TX ring sizing, queue identity and the single-fragment rate series.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxConfig {
    /// Descriptors/buffers in the ring (2..=[`MIN_TX_ENTRIES`],
    /// <=[`MAX_TX_ENTRIES`]).
    pub entries: usize,
    /// Bytes per packet buffer (<=[`AR_BUF_LEN`]).
    pub buf_len: usize,
    /// Deadline for completion and queue-stop waits.
    pub timeout_us: u32,
    /// Hardware queue (QCU) index, 0..[`AR_NUM_QCU`]. Queue 1 is AC_BE
    /// (`ATH_TXQ_AC_BE`, `hw.h:238-243`), where a station's probe requests
    /// travel.
    pub queue: u32,
    /// Hardware rate code of series 0 (e.g. [`RATE_CCK_1M`]).
    pub rate: u8,
    /// Tries for series 0 (4-bit descriptor field).
    pub tries: u8,
    /// TX chain mask for series 0 (3-bit descriptor field; the kernel should
    /// pass the EEPROM `txMask`).
    pub chain_mask: u8,
    /// Series-0 transmit power in 0.5 dBm units (6-bit field).
    pub tx_power: u8,
    /// Set `AR_NoAck`: true for broadcast frames such as a scan probe.
    /// mac80211 sets `IEEE80211_TX_CTL_NO_ACK` for a multicast destination
    /// (`tx.c:1272-1273`), which ath9k maps to `ATH9K_TXDESC_NOACK`
    /// (`xmit.c:1444`) and then to `AR_NoAck` (`ar9002_mac.c:269`).
    pub no_ack: bool,
}

impl Default for TxConfig {
    fn default() -> Self {
        TxConfig {
            entries: 8,
            buf_len: 512,
            timeout_us: AH_WAIT_TIMEOUT_US,
            queue: 1,
            rate: RATE_CCK_1M,
            tries: 4,
            chain_mask: 1,
            tx_power: MAX_RATE_POWER,
            no_ack: true,
        }
    }
}

/// TX counters. They saturate instead of wrapping.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TxStats {
    /// Frames handed to the ring.
    pub submitted: u32,
    /// Descriptors reaped after `AR_TxDone`.
    pub completed: u32,
    /// Reaped descriptors whose status carried `AR_FrmXmitOK`.
    pub acked: u32,
    /// Reaped descriptors without `AR_FrmXmitOK`.
    pub failed: u32,
    /// Bounded waits that expired ([`TxError::TxTimeout`] /
    /// [`TxError::TxStopTimeout`]).
    pub timeouts: u32,
}

/// TX status read back from one completed descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxStatus {
    /// `AR_FrmXmitOK`: the frame was acknowledged (or sent, when no ACK was
    /// expected).
    pub tx_ok: bool,
    /// `AR_FinalTxIdx`: rate series that finished the frame.
    pub final_rate_index: u8,
    /// `AR_SeqNum`: hardware sequence number.
    pub seq: u16,
    /// `AR_RTSFailCnt`.
    pub rts_fail_count: u8,
    /// `AR_DataFailCnt` (long retries).
    pub data_fail_count: u8,
    /// `AR_Filtered` (TX filter rejected the frame).
    pub filtered: bool,
    /// `AR_ExcessiveRetries`.
    pub excessive_retries: bool,
    /// `AR_FIFOUnderrun`.
    pub fifo_underrun: bool,
    /// `AR_DescCfgErr`.
    pub desc_cfg_err: bool,
    /// `AR_TxDataUnderrun`.
    pub data_underrun: bool,
    /// `AR_TxTimerExpired`.
    pub timer_expired: bool,
}

impl TxStatus {
    fn decode(status9: u32, status1: u32) -> Self {
        TxStatus {
            tx_ok: status1 & AR_FRM_XMIT_OK != 0,
            final_rate_index: ((status9 & AR_FINAL_TX_IDX) >> AR_FINAL_TX_IDX_S) as u8,
            seq: ((status9 & AR_SEQ_NUM) >> AR_SEQ_NUM_S) as u16,
            rts_fail_count: ((status1 & AR_RTS_FAIL_CNT) >> AR_RTS_FAIL_CNT_S) as u8,
            data_fail_count: ((status1 & AR_DATA_FAIL_CNT) >> AR_DATA_FAIL_CNT_S) as u8,
            filtered: status1 & AR_FILTERED != 0,
            excessive_retries: status1 & AR_EXCESSIVE_RETRIES != 0,
            fifo_underrun: status1 & AR_FIFO_UNDERRUN != 0,
            desc_cfg_err: status1 & AR_DESC_CFG_ERR != 0,
            data_underrun: status1 & AR_TX_DATA_UNDERRUN != 0,
            timer_expired: status1 & AR_TX_TIMER_EXPIRED != 0,
        }
    }

    /// True when the status reports a transmission failure.
    pub fn is_error(&self) -> bool {
        !self.tx_ok
    }
}

/// TX descriptor ring and packet-buffer memory for the AR5416 non-EDMA
/// engine.
///
/// The kernel allocates one 96-byte descriptor per slot (`mac.h:276-316`) and
/// one buffer per slot, both 4 KiB-aligned, maps them for DMA and owns every
/// `unsafe` operation. This crate only goes through these methods.
///
/// Contract:
///
/// - `desc_phys(slot)` and `buf_phys(slot)` must be stable for the lifetime
///   of the ring and fit in 32 bits: the AR5416 descriptor fields are `u32`
///   (`mac.h:276-281`).
/// - `read_desc`/`write_desc` are volatile accesses to word `word` of
///   descriptor `slot`; TX uses words 0..=23 (`mac.h:277-302`).
/// - `write_buf` copies a frame into the packet buffer before the descriptor
///   is published.
/// - `sync` must issue the barrier appropriate for `dir`.
pub trait TxDma {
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
    /// Copy `src` into the packet buffer of `slot` at `offset`. Returns the
    /// number of bytes copied; a short copy means the kernel implementation
    /// is inconsistent with [`TxDma::buf_len`].
    fn write_buf(&mut self, slot: usize, offset: usize, src: &[u8]) -> usize;
    /// Issue the ownership barrier for `dir`.
    fn sync(&mut self, dir: DmaDir);
}

/// Every failure the TX ring can report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxError {
    /// Ring size or buffer length is outside the hardware limits.
    BadTxConfig { entries: usize, buf_len: usize },
    /// The queue index is not a hardware QCU.
    BadTxQueue { queue: u32 },
    /// A rate-series field does not fit its descriptor field.
    BadTxSeries {
        tries: u8,
        chain_mask: u8,
        tx_power: u8,
    },
    /// A descriptor or buffer address does not fit the 32-bit fields.
    DmaAddressTooHigh { slot: usize, addr: u64 },
    /// A DMA buffer copy wrote fewer bytes than the frame length.
    DmaShortWrite { want: usize, got: usize },
    /// The ring was used before [`TxRing::start`].
    TxNotStarted,
    /// Every descriptor is in use (in flight or held by the hardware).
    TxRingFull,
    /// A zero-length frame was submitted.
    EmptyFrame,
    /// The frame does not fit one packet buffer.
    TxFrameTooLong { len: usize, capacity: usize },
    /// The bounded completion wait expired; the descriptor is still owned by
    /// the ring and may complete later.
    TxTimeout,
    /// The bounded queue-stop wait expired; `AR_Q_TXD` is left asserted so
    /// the MAC cannot restart the queue behind the driver's back.
    TxStopTimeout,
    /// The probe request could not be marshalled.
    Frame(FrameBuildError),
}

impl core::fmt::Display for TxError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TxError::BadTxConfig { entries, buf_len } => {
                write!(f, "bad TX config: entries={entries} buf_len={buf_len}")
            }
            TxError::BadTxQueue { queue } => write!(f, "TX queue {queue} is not a hardware QCU"),
            TxError::BadTxSeries {
                tries,
                chain_mask,
                tx_power,
            } => write!(
                f,
                "bad TX rate series: tries={tries} chain_mask={chain_mask} tx_power={tx_power}"
            ),
            TxError::DmaAddressTooHigh { slot, addr } => {
                write!(f, "DMA address {addr:#x} for slot {slot} exceeds 32 bits")
            }
            TxError::DmaShortWrite { want, got } => {
                write!(f, "DMA buffer copy short: want {want} bytes, wrote {got}")
            }
            TxError::TxNotStarted => f.write_str("TX ring not started"),
            TxError::TxRingFull => f.write_str("TX ring is full"),
            TxError::EmptyFrame => f.write_str("empty TX frame"),
            TxError::TxFrameTooLong { len, capacity } => {
                write!(f, "TX frame is {len} bytes, buffer holds {capacity}")
            }
            TxError::TxTimeout => f.write_str("TX descriptor did not complete before the deadline"),
            TxError::TxStopTimeout => f.write_str("TX queue did not stop before the deadline"),
            TxError::Frame(err) => write!(f, "probe request: {err}"),
        }
    }
}

impl core::error::Error for TxError {}

/// Non-EDMA TX ring driving one hardware queue.
#[derive(Debug)]
pub struct TxRing<D: TxDma, M: Mmio> {
    dma: D,
    mmio: M,
    entries: usize,
    buf_len: usize,
    timeout_us: u32,
    queue: u32,
    rate: u8,
    tries: u8,
    chain_mask: u8,
    tx_power: u8,
    no_ack: bool,
    /// Oldest descriptor not yet reaped.
    tail: usize,
    /// Submitted descriptors that have not completed.
    in_flight: usize,
    /// Last reaped descriptor, kept as the hardware's holding descriptor
    /// until its successor completes (`xmit.c:2650-2695`).
    held: Option<usize>,
    started: bool,
    stats: TxStats,
}

impl<D: TxDma, M: Mmio> TxRing<D, M> {
    /// Validate the configuration and clear every descriptor word.
    pub fn new(dma: D, mmio: M, config: &TxConfig) -> Result<Self, TxError> {
        if config.entries < MIN_TX_ENTRIES
            || config.entries > MAX_TX_ENTRIES
            || config.buf_len < MIN_TX_BUF_LEN
            || config.buf_len > AR_BUF_LEN as usize
            || dma.buf_len() < config.buf_len
        {
            return Err(TxError::BadTxConfig {
                entries: config.entries,
                buf_len: config.buf_len,
            });
        }
        if config.queue >= AR_NUM_QCU {
            return Err(TxError::BadTxQueue {
                queue: config.queue,
            });
        }
        if config.tries == 0
            || config.tries > 15
            || config.chain_mask == 0
            || config.chain_mask > 7
            || config.tx_power > MAX_RATE_POWER
        {
            return Err(TxError::BadTxSeries {
                tries: config.tries,
                chain_mask: config.chain_mask,
                tx_power: config.tx_power,
            });
        }

        // Fail early on a descriptor address the 32-bit fields cannot hold,
        // mirroring `RxRing::new`.
        checked_addr(dma.desc_phys(0), 0)?;

        let mut ring = TxRing {
            dma,
            mmio,
            entries: config.entries,
            buf_len: config.buf_len,
            timeout_us: config.timeout_us,
            queue: config.queue,
            rate: config.rate,
            tries: config.tries,
            chain_mask: config.chain_mask,
            tx_power: config.tx_power,
            no_ack: config.no_ack,
            tail: 0,
            in_flight: 0,
            held: None,
            started: false,
            stats: TxStats::default(),
        };
        ring.clear_descriptors();
        Ok(ring)
    }

    fn clear_descriptors(&mut self) {
        for slot in 0..self.entries {
            for word in 0..TX_DESC_WORDS {
                self.dma.write_desc(slot, word, 0);
            }
        }
        self.dma.sync(DmaDir::ToDevice);
    }

    /// Program the TX DMA burst size, trigger level and the queue registers.
    ///
    /// `ath9k_hw_set_dma` (`hw.c:1192-1218`) sets the 128-byte burst and the
    /// 512-byte trigger; `ath9k_hw_resettxqueue` (`mac.c:367-522`) programs
    /// the IFS, retry limits, queue misc and DCU misc registers. Linux resets
    /// all ten queues in `ath9k_hw_init_queues` (`hw.c:1737-1747`); this ring
    /// owns exactly one queue but we program all ten DCU mappings to match upstream.
    pub fn start(&mut self) -> Result<(), TxError> {
        if self.started {
            return Ok(());
        }
        let q = self.queue;
        let txcfg = self.mmio.read32(AR_TXCFG);
        self.mmio.write32(
            AR_TXCFG,
            (txcfg & !(AR_TXCFG_DMASZ_MASK | AR_FTRIG)) | AR_TXCFG_DMASZ_128B | AR_FTRIG_512B,
        );

        // Upstream also sets AR_AHB_MODE | AR_AHB_PREFETCH_RD_EN
        // (hw.c:1202-1203) in ath9k_hw_set_dma.
        self.mmio.write32(AR_AHB_MODE, AR_AHB_MODE_VAL);

        // Linux resets all ten DCU-to-QCU mappings in ath9k_hw_init_queues
        // (hw.c:1737-1747): each queue i maps to DCU 1<<i. This ring owns one
        // queue but we program all ten to match upstream.
        for i in 0..AR_NUM_QCU {
            self.mmio.write32(ar_dqcumask(i), 1 << i);
        }
        self.mmio.write32(
            ar_dlcl_ifs(q),
            (INIT_CWMIN & AR_D_LCL_IFS_CWMIN)
                | (INIT_CWMAX << AR_D_LCL_IFS_CWMAX_S)
                | (INIT_AIFS << AR_D_LCL_IFS_AIFS_S),
        );
        self.mmio.write32(
            ar_dretry_limit(q),
            (INIT_SSH_RETRY << AR_D_RETRY_LIMIT_STA_SH_S)
                | (INIT_SLG_RETRY << AR_D_RETRY_LIMIT_STA_LG_S)
                | INIT_SH_RETRY,
        );
        self.mmio.write32(ar_qmisc(q), AR_Q_MISC_DCU_EARLY_TERM_REQ);
        self.mmio.write32(
            ar_dmisc(q),
            AR_D_MISC_CW_BKOFF_EN | AR_D_MISC_FRAG_WAIT_EN | AR_D_MISC_BKOFF_THRESH_2,
        );
        self.mmio.write32(ar_dchntime(q), 0);

        self.started = true;
        Ok(())
    }

    /// Submit one frame: copy it into the next buffer, program its
    /// descriptor, append it to the hardware chain and kick `AR_Q_TXE`.
    ///
    /// The descriptor is appended to the chain of the last descriptor the
    /// hardware knows (the last in-flight one, or the holding descriptor);
    /// `AR_QTXDP` is written only when the chain was empty, mirroring
    /// `ath_tx_txqaddbuf` (`xmit.c:2071-2090`).
    pub fn submit(&mut self, frame: &[u8]) -> Result<(), TxError> {
        if !self.started {
            return Err(TxError::TxNotStarted);
        }
        if frame.is_empty() {
            return Err(TxError::EmptyFrame);
        }
        if frame.len() > self.buf_len {
            return Err(TxError::TxFrameTooLong {
                len: frame.len(),
                capacity: self.buf_len,
            });
        }
        if self.in_flight + usize::from(self.held.is_some()) >= self.entries {
            return Err(TxError::TxRingFull);
        }

        let slot = (self.tail + self.in_flight) % self.entries;
        let written = self.dma.write_buf(slot, 0, frame);
        if written != frame.len() {
            return Err(TxError::DmaShortWrite {
                want: frame.len(),
                got: written,
            });
        }
        self.program_descriptor(slot, frame.len())?;
        // Publish the buffer and the descriptor before the hardware sees them.
        self.dma.sync(DmaDir::ToDevice);

        let addr = checked_addr(self.dma.desc_phys(slot), slot)?;
        match self.last_linked() {
            Some(prev) => {
                self.dma.write_desc(prev, TX_DESC_LINK, addr);
                self.dma.sync(DmaDir::ToDevice);
            }
            None => self.mmio.write32(ar_qtxdp(self.queue), addr),
        }
        self.kick();

        self.in_flight += 1;
        self.stats.submitted = self.stats.submitted.saturating_add(1);
        Ok(())
    }

    /// Build and submit a probe request (F3).
    ///
    /// `ssid` is empty for a wildcard scan probe. The frame is built on the
    /// stack, marshalled by [`ProbeRequest`] and submitted like any other
    /// frame; the response half of the acceptance criterion is
    /// [`crate::frame::dispatch_probe_response`].
    pub fn send_probe_request(
        &mut self,
        mac: [u8; 6],
        seq: u16,
        ssid: Ssid,
    ) -> Result<(), TxError> {
        const PROBE_BUF_LEN: usize = WILDCARD_PROBE_LEN + MAX_SSID_LEN;
        let mut buf = [0u8; PROBE_BUF_LEN];
        let len = ProbeRequest::directed(ssid)
            .build(mac, seq, &mut buf)
            .map_err(TxError::Frame)?;
        self.submit(&buf[..len])
    }

    /// Reap the oldest descriptor if the hardware completed it.
    ///
    /// Returns `Ok(None)` while `AR_TxDone` is clear. A reaped descriptor is
    /// left in place as the holding descriptor; it is reused only after its
    /// successor completes.
    pub fn poll(&mut self) -> Result<Option<TxStatus>, TxError> {
        if !self.started {
            return Err(TxError::TxNotStarted);
        }
        if self.in_flight == 0 {
            return Ok(None);
        }

        let slot = self.tail;
        self.dma.sync(DmaDir::FromDevice);
        let status9 = self.dma.read_desc(slot, TX_DESC_STATUS9);
        if status9 & AR_TX_DONE == 0 {
            return Ok(None);
        }
        let status1 = self.dma.read_desc(slot, TX_DESC_STATUS1);
        let status = TxStatus::decode(status9, status1);

        // Keep `slot` as the holding descriptor until its successor
        // completes (xmit.c:2650-2695). Its status and link stay untouched:
        // the hardware may still re-load it after a new chain is written.
        let predecessor = (slot + self.entries - 1) % self.entries;
        if self.held == Some(predecessor) {
            self.held = None;
        }
        self.held = Some(slot);
        self.tail = (slot + 1) % self.entries;
        self.in_flight -= 1;

        self.stats.completed = self.stats.completed.saturating_add(1);
        if status.tx_ok {
            self.stats.acked = self.stats.acked.saturating_add(1);
        } else {
            self.stats.failed = self.stats.failed.saturating_add(1);
        }
        Ok(Some(status))
    }

    /// Reap every submitted descriptor, waiting at most
    /// [`TxConfig::timeout_us`] for the whole call.
    ///
    /// On timeout the descriptors that already completed are reaped and the
    /// rest stay in flight ([`TxError::TxTimeout`]), so a later call can
    /// continue instead of losing the ring.
    pub fn flush<Dl: Delay>(&mut self, delay: &mut Dl) -> Result<(), TxError> {
        let mut waited = 0u32;
        while self.in_flight > 0 {
            if self.poll()?.is_some() {
                continue;
            }
            if waited >= self.timeout_us {
                self.stats.timeouts = self.stats.timeouts.saturating_add(1);
                return Err(TxError::TxTimeout);
            }
            delay.delay_us(AH_TIME_QUANTUM_US);
            waited = waited.saturating_add(AH_TIME_QUANTUM_US);
        }
        Ok(())
    }

    /// Stop the queue: first reap all completed descriptors ([`flush`]),
    /// then assert `AR_Q_TXD`, wait (bounded) for the pending frames to drain,
    /// then release `AR_Q_TXD`.
    ///
    /// Mirrors `ath9k_hw_stop_dma_queue` (`mac.c:170-194`). On timeout
    /// `AR_Q_TXD` is left asserted and the ring stays started: the caller
    /// must reset the chip, exactly like a failed RX stop.
    ///
    /// The caller should prefer `flush` before `stop` if it wants to observe
    /// the final statuses; `stop` calls `flush` internally to ensure no
    /// completed descriptors are left unreaped.
    pub fn stop<Dl: Delay>(&mut self, delay: &mut Dl) -> Result<(), TxError> {
        if !self.started {
            return Ok(());
        }
        // Reap any completed descriptors before stopping the queue.
        self.flush(delay)?;
        self.mmio.write32(AR_Q_TXD, 1 << self.queue);
        let mut waited = 0u32;
        while self.pending() {
            if waited >= self.timeout_us {
                self.stats.timeouts = self.stats.timeouts.saturating_add(1);
                return Err(TxError::TxStopTimeout);
            }
            delay.delay_us(AH_TIME_QUANTUM_US);
            waited = waited.saturating_add(AH_TIME_QUANTUM_US);
        }
        // Upstream writes 0 to release AR_Q_TXD (mac.c:187).
        self.mmio.write32(AR_Q_TXD, 0);

        self.started = false;
        self.tail = 0;
        self.in_flight = 0;
        self.held = None;
        Ok(())
    }

    /// `ath9k_hw_numtxpending` (`mac.c:66-76`): the queue status pending
    /// count, or a nonzero count while `AR_Q_TXE` is still set.
    fn pending(&mut self) -> bool {
        if self.mmio.read32(ar_qsts(self.queue)) & AR_Q_STS_PEND_FR_CNT != 0 {
            return true;
        }
        self.mmio.read32(AR_Q_TXE) & (1 << self.queue) != 0
    }

    /// Write the TX descriptor exactly like `ar9002_set_txdesc`
    /// (`ar9002_mac.c:211-312`) for a single last fragment: no `AR_TxMore`,
    /// no `AR_TxIntrReq`, no encryption, one rate series.
    fn program_descriptor(&mut self, slot: usize, len: usize) -> Result<(), TxError> {
        let data = checked_addr(self.dma.buf_phys(slot), slot)?;

        for word in TX_DESC_STATUS0..=TX_DESC_STATUS9 {
            self.dma.write_desc(slot, word, 0);
        }
        self.dma.write_desc(slot, TX_DESC_LINK, 0);
        self.dma.write_desc(slot, TX_DESC_DATA, data);

        let ctl0 = (len as u32) & AR_FRAME_LEN | u32::from(self.tx_power) << AR_XMIT_POWER0_S;
        self.dma.write_desc(slot, TX_DESC_CTL0, ctl0);
        // Single buffer, last descriptor: no AR_TxMore (mac.h:372).
        // AR_NoAck is a ctl1 field (bit 24), not ctl0 (mac.h:377-383,
        // ar9002_mac.c:263).
        let mut ctl1 = len as u32;
        if self.no_ack {
            ctl1 |= AR_NO_ACK;
        }
        self.dma.write_desc(slot, TX_DESC_CTL1, ctl1);
        self.dma.write_desc(
            slot,
            TX_DESC_CTL2,
            u32::from(self.tries) << AR_XMIT_DATA_TRIES0_S,
        );
        self.dma
            .write_desc(slot, TX_DESC_CTL3, u32::from(self.rate));
        // F3 is open: AR_EncrType = 0.
        self.dma.write_desc(slot, TX_DESC_CTL6, 0);
        self.dma.write_desc(
            slot,
            TX_DESC_CTL7,
            u32::from(self.chain_mask) << AR_CHAIN_SEL0_S,
        );
        // AR_FrameType (mac.h:391) is not written: F3 sends only probe
        // requests (management frames), and the hardware defaults to the
        // correct frame type for the rate series. Upstream sets it for data
        // frames with aggregation; not needed for single-fragment mgmt.
        // Series 1..3 power fields are zero here; upstream writes real
        // txpower[1..3] from the rate table (`ar9002_mac.c:311-313`). This
        // crate uses a single rate series (series 0 only), so series 1..3
        // remain unused and zeroed.
        self.dma.write_desc(slot, TX_DESC_CTL9, 0);
        self.dma.write_desc(slot, TX_DESC_CTL10, 0);
        self.dma.write_desc(slot, TX_DESC_CTL11, 0);
        Ok(())
    }

    /// The descriptor at the end of the chain the hardware knows: the last
    /// in-flight one, else the holding descriptor, else none.
    fn last_linked(&self) -> Option<usize> {
        if self.in_flight > 0 {
            Some((self.tail + self.in_flight - 1) % self.entries)
        } else {
            self.held
        }
    }

    /// `ath9k_hw_txstart` (`mac.c:58-62`): enable TX on this queue.
    fn kick(&mut self) {
        self.mmio.write32(AR_Q_TXE, 1 << self.queue);
    }

    /// Counters since ring creation.
    pub fn stats(&self) -> &TxStats {
        &self.stats
    }

    /// Descriptors in the ring.
    pub fn entries(&self) -> usize {
        self.entries
    }

    /// Configured buffer length.
    pub fn buf_len(&self) -> usize {
        self.buf_len
    }

    /// Hardware queue index.
    pub fn queue(&self) -> u32 {
        self.queue
    }

    /// Submitted descriptors not yet reaped.
    pub fn in_flight(&self) -> usize {
        self.in_flight
    }

    /// True between a successful [`TxRing::start`] and [`TxRing::stop`].
    pub fn is_started(&self) -> bool {
        self.started
    }

    /// The injected DMA implementation (diagnostics).
    pub fn dma(&self) -> &D {
        &self.dma
    }

    /// Mutable DMA access for the kernel's diagnostic/test hooks. The driver
    /// owns descriptor state; do not write descriptors through this.
    pub fn dma_mut(&mut self) -> &mut D {
        &mut self.dma
    }

    /// The injected MMIO implementation (diagnostics).
    pub fn mmio(&self) -> &M {
        &self.mmio
    }

    /// Mutable MMIO access for the kernel's diagnostic/test hooks. The driver
    /// owns the TX registers; do not write them through this.
    pub fn mmio_mut(&mut self) -> &mut M {
        &mut self.mmio
    }
}

fn checked_addr(addr: u64, slot: usize) -> Result<u32, TxError> {
    u32::try_from(addr).map_err(|_| TxError::DmaAddressTooHigh { slot, addr })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rx::{RxConfig, RxRing};
    use crate::test_support::{MockDelay, MockDma, MockMmio};
    use crate::wlan::BeaconInfo;
    use std::collections::BTreeMap;
    use std::vec;
    use std::vec::Vec;

    const MAC: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    const BSSID: [u8; 6] = [0x00, 0x19, 0xE3, 0x39, 0xF4, 0xA2];

    /// Host-side stand-in for the kernel's TX DMA memory.
    #[derive(Debug)]
    struct MockTxDma {
        buf_len: usize,
        desc_base: u64,
        buf_base: u64,
        descs: Vec<u32>,
        bufs: Vec<Vec<u8>>,
        short_write: bool,
        to_device_syncs: u32,
        from_device_syncs: u32,
    }

    impl MockTxDma {
        fn new(entries: usize, buf_len: usize) -> Self {
            MockTxDma::with_bases(entries, buf_len, 0x1000, 0x2000_0000)
        }

        fn with_bases(entries: usize, buf_len: usize, desc_base: u64, buf_base: u64) -> Self {
            MockTxDma {
                buf_len,
                desc_base,
                buf_base,
                descs: vec![0u32; entries * TX_DESC_WORDS],
                bufs: vec![vec![0u8; buf_len]; entries],
                short_write: false,
                to_device_syncs: 0,
                from_device_syncs: 0,
            }
        }

        fn desc_word(&self, slot: usize, word: usize) -> u32 {
            self.descs[slot * TX_DESC_WORDS + word]
        }

        fn buf(&self, slot: usize) -> &[u8] {
            &self.bufs[slot]
        }

        /// Mark `slot` complete the way the MAC does: status1 with
        /// `AR_FrmXmitOK`, status9 with `AR_TxDone`.
        fn complete(&mut self, slot: usize) {
            self.complete_with(slot, AR_FRM_XMIT_OK, AR_TX_DONE);
        }

        fn complete_with(&mut self, slot: usize, status1: u32, status9: u32) {
            self.descs[slot * TX_DESC_WORDS + TX_DESC_STATUS1] = status1;
            self.descs[slot * TX_DESC_WORDS + TX_DESC_STATUS9] = status9;
        }
    }

    impl TxDma for MockTxDma {
        fn desc_phys(&self, slot: usize) -> u64 {
            self.desc_base + (slot * TX_DESC_BYTES) as u64
        }

        fn buf_phys(&self, slot: usize) -> u64 {
            self.buf_base + (slot * self.buf_len) as u64
        }

        fn buf_len(&self) -> usize {
            self.buf_len
        }

        fn read_desc(&mut self, slot: usize, word: usize) -> u32 {
            self.descs[slot * TX_DESC_WORDS + word]
        }

        fn write_desc(&mut self, slot: usize, word: usize, value: u32) {
            self.descs[slot * TX_DESC_WORDS + word] = value;
        }

        fn write_buf(&mut self, slot: usize, offset: usize, src: &[u8]) -> usize {
            let available = self.buf_len.saturating_sub(offset);
            let mut count = src.len().min(available);
            if self.short_write && count > 0 {
                count -= 1;
            }
            self.bufs[slot][offset..offset + count].copy_from_slice(&src[..count]);
            count
        }

        fn sync(&mut self, dir: DmaDir) {
            match dir {
                DmaDir::ToDevice => {
                    self.to_device_syncs = self.to_device_syncs.saturating_add(1);
                }
                DmaDir::FromDevice => {
                    self.from_device_syncs = self.from_device_syncs.saturating_add(1);
                }
            }
        }
    }

    /// MMIO mock that models the TX queue registers the ring touches.
    #[derive(Debug, Clone)]
    struct MockTxMmio {
        txcfg: u32,
        qtxdp: [u32; AR_NUM_QCU as usize],
        q_txe: u32,
        q_txd: u32,
        qsts: [u32; AR_NUM_QCU as usize],
        regs: BTreeMap<u32, u32>,
    }

    impl Default for MockTxMmio {
        fn default() -> Self {
            MockTxMmio {
                txcfg: 0,
                qtxdp: [0; AR_NUM_QCU as usize],
                q_txe: 0,
                q_txd: 0,
                qsts: [0; AR_NUM_QCU as usize],
                regs: BTreeMap::new(),
            }
        }
    }

    impl MockTxMmio {
        fn reg(&self, offset: u32) -> u32 {
            self.regs.get(&offset).copied().unwrap_or(0)
        }
    }

    impl Mmio for MockTxMmio {
        fn read32(&mut self, offset: u32) -> u32 {
            match offset {
                AR_TXCFG => self.txcfg,
                AR_Q_TXE => self.q_txe,
                AR_Q_TXD => self.q_txd,
                _ if offset >= ar_qtxdp(0) && offset < ar_qtxdp(AR_NUM_QCU) => {
                    self.qtxdp[((offset - ar_qtxdp(0)) / 4) as usize]
                }
                _ if offset >= ar_qsts(0) && offset < ar_qsts(AR_NUM_QCU) => {
                    self.qsts[((offset - ar_qsts(0)) / 4) as usize]
                }
                _ => self.reg(offset),
            }
        }

        fn write32(&mut self, offset: u32, value: u32) {
            match offset {
                AR_TXCFG => self.txcfg = value,
                AR_Q_TXE => self.q_txe |= value,
                // The MAC stops the queue on AR_Q_TXD and clears TXE itself
                // (ath9k_hw_stop_dma_queue, mac.c:170-194).
                AR_Q_TXD => {
                    self.q_txd = value;
                    self.q_txe &= !value;
                }
                _ if offset >= ar_qtxdp(0) && offset < ar_qtxdp(AR_NUM_QCU) => {
                    self.qtxdp[((offset - ar_qtxdp(0)) / 4) as usize] = value;
                }
                _ if offset >= ar_qsts(0) && offset < ar_qsts(AR_NUM_QCU) => {
                    self.qsts[((offset - ar_qsts(0)) / 4) as usize] = value;
                }
                _ => {
                    self.regs.insert(offset, value);
                }
            }
        }
    }

    fn config(entries: usize, buf_len: usize) -> TxConfig {
        TxConfig {
            entries,
            buf_len,
            timeout_us: 1_000,
            ..TxConfig::default()
        }
    }

    fn ring(entries: usize, buf_len: usize) -> TxRing<MockTxDma, MockTxMmio> {
        TxRing::new(
            MockTxDma::new(entries, buf_len),
            MockTxMmio::default(),
            &config(entries, buf_len),
        )
        .expect("ring config should be valid")
    }

    fn started_ring() -> TxRing<MockTxDma, MockTxMmio> {
        let mut ring = ring(4, 256);
        ring.start().expect("queue setup should succeed");
        // Drop the barrier `clear_descriptors` issued, so the assertions
        // below count only the barriers of the operation under test.
        ring.dma_mut().to_device_syncs = 0;
        ring
    }

    #[test]
    fn rejects_bad_configuration() {
        for (entries, buf_len) in [
            (1, 512),
            (MAX_TX_ENTRIES + 1, 512),
            (4, 0),
            (4, AR_BUF_LEN as usize + 1),
        ] {
            let err = TxRing::new(
                MockTxDma::new(4, 512),
                MockTxMmio::default(),
                &config(entries, buf_len),
            )
            .unwrap_err();
            assert_eq!(err, TxError::BadTxConfig { entries, buf_len });
        }
    }

    #[test]
    fn rejects_a_queue_that_is_not_a_qcu() {
        let err = TxRing::new(
            MockTxDma::new(4, 512),
            MockTxMmio::default(),
            &TxConfig {
                queue: AR_NUM_QCU,
                ..config(4, 512)
            },
        )
        .unwrap_err();
        assert_eq!(err, TxError::BadTxQueue { queue: AR_NUM_QCU });
    }

    #[test]
    fn rejects_an_unusable_rate_series() {
        for series in [
            (0u8, 1u8, 63u8),
            (16, 1, 63),
            (4, 0, 63),
            (4, 8, 63),
            (4, 1, 64),
        ] {
            let (tries, chain_mask, tx_power) = series;
            let err = TxRing::new(
                MockTxDma::new(4, 512),
                MockTxMmio::default(),
                &TxConfig {
                    tries,
                    chain_mask,
                    tx_power,
                    ..config(4, 512)
                },
            )
            .unwrap_err();
            assert_eq!(
                err,
                TxError::BadTxSeries {
                    tries,
                    chain_mask,
                    tx_power
                }
            );
        }
    }

    #[test]
    fn rejects_dma_addresses_above_32_bits() {
        let dma = MockTxDma::with_bases(4, 512, u64::from(u32::MAX) + 1, 0x2000_0000);
        let err = TxRing::new(dma, MockTxMmio::default(), &config(4, 512)).unwrap_err();
        assert!(matches!(err, TxError::DmaAddressTooHigh { slot: 0, .. }));
    }

    #[test]
    fn start_programs_txcfg_and_queue_registers() {
        let mut ring = ring(4, 256);
        ring.mmio_mut().txcfg = 0x8000_0000; // unrelated bit must survive
        ring.start().unwrap();
        assert!(ring.is_started());

        let mmio = ring.mmio();
        assert_eq!(mmio.txcfg & AR_TXCFG_DMASZ_MASK, AR_TXCFG_DMASZ_128B);
        assert_eq!(mmio.txcfg & AR_FTRIG, AR_FTRIG_512B);
        assert_eq!(mmio.txcfg & 0x8000_0000, 0x8000_0000);

        let q = ring.queue();
        assert_eq!(mmio.reg(ar_dqcumask(q)), 1 << q);
        assert_eq!(
            mmio.reg(ar_dlcl_ifs(q)),
            INIT_CWMIN | (INIT_CWMAX << AR_D_LCL_IFS_CWMAX_S) | (INIT_AIFS << AR_D_LCL_IFS_AIFS_S)
        );
        assert_eq!(
            mmio.reg(ar_dretry_limit(q)),
            (INIT_SSH_RETRY << AR_D_RETRY_LIMIT_STA_SH_S)
                | (INIT_SLG_RETRY << AR_D_RETRY_LIMIT_STA_LG_S)
                | INIT_SH_RETRY
        );
        assert_eq!(mmio.reg(ar_qmisc(q)), AR_Q_MISC_DCU_EARLY_TERM_REQ);
        assert_eq!(
            mmio.reg(ar_dmisc(q)),
            AR_D_MISC_CW_BKOFF_EN | AR_D_MISC_FRAG_WAIT_EN | AR_D_MISC_BKOFF_THRESH_2
        );
        assert_eq!(mmio.reg(ar_dchntime(q)), 0);
    }

    #[test]
    fn submit_programs_the_descriptor_and_kicks_the_queue() {
        let mut ring = started_ring();
        let frame = [0xAAu8; 36];
        ring.submit(&frame).unwrap();

        let dma = ring.dma();
        assert_eq!(&dma.buf(0)[..36], &frame);
        assert_eq!(dma.desc_word(0, TX_DESC_LINK), 0);
        assert_eq!(dma.desc_word(0, TX_DESC_DATA), 0x2000_0000);
        assert_eq!(
            dma.desc_word(0, TX_DESC_CTL0),
            36 | (u32::from(MAX_RATE_POWER) << AR_XMIT_POWER0_S)
        );
        assert_eq!(dma.desc_word(0, TX_DESC_CTL1), 36 | AR_NO_ACK);
        assert_eq!(dma.desc_word(0, TX_DESC_CTL2), 4 << AR_XMIT_DATA_TRIES0_S);
        assert_eq!(dma.desc_word(0, TX_DESC_CTL3), u32::from(RATE_CCK_1M));
        assert_eq!(dma.desc_word(0, TX_DESC_CTL6), 0);
        assert_eq!(dma.desc_word(0, TX_DESC_CTL7), 1 << AR_CHAIN_SEL0_S);
        assert_eq!(dma.desc_word(0, TX_DESC_STATUS9), 0);
        assert_eq!(dma.to_device_syncs, 1);
        assert_eq!(dma.from_device_syncs, 0);

        let mmio = ring.mmio();
        assert_eq!(mmio.qtxdp[1], 0x1000);
        assert_eq!(mmio.q_txe & (1 << 1), 1 << 1);
    }

    #[test]
    fn submit_chains_onto_the_previous_descriptor() {
        let mut ring = started_ring();
        ring.submit(&[1u8; 30]).unwrap();
        ring.submit(&[2u8; 30]).unwrap();

        let dma = ring.dma();
        assert_eq!(
            dma.desc_word(0, TX_DESC_LINK),
            0x1000 + TX_DESC_BYTES as u32,
            "the first descriptor links to the second"
        );
        assert_eq!(dma.desc_word(1, TX_DESC_LINK), 0, "the chain stays open");
        assert_eq!(dma.to_device_syncs, 3, "one sync per publish, one per link");
        assert_eq!(ring.mmio().qtxdp[1], 0x1000, "TXDP keeps the chain head");
        assert_eq!(ring.in_flight(), 2);
    }

    #[test]
    fn submit_rejects_frames_that_do_not_fit() {
        let mut ring = started_ring();
        assert_eq!(ring.submit(&[]), Err(TxError::EmptyFrame));
        let too_long = [0u8; 257];
        assert_eq!(
            ring.submit(&too_long),
            Err(TxError::TxFrameTooLong {
                len: 257,
                capacity: 256
            })
        );
        assert_eq!(ring.in_flight(), 0);
    }

    #[test]
    fn submit_before_start_is_an_error() {
        let mut ring = ring(4, 256);
        assert_eq!(ring.submit(&[0u8; 20]), Err(TxError::TxNotStarted));
        assert_eq!(ring.poll(), Err(TxError::TxNotStarted));
    }

    #[test]
    fn reports_a_short_dma_write() {
        let mut ring = started_ring();
        ring.dma_mut().short_write = true;
        let err = ring.submit(&[0u8; 20]).unwrap_err();
        assert_eq!(err, TxError::DmaShortWrite { want: 20, got: 19 });
        assert_eq!(ring.in_flight(), 0);
    }

    #[test]
    fn submit_fails_when_the_ring_is_full() {
        let mut ring = ring(2, 256);
        ring.start().unwrap();
        ring.submit(&[0u8; 10]).unwrap();
        ring.submit(&[1u8; 10]).unwrap();
        assert_eq!(ring.submit(&[2u8; 10]), Err(TxError::TxRingFull));
    }

    #[test]
    fn poll_reaps_only_completed_descriptors() {
        let mut ring = started_ring();
        ring.submit(&[0u8; 20]).unwrap();
        assert_eq!(ring.poll().unwrap(), None);
        assert_eq!(ring.in_flight(), 1);

        ring.dma_mut().complete(0);
        let status = ring.poll().unwrap().expect("descriptor should complete");
        assert!(status.tx_ok);
        assert!(!status.is_error());
        assert_eq!(status.final_rate_index, 0);
        assert_eq!(ring.in_flight(), 0);
        assert_eq!(ring.stats().completed, 1);
        assert_eq!(ring.stats().acked, 1);
        assert_eq!(ring.stats().failed, 0);
    }

    #[test]
    fn the_completed_descriptor_is_held_until_its_successor_completes() {
        // `ath_tx_processq` (`xmit.c:2650-2695`): the last done descriptor
        // stays as the hardware's holding descriptor.
        let mut ring = ring(2, 256);
        ring.start().unwrap();
        ring.submit(&[0u8; 10]).unwrap();
        ring.dma_mut().complete(0);
        ring.poll().unwrap().unwrap();

        // A new frame is chained behind the holding descriptor, not handed
        // to a fresh TXDP.
        ring.submit(&[1u8; 10]).unwrap();
        assert_eq!(ring.dma().desc_word(0, TX_DESC_LINK), 0x1000 + 96);
        assert_eq!(ring.mmio().qtxdp[1], 0x1000);

        ring.dma_mut().complete(1);
        ring.poll().unwrap().unwrap();
        // Now slot 0 is free again: the next frame reuses it.
        ring.submit(&[2u8; 10]).unwrap();
        assert_eq!(ring.dma().desc_word(1, TX_DESC_LINK), 0x1000);
        assert_eq!(ring.dma().buf(0)[0], 2);
    }

    #[test]
    fn decodes_a_failed_status() {
        let mut ring = started_ring();
        ring.submit(&[0u8; 20]).unwrap();
        ring.dma_mut()
            .complete_with(0, AR_EXCESSIVE_RETRIES | AR_FILTERED, AR_TX_DONE);
        let status = ring.poll().unwrap().unwrap();
        assert!(!status.tx_ok);
        assert!(status.is_error());
        assert!(status.excessive_retries);
        assert!(status.filtered);
        assert_eq!(ring.stats().failed, 1);
        assert_eq!(ring.stats().acked, 0);
    }

    #[test]
    fn flush_reaps_every_submitted_descriptor() {
        let mut ring = started_ring();
        let mut delay = MockDelay::default();
        ring.submit(&[0u8; 20]).unwrap();
        ring.submit(&[1u8; 20]).unwrap();
        ring.dma_mut().complete(0);
        ring.dma_mut().complete(1);
        ring.flush(&mut delay).unwrap();
        assert_eq!(ring.stats().completed, 2);
        assert_eq!(ring.in_flight(), 0);
        assert_eq!(delay.total_us, 0);
    }

    #[test]
    fn flush_times_out_on_a_descriptor_that_never_completes() {
        let mut ring = started_ring();
        let mut delay = MockDelay::default();
        ring.submit(&[0u8; 20]).unwrap();
        let err = ring.flush(&mut delay).unwrap_err();
        assert_eq!(err, TxError::TxTimeout);
        assert!(delay.total_us >= 1_000, "the wait is bounded, not a hang");
        assert_eq!(ring.stats().timeouts, 1);
        assert_eq!(ring.in_flight(), 1, "the descriptor is not lost");

        // Completing it later still drains the ring.
        ring.dma_mut().complete(0);
        ring.flush(&mut delay).unwrap();
        assert_eq!(ring.in_flight(), 0);
    }

    #[test]
    fn stop_is_bounded_and_clears_ar_q_txd() {
        let mut ring = started_ring();
        let mut delay = MockDelay::default();
        ring.stop(&mut delay).unwrap();
        assert!(!ring.is_started());
        assert_eq!(ring.mmio().q_txd, 0);
        assert_eq!(ring.mmio().q_txe, 0);
    }

    #[test]
    fn stop_timeout_leaves_ar_q_txd_asserted() {
        let mut ring = started_ring();
        let mut delay = MockDelay::default();
        ring.mmio_mut().qsts[1] = AR_Q_STS_PEND_FR_CNT;
        let err = ring.stop(&mut delay).unwrap_err();
        assert_eq!(err, TxError::TxStopTimeout);
        assert!(delay.total_us >= 1_000);
        assert_eq!(ring.mmio().q_txd, 1 << 1, "the queue stays stopped");
        assert!(ring.is_started(), "the caller must reset the chip");
        assert_eq!(ring.stats().timeouts, 1);
    }

    #[test]
    fn send_probe_request_marshals_the_frame_into_the_buffer() {
        let mut ring = started_ring();
        ring.send_probe_request(MAC, 7, Ssid::empty()).unwrap();

        let mut expected = [0u8; WILDCARD_PROBE_LEN];
        let len = ProbeRequest::wildcard()
            .build(MAC, 7, &mut expected)
            .unwrap();
        assert_eq!(len, WILDCARD_PROBE_LEN);
        assert_eq!(&ring.dma().buf(0)[..len], &expected);
        // Probe requests are broadcast (no_ack=true), so AR_NO_ACK is set in ctl1.
        assert_eq!(
            ring.dma().desc_word(0, TX_DESC_CTL1),
            len as u32 | AR_NO_ACK
        );
        assert_eq!(ring.in_flight(), 1);
    }

    fn probe_response_frame(ssid: &[u8], channel: u8) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x50, 0x00]); // mgmt, probe response
        frame.extend_from_slice(&[0, 0]); // duration
        frame.extend_from_slice(&[0xFF; 6]); // DA
        frame.extend_from_slice(&BSSID); // SA
        frame.extend_from_slice(&BSSID); // BSSID
        frame.extend_from_slice(&[0x10, 0x00]); // sequence
        frame.extend_from_slice(&0u64.to_le_bytes()); // TSF
        frame.extend_from_slice(&100u16.to_le_bytes()); // beacon interval
        frame.extend_from_slice(&0x0001u16.to_le_bytes()); // capability
        frame.extend_from_slice(&[0, ssid.len() as u8]);
        frame.extend_from_slice(ssid);
        frame.extend_from_slice(&[3, 1, channel]);
        frame
    }

    /// The F3 acceptance harness shape: send a probe request through the TX
    /// ring, then feed a probe response (injected into the RX ring) to the
    /// response callback. The radio half runs on hardware.
    #[test]
    fn f3_acceptance_send_probe_expect_probe_response_callback() {
        // 1. Send the probe.
        let mut tx = started_ring();
        tx.send_probe_request(MAC, 1, Ssid::empty()).unwrap();
        tx.dma_mut().complete(0);
        let mut delay = MockDelay::default();
        tx.flush(&mut delay).unwrap();
        assert_eq!(tx.stats().acked, 1);

        // 2. The response arrives through the RX ring (fake radio).
        let mut rx = RxRing::new(
            MockDma::new(4, 512),
            &RxConfig {
                entries: 4,
                buf_len: 512,
                timeout_us: 1_000,
                interrupt: false,
            },
        )
        .unwrap();
        let mut mmio = MockMmio::default();
        rx.start(&mut mmio).unwrap();
        let response = probe_response_frame(b"ath-wire-ap", 6);
        rx.dma_mut()
            .inject_frame(0, &response, 0x02, 0xB0, 0x1234_5678);
        let mut buf = [0u8; 256];
        let info = rx.next(&mut buf).unwrap().expect("response should arrive");
        let parsed = BeaconInfo::parse(&buf[..info.len]).unwrap();
        assert!(parsed.is_probe_response());

        // 3. The callback sees it, with the RSSI/TSF from the descriptor.
        #[derive(Default)]
        struct Sink {
            responses: Vec<crate::frame::ProbeResponse>,
        }
        impl crate::frame::ProbeResponseSink for Sink {
            fn on_probe_response(&mut self, response: crate::frame::ProbeResponse) {
                self.responses.push(response);
            }
        }
        let mut sink = Sink::default();
        assert!(crate::frame::dispatch_probe_response(
            &mut sink,
            &buf[..info.len],
            info.rssi,
            info.tsf
        ));
        assert_eq!(sink.responses.len(), 1);
        assert_eq!(sink.responses[0].bssid, BSSID);
        assert_eq!(sink.responses[0].ssid.as_bytes(), b"ath-wire-ap");
        assert_eq!(sink.responses[0].channel, Some(6));
        assert_eq!(sink.responses[0].tsf, 0x1234_5678);
    }
}
