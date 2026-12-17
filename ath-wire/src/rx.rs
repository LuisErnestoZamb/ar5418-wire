//! AR5416 non-EDMA RX ring: descriptor ownership, frame extraction and the
//! MAC receive-enable/disable sequence.
//!
//! Layout and sequencing come from Linux v6.6 ath9k:
//!
//! - descriptor: `struct ar5416_desc` (`mac.h:276-305`), 96 bytes
//!   (`sizeof(struct ar5416_desc)`, `mac.h:276-316`); the ring is walked by
//!   the `ds_link` pointers, so the stride only has to match the kernel's
//!   allocation;
//! - descriptor setup: `ath9k_hw_setuprxdesc` (`ar9002_mac.c:406-417`);
//! - ring start: `ath_rx_buf_link` + `ath_startrecv` (`recv.c:37-69`,
//!   `recv.c:441-470`), `AR_RXDP` (`mac.c:669-673`) and `AR_CR = AR_CR_RXE`
//!   (`ar9002_mac.c:22-25`);
//! - RX DMA size: `ath9k_hw_set_dma` (`hw.c:1192`);
//! - filter: `ath_calcrxfilter` (`recv.c:375-438`) and
//!   `ath9k_hw_setrxfilter` (`hw.c:2891-2912`);
//! - frame status: `ath9k_hw_rxprocdesc` (`mac.c:524-629`) and the length
//!   checks in `ath_rxq_...` (`recv.c:830-849`);
//! - stop: `ath_stoprecv` (`recv.c:480-492`), `ath9k_hw_setrxabort`
//!   (`mac.c:639-667`) and `ath9k_hw_stopdmarecv` (`mac.c:693-741`).
//!
//! The ring is **open**: the last linked descriptor has `ds_link = 0`, and
//! each processed descriptor is appended to the tail after its status words
//! are cleared. This mirrors Linux and avoids the hardware overwriting a
//! descriptor the CPU has not consumed yet.
//!
//! ## Interrupt-driven RX and the bounded poll fallback
//!
//! The primary path is interrupt-driven: the kernel ISR enters through
//! [`RxRing::handle_interrupt`] (shared-line gate, fatal-sync check,
//! nonfatal-sync ack, RX ack, then drain) and
//! drains the ring through [`RxRing::process_isr_limited`] (or
//! [`RxRing::process_isr`]), which processes at most a caller-supplied
//! descriptor budget and reports
//! in [`RxDrain::more_pending`] whether done descriptors remain. The drain
//! is bounded because an unbounded ISR loop can be starved forever by a
//! flooded receive path; leftovers are picked up by the **bounded poll
//! fallback** — repeated bounded drains, or a `next()` loop in task
//! context (never an unbounded loop in IRQ context). Rings configured
//! without [`RxConfig::interrupt`] keep using plain `next()` polling with
//! exactly the same recycle semantics; both paths share one descriptor
//! state machine, so a frame is never delivered twice or skipped.

use crate::ani::ATH_DEFAULT_NOISE_FLOOR;
use crate::error::Error;
use crate::intr::{
    IntrCauses, RX_DRAIN_IMR, ack_mask, ack_sync, enable_interrupts, init_interrupt_masks,
    kill_interrupts,
};
use crate::platform::{Delay, DmaDir, Mmio, RxDma};
use crate::regs::{
    AH_TIME_QUANTUM_US, AH_WAIT_TIMEOUT_US, AR_BUF_LEN, AR_CR, AR_CR_RXD, AR_CR_RXE, AR_DATA_LEN,
    AR_DIAG_RX_ABORT, AR_DIAG_RX_DIS, AR_DIAG_SW, AR_DMADBG_7, AR_MACMISC, AR_MACMISC_OBS_ENABLE,
    AR_MC_STATUS, AR_MC_STATUS_STUCK, AR_OBS_BUS_1, AR_OBS_BUS_1_RX_STATE, AR_PHY_ERR,
    AR_RX_CRC_ERR, AR_RX_DONE, AR_RX_ERRORS, AR_RX_FILTER, AR_RX_FILTER_BCAST, AR_RX_FILTER_BEACON,
    AR_RX_FILTER_CONTROL, AR_RX_FILTER_MCAST, AR_RX_FILTER_PHYERR, AR_RX_FILTER_PROBEREQ,
    AR_RX_FILTER_PROM, AR_RX_FILTER_UCAST, AR_RX_FRAME_OK, AR_RX_INTR_REQ, AR_RX_MORE,
    AR_RX_PHY_ERR, AR_RX_POST_DELIM_CRC_ERR, AR_RX_RATE, AR_RX_RATE_INVALID, AR_RX_RATE_S,
    AR_RX_RSSI_ANT00, AR_RX_RSSI_ANT00_S, AR_RX_RSSI_ANT01, AR_RX_RSSI_ANT01_S, AR_RX_RSSI_ANT02,
    AR_RX_RSSI_ANT02_S, AR_RX_RSSI_COMBINED, AR_RX_RSSI_COMBINED_S, AR_RXCFG, AR_RXCFG_DMASZ_128B,
    AR_RXCFG_DMASZ_MASK, AR_RXCFG_ZLFDMA, AR_RXDP, ATH9K_RSSI_BAD, RX_DESC_CTL0, RX_DESC_CTL1,
    RX_DESC_DATA, RX_DESC_LINK, RX_STATUS0, RX_STATUS1, RX_STATUS2, RX_STATUS4, RX_STATUS8,
};

/// `sizeof(struct ar5416_desc)` (`mac.h:276-316`): the descriptor stride the
/// kernel must allocate. Linux allocates `sizeof(struct ath_desc)`
/// (`mac.h:236-243`) instead, but the ring is walked through the `ds_link`
/// pointers, so only the kernel's own allocation has to agree with this
/// value.
pub const RX_DESC_BYTES: usize = 96;
/// Words in one 96-byte descriptor (the RX union uses words 0..=12).
pub const RX_DESC_WORDS: usize = RX_DESC_BYTES / 4;

/// Minimum ring size; a one-entry ring would self-link.
pub const MIN_RX_ENTRIES: usize = 2;
/// Upper bound so a bad config cannot make ring setup unbounded.
pub const MAX_RX_ENTRIES: usize = 256;
/// Minimum packet-buffer size accepted by the driver.
pub const MIN_RX_BUF_LEN: usize = 256;
/// Linux's AR5416 RX buffer size: `IEEE80211_MAX_MPDU_LEN / 2`
/// (`ath9k.h:124-127`, `recv.c:280`), with no EDMA status prefix.
pub const DEFAULT_RX_BUF_LEN: usize = 1926;
/// Hardware FCS appended to every received frame (`init.c:961`).
pub const RX_FCS_LEN: usize = 4;
/// Shortest usable frame after the FCS is removed: upstream discards frames
/// shorter than 10 bytes (`recv.c:835-839`).
const MIN_FRAME_LEN: usize = 10;

/// Receive filter used while scanning: unicast, multicast, broadcast and
/// beacons. `ath_calcrxfilter` always sets the first three
/// (`recv.c:383-384`) and selects `ATH9K_RX_FILTER_BEACON` for a scanning
/// station because mac80211 raises `FIF_BCN_PRBRESP_PROMISC`
/// (`recv.c:402-407`).
pub const SCAN_RX_FILTER: u32 =
    AR_RX_FILTER_UCAST | AR_RX_FILTER_MCAST | AR_RX_FILTER_BCAST | AR_RX_FILTER_BEACON;

/// Receive filter for monitor mode: everything, including probe requests.
///
/// `ath_calcrxfilter` (`recv.c:375-438`) sets `ATH9K_RX_FILTER_PROM` when
/// `ah->is_monitoring` (`recv.c:391-392`) and `ATH9K_RX_FILTER_PROBEREQ`
/// when the interface has `FIF_PROBE_REQ` (`recv.c:386-387`) — i.e. the
/// PROBEREQ bit (`mac.h:649`) accepts probe *requests* (AP/monitor side).
/// Probe *responses* to a scanning station arrive through the BEACON bit,
/// which mac80211 maps from `FIF_BCN_PRBRESP_PROMISC` (`recv.c:402-407`),
/// so [`SCAN_RX_FILTER`] already receives them.
pub const MONITOR_RX_FILTER: u32 = AR_RX_FILTER_UCAST
    | AR_RX_FILTER_MCAST
    | AR_RX_FILTER_BCAST
    | AR_RX_FILTER_CONTROL
    | AR_RX_FILTER_BEACON
    | AR_RX_FILTER_PROM
    | AR_RX_FILTER_PROBEREQ
    | AR_RX_FILTER_PHYERR;

/// RX ring sizing and bounded-wait configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxConfig {
    /// Number of descriptors/buffers (2..=[`MIN_RX_ENTRIES`],
    /// <=[`MAX_RX_ENTRIES`]).
    pub entries: usize,
    /// Bytes the hardware may write per frame (including FCS).
    pub buf_len: usize,
    /// Deadline for the RX-idle wait in [`RxRing::stop`].
    pub timeout_us: u32,
    /// Set `AR_RxIntrReq` (`mac.h:519`) in every descriptor's `ds_ctl1`
    /// (`ath9k_hw_setuprxdesc`, `ar9002_mac.c:412-413`) so each received
    /// frame raises an interrupt. Off by default: upstream's RX ring is
    /// polled (`ath_rx_buf_link`, `recv.c:59-61` passes flags = 0) and the
    /// per-descriptor interrupt is only consumed with
    /// `ATH9K_RXDESC_INTREQ` (`mac.h:274`).
    pub interrupt: bool,
}

impl Default for RxConfig {
    fn default() -> Self {
        RxConfig {
            entries: 64,
            buf_len: DEFAULT_RX_BUF_LEN,
            timeout_us: AH_WAIT_TIMEOUT_US,
            interrupt: false,
        }
    }
}

/// Hardware-level RX counters. They saturate instead of wrapping.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RxStats {
    /// Frames copied to the caller.
    pub frames: u32,
    /// Frames dropped because the hardware reported a CRC error.
    pub crc_errors: u32,
    /// Frames dropped because the hardware reported a PHY error.
    pub phy_errors: u32,
    /// Other drops (corrupt descriptor, fragments, decrypt/key errors).
    pub dropped: u32,
    /// Frames shorter than a valid 802.11 header plus FCS.
    pub short: u32,
    /// Frames that did not fit the caller's buffer.
    pub truncated: u32,
}

/// A delivered frame and the status fields F2 uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxFrameInfo {
    /// Frame length **without** the 4-byte FCS.
    pub len: usize,
    /// Hardware rate index (`AR_RxRate`, `mac.h:528`).
    pub rate: u8,
    /// Combined RSSI in dBm.
    ///
    /// The hardware reports a raw byte; upstream converts it with
    /// `rxs->signal = ah->noise + rs_rssi` (`common.c:271`), where
    /// `ah->noise` starts at `ATH_DEFAULT_NOISE_FLOOR` (`hw.h:72`, i.e.
    /// `-95`) and is raised from a measured NF via
    /// [`crate::ani::chan_noise`] (`calib.c:72-89`); the ring's value is set
    /// with [`RxRing::set_noise_floor`].
    pub rssi: i8,
    /// Per-antenna RSSI in dBm, chains 0..=2.
    ///
    /// Raw bytes from `AR_RxRSSIAnt00/01/02` (status0, `mac.h:522-527`) and
    /// `AR_RxRSSIAnt10/11/12` (status4, `mac.h:549-554`); status0 carries
    /// the chain-0..2 main values, status4 the extension values. Upstream
    /// only converts the combined byte, so this is the crate's diagnostic
    /// view with the same `noise + raw` conversion. All three are
    /// [`ATH9K_RSSI_BAD`] when the hardware could not measure the signal.
    pub rssi_ant: [i8; 3],
    /// 32-bit TSF snapshot from `ds_rxstatus2` (`mac.h:538`).
    pub tsf: u32,
}

/// Maximum number of descriptors [`RxRing::process_isr`] drains in one
/// call. This is crate policy, not a hardware register: it bounds the
/// time the kernel spends in the interrupt handler on the 2.16 GHz Merom
/// target. Descriptors left over (`RxDrain::more_pending`) go through the
/// bounded poll fallback (see the module docs), never an unbounded
/// in-IRQ loop.
pub const MAX_ISR_DESCRIPTORS: usize = 32;

/// Outcome of one bounded ISR drain ([`RxRing::process_isr_limited`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxDrain {
    /// Frames delivered to the callback.
    pub delivered: usize,
    /// Descriptors consumed, including dropped (corrupt/short/truncated)
    /// ones. The caller's budget in `process_isr_limited` bounds this
    /// count, so a flood of error frames cannot spin the handler either.
    pub processed: usize,
    /// True when the budget ran out while the next descriptor is already
    /// done (including a zero budget with a done descriptor waiting).
    /// The kernel must drain the rest through the bounded poll fallback.
    pub more_pending: bool,
}

/// Result of [`RxRing::handle_interrupt`] on a shared IRQ line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IrqOutcome {
    /// The pending causes are not this chip's (or are the spurious
    /// all-ones read): nothing was acked and the ring was not touched,
    /// so the kernel can return "not handled" to the IRQ dispatcher.
    NotOurs,
    /// This chip raised the interrupt: the serviced RX causes were acked
    /// first, then the ring was drained within the caller's budget. Any
    /// non-fatal sync cause latched alongside the async MAC_IRQ was acked
    /// in the same pass (`ar9002_mac.c:199-205`) without silencing the
    /// line — exactly how upstream folds sync causes into the normal
    /// interrupt pass.
    Handled(RxDrain),
    /// This chip latched only non-fatal synchronous causes —
    /// [`AR_INTR_SYNC_DEFAULT`](crate::regs::AR_INTR_SYNC_DEFAULT) bits
    /// outside [`FATAL_SYNC_CAUSES`](crate::intr::FATAL_SYNC_CAUSES):
    /// `AR_INTR_SYNC_LOCAL_TIMEOUT` (logged only upstream,
    /// `ar9002_mac.c:199-202`), `AR_INTR_SYNC_MAC_SLEEP_ACCESS` and the
    /// non-timeout `RADM_CPL_*` aborts. They were acked
    /// (`ar9002_mac.c:204-205`) **without** killing the interrupt
    /// enables and without an `AR_ISR` ack or a drain (no async MAC_IRQ
    /// was pending alongside); the line stays armed for the next
    /// interrupt. `cause` carries the acked bits.
    SyncAcked { cause: u32 },
    /// This chip latched a fatal synchronous cause — a
    /// [`FATAL_SYNC_CAUSES`](crate::intr::FATAL_SYNC_CAUSES) bit
    /// (`ar9002_mac.c:176-198`): a PCIe link failure, not RX work.
    /// Upstream maps `AR_INTR_SYNC_HOST1_FATAL`/`_PERR` to
    /// `ATH9K_INT_FATAL`, the chip-reset signal (`ar9002_mac.c:176-190`),
    /// and `AR_INTR_SYNC_RADM_CPL_TIMEOUT` likewise
    /// (`ar9002_mac.c:192-198`). The handler killed every interrupt
    /// enable ([`kill_interrupts`](crate::intr::kill_interrupts)) and
    /// acked the latched causes (`ar9002_mac.c:204-205`), so the latched
    /// cause can neither re-assert the line nor reach a second empty
    /// `Handled`. No `AR_ISR` ack and no drain ran on this path. `cause`
    /// carries only the fatal bits — the acked write also consumed any
    /// non-fatal bits latched alongside, as upstream's single
    /// `AR_INTR_SYNC_CAUSE_CLR` write acks the whole masked read. The
    /// caller must reset the chip — deciding to reset stays with the
    /// kernel, which owns the chip, exactly as for
    /// [`Error::MacStuck`](crate::error::Error::MacStuck).
    Fatal { cause: u32 },
}

/// Non-EDMA RX ring over injected DMA memory.
#[derive(Debug)]
pub struct RxRing<R: RxDma> {
    dma: R,
    entries: usize,
    buf_len: usize,
    timeout_us: u32,
    interrupt: bool,
    next: usize,
    tail: usize,
    desc0: u32,
    started: bool,
    noise_floor: i16,
    stats: RxStats,
}

impl<R: RxDma> RxRing<R> {
    /// Validate the configuration, write every descriptor and link the ring
    /// (except the tail, whose `ds_link` stays zero).
    pub fn new(dma: R, config: &RxConfig) -> Result<Self, Error> {
        if config.entries < MIN_RX_ENTRIES
            || config.entries > MAX_RX_ENTRIES
            || config.buf_len < MIN_RX_BUF_LEN
            || config.buf_len > AR_BUF_LEN as usize
            || dma.buf_len() < config.buf_len
        {
            return Err(Error::BadRxConfig {
                entries: config.entries,
                buf_len: config.buf_len,
            });
        }

        let desc0 = checked_addr(dma.desc_phys(0), 0)?;
        let mut ring = RxRing {
            dma,
            entries: config.entries,
            buf_len: config.buf_len,
            timeout_us: config.timeout_us,
            interrupt: config.interrupt,
            next: 0,
            tail: config.entries - 1,
            desc0,
            started: false,
            noise_floor: ATH_DEFAULT_NOISE_FLOOR,
            stats: RxStats::default(),
        };
        ring.init_descriptors()?;
        Ok(ring)
    }

    fn init_descriptors(&mut self) -> Result<(), Error> {
        // `ath9k_hw_setuprxdesc` (`ar9002_mac.c:406-417`): `ds_ctl1 = size &
        // AR_BufLen`, plus `AR_RxIntrReq` when interrupt-on-RX is requested.
        let intr_req = if self.interrupt { AR_RX_INTR_REQ } else { 0 };
        for slot in 0..self.entries {
            let data = checked_addr(self.dma.buf_phys(slot), slot)?;
            self.dma.write_desc(slot, RX_DESC_LINK, 0);
            self.dma.write_desc(slot, RX_DESC_DATA, data);
            self.dma.write_desc(slot, RX_DESC_CTL0, 0);
            self.dma.write_desc(
                slot,
                RX_DESC_CTL1,
                (self.buf_len as u32 & AR_BUF_LEN) | intr_req,
            );
            for word in RX_STATUS0..=RX_STATUS8 {
                self.dma.write_desc(slot, word, 0);
            }
        }
        for slot in 0..self.entries - 1 {
            let next = checked_addr(self.dma.desc_phys(slot + 1), slot + 1)?;
            self.dma.write_desc(slot, RX_DESC_LINK, next);
        }
        self.dma.sync(DmaDir::ToDevice);
        Ok(())
    }

    /// Program `AR_RXDP`, the 128-byte DMA burst size, the scan filter and
    /// `AR_CR_RXE`, then unblock the RX block (`ath_startrecv`,
    /// `recv.c:441-470`; `ath9k_hw_setrxfilter`, `hw.c:2891-2912`;
    /// `ath9k_hw_startpcureceive`, `mac.c:675-683`). On an
    /// interrupt-configured ring ([`RxConfig::interrupt`]) `start` then
    /// programs [`RX_DRAIN_IMR`](crate::intr::RX_DRAIN_IMR) — only the RX
    /// causes this handler services — and enables the interrupt line; a
    /// polled ring programs neither.
    pub fn start<M: Mmio>(&mut self, mmio: &mut M) -> Result<(), Error> {
        if self.started {
            return Ok(());
        }
        mmio.write32(AR_RXDP, self.desc0);
        let rxcfg = mmio.read32(AR_RXCFG);
        mmio.write32(
            AR_RXCFG,
            (rxcfg & !(AR_RXCFG_DMASZ_MASK | AR_RXCFG_ZLFDMA)) | AR_RXCFG_DMASZ_128B,
        );
        // No PHY-error filter is requested, so `ath9k_hw_setrxfilter` writes
        // zero to `AR_PHY_ERR` and clears `AR_RXCFG_ZLFDMA` (`hw.c:2896-2910`).
        mmio.write32(AR_PHY_ERR, 0);
        mmio.write32(AR_RX_FILTER, SCAN_RX_FILTER);
        mmio.write32(AR_CR, AR_CR_RXE);
        let diag = mmio.read32(AR_DIAG_SW);
        mmio.write32(AR_DIAG_SW, diag & !(AR_DIAG_RX_DIS | AR_DIAG_RX_ABORT));
        self.started = true;
        if self.interrupt {
            // Program the mask before enabling the line, so no IRQ can
            // fire with stale masks: `ath9k_hw_init_interrupt_masks`
            // (`hw.c:930-1003`) then `__ath9k_hw_enable_interrupts`
            // (`mac.c:809-836`, MSI path skipped). The mask is
            // `RX_DRAIN_IMR`, not upstream's `DEFAULT_IMR`: upstream's
            // extra TX/beacon-misc/RXORN bits would raise interrupts this
            // RX-only handler acks without handling (their completions
            // would be silently consumed). They stay masked until an
            // owner exists.
            init_interrupt_masks(mmio, RX_DRAIN_IMR);
            enable_interrupts(mmio, false);
        }
        Ok(())
    }

    /// Block the RX block, stop DMA and wait for the MAC RX state to go idle.
    ///
    /// Mirrors `ath_stoprecv` (`recv.c:480-492`): assert
    /// `AR_DIAG_RX_DIS | AR_DIAG_RX_ABORT`, clear the PCU filter
    /// (`ath9k_hw_setrxfilter(ah, 0)`, `hw.c:2891-2912`), write `AR_CR_RXD`,
    /// poll `AR_CR_RXE` low, then poll `AR_OBS_BUS_1_RX_STATE` low. Each poll
    /// is bounded by [`RxConfig::timeout_us`] (Linux uses `AH_WAIT_TIMEOUT`
    /// for the MAC and 10 ms for DMA).
    ///
    /// Deliberate deviation: on timeout Linux clears the abort bits and
    /// returns; this driver leaves the RX block asserted so the hardware
    /// cannot keep writing into a ring the driver no longer trusts. The
    /// caller must reset the chip.
    ///
    /// Additionally checks `AR_DMADBG_7` for stuck MAC detection: upstream
    /// samples the MAC status field (`AR_DMADBG_7 & 0x7f0`) on **every**
    /// poll quantum while waiting for `AR_CR_RXE` to drop, and after two
    /// consecutive reads of `0x1c0` reports a wedged MAC and asks for a
    /// chip reset (`mac.c:713-721`; the check is pre-9300 only, which the
    /// AR5418 is). This port returns `Error::MacStuck` in that case —
    /// deciding to reset stays with the kernel, which owns the chip.
    pub fn stop<M: Mmio, D: Delay>(&mut self, mmio: &mut M, delay: &mut D) -> Result<(), Error> {
        if !self.started {
            return Ok(());
        }
        if self.interrupt {
            // Silence the line first (`ath9k_hw_kill_interrupts`,
            // `mac.c:781-796`) so no RX interrupt lands while the ring
            // is being torn down below.
            kill_interrupts(mmio);
        }
        let diag = mmio.read32(AR_DIAG_SW);
        mmio.write32(AR_DIAG_SW, diag | AR_DIAG_RX_DIS | AR_DIAG_RX_ABORT);
        // `ath9k_hw_setrxfilter(ah, 0)` (`hw.c:2891-2912`): no PCU filter, no
        // PHY-error filter and no zero-length DMA.
        mmio.write32(AR_RX_FILTER, 0);
        mmio.write32(AR_PHY_ERR, 0);
        let rxcfg = mmio.read32(AR_RXCFG);
        mmio.write32(AR_RXCFG, rxcfg & !AR_RXCFG_ZLFDMA);
        // `ath9k_hw_stopdmarecv` enables access to the DMA and MAC
        // observation buses before it disables the DMA engine
        // (`mac.c:700-704`); the observation bus is what the `AR_OBS_BUS_1`
        // poll below reads.
        mmio.write32(AR_MACMISC, AR_MACMISC_OBS_ENABLE);
        mmio.write32(AR_CR, AR_CR_RXD);

        let mut waited = 0u32;
        // `ath9k_hw_stopdmarecv` samples the MAC status field on every
        // quantum (`mac.c:713-721`): two consecutive reads of `0x1c0`
        // mean the MAC is wedged — it will never clear `AR_CR_RXE`, so
        // waiting on would burn the full timeout for nothing.
        let mut last_mac_status = 0u32;
        while mmio.read32(AR_CR) & AR_CR_RXE != 0 {
            if waited >= self.timeout_us {
                return Err(Error::RxStopTimeout);
            }
            let dmdbg = mmio.read32(AR_DMADBG_7);
            let mac_status = dmdbg & AR_MC_STATUS;
            if mac_status == AR_MC_STATUS_STUCK && mac_status == last_mac_status {
                return Err(Error::MacStuck { status: dmdbg });
            }
            last_mac_status = mac_status;
            delay.delay_us(AH_TIME_QUANTUM_US);
            waited = waited.saturating_add(AH_TIME_QUANTUM_US);
        }

        let mut waited = 0u32;
        while mmio.read32(AR_OBS_BUS_1) & AR_OBS_BUS_1_RX_STATE != 0 {
            if waited >= self.timeout_us {
                return Err(Error::RxStopTimeout);
            }
            delay.delay_us(AH_TIME_QUANTUM_US);
            waited = waited.saturating_add(AH_TIME_QUANTUM_US);
        }
        self.started = false;
        Ok(())
    }

    /// Deliver the next completed frame in ring order.
    ///
    /// Returns `Ok(None)` when the next descriptor is not done, when the frame
    /// is corrupt, or when it is a fragment. The descriptor is always recycled
    /// (except on a DMA-address failure), so the ring keeps moving.
    pub fn next(&mut self, out: &mut [u8]) -> Result<Option<RxFrameInfo>, Error> {
        if !self.started {
            return Err(Error::RxNotStarted);
        }

        let slot = self.next;
        self.dma.sync(DmaDir::FromDevice);
        let status8 = self.dma.read_desc(slot, RX_STATUS8);
        if status8 & AR_RX_DONE == 0 {
            return Ok(None);
        }

        let status0 = self.dma.read_desc(slot, RX_STATUS0);
        let status1 = self.dma.read_desc(slot, RX_STATUS1);
        let status2 = self.dma.read_desc(slot, RX_STATUS2);
        let status4 = self.dma.read_desc(slot, RX_STATUS4);

        let rate = ((status0 & AR_RX_RATE) >> AR_RX_RATE_S) as u8;
        let rssi_raw = ((status4 & AR_RX_RSSI_COMBINED) >> AR_RX_RSSI_COMBINED_S) as u8;
        // Per-antenna raw bytes: main chains 0..=2 in status0
        // (`AR_RxRSSIAnt00/01/02`, `mac.h:522-527`). The `AR_RxRSSIAnt1*`
        // fields of status4 (`mac.h:549-554`) are the HT40 extension-chain
        // values and stay zero on HT20, so they are not mixed in.
        let ant = [
            ((status0 & AR_RX_RSSI_ANT00) >> AR_RX_RSSI_ANT00_S) as u8,
            ((status0 & AR_RX_RSSI_ANT01) >> AR_RX_RSSI_ANT01_S) as u8,
            ((status0 & AR_RX_RSSI_ANT02) >> AR_RX_RSSI_ANT02_S) as u8,
        ];
        // `AR_PostDelimCRCErr` means the hardware could not measure the
        // signal; upstream reports `ATH9K_RSSI_BAD` instead of a bogus
        // value (`mac.c:544-551`).
        let rssi = if status8 & AR_RX_POST_DELIM_CRC_ERR != 0 {
            ATH9K_RSSI_BAD
        } else {
            rssi_dbm(rssi_raw, self.noise_floor)
        };
        let rssi_ant = if status8 & AR_RX_POST_DELIM_CRC_ERR != 0 {
            [ATH9K_RSSI_BAD; 3]
        } else {
            [
                rssi_dbm(ant[0], self.noise_floor),
                rssi_dbm(ant[1], self.noise_floor),
                rssi_dbm(ant[2], self.noise_floor),
            ]
        };
        let tsf = status2;
        let len = (status1 & AR_DATA_LEN) as usize;

        let outcome = if status8 & AR_RX_FRAME_OK == 0 {
            if status8 & AR_RX_PHY_ERR != 0 {
                bump(&mut self.stats.phy_errors);
            } else if status8 & AR_RX_CRC_ERR != 0 {
                bump(&mut self.stats.crc_errors);
            }
            bump(&mut self.stats.dropped);
            Ok(None)
        } else if status8 & AR_RX_ERRORS != 0 {
            // RxFrameOK with an error bit is the "corrupt descriptor" case
            // (`mac.c:612-618`).
            bump(&mut self.stats.dropped);
            Ok(None)
        } else if rate >= AR_RX_RATE_INVALID {
            // Only MCS16 and below are supported; a higher rate index means
            // the descriptor is corrupt (`mac.c:620-622`).
            bump(&mut self.stats.dropped);
            Ok(None)
        } else if status1 & AR_RX_MORE != 0 {
            // Fragmented frames are not reassembled in F2.
            bump(&mut self.stats.dropped);
            Ok(None)
        } else if len < MIN_FRAME_LEN || len > self.buf_len {
            bump(&mut self.stats.short);
            Ok(None)
        } else {
            let frame_len = len - RX_FCS_LEN;
            if out.len() < frame_len {
                bump(&mut self.stats.truncated);
                Err(Error::RxBufferTooSmall {
                    len: frame_len,
                    capacity: out.len(),
                })
            } else {
                let copied = self.dma.read_buf(slot, 0, &mut out[..frame_len]);
                if copied != frame_len {
                    bump(&mut self.stats.dropped);
                    Err(Error::DmaShortRead {
                        want: frame_len,
                        got: copied,
                    })
                } else {
                    bump(&mut self.stats.frames);
                    Ok(Some(RxFrameInfo {
                        len: frame_len,
                        rate,
                        rssi,
                        rssi_ant,
                        tsf,
                    }))
                }
            }
        };

        self.recycle(slot)?;
        self.next = (slot + 1) % self.entries;
        outcome
    }

    /// Clear the status words, unlink the descriptor, then append it to the
    /// open-ring tail with the ownership barrier in between.
    ///
    /// The order mirrors `ath_rx_buf_link` (`recv.c:37-69`): unlink first
    /// (`ds->ds_link = 0`, `recv.c:46`), then clear the status (inside
    /// `ath9k_hw_setuprxdesc`, `ar9002_mac.c:415`), then link the descriptor
    /// back into the chain (`recv.c:63-68`). Unlinking before clearing keeps
    /// the DMA engine away from a descriptor the CPU is rewriting.
    ///
    /// The recycle also re-runs the `ath9k_hw_setuprxdesc` write set
    /// (`ar9002_mac.c:406-417`): `ds_data` and `ds_ctl1` (buffer length,
    /// plus `AR_RxIntrReq` on an interrupt-configured ring) are rewritten
    /// before the descriptor is linked back, so per-descriptor interrupt
    /// delivery survives whatever the hardware did to the descriptor
    /// while the frame was in flight.
    fn recycle(&mut self, slot: usize) -> Result<(), Error> {
        self.dma.write_desc(slot, RX_DESC_LINK, 0);
        for word in RX_STATUS0..=RX_STATUS8 {
            self.dma.write_desc(slot, word, 0);
        }
        let data = checked_addr(self.dma.buf_phys(slot), slot)?;
        self.dma.write_desc(slot, RX_DESC_DATA, data);
        let intr_req = if self.interrupt { AR_RX_INTR_REQ } else { 0 };
        self.dma.write_desc(
            slot,
            RX_DESC_CTL1,
            (self.buf_len as u32 & AR_BUF_LEN) | intr_req,
        );
        self.dma.sync(DmaDir::ToDevice);

        let tail = self.tail;
        let addr = checked_addr(self.dma.desc_phys(slot), slot)?;
        self.dma.write_desc(tail, RX_DESC_LINK, addr);
        self.dma.sync(DmaDir::ToDevice);
        self.tail = slot;
        Ok(())
    }

    /// Set `ah->noise` — the noise floor the RSSI conversion adds
    /// (`common.c:271`). Feed it [`crate::ani::chan_noise`] over a measured
    /// [`crate::ani::getnf`] reading; until then it stays at
    /// `ATH_DEFAULT_NOISE_FLOOR` (`hw.h:72`).
    pub fn set_noise_floor(&mut self, noise_floor: i16) {
        self.noise_floor = noise_floor;
    }

    /// The current noise floor used for RSSI conversion.
    pub fn noise_floor(&self) -> i16 {
        self.noise_floor
    }

    /// Hardware counters since ring creation.
    pub fn stats(&self) -> &RxStats {
        &self.stats
    }

    /// Ring size in descriptors.
    pub fn entries(&self) -> usize {
        self.entries
    }

    /// Configured buffer length.
    pub fn buf_len(&self) -> usize {
        self.buf_len
    }

    /// True between a successful [`RxRing::start`] and [`RxRing::stop`].
    pub fn is_started(&self) -> bool {
        self.started
    }

    /// The injected DMA implementation (diagnostics).
    pub fn dma(&self) -> &R {
        &self.dma
    }

    /// Mutable DMA access for the kernel's diagnostic/test hooks. The driver
    /// owns descriptor state; do not write descriptors through this.
    pub fn dma_mut(&mut self) -> &mut R {
        &mut self.dma
    }

    /// Process available frames in ISR context, bounded by `budget`.
    ///
    /// Calls `f` for each successfully received frame with the frame info and
    /// a slice of the frame data (without FCS). The same `buffer` is reused
    /// for every frame; the callback must consume the data before returning.
    /// Frames that do not fit in `buffer` are dropped and counted in
    /// [`RxStats::truncated`]; other errors (DMA short read) stop processing
    /// and return the error with its real `want`/`got` values.
    ///
    /// At most `budget` descriptors are consumed (delivered *and*
    /// dropped ones count, so an error flood is bounded too), then the
    /// drain stops even if more descriptors are done. [`RxDrain`] reports
    /// how many frames were delivered and whether done descriptors remain
    /// (`more_pending`, probed with one status read when the budget is
    /// exhausted; a zero budget therefore touches no descriptor but still
    /// reports pending work). Leftovers belong to the bounded poll
    /// fallback (see the module docs), never to an unbounded ISR loop.
    ///
    /// # ISR safety
    ///
    /// This method performs no allocation, takes no locks, and issues only
    /// the same volatile descriptor accesses and DMA barriers as [`RxRing::next`]
    /// (plus at most one extra status read for the `more_pending` probe).
    /// It is suitable for direct use in an interrupt handler, provided the
    /// [`RxDma`] implementation is also ISR-safe.
    pub fn process_isr_limited<F>(
        &mut self,
        buffer: &mut [u8],
        budget: usize,
        mut f: F,
    ) -> Result<RxDrain, Error>
    where
        F: FnMut(RxFrameInfo, &[u8]),
    {
        if !self.started {
            return Err(Error::RxNotStarted);
        }
        let mut drain = RxDrain {
            delivered: 0,
            processed: 0,
            more_pending: false,
        };
        while drain.processed < budget {
            let next_before = self.next;
            match self.next(buffer) {
                Ok(Some(info)) => {
                    let frame_data = &buffer[..info.len];
                    f(info, frame_data);
                    drain.delivered += 1;
                    drain.processed += 1;
                }
                Ok(None) => {
                    // If the ring didn't advance, the descriptor is not done — stop.
                    // If it advanced, a frame was processed (and dropped); continue.
                    if self.next == next_before {
                        break;
                    }
                    drain.processed += 1;
                }
                Err(Error::RxBufferTooSmall { .. }) => {
                    // Frame already dropped and counted in stats; continue to next.
                    drain.processed += 1;
                }
                Err(Error::DmaShortRead { want, got }) => {
                    // Frame already dropped and counted in stats; stop to avoid
                    // repeated DMA failures on the same descriptor, keeping the
                    // real byte counts for the caller.
                    return Err(Error::DmaShortRead { want, got });
                }
                Err(e) => return Err(e),
            }
        }
        // Only an exhausted budget needs the probe: an early stop already
        // knows the next descriptor is not done.
        drain.more_pending = drain.processed >= budget && self.next_is_done();
        Ok(drain)
    }

    /// Is the descriptor at the head of the ring already done?
    ///
    /// One DMA barrier plus one status read; used only for the
    /// `more_pending` probe after a budget is exhausted.
    fn next_is_done(&mut self) -> bool {
        if !self.started {
            return false;
        }
        self.dma.sync(DmaDir::FromDevice);
        self.dma.read_desc(self.next, RX_STATUS8) & AR_RX_DONE != 0
    }

    /// Process available frames in ISR context, bounded by
    /// [`MAX_ISR_DESCRIPTORS`].
    ///
    /// [`RxRing::process_isr_limited`] at the crate's default budget,
    /// returning the full [`RxDrain`]. The continuation signal must
    /// survive: after an acknowledged burst of [`MAX_ISR_DESCRIPTORS`]
    /// descriptors, [`RxDrain::more_pending`] true means completed
    /// descriptors are still in the ring and no further interrupt is
    /// guaranteed for them — the caller must run the bounded poll
    /// fallback (see the module docs). Returning only a frame count
    /// discarded exactly that signal. Semantics are otherwise identical:
    /// no allocation, no locks, same recycle path as polling.
    pub fn process_isr<F>(&mut self, buffer: &mut [u8], f: F) -> Result<RxDrain, Error>
    where
        F: FnMut(RxFrameInfo, &[u8]),
    {
        self.process_isr_limited(buffer, MAX_ISR_DESCRIPTORS, f)
    }

    /// Shared-IRQ entry point: gate on this chip's pending causes, ack,
    /// then drain at most `budget` descriptors.
    ///
    /// The AR5418's IRQ line is shared with the rest of the chipset
    /// (issue #10), so the kernel must not assume an interrupt is ours.
    /// The sequence is:
    ///
    /// 1. Fail-closed entry gates, before any register is touched: a ring
    ///    configured for polling ([`RxConfig::interrupt`] false) fails with
    ///    [`Error::RxInterruptNotEnabled`] — acking/draining it would
    ///    double-deliver frames the poll loop also owns — and a ring
    ///    [`RxRing::start`] has not run fails with [`Error::RxNotStarted`],
    ///    so the handler never probes or acks interrupt state its `start`
    ///    sequence never programmed.
    /// 2. One cause snapshot ([`IntrCauses::read`](crate::intr::IntrCauses::read))
    ///    — the same async/sync pair `ar9002_hw_get_isr` reads per pass
    ///    (`ar9002_mac.c:43,50-51`) — classified once through
    ///    [`IntrCauses::pending`](crate::intr::IntrCauses::pending), the
    ///    snapshot form of `ath9k_hw_intrpend` (`mac.c:758-779`), spurious
    ///    all-ones reads excluded. No pending cause ⇒
    ///    [`IrqOutcome::NotOurs`]: **no ack, no drain, ring untouched**
    ///    (the line belongs to another device, or fired spuriously).
    ///    Classifying the snapshot (never a re-read) is what keeps an
    ///    all-ones sync read from fabricating a fatal cause after a real
    ///    `AR_INTR_MAC_IRQ` passed the gate.
    /// 3. The fatal-sync check: [`IntrCauses::fatal_sync`] keeps only the
    ///    [`FATAL_SYNC_CAUSES`](crate::intr::FATAL_SYNC_CAUSES) subset of
    ///    the latched causes — exactly the bits upstream maps to
    ///    `ATH9K_INT_FATAL`, the chip-reset signal
    ///    (`ar9002_mac.c:176-198`): `HOST1_FATAL`/`HOST1_PERR`
    ///    (`:176-190`) and `RADM_CPL_TIMEOUT` (`:192-198`). A non-zero
    ///    result is a PCIe link failure, not RX work. The handler kills
    ///    the interrupts (so the latched cause cannot re-assert the line)
    ///    and acks the latched causes (`ar9002_mac.c:204-205`), then
    ///    returns [`IrqOutcome::Fatal`] carrying only the fatal bits; no
    ///    `AR_ISR` ack and no drain run on this path. Deciding to reset
    ///    stays with the kernel, which owns the chip.
    /// 4. The non-fatal sync causes (`LOCAL_TIMEOUT`, `MAC_SLEEP_ACCESS`,
    ///    the remaining `RADM_CPL_*` aborts) are acked
    ///    (`ar9002_mac.c:199-205`) **without** silencing the line:
    ///    upstream only logs a local timeout and acks the rest with the
    ///    same `AR_INTR_SYNC_CAUSE_CLR` write, keeping interrupts live.
    ///    With no async MAC_IRQ pending the handler returns
    ///    [`IrqOutcome::SyncAcked`] here; otherwise the ack rides along
    ///    and the pass continues into RX service.
    /// 5. [`ack_mask`](crate::intr::ack_mask) writes the serviced RX causes
    ///    ([`RX_DRAIN_IMR`](crate::intr::RX_DRAIN_IMR)) to the
    ///    write-1-to-clear `AR_ISR` *before* the drain, so a frame that
    ///    arrives while draining re-pends its cause instead of being
    ///    cleared by a late ack. Latched causes outside the mask (TX,
    ///    beacon-misc, `RXORN`) stay pending on the cause register — a
    ///    full-register `~0` ack would consume them without an owner
    ///    handling them.
    /// 6. The ring drains via
    ///    [`process_isr_limited`](RxRing::process_isr_limited); its
    ///    [`RxDrain::more_pending`] tells the kernel whether leftovers
    ///    remain for the bounded poll fallback.
    ///
    /// A drain error (e.g. DMA short read) propagates *after* the ack:
    /// the interrupt is already cleared, so retrying cannot livelock on
    /// the same cause, and the failed descriptor was already recycled.
    /// The `#![forbid(unsafe_code)]` crate composes only this logic; the
    /// actual IRQ registration and dispatch stay in the kernel.
    pub fn handle_interrupt<M: Mmio, F>(
        &mut self,
        mmio: &mut M,
        buffer: &mut [u8],
        budget: usize,
        f: F,
    ) -> Result<IrqOutcome, Error>
    where
        F: FnMut(RxFrameInfo, &[u8]),
    {
        if !self.interrupt {
            return Err(Error::RxInterruptNotEnabled);
        }
        // Fail closed before any MMIO: an unstarted ring has had no
        // interrupt state programmed (no IMR, no IER, no RXE), so probing
        // the pending causes or acking `AR_ISR` here would read and clear
        // hardware the start sequence never set up.
        if !self.started {
            return Err(Error::RxNotStarted);
        }
        // One snapshot of the async/sync cause registers, classified once:
        // re-reading between the pending gate and the fatal check could
        // observe different latched state — e.g. an all-ones spurious read
        // after a real `AR_INTR_MAC_IRQ` (which short-circuits the pending
        // probe without ever reading the sync register) would fabricate
        // fatal causes out of bits that never latched.
        let causes = IntrCauses::read(mmio);
        if !causes.pending() {
            return Ok(IrqOutcome::NotOurs);
        }
        // A latched fatal sync cause is a PCIe link failure, not RX work:
        // upstream maps only `HOST1_FATAL`/`HOST1_PERR` and
        // `RADM_CPL_TIMEOUT` to `ATH9K_INT_FATAL`, the chip-reset signal
        // (`ar9002_mac.c:176-198`). Without this check the latched cause
        // kept the pending gate true while the handler only ever acked and
        // drained RX — an empty `Handled` every time the line fired, with
        // the reset signal silently suppressed. The line is silenced first
        // (`kill_interrupts`), then the latched causes are acked, so even
        // a kernel that ignores this outcome cannot get a storm. The
        // non-fatal bits latched alongside ride in the same ack write,
        // as upstream's single `AR_INTR_SYNC_CAUSE_CLR` write acks the
        // whole masked read (`ar9002_mac.c:204-205`).
        let fatal = causes.fatal_sync();
        if fatal != 0 {
            kill_interrupts(mmio);
            ack_sync(mmio, fatal | causes.nonfatal_sync());
            return Ok(IrqOutcome::Fatal { cause: fatal });
        }
        // The remaining DEFAULT causes (`LOCAL_TIMEOUT`, `MAC_SLEEP_ACCESS`
        // and the non-timeout `RADM_CPL_*` aborts) are acked without
        // silencing the line (`ar9002_mac.c:199-205`): upstream only logs
        // a local timeout and acks the rest with the same write, keeping
        // interrupts live. Killing the enables here would brick a working
        // device until an external reset. With no async MAC_IRQ pending
        // there is no RX work to fold the ack into — report it and leave
        // the line armed.
        let nonfatal = causes.nonfatal_sync();
        if nonfatal != 0 {
            ack_sync(mmio, nonfatal);
            if !causes.async_pending() {
                return Ok(IrqOutcome::SyncAcked { cause: nonfatal });
            }
        }
        // Ack only the serviced RX causes: `AR_ISR` is write-1-to-clear,
        // so a latched TX/beacon-misc/RXORN cause is left pending instead
        // of being silently consumed by a full-register `~0` write.
        ack_mask(mmio, RX_DRAIN_IMR);
        Ok(IrqOutcome::Handled(
            self.process_isr_limited(buffer, budget, f)?,
        ))
    }
}

fn checked_addr(addr: u64, slot: usize) -> Result<u32, Error> {
    u32::try_from(addr).map_err(|_| Error::DmaAddressTooHigh { slot, addr })
}

/// `rxs->signal = ah->noise + rs_rssi` (`common.c:271`).
fn rssi_dbm(raw: u8, noise_floor: i16) -> i8 {
    (noise_floor + i16::from(raw)).clamp(i16::from(i8::MIN), i16::from(i8::MAX)) as i8
}

fn bump(counter: &mut u32) {
    *counter = counter.saturating_add(1);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intr::{DEFAULT_IMR, FATAL_SYNC_CAUSES, RX_DRAIN_IMR};
    use crate::regs::{
        AR_IER, AR_IER_DISABLE, AR_IER_ENABLE, AR_IMR, AR_IMR_BCNMISC, AR_IMR_RXORN, AR_IMR_TXERR,
        AR_IMR_TXOK, AR_IMR_TXURN, AR_INTR_ASYNC_CAUSE, AR_INTR_ASYNC_ENABLE, AR_INTR_MAC_IRQ,
        AR_INTR_SPURIOUS, AR_INTR_SYNC_CAUSE, AR_INTR_SYNC_DEFAULT, AR_INTR_SYNC_ENABLE,
        AR_INTR_SYNC_HOST1_FATAL, AR_INTR_SYNC_HOST1_PERR, AR_INTR_SYNC_LOCAL_TIMEOUT,
        AR_INTR_SYNC_MAC_SLEEP_ACCESS, AR_INTR_SYNC_RADM_CPL_DLLP_ABORT,
        AR_INTR_SYNC_RADM_CPL_ECRC_ERR, AR_INTR_SYNC_RADM_CPL_EP, AR_INTR_SYNC_RADM_CPL_TIMEOUT,
        AR_INTR_SYNC_RADM_CPL_TLP_ABORT, AR_ISR,
    };
    use crate::test_support::{MockDelay, MockDma, MockMmio};
    use std::vec;
    use std::vec::Vec;

    fn irq_ring(entries: usize, buf_len: usize) -> RxRing<MockDma> {
        RxRing::new(
            MockDma::new(entries, buf_len),
            &RxConfig {
                entries,
                buf_len,
                timeout_us: 1_000,
                interrupt: true,
            },
        )
        .expect("ring config should be valid")
    }

    fn ring(entries: usize, buf_len: usize) -> RxRing<MockDma> {
        RxRing::new(
            MockDma::new(entries, buf_len),
            &RxConfig {
                entries,
                buf_len,
                timeout_us: 1_000,
                interrupt: false,
            },
        )
        .expect("ring config should be valid")
    }

    fn frame(len: usize) -> Vec<u8> {
        (0..len).map(|index| index as u8).collect()
    }

    #[test]
    fn rejects_bad_configuration() {
        for (entries, buf_len) in [(1, 512), (MAX_RX_ENTRIES + 1, 512), (4, 0), (4, 0x1000)] {
            let err = RxRing::new(
                MockDma::new(4, 512),
                &RxConfig {
                    entries,
                    buf_len,
                    timeout_us: 1_000,
                    interrupt: false,
                },
            )
            .unwrap_err();
            assert_eq!(err, Error::BadRxConfig { entries, buf_len });
        }
    }

    #[test]
    fn rejects_dma_addresses_above_32_bits() {
        let dma = MockDma::with_bases(4, 512, u64::from(u32::MAX) + 1, 0x2000_0000);
        let err = RxRing::new(
            dma,
            &RxConfig {
                entries: 4,
                buf_len: 512,
                timeout_us: 1_000,
                interrupt: false,
            },
        )
        .unwrap_err();
        assert!(matches!(err, Error::DmaAddressTooHigh { slot: 0, .. }));
    }

    #[test]
    fn links_descriptors_and_programs_mac() {
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();

        assert_eq!(ring.dma().desc_word(0, RX_DESC_LINK), 0x1060);
        assert_eq!(ring.dma().desc_word(0, RX_DESC_DATA), 0x2000_0000);
        assert_eq!(ring.dma().desc_word(0, RX_DESC_CTL0), 0);
        assert_eq!(ring.dma().desc_word(0, RX_DESC_CTL1), 512);
        assert_eq!(ring.dma().desc_word(3, RX_DESC_LINK), 0, "tail stays open");

        ring.start(&mut mmio).unwrap();
        assert!(ring.is_started());
        assert_eq!(mmio.rxdp, 0x1000);
        assert_eq!(mmio.rxcfg & AR_RXCFG_DMASZ_MASK, AR_RXCFG_DMASZ_128B);
        assert_eq!(mmio.rx_filter, SCAN_RX_FILTER);
        assert_eq!(mmio.cr, AR_CR_RXE);
        assert_eq!(mmio.diag_sw & (AR_DIAG_RX_DIS | AR_DIAG_RX_ABORT), 0);
    }

    #[test]
    fn interrupt_config_sets_rx_intr_req_in_every_descriptor() {
        // `ath9k_hw_setuprxdesc` (`ar9002_mac.c:412-413`): `ds_ctl1 |= AR_RxIntrReq`
        // (`mac.h:519`) when interrupt-on-RX is requested.
        let irq_ring = RxRing::new(
            MockDma::new(4, 512),
            &RxConfig {
                entries: 4,
                buf_len: 512,
                timeout_us: 1_000,
                interrupt: true,
            },
        )
        .expect("ring config should be valid");
        for slot in 0..4 {
            assert_eq!(
                irq_ring.dma().desc_word(slot, RX_DESC_CTL1),
                512 | AR_RX_INTR_REQ
            );
        }
        // Default stays off (upstream `recv.c:59-61` passes flags = 0).
        let polled = ring(4, 512);
        assert_eq!(polled.dma().desc_word(0, RX_DESC_CTL1), 512);
    }

    #[test]
    fn delivers_a_frame_and_recycles_it() {
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();

        let payload = frame(60);
        ring.dma_mut()
            .inject_frame(0, &payload, 0x0B, 0xB0, 0x1234_5678);

        let mut out = [0u8; 128];
        let info = ring.next(&mut out).unwrap().expect("frame should arrive");
        assert_eq!(info.len, payload.len());
        assert_eq!(&out[..info.len], &payload[..]);
        assert_eq!(info.rate, 0x0B);
        assert_eq!(info.tsf, 0x1234_5678);
        assert_eq!(info.rssi, 81);
        assert_eq!(ring.stats().frames, 1);

        assert_eq!(ring.dma().desc_word(0, RX_STATUS8), 0);
        assert_eq!(ring.dma().desc_word(3, RX_DESC_LINK), 0x1000);
        assert_eq!(ring.next, 1);
    }

    #[test]
    fn empty_ring_returns_none() {
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();
        let mut out = [0u8; 128];
        assert!(ring.next(&mut out).unwrap().is_none());
    }

    #[test]
    fn reports_no_signal_value_after_a_post_delimiter_crc_error() {
        // `AR_PostDelimCRCErr` means the hardware could not measure the
        // signal; upstream reports `ATH9K_RSSI_BAD` (`mac.c:544-551`).
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();

        let payload = frame(60);
        ring.dma_mut()
            .inject_frame(0, &payload, 0x0B, 0xB0, 0x1234_5678);
        ring.dma_mut().set_status(
            0,
            RX_STATUS8,
            AR_RX_DONE | AR_RX_FRAME_OK | AR_RX_POST_DELIM_CRC_ERR,
        );

        let mut out = [0u8; 128];
        let info = ring.next(&mut out).unwrap().expect("frame should arrive");
        assert_eq!(info.rssi, ATH9K_RSSI_BAD);
        assert_eq!(info.rssi_ant, [ATH9K_RSSI_BAD; 3]);
    }

    #[test]
    fn reports_per_antenna_rssi_from_status0() {
        // `AR_RxRSSIAnt00/01/02` are bits 0..7, 8..15, 16..23 of status0
        // (`mac.h:522-527`); the conversion is the same `noise + raw`
        // (`common.c:271`) as the combined value.
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();

        let payload = frame(60);
        ring.dma_mut()
            .inject_frame(0, &payload, 0x0B, 0xB0, 0x1234_5678);
        ring.dma_mut().set_status(
            0,
            RX_STATUS0,
            (0x0B_u32 << AR_RX_RATE_S) | 0x50 | (0x60 << 8) | (0x70 << 16),
        );

        let mut out = [0u8; 128];
        let info = ring.next(&mut out).unwrap().expect("frame should arrive");
        assert_eq!(info.rssi, 81); // 0xB0 - 95
        assert_eq!(info.rssi_ant, [-15, 1, 17]); // 0x50/0x60/0x70 - 95
    }

    #[test]
    fn measured_noise_floor_shifts_reported_rssi() {
        // `ath9k_hw_getchan_noise` (`calib.c:72-89`): a measured NF of -80
        // over the 2 GHz nominal -90 raises `ah->noise` by
        // -80 - 6 - (-90) = 4, i.e. to -91.
        let noise = crate::ani::chan_noise(-80, &crate::ani::NF_LIMITS_5416_2GHZ);
        assert_eq!(noise, -91);

        let mut ring = ring(4, 512);
        assert_eq!(ring.noise_floor(), crate::ani::ATH_DEFAULT_NOISE_FLOOR);
        ring.set_noise_floor(i16::from(noise));
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();

        let payload = frame(60);
        ring.dma_mut()
            .inject_frame(0, &payload, 0x0B, 0xB0, 0x1234_5678);

        let mut out = [0u8; 128];
        let info = ring.next(&mut out).unwrap().expect("frame should arrive");
        assert_eq!(info.rssi, 85); // noise(-91) + raw(0xB0=176) (`common.c:271`)
    }

    #[test]
    fn the_descriptor_is_unlinked_before_its_status_is_cleared() {
        // `ath_rx_buf_link` (`recv.c:45-48`) unlinks the descriptor first so
        // the DMA engine cannot touch it while the CPU rewrites it.
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();

        let payload = frame(60);
        ring.dma_mut()
            .inject_frame(0, &payload, 0x0B, 0xB0, 0x1234_5678);
        let mut out = [0u8; 128];
        ring.next(&mut out).unwrap().expect("frame should arrive");

        // The descriptor was unlinked and its status cleared.
        assert_eq!(ring.dma().desc_word(0, RX_DESC_LINK), 0);
        assert_eq!(ring.dma().desc_word(0, RX_STATUS8), 0);
        // ... and it is now the tail of the chain.
        assert_eq!(ring.dma().desc_word(3, RX_DESC_LINK), 0x1000);
        assert_eq!(ring.tail, 0);
    }

    #[test]
    fn drops_crc_and_phy_errors() {
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();

        ring.dma_mut()
            .set_status(0, RX_STATUS8, AR_RX_DONE | AR_RX_CRC_ERR);
        ring.dma_mut()
            .set_status(1, RX_STATUS8, AR_RX_DONE | AR_RX_PHY_ERR);
        let mut out = [0u8; 128];
        assert_eq!(ring.next(&mut out).unwrap(), None);
        assert_eq!(ring.next(&mut out).unwrap(), None);
        assert_eq!(ring.stats().crc_errors, 1);
        assert_eq!(ring.stats().phy_errors, 1);
        assert_eq!(ring.stats().dropped, 2);
    }

    #[test]
    fn drops_a_frame_with_an_invalid_rate_index() {
        // Only MCS16 and below exist; a higher index means the descriptor is
        // corrupt (`ath9k_hw_rxprocdesc`, `mac.c:620-622`).
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();

        let payload = frame(60);
        ring.dma_mut()
            .inject_frame(0, &payload, AR_RX_RATE_INVALID, 0xB0, 0x1234_5678);
        ring.dma_mut()
            .set_status(0, RX_STATUS8, AR_RX_DONE | AR_RX_FRAME_OK);

        let mut out = [0u8; 128];
        assert_eq!(ring.next(&mut out).unwrap(), None);
        assert_eq!(ring.stats().dropped, 1);
        assert_eq!(ring.stats().frames, 0);
    }

    #[test]
    fn drops_short_and_oversized_lengths() {
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();

        ring.dma_mut()
            .set_status(0, RX_STATUS8, AR_RX_DONE | AR_RX_FRAME_OK);
        ring.dma_mut().set_status(0, RX_STATUS1, 4);
        ring.dma_mut()
            .set_status(1, RX_STATUS8, AR_RX_DONE | AR_RX_FRAME_OK);
        ring.dma_mut().set_status(1, RX_STATUS1, 4095);

        let mut out = [0u8; 128];
        assert_eq!(ring.next(&mut out).unwrap(), None);
        assert_eq!(ring.next(&mut out).unwrap(), None);
        assert_eq!(ring.stats().short, 2);
    }

    #[test]
    fn reports_a_too_small_caller_buffer_and_recycles() {
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();

        ring.dma_mut().inject_frame(0, &frame(100), 0x80, 0, 0);
        let mut out = [0u8; 10];
        let err = ring.next(&mut out).unwrap_err();
        assert_eq!(
            err,
            Error::RxBufferTooSmall {
                len: 100,
                capacity: 10
            }
        );
        assert_eq!(ring.stats().truncated, 1);
        assert_eq!(ring.dma().desc_word(3, RX_DESC_LINK), 0x1000);
        assert_eq!(ring.next, 1);
    }

    #[test]
    fn reports_a_short_dma_read() {
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();
        ring.dma_mut().inject_frame(0, &frame(60), 0x80, 0, 0);
        ring.dma_mut().short_read = true;

        let mut out = [0u8; 128];
        let err = ring.next(&mut out).unwrap_err();
        assert!(matches!(err, Error::DmaShortRead { want: 60, got: 59 }));
        assert_eq!(ring.stats().dropped, 1);
    }

    #[test]
    fn polling_before_start_is_an_error() {
        let mut ring = ring(4, 512);
        let mut out = [0u8; 128];
        assert_eq!(ring.next(&mut out), Err(Error::RxNotStarted));
    }

    #[test]
    fn stop_is_bounded_and_clears_rxe() {
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        let mut delay = MockDelay::default();
        ring.start(&mut mmio).unwrap();
        ring.stop(&mut mmio, &mut delay).unwrap();
        assert!(!ring.is_started());
        assert_eq!(mmio.cr & AR_CR_RXE, 0);
        assert_eq!(
            mmio.diag_sw & (AR_DIAG_RX_DIS | AR_DIAG_RX_ABORT),
            AR_DIAG_RX_DIS | AR_DIAG_RX_ABORT
        );
    }

    #[test]
    fn stop_clears_the_pcu_filter() {
        // `ath_stoprecv` calls `ath9k_hw_setrxfilter(ah, 0)`
        // (`recv.c:486`, `hw.c:2891-2912`).
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        let mut delay = MockDelay::default();
        ring.start(&mut mmio).unwrap();
        assert_ne!(mmio.rx_filter, 0);
        ring.stop(&mut mmio, &mut delay).unwrap();
        assert_eq!(mmio.rx_filter, 0);
        assert_eq!(mmio.phy_err, 0);
    }

    #[test]
    fn stop_enables_the_observation_bus() {
        // `ath9k_hw_stopdmarecv` writes `AR_MACMISC` so the observation bus
        // the driver polls is routed out (`mac.c:700-704`).
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        let mut delay = MockDelay::default();
        ring.start(&mut mmio).unwrap();
        ring.stop(&mut mmio, &mut delay).unwrap();
        assert_eq!(mmio.regs.get(&AR_MACMISC), Some(&AR_MACMISC_OBS_ENABLE));
        assert_eq!(AR_MACMISC_OBS_ENABLE, 0x8100);
    }

    #[test]
    fn stop_timeout_is_bounded_and_leaves_the_block_asserted() {
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio {
            obs_bus_1: AR_OBS_BUS_1_RX_STATE,
            ..MockMmio::default()
        };
        let mut delay = MockDelay::default();
        ring.start(&mut mmio).unwrap();

        let err = ring.stop(&mut mmio, &mut delay).unwrap_err();
        assert_eq!(err, Error::RxStopTimeout);
        assert!(delay.total_us >= 1_000);
        assert_eq!(mmio.cr & AR_CR_RXE, 0);
        assert_ne!(
            mmio.diag_sw & (AR_DIAG_RX_DIS | AR_DIAG_RX_ABORT),
            0,
            "the RX block must stay asserted after a failed stop"
        );
    }

    #[test]
    fn stop_reports_a_stuck_mac_after_two_consecutive_reads() {
        // `ath9k_hw_stopdmarecv` (`mac.c:713-721`): a wedged MAC never
        // clears `AR_CR_RXE` and `AR_DMADBG_7 & 0x7f0` reads `0x1c0`
        // twice in a row; the port reports `Error::MacStuck` so the
        // kernel can decide on a chip reset.
        // Scripted sequence: first read = 0x140 (not stuck), second = 0x1c0
        // (first stuck), third = 0x1c0 (second consecutive stuck -> trigger).
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio {
            dmdbg_7_seq: vec![0x0000_0140, AR_MC_STATUS_STUCK, AR_MC_STATUS_STUCK],
            mac_wedged: true,
            ..MockMmio::default()
        };
        let mut delay = MockDelay::default();
        ring.start(&mut mmio).unwrap();

        let err = ring.stop(&mut mmio, &mut delay).unwrap_err();
        assert_eq!(
            err,
            Error::MacStuck {
                status: AR_MC_STATUS_STUCK
            }
        );
        // Detected on the second quantum with stuck value: first quantum
        // reads 0x140 (no match), second reads 0x1c0 (first match), third
        // reads 0x1c0 (second consecutive -> trigger). Total = 2 quanta.
        assert_eq!(delay.total_us, 2 * AH_TIME_QUANTUM_US);
        assert_ne!(
            mmio.diag_sw & (AR_DIAG_RX_DIS | AR_DIAG_RX_ABORT),
            0,
            "the RX block must stay asserted after a stuck MAC"
        );
    }

    #[test]
    fn stop_still_times_out_when_the_mac_is_wedged_but_not_stuck() {
        // The MAC ignores `AR_CR_RXD` but `AR_DMADBG_7 & 0x7f0` never
        // reads `0x1c0`: upstream keeps waiting and reports a plain
        // DMA-stop failure (`mac.c:713-721` — the stuck value is checked
        // against `last_mac_status`).
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio {
            dmdbg_7: 0x0000_0140,
            mac_wedged: true,
            ..MockMmio::default()
        };
        let mut delay = MockDelay::default();
        ring.start(&mut mmio).unwrap();

        let err = ring.stop(&mut mmio, &mut delay).unwrap_err();
        assert_eq!(err, Error::RxStopTimeout);
        assert!(delay.total_us >= 1_000);
    }

    #[test]
    fn interrupt_config_enables_per_descriptor_rx_intr_req() {
        // `ath9k_hw_setuprxdesc` (`ar9002_mac.c:412-413`): `ds_ctl1 |= AR_RxIntrReq`
        // (`mac.h:519`) when interrupt-on-RX is requested.
        let irq_ring = RxRing::new(
            MockDma::new(4, 512),
            &RxConfig {
                entries: 4,
                buf_len: 512,
                timeout_us: 1_000,
                interrupt: true,
            },
        )
        .expect("ring config should be valid");
        for slot in 0..4 {
            assert_eq!(
                irq_ring.dma().desc_word(slot, RX_DESC_CTL1),
                512 | AR_RX_INTR_REQ
            );
        }
        // Default stays off (upstream `recv.c:59-61` passes flags = 0).
        let polled = ring(4, 512);
        assert_eq!(polled.dma().desc_word(0, RX_DESC_CTL1), 512);
    }

    #[test]
    fn process_isr_delivers_all_available_frames() {
        // Simulate an ISR that calls `process_isr` to drain the ring.
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();

        // Inject 3 frames in slots 0, 1, 2.
        ring.dma_mut()
            .inject_frame(0, &frame(60), 0x0B, 0xB0, 0x1111_1111);
        ring.dma_mut()
            .inject_frame(1, &frame(80), 0x12, 0xC0, 0x2222_2222);
        ring.dma_mut()
            .inject_frame(2, &frame(100), 0x18, 0xD0, 0x3333_3333);

        let mut buffer = [0u8; 256];
        let mut delivered = Vec::new();
        let drain = ring
            .process_isr(&mut buffer, |info, _data| {
                delivered.push((info.len, info.rate, info.tsf, info.len));
            })
            .unwrap();

        assert_eq!(drain.delivered, 3);
        assert!(!drain.more_pending, "the ring is empty after the drain");
        assert_eq!(delivered.len(), 3);
        assert_eq!(delivered[0], (60, 0x0B, 0x1111_1111, 60));
        assert_eq!(delivered[1], (80, 0x12, 0x2222_2222, 80));
        assert_eq!(delivered[2], (100, 0x18, 0x3333_3333, 100));
        assert_eq!(ring.stats().frames, 3);
        // Ring advanced: next=3, tail=2 (slot 2 recycled to tail)
        assert_eq!(ring.next, 3);
        assert_eq!(ring.tail, 2);
    }

    #[test]
    fn process_isr_stops_at_first_not_done_descriptor() {
        // ISR should stop when it hits a descriptor not yet done by hardware.
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();

        // Only slot 0 and 1 have frames; slot 2 is not done.
        ring.dma_mut()
            .inject_frame(0, &frame(60), 0x0B, 0xB0, 0x1111_1111);
        ring.dma_mut()
            .inject_frame(1, &frame(80), 0x12, 0xC0, 0x2222_2222);
        // Slot 2: status8 = 0 (not done)

        let mut buffer = [0u8; 256];
        let mut delivered = Vec::new();
        let drain = ring
            .process_isr(&mut buffer, |info, _data| {
                delivered.push((info.len, info.rate));
            })
            .unwrap();

        assert_eq!(drain.delivered, 2);
        assert!(!drain.more_pending);
        assert_eq!(delivered.len(), 2);
        assert_eq!(ring.stats().frames, 2);
        // Ring advanced past the two done descriptors
        assert_eq!(ring.next, 2);
        assert_eq!(ring.tail, 1);
    }

    #[test]
    fn process_isr_skips_corrupt_frames_and_continues() {
        // ISR should skip corrupt/error frames and continue processing.
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();

        // Slot 0: good frame
        ring.dma_mut()
            .inject_frame(0, &frame(60), 0x0B, 0xB0, 0x1111_1111);
        // Slot 1: CRC error
        ring.dma_mut()
            .inject_frame(1, &frame(60), 0x0B, 0xB0, 0x2222_2222);
        ring.dma_mut()
            .set_status(1, RX_STATUS8, AR_RX_DONE | AR_RX_CRC_ERR);
        // Slot 2: good frame
        ring.dma_mut()
            .inject_frame(2, &frame(80), 0x12, 0xC0, 0x3333_3333);

        let mut buffer = [0u8; 256];
        let mut delivered = Vec::new();
        let drain = ring
            .process_isr(&mut buffer, |info, _data| {
                delivered.push((info.len, info.rate));
            })
            .unwrap();

        assert_eq!(drain.delivered, 2); // Only the two good frames delivered
        assert_eq!(delivered.len(), 2);
        assert_eq!(delivered[0], (60, 0x0B));
        assert_eq!(delivered[1], (80, 0x12));
        assert_eq!(ring.stats().frames, 2);
        assert_eq!(ring.stats().crc_errors, 1);
        assert_eq!(ring.stats().dropped, 1);
    }

    #[test]
    fn process_isr_with_interrupt_config_has_rx_intr_req_set() {
        // When interrupt=true, every descriptor has AR_RX_INTR_REQ so the
        // hardware raises an interrupt per frame.
        let mut irq_ring = RxRing::new(
            MockDma::new(4, 512),
            &RxConfig {
                entries: 4,
                buf_len: 512,
                timeout_us: 1_000,
                interrupt: true,
            },
        )
        .expect("ring config should be valid");
        let mut mmio = MockMmio::default();
        irq_ring.start(&mut mmio).unwrap();

        // Inject frames and process via ISR path
        irq_ring
            .dma_mut()
            .inject_frame(0, &frame(60), 0x0B, 0xB0, 0x1111_1111);
        irq_ring
            .dma_mut()
            .inject_frame(1, &frame(80), 0x12, 0xC0, 0x2222_2222);

        let mut buffer = [0u8; 256];
        let mut count = 0;
        let drain = irq_ring
            .process_isr(&mut buffer, |_, _| count += 1)
            .unwrap();
        assert_eq!(drain.delivered, 2);
        assert_eq!(count, 2);
    }

    #[test]
    fn process_isr_returns_error_on_dma_short_read() {
        // A short DMA read stops processing and returns the error.
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();

        ring.dma_mut()
            .inject_frame(0, &frame(60), 0x0B, 0xB0, 0x1111_1111);
        ring.dma_mut().short_read = true;

        let mut buffer = [0u8; 256];
        let mut delivered = Vec::new();
        let err = ring
            .process_isr(&mut buffer, |info, _data| {
                delivered.push((info.len, info.rate));
            })
            .unwrap_err();

        // The real byte counts survive (mutation: masking them to {0, 0}
        // in `process_isr_limited` would fail this exact equality).
        assert_eq!(err, Error::DmaShortRead { want: 60, got: 59 });
        // The frame was dropped and counted
        assert_eq!(ring.stats().dropped, 1);
        assert_eq!(delivered.len(), 0);
    }

    #[test]
    fn process_isr_before_start_is_error() {
        let mut ring = ring(4, 512);
        let mut buffer = [0u8; 256];
        let err = ring.process_isr(&mut buffer, |_, _| {}).unwrap_err();
        assert_eq!(err, Error::RxNotStarted);
        // The limited form fails closed the same way, even with budget 0.
        let err = ring
            .process_isr_limited(&mut buffer, 0, |_, _| {})
            .unwrap_err();
        assert_eq!(err, Error::RxNotStarted);
    }

    #[test]
    fn isr_and_poll_produce_identical_results() {
        // The ISR path (process_isr) and polling path (next in a loop) must
        // produce identical frame delivery and ring state.
        let mut ring_poll = ring(4, 512);
        let mut ring_isr = ring(4, 512);
        let mut mmio = MockMmio::default();

        ring_poll.start(&mut mmio).unwrap();
        ring_isr.start(&mut mmio).unwrap();

        // Same frames in both rings
        for r in [&mut ring_poll, &mut ring_isr] {
            r.dma_mut()
                .inject_frame(0, &frame(60), 0x0B, 0xB0, 0x1111_1111);
            r.dma_mut()
                .inject_frame(1, &frame(80), 0x12, 0xC0, 0x2222_2222);
            r.dma_mut()
                .inject_frame(2, &frame(100), 0x18, 0xD0, 0x3333_3333);
        }

        // Poll path
        let mut poll_frames = Vec::new();
        let mut buf = [0u8; 256];
        loop {
            match ring_poll.next(&mut buf) {
                Ok(Some(info)) => poll_frames.push((info.len, info.rate, info.tsf)),
                Ok(None) => break,
                Err(_) => break,
            }
        }

        // ISR path
        let mut isr_frames = Vec::new();
        let mut buf = [0u8; 256];
        ring_isr
            .process_isr(&mut buf, |info, _| {
                isr_frames.push((info.len, info.rate, info.tsf));
            })
            .unwrap();

        assert_eq!(poll_frames, isr_frames);
        assert_eq!(ring_poll.next, ring_isr.next);
        assert_eq!(ring_poll.tail, ring_isr.tail);
        assert_eq!(ring_poll.stats().frames, ring_isr.stats().frames);
    }

    #[test]
    fn limited_drain_stops_at_budget_and_reports_more_pending() {
        // Mutation killed: ignoring `budget` and draining everything
        // would deliver 3 and report more_pending=false on the first call.
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();
        ring.dma_mut()
            .inject_frame(0, &frame(60), 0x0B, 0xB0, 0x1111_1111);
        ring.dma_mut()
            .inject_frame(1, &frame(80), 0x12, 0xC0, 0x2222_2222);
        ring.dma_mut()
            .inject_frame(2, &frame(100), 0x18, 0xD0, 0x3333_3333);

        let mut buffer = [0u8; 256];
        let mut delivered = 0usize;
        let drain = ring
            .process_isr_limited(&mut buffer, 2, |_, _| delivered += 1)
            .unwrap();
        assert_eq!(
            drain,
            RxDrain {
                delivered: 2,
                processed: 2,
                more_pending: true
            }
        );
        assert_eq!(delivered, 2);
        assert_eq!(ring.next, 2);

        // The bounded poll fallback picks up the leftover descriptor.
        let drain = ring
            .process_isr_limited(&mut buffer, 8, |_, _| delivered += 1)
            .unwrap();
        assert_eq!(
            drain,
            RxDrain {
                delivered: 1,
                processed: 1,
                more_pending: false
            }
        );
        assert_eq!(delivered, 3);
        assert_eq!(ring.stats().frames, 3);
    }

    #[test]
    fn limited_drain_zero_budget_touches_nothing_but_peeks() {
        // Mutation killed: treating budget 0 as "unlimited", or skipping
        // the pending probe, would deliver the frame or report false.
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();
        ring.dma_mut()
            .inject_frame(0, &frame(60), 0x0B, 0xB0, 0x1111_1111);

        let mut buffer = [0u8; 256];
        let mut delivered = 0usize;
        let drain = ring
            .process_isr_limited(&mut buffer, 0, |_, _| delivered += 1)
            .unwrap();
        assert_eq!(
            drain,
            RxDrain {
                delivered: 0,
                processed: 0,
                more_pending: true
            }
        );
        assert_eq!(delivered, 0);
        assert_eq!(ring.stats().frames, 0);
        assert_eq!(ring.next, 0);
        assert_ne!(ring.dma().desc_word(0, RX_STATUS8) & AR_RX_DONE, 0);
    }

    #[test]
    fn limited_drain_counts_dropped_descriptors_against_budget() {
        // Mutation killed: counting only delivered frames against the
        // budget would deliver slot 2 as well (2 delivered, not 1).
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();
        ring.dma_mut()
            .inject_frame(0, &frame(60), 0x0B, 0xB0, 0x1111_1111);
        ring.dma_mut()
            .set_status(0, RX_STATUS8, AR_RX_DONE | AR_RX_CRC_ERR);
        ring.dma_mut()
            .inject_frame(1, &frame(80), 0x12, 0xC0, 0x2222_2222);
        ring.dma_mut()
            .inject_frame(2, &frame(100), 0x18, 0xD0, 0x3333_3333);

        let mut buffer = [0u8; 256];
        let drain = ring.process_isr_limited(&mut buffer, 2, |_, _| {}).unwrap();
        assert_eq!(
            drain,
            RxDrain {
                delivered: 1,
                processed: 2,
                more_pending: true
            }
        );
        assert_eq!(ring.stats().crc_errors, 1);
        assert_eq!(ring.stats().dropped, 1);
        assert_eq!(ring.next, 2);
    }

    #[test]
    fn process_isr_is_bounded_by_max_isr_descriptors() {
        // Mutation killed: restoring the old unbounded loop would deliver
        // all 40 injected frames instead of stopping at the cap.
        let mut ring = RxRing::new(
            MockDma::new(64, 512),
            &RxConfig {
                entries: 64,
                buf_len: 512,
                timeout_us: 1_000,
                interrupt: true,
            },
        )
        .expect("ring config should be valid");
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();
        for slot in 0..40 {
            ring.dma_mut()
                .inject_frame(slot, &frame(60), 0x0B, 0xB0, 0x1111_1111);
        }

        let mut buffer = [0u8; 256];
        let drain = ring.process_isr(&mut buffer, |_, _| {}).unwrap();
        assert_eq!(drain.delivered, MAX_ISR_DESCRIPTORS);
        assert_eq!(
            ring.stats().frames,
            u32::try_from(MAX_ISR_DESCRIPTORS).unwrap()
        );
        assert_eq!(ring.next, MAX_ISR_DESCRIPTORS);
        // The continuation signal must survive the cap: with the causes
        // already acknowledged, the 8 remaining descriptors get no further
        // interrupt, so the caller can only learn about them here.
        assert!(
            drain.more_pending,
            "an exhausted cap with done descriptors left must report more_pending"
        );

        // A second `process_isr` call is the fallback drain: it picks up
        // the stranded descriptors and reports the ring empty.
        let drain = ring.process_isr(&mut buffer, |_, _| {}).unwrap();
        assert_eq!(drain.delivered, 40 - MAX_ISR_DESCRIPTORS);
        assert!(!drain.more_pending);
        assert_eq!(ring.stats().frames, 40);
        assert_eq!(ring.next, 40);
    }

    #[test]
    fn recycle_restores_rx_intr_req_and_data() {
        // Mutation killed: dropping the `ath9k_hw_setuprxdesc` rewrite
        // from `recycle` would leave the stomped ctl1/data in place.
        let mut irq_ring = RxRing::new(
            MockDma::new(4, 512),
            &RxConfig {
                entries: 4,
                buf_len: 512,
                timeout_us: 1_000,
                interrupt: true,
            },
        )
        .expect("ring config should be valid");
        let mut mmio = MockMmio::default();
        irq_ring.start(&mut mmio).unwrap();
        irq_ring
            .dma_mut()
            .inject_frame(0, &frame(60), 0x0B, 0xB0, 0x1111_1111);
        // Simulate the hardware stomping the control words in flight.
        irq_ring.dma_mut().set_status(0, RX_DESC_CTL1, 0);
        irq_ring.dma_mut().set_status(0, RX_DESC_DATA, 0);

        let mut out = [0u8; 128];
        irq_ring
            .next(&mut out)
            .unwrap()
            .expect("frame should arrive");
        assert_eq!(
            irq_ring.dma().desc_word(0, RX_DESC_CTL1),
            512 | AR_RX_INTR_REQ
        );
        assert_eq!(irq_ring.dma().desc_word(0, RX_DESC_DATA), 0x2000_0000);

        // A polled ring recycles without ever gaining the interrupt bit.
        let mut polled = ring(4, 512);
        polled.start(&mut mmio).unwrap();
        polled
            .dma_mut()
            .inject_frame(0, &frame(60), 0x0B, 0xB0, 0x1111_1111);
        polled.dma_mut().set_status(0, RX_DESC_CTL1, 0);
        polled.next(&mut out).unwrap().expect("frame should arrive");
        assert_eq!(polled.dma().desc_word(0, RX_DESC_CTL1), 512);
    }

    #[test]
    fn start_with_interrupt_programs_imr_before_enabling_ier() {
        // Mutations killed: deleting the interrupt wiring from `start`
        // (no IMR/IER writes), enabling IER before the mask (wrong
        // order), or dropping the `interrupt` guard (polled ring writes).
        let mut irq = irq_ring(4, 512);
        let mut mmio = MockMmio::default();
        irq.start(&mut mmio).unwrap();
        let writes = mmio.writes();
        // Only the serviced RX causes may be unmasked: a TX/beacon-misc/
        // RXORN interrupt would be acked by `handle_interrupt` without an
        // owner handling it.
        assert!(writes.contains(&(AR_IMR, RX_DRAIN_IMR)));
        assert!(
            !writes.contains(&(AR_IMR, DEFAULT_IMR)),
            "upstream's DEFAULT_IMR unmasks causes this handler does not own"
        );
        assert!(writes.contains(&(AR_IER, AR_IER_ENABLE)));
        assert!(writes.contains(&(AR_INTR_ASYNC_ENABLE, AR_INTR_MAC_IRQ)));
        assert!(writes.contains(&(AR_INTR_SYNC_ENABLE, AR_INTR_SYNC_DEFAULT)));
        let imr_at = writes
            .iter()
            .position(|w| *w == (AR_IMR, RX_DRAIN_IMR))
            .unwrap();
        let ier_at = writes
            .iter()
            .position(|w| *w == (AR_IER, AR_IER_ENABLE))
            .unwrap();
        assert!(imr_at < ier_at, "the mask must land before the enable");

        // A polled ring programs neither register.
        let mut polled = ring(4, 512);
        let mut mmio = MockMmio::default();
        polled.start(&mut mmio).unwrap();
        assert!(!mmio.writes().iter().any(|(offset, _)| *offset == AR_IER));
        assert!(!mmio.writes().iter().any(|(offset, _)| *offset == AR_IMR));
    }

    #[test]
    fn stop_with_interrupt_kills_interrupts_before_tearing_down() {
        // Mutations killed: removing `kill_interrupts` from `stop`, or
        // moving it after the RX-disable writes (first stop write would
        // no longer be AR_IER=DISABLE).
        let mut irq = irq_ring(4, 512);
        let mut mmio = MockMmio::default();
        let mut delay = MockDelay::default();
        irq.start(&mut mmio).unwrap();
        let mark = mmio.writes().len();
        irq.stop(&mut mmio, &mut delay).unwrap();
        let stop_writes = &mmio.writes()[mark..];
        assert_eq!(stop_writes[0], (AR_IER, AR_IER_DISABLE));
        assert!(stop_writes.contains(&(AR_INTR_ASYNC_ENABLE, 0)));
        assert!(stop_writes.contains(&(AR_INTR_SYNC_ENABLE, 0)));

        // A polled ring never writes the interrupt registers.
        let mut polled = ring(4, 512);
        let mut mmio = MockMmio::default();
        polled.start(&mut mmio).unwrap();
        let mark = mmio.writes().len();
        polled.stop(&mut mmio, &mut delay).unwrap();
        assert!(
            !mmio.writes()[mark..]
                .iter()
                .any(|(offset, _)| *offset == AR_IER)
        );
    }

    #[test]
    fn handle_interrupt_not_ours_when_no_cause_pending() {
        // Mutation killed: acking/draining unconditionally on the shared
        // line would write AR_ISR and deliver the waiting frame.
        let mut ring = irq_ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();
        ring.dma_mut()
            .inject_frame(0, &frame(60), 0x0B, 0xB0, 0x1111_1111);
        mmio.set_reg(AR_INTR_ASYNC_CAUSE, 0);
        mmio.set_reg(AR_INTR_SYNC_CAUSE, 0);

        let mut buffer = [0u8; 256];
        let mut delivered = 0usize;
        let outcome = ring
            .handle_interrupt(&mut mmio, &mut buffer, 8, |_, _| delivered += 1)
            .unwrap();
        assert_eq!(outcome, IrqOutcome::NotOurs);
        assert!(!mmio.writes().contains(&(AR_ISR, !0)), "must not ack");
        assert_eq!(delivered, 0);
        assert_eq!(ring.stats().frames, 0);
        assert_eq!(ring.next, 0);
    }

    #[test]
    fn handle_interrupt_spurious_cause_is_not_ours() {
        // Mutation killed: dropping the AR_INTR_SPURIOUS exclusion in the
        // pending gate would ack and drain on an all-ones read.
        let mut ring = irq_ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();
        ring.dma_mut()
            .inject_frame(0, &frame(60), 0x0B, 0xB0, 0x1111_1111);
        mmio.set_reg(AR_INTR_ASYNC_CAUSE, AR_INTR_SPURIOUS);
        mmio.set_reg(AR_INTR_SYNC_CAUSE, AR_INTR_SPURIOUS);

        let mut buffer = [0u8; 256];
        let outcome = ring
            .handle_interrupt(&mut mmio, &mut buffer, 8, |_, _| {})
            .unwrap();
        assert_eq!(outcome, IrqOutcome::NotOurs);
        assert!(!mmio.writes().contains(&(AR_ISR, !0)));
        assert_eq!(ring.stats().frames, 0);
    }

    #[test]
    fn handle_interrupt_acks_before_draining() {
        // Mutation killed: moving the ack after the drain would deliver
        // the frame before AR_ISR is written; the callback records
        // whether the ack was already visible at delivery time.
        let mut ring = irq_ring(4, 512);
        let mmio = std::rc::Rc::new(std::cell::RefCell::new(MockMmio::default()));
        let mut shared = mmio.clone();
        ring.start(&mut shared).unwrap();
        ring.dma_mut()
            .inject_frame(0, &frame(60), 0x0B, 0xB0, 0x1111_1111);
        mmio.borrow_mut()
            .set_reg(AR_INTR_ASYNC_CAUSE, AR_INTR_MAC_IRQ);

        let saw_ack_at_delivery = std::cell::Cell::new(false);
        let mut buffer = [0u8; 256];
        let outcome = ring
            .handle_interrupt(&mut shared, &mut buffer, 8, |_, _| {
                saw_ack_at_delivery.set(mmio.borrow().writes().contains(&(AR_ISR, RX_DRAIN_IMR)));
            })
            .unwrap();
        assert_eq!(
            outcome,
            IrqOutcome::Handled(RxDrain {
                delivered: 1,
                processed: 1,
                more_pending: false,
            })
        );
        assert!(saw_ack_at_delivery.get(), "ack must precede the drain");
        assert_eq!(ring.stats().frames, 1);
    }

    #[test]
    fn handle_interrupt_rejects_a_polled_ring() {
        // Mutation killed: removing the configuration gate would ack and
        // drain a ring the poll loop owns (double delivery).
        let mut ring = ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();
        ring.dma_mut()
            .inject_frame(0, &frame(60), 0x0B, 0xB0, 0x1111_1111);
        mmio.set_reg(AR_INTR_ASYNC_CAUSE, AR_INTR_MAC_IRQ);

        let mut buffer = [0u8; 256];
        let err = ring
            .handle_interrupt(&mut mmio, &mut buffer, 8, |_, _| {})
            .unwrap_err();
        assert_eq!(err, Error::RxInterruptNotEnabled);
        assert!(!mmio.writes().contains(&(AR_ISR, !0)));
        assert_eq!(ring.stats().frames, 0);
        assert_eq!(ring.next, 0);
    }

    #[test]
    fn handle_interrupt_before_start_touches_no_registers() {
        // Mutation killed: probing the pending causes or acking before the
        // `started` gate would leave a read/write in the logs — the handler
        // must not touch interrupt state `start` never programmed.
        let mut ring = irq_ring(4, 512);
        let mut mmio = MockMmio::default();
        mmio.set_reg(AR_INTR_ASYNC_CAUSE, AR_INTR_MAC_IRQ);

        let mut buffer = [0u8; 256];
        let err = ring
            .handle_interrupt(&mut mmio, &mut buffer, 8, |_, _| {})
            .unwrap_err();
        assert_eq!(err, Error::RxNotStarted);
        assert!(
            mmio.read_log.is_empty(),
            "no MMIO read may precede the started gate"
        );
        assert!(
            mmio.writes().is_empty(),
            "no MMIO write may precede the started gate"
        );
    }

    #[test]
    fn handle_interrupt_propagates_drain_error_after_ack() {
        // Mutations killed: swallowing the drain error, masking its byte
        // counts, or acking only on success (no AR_ISR write on Err).
        let mut ring = irq_ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();
        ring.dma_mut()
            .inject_frame(0, &frame(60), 0x0B, 0xB0, 0x1111_1111);
        ring.dma_mut().short_read = true;
        mmio.set_reg(AR_INTR_ASYNC_CAUSE, AR_INTR_MAC_IRQ);

        let mut buffer = [0u8; 256];
        let err = ring
            .handle_interrupt(&mut mmio, &mut buffer, 8, |_, _| {})
            .unwrap_err();
        assert_eq!(err, Error::DmaShortRead { want: 60, got: 59 });
        assert!(mmio.writes().contains(&(AR_ISR, RX_DRAIN_IMR)));
        assert_eq!(ring.stats().dropped, 1);
    }

    #[test]
    fn handle_interrupt_acks_only_the_serviced_rx_bits() {
        // Mutation killed: a full-register `REG_WRITE(AR_ISR, ~0)` ack
        // would also clear a latched TX/error/beacon-misc cause the
        // handler never reports — silently consuming another owner's
        // interrupt. The written value must name exactly the serviced RX
        // causes (`AR_ISR` is write-1-to-clear, `reg.h:179`).
        let mut ring = irq_ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();
        ring.dma_mut()
            .inject_frame(0, &frame(60), 0x0B, 0xB0, 0x1111_1111);
        mmio.set_reg(AR_INTR_ASYNC_CAUSE, AR_INTR_MAC_IRQ);

        let mut buffer = [0u8; 256];
        let outcome = ring
            .handle_interrupt(&mut mmio, &mut buffer, 8, |_, _| {})
            .unwrap();
        assert!(matches!(outcome, IrqOutcome::Handled(_)));
        // Exactly the RX causes were cleared, all-ones was not written.
        assert!(mmio.writes().contains(&(AR_ISR, RX_DRAIN_IMR)));
        assert!(!mmio.writes().contains(&(AR_ISR, !0)), "must not ack ~0");
        // ...and the ack value carries none of the unowned causes.
        assert_eq!(
            RX_DRAIN_IMR
                & (AR_IMR_TXOK | AR_IMR_TXERR | AR_IMR_TXURN | AR_IMR_BCNMISC | AR_IMR_RXORN),
            0,
            "TX/error/beacon/overrun causes must not be consumed by the RX handler"
        );
        assert_eq!(ring.stats().frames, 1);
    }

    #[test]
    fn handle_interrupt_reports_a_fatal_sync_cause_instead_of_an_empty_handled() {
        // Regression (cross-review): with the async cause clear and
        // `AR_INTR_SYNC_HOST1_FATAL` latched, the old handler passed the
        // `intrpend` gate on the sync cause, acked/drained only RX and
        // returned an empty `Handled` — looping on the line while the
        // chip-reset signal stayed suppressed. The handler must report
        // `IrqOutcome::Fatal`, silence the line and ack the reported bits.
        let mut ring = irq_ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();
        mmio.set_reg(AR_INTR_ASYNC_CAUSE, 0);
        mmio.set_reg(AR_INTR_SYNC_CAUSE, AR_INTR_SYNC_HOST1_FATAL);

        let mut buffer = [0u8; 256];
        let outcome = ring
            .handle_interrupt(&mut mmio, &mut buffer, 8, |_, _| {})
            .unwrap();
        assert_eq!(
            outcome,
            IrqOutcome::Fatal {
                cause: AR_INTR_SYNC_HOST1_FATAL
            }
        );
        // No empty `Handled`: no RX ack, no drain.
        assert!(!mmio.writes().contains(&(AR_ISR, RX_DRAIN_IMR)));
        assert!(!mmio.writes().contains(&(AR_ISR, !0)));
        assert_eq!(ring.stats().frames, 0);
        assert_eq!(ring.next, 0);
        // The line is silenced (`ath9k_hw_kill_interrupts`): IER disabled,
        // async and sync enables zero — the latched fatal cause cannot
        // keep the line asserted.
        let writes = mmio.writes();
        assert!(writes.contains(&(AR_IER, AR_IER_DISABLE)));
        assert!(writes.contains(&(AR_INTR_ASYNC_ENABLE, 0)));
        assert!(writes.contains(&(AR_INTR_SYNC_ENABLE, 0)));
        // The reported bits were acked on the cause register
        // (`ar9002_mac.c:204-205`), and the silencing write landed first.
        assert!(writes.contains(&(AR_INTR_SYNC_CAUSE, AR_INTR_SYNC_HOST1_FATAL)));
        let kill_at = writes
            .iter()
            .position(|w| *w == (AR_IER, AR_IER_DISABLE))
            .unwrap();
        let ack_at = writes
            .iter()
            .position(|w| *w == (AR_INTR_SYNC_CAUSE, AR_INTR_SYNC_HOST1_FATAL))
            .unwrap();
        assert!(kill_at < ack_at, "the line must be silenced before the ack");

        // A second invocation finds nothing pending: the reported bits were
        // cleared (write-1-to-clear) and the enables are zero, so the stale
        // cause can neither re-own the line nor repeat the assertion.
        let outcome = ring
            .handle_interrupt(&mut mmio, &mut buffer, 8, |_, _| {})
            .unwrap();
        assert_eq!(outcome, IrqOutcome::NotOurs);
    }

    #[test]
    fn handle_interrupt_fatal_sync_cause_wins_over_a_pending_frame() {
        // A waiting frame does not pull the handler back onto the RX path:
        // with the PCIe link failing, descriptor DMA is not trustworthy and
        // upstream answers its `ATH9K_INT_FATAL` with a chip reset
        // (`ar9002_mac.c:176-190`). The frame is left for the reset; this
        // also covers the both-pending case (async MAC_IRQ and fatal sync
        // cause latched together).
        let mut ring = irq_ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();
        ring.dma_mut()
            .inject_frame(0, &frame(60), 0x0B, 0xB0, 0x1111_1111);
        mmio.set_reg(AR_INTR_ASYNC_CAUSE, AR_INTR_MAC_IRQ);
        mmio.set_reg(AR_INTR_SYNC_CAUSE, AR_INTR_SYNC_HOST1_FATAL);

        let mut buffer = [0u8; 256];
        let outcome = ring
            .handle_interrupt(&mut mmio, &mut buffer, 8, |_, _| {
                unreachable!("no frame may be delivered on the fatal path")
            })
            .unwrap();
        assert_eq!(
            outcome,
            IrqOutcome::Fatal {
                cause: AR_INTR_SYNC_HOST1_FATAL
            }
        );
        assert_eq!(ring.stats().frames, 0);
        assert!(!mmio.writes().contains(&(AR_ISR, RX_DRAIN_IMR)));
    }

    #[test]
    fn every_sync_default_bit_takes_its_upstream_path() {
        // Regression (cross-review): the old fatal check treated every
        // AR_INTR_SYNC_DEFAULT bit as fatal. ar9002_mac.c:173-206 keeps
        // interrupts alive for LOCAL_TIMEOUT (logged only, :199-202),
        // MAC_SLEEP_ACCESS and the non-timeout RADM_CPL_* aborts, and
        // resets only for HOST1_FATAL/HOST1_PERR (:176-190) and
        // RADM_CPL_TIMEOUT (:192-198). Each of the nine DEFAULT bits must
        // take its own path, with its own register sequence.
        let bits = [
            AR_INTR_SYNC_HOST1_FATAL,
            AR_INTR_SYNC_HOST1_PERR,
            AR_INTR_SYNC_RADM_CPL_EP,
            AR_INTR_SYNC_RADM_CPL_DLLP_ABORT,
            AR_INTR_SYNC_RADM_CPL_TLP_ABORT,
            AR_INTR_SYNC_RADM_CPL_ECRC_ERR,
            AR_INTR_SYNC_RADM_CPL_TIMEOUT,
            AR_INTR_SYNC_LOCAL_TIMEOUT,
            AR_INTR_SYNC_MAC_SLEEP_ACCESS,
        ];
        let mut covered = 0;
        for bit in bits {
            covered |= bit;
            let fatal = bit & FATAL_SYNC_CAUSES != 0;
            let mut ring = irq_ring(4, 512);
            let mut mmio = MockMmio::default();
            ring.start(&mut mmio).unwrap();
            let mark = mmio.writes().len();
            mmio.set_reg(AR_INTR_ASYNC_CAUSE, 0);
            mmio.set_reg(AR_INTR_SYNC_CAUSE, bit);

            let mut buffer = [0u8; 256];
            let outcome = ring
                .handle_interrupt(&mut mmio, &mut buffer, 8, |_, _| {})
                .unwrap();
            let writes = &mmio.writes()[mark..];
            assert_eq!(ring.stats().frames, 0, "bit {bit:#x}: no RX work ran");
            assert_eq!(ring.next, 0, "bit {bit:#x}: the ring was not drained");
            if fatal {
                // Chip-reset signal: the line is silenced first, then the
                // latched cause is acked
                // (`ar9002_mac.c:176-198,204-205`); no AR_ISR ack, no drain.
                assert_eq!(outcome, IrqOutcome::Fatal { cause: bit }, "bit {bit:#x}");
                assert!(writes.contains(&(AR_IER, AR_IER_DISABLE)), "bit {bit:#x}");
                assert!(writes.contains(&(AR_INTR_ASYNC_ENABLE, 0)), "bit {bit:#x}");
                assert!(writes.contains(&(AR_INTR_SYNC_ENABLE, 0)), "bit {bit:#x}");
                assert!(writes.contains(&(AR_INTR_SYNC_CAUSE, bit)), "bit {bit:#x}");
                let kill_at = writes
                    .iter()
                    .position(|w| *w == (AR_IER, AR_IER_DISABLE))
                    .unwrap();
                let ack_at = writes
                    .iter()
                    .position(|w| *w == (AR_INTR_SYNC_CAUSE, bit))
                    .unwrap();
                assert!(kill_at < ack_at, "bit {bit:#x}: the line is silenced first");
                assert!(
                    !writes.iter().any(|(offset, _)| *offset == AR_ISR),
                    "bit {bit:#x}: no RX ack on the fatal path"
                );
            } else {
                // Acked while the line stays armed
                // (`ar9002_mac.c:199-205`): no enable write, no AR_ISR ack.
                assert_eq!(
                    outcome,
                    IrqOutcome::SyncAcked { cause: bit },
                    "bit {bit:#x}"
                );
                assert!(writes.contains(&(AR_INTR_SYNC_CAUSE, bit)), "bit {bit:#x}");
                assert!(!writes.contains(&(AR_IER, AR_IER_DISABLE)), "bit {bit:#x}");
                assert!(!writes.contains(&(AR_INTR_ASYNC_ENABLE, 0)), "bit {bit:#x}");
                assert!(!writes.contains(&(AR_INTR_SYNC_ENABLE, 0)), "bit {bit:#x}");
                assert!(
                    !writes.iter().any(|(offset, _)| *offset == AR_ISR),
                    "bit {bit:#x}: no RX ack on the nonfatal path"
                );
            }
        }
        // Every DEFAULT bit was exercised — none can fall through the
        // fatal/nonfatal split unhandled.
        assert_eq!(covered, AR_INTR_SYNC_DEFAULT);
    }

    #[test]
    fn handle_interrupt_acks_a_nonfatal_sync_cause_without_silencing_the_line() {
        // Regression (cross-review): a non-fatal DEFAULT cause such as
        // AR_INTR_SYNC_LOCAL_TIMEOUT used to reach the fatal path (the old
        // check treated any DEFAULT bit as fatal) and killed the interrupt
        // enables — bricking a working device until an external reset.
        // Upstream only logs a local timeout and acks it
        // (`ar9002_mac.c:199-205`) while interrupts keep running.
        let mut ring = irq_ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();
        let mark = mmio.writes().len();
        mmio.set_reg(AR_INTR_ASYNC_CAUSE, 0);
        mmio.set_reg(AR_INTR_SYNC_CAUSE, AR_INTR_SYNC_LOCAL_TIMEOUT);

        let mut buffer = [0u8; 256];
        let outcome = ring
            .handle_interrupt(&mut mmio, &mut buffer, 8, |_, _| {
                unreachable!("no RX work was pending")
            })
            .unwrap();
        assert_eq!(
            outcome,
            IrqOutcome::SyncAcked {
                cause: AR_INTR_SYNC_LOCAL_TIMEOUT
            }
        );
        let writes = &mmio.writes()[mark..];
        // Acked on the cause register, read-back present.
        assert!(writes.contains(&(AR_INTR_SYNC_CAUSE, AR_INTR_SYNC_LOCAL_TIMEOUT)));
        assert!(mmio.read_log.contains(&AR_INTR_SYNC_CAUSE));
        // The line stays armed: no interrupt enable was touched.
        assert!(!writes.contains(&(AR_IER, AR_IER_DISABLE)));
        assert!(!writes.contains(&(AR_INTR_ASYNC_ENABLE, 0)));
        assert!(!writes.contains(&(AR_INTR_SYNC_ENABLE, 0)));
        // No RX ack, no drain.
        assert!(!writes.iter().any(|(offset, _)| *offset == AR_ISR));
        assert_eq!(ring.stats().frames, 0);
        assert_eq!(ring.next, 0);
    }

    #[test]
    fn handle_interrupt_does_not_fabricate_fatal_from_a_spurious_sync_read() {
        // Regression (cross-review): the old pending probe short-circuited
        // on the async MAC_IRQ without reading the sync register, and the
        // fatal check then read `AR_INTR_SYNC_CAUSE` fresh — an all-ones
        // spurious read masked to the DEFAULT bits fabricated a fatal
        // cause, killed the interrupts and acked never-latched causes.
        // The snapshot is read once and classified once: a spurious sync
        // read carries no latched cause, so the pass services the real
        // async RX work and touches no sync register.
        let mut ring = irq_ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();
        ring.dma_mut()
            .inject_frame(0, &frame(60), 0x0B, 0xB0, 0x1111_1111);
        let mark = mmio.writes().len();
        mmio.set_reg(AR_INTR_ASYNC_CAUSE, AR_INTR_MAC_IRQ);
        mmio.set_reg(AR_INTR_SYNC_CAUSE, AR_INTR_SPURIOUS);

        let mut buffer = [0u8; 256];
        let outcome = ring
            .handle_interrupt(&mut mmio, &mut buffer, 8, |_, _| {})
            .unwrap();
        assert_eq!(
            outcome,
            IrqOutcome::Handled(RxDrain {
                delivered: 1,
                processed: 1,
                more_pending: false,
            })
        );
        let writes = &mmio.writes()[mark..];
        // Not fatal: no interrupt enable was touched.
        assert!(!writes.contains(&(AR_IER, AR_IER_DISABLE)));
        assert!(!writes.contains(&(AR_INTR_ASYNC_ENABLE, 0)));
        assert!(!writes.contains(&(AR_INTR_SYNC_ENABLE, 0)));
        // No sync cause was acked — nothing latched.
        assert!(
            !writes
                .iter()
                .any(|(offset, _)| *offset == AR_INTR_SYNC_CAUSE)
        );
        // The real RX work proceeded.
        assert!(writes.contains(&(AR_ISR, RX_DRAIN_IMR)));
        assert_eq!(ring.stats().frames, 1);
    }

    #[test]
    fn handle_interrupt_acks_a_nonfatal_sync_cause_alongside_rx_work() {
        // A non-fatal sync cause latched with a real frame pending folds
        // into the normal pass, exactly as upstream's single get_isr call
        // handles both (`ar9002_mac.c:50-51,199-205`): the sync causes are
        // acked, the RX causes are acked and the ring drains — no
        // interrupt kill, and `Handled` (not `SyncAcked`, which is the
        // sync-only outcome).
        let mut ring = irq_ring(4, 512);
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();
        ring.dma_mut()
            .inject_frame(0, &frame(60), 0x0B, 0xB0, 0x1111_1111);
        let mark = mmio.writes().len();
        mmio.set_reg(AR_INTR_ASYNC_CAUSE, AR_INTR_MAC_IRQ);
        mmio.set_reg(AR_INTR_SYNC_CAUSE, AR_INTR_SYNC_MAC_SLEEP_ACCESS);

        let mut buffer = [0u8; 256];
        let outcome = ring
            .handle_interrupt(&mut mmio, &mut buffer, 8, |_, _| {})
            .unwrap();
        assert_eq!(
            outcome,
            IrqOutcome::Handled(RxDrain {
                delivered: 1,
                processed: 1,
                more_pending: false,
            })
        );
        let writes = &mmio.writes()[mark..];
        assert!(writes.contains(&(AR_INTR_SYNC_CAUSE, AR_INTR_SYNC_MAC_SLEEP_ACCESS)));
        assert!(writes.contains(&(AR_ISR, RX_DRAIN_IMR)));
        assert!(!writes.contains(&(AR_IER, AR_IER_DISABLE)));
        assert!(!writes.contains(&(AR_INTR_ASYNC_ENABLE, 0)));
        assert!(!writes.contains(&(AR_INTR_SYNC_ENABLE, 0)));
        assert_eq!(ring.stats().frames, 1);
    }
}
