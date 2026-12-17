//! Interrupt pending/mask/enable/ack logic for the AR5416 MAC.
//!
//! The ISR itself lives in the kernel (`#![forbid(unsafe_code)]` here); this
//! module is the register-level logic the ISR needs, ported from Linux v6.6:
//!
//! - pending check: `ath9k_hw_intrpend` (`mac.c:758-779`)
//! - kill: `ath9k_hw_kill_interrupts` (`mac.c:781-796`)
//! - enable: `__ath9k_hw_enable_interrupts` (`mac.c:809-836`, MSI path
//!   skipped — the AR5418 PCI card here does not use MSI)
//! - mask init: `ath9k_hw_init_interrupt_masks` (`hw.c:930-1003`, AR5416 is
//!   not `AR_SREV_9300_20_OR_LATER`, so the LP path applies and the 9300+
//!   priority registers are skipped)
//! - ack: `REG_WRITE(ah, AR_ISR, ~0)` (`hw.c:1721`) via [`ack`] (reset
//!   context only) and the masked [`ack_mask`] the ISR handler uses
//!
//! All register addresses are the non-9340 values (`reg.h:1041-1108`); the
//! AR5416 is never `AR_SREV_9340`.
//!
//! Composition for a shared IRQ line lives in
//! [`RxRing::handle_interrupt`](crate::rx::RxRing::handle_interrupt):
//! fail-closed entry gates (polled or unstarted rings error out before any
//! register is touched) → one cause snapshot ([`IntrCauses::read`]) →
//! pending gate → fatal-sync check (a latched [`FATAL_SYNC_CAUSES`] cause
//! silences the line and reports
//! [`IrqOutcome::Fatal`](crate::rx::IrqOutcome::Fatal)) → nonfatal-sync
//! ack (the remaining [`AR_INTR_SYNC_DEFAULT`] causes are acked and
//! reported without silencing the line, `ar9002_mac.c:199-205`) → masked
//! RX ack → bounded RX drain. An interrupt-configured ring programs these
//! registers in `start`/`stop`; a polled ring never touches them.

use crate::platform::Mmio;
use crate::regs::{
    AR_IER, AR_IER_DISABLE, AR_IER_ENABLE, AR_IMR, AR_IMR_BCNMISC, AR_IMR_RXDESC, AR_IMR_RXERR,
    AR_IMR_RXOK, AR_IMR_RXORN, AR_IMR_TXERR, AR_IMR_TXOK, AR_IMR_TXURN, AR_INTR_ASYNC_CAUSE,
    AR_INTR_ASYNC_ENABLE, AR_INTR_ASYNC_MASK, AR_INTR_ASYNC_MASK_MCI, AR_INTR_MAC_IRQ,
    AR_INTR_SPURIOUS, AR_INTR_SYNC_CAUSE, AR_INTR_SYNC_DEFAULT, AR_INTR_SYNC_ENABLE,
    AR_INTR_SYNC_HOST1_FATAL, AR_INTR_SYNC_HOST1_PERR, AR_INTR_SYNC_MASK,
    AR_INTR_SYNC_RADM_CPL_TIMEOUT, AR_ISR,
};

/// The default interrupt mask for the AR5416 without mitigation
/// (`ath9k_hw_init_interrupt_masks`, `hw.c:935-963`): errors + beacon-misc on
/// both directions, `AR_IMR_RXOK` (the non-9300 LP path, no
/// `rx_intr_mitigation`) and `AR_IMR_TXOK` (no `tx_intr_mitigation`).
pub const DEFAULT_IMR: u32 = AR_IMR_TXERR
    | AR_IMR_TXURN
    | AR_IMR_RXERR
    | AR_IMR_RXORN
    | AR_IMR_BCNMISC
    | AR_IMR_RXOK
    | AR_IMR_TXOK;

/// The operational RX mask the RX-only ISR path services
/// ([`crate::rx::RxRing::handle_interrupt`]): the receive causes whose
/// completed descriptor the bounded drain consumes — `AR_IMR_RXOK` and
/// `AR_IMR_RXDESC` (frames waiting in the ring) plus `AR_IMR_RXERR` (the
/// errored descriptor is consumed and counted by the same drain).
///
/// This is not a subset of [`DEFAULT_IMR`]: `AR_IMR_RXDESC` is not part of
/// the upstream default (`hw.c:935-963` does not set it on the non-9300 LP
/// path, whose ring is polled). It is added here because this driver's
/// interrupt-configured ring sets `AR_RxIntrReq` on every descriptor
/// ([`crate::rx::RxConfig::interrupt`]), so a completed frame raises the
/// RXDESC cause.
///
/// [`DEFAULT_IMR`] also unmasks the TX causes, `AR_IMR_BCNMISC` and
/// `AR_IMR_RXORN`; this handler reports none of those, so programming them
/// would raise an interrupt the handler acks without handling — the
/// silent-consumption defect. They stay masked until an owner exists: a
/// future TX owner re-adds the TX/`BCNMISC` bits, and `AR_IMR_RXORN` needs
/// an overrun report first.
///
/// `AR_IMR` shares its bit layout with `AR_ISR` (`reg.h:266`), so this is
/// also the write-1-to-clear value [`ack_mask`] writes to `AR_ISR`.
pub const RX_DRAIN_IMR: u32 = AR_IMR_RXOK | AR_IMR_RXDESC | AR_IMR_RXERR;

/// The sync causes upstream maps to `ATH9K_INT_FATAL` — the chip-reset
/// signal (`ar9002_mac.c:176-198`): a fatal host-interface error
/// (`AR_INTR_SYNC_HOST1_FATAL`/`_PERR`, `ar9002_mac.c:176-190`) and a PCIe
/// completion timeout, answered upstream with an `AR_RC_HOSTIF` bounce and
/// the same `ATH9K_INT_FATAL` report (`ar9002_mac.c:192-198`).
///
/// This is **not** the whole of [`AR_INTR_SYNC_DEFAULT`]:
/// `AR_INTR_SYNC_LOCAL_TIMEOUT` is only logged upstream
/// (`ar9002_mac.c:199-202`) and `AR_INTR_SYNC_MAC_SLEEP_ACCESS` and the
/// remaining `RADM_CPL_*` aborts get no special handling at all — all of
/// them are acked by the single `AR_INTR_SYNC_CAUSE_CLR` write
/// (`ar9002_mac.c:204-205`) while interrupts keep running. Treating a
/// non-fatal sync cause as fatal would kill the interrupt enables and
/// brick a working device until an external reset.
pub const FATAL_SYNC_CAUSES: u32 =
    AR_INTR_SYNC_HOST1_FATAL | AR_INTR_SYNC_HOST1_PERR | AR_INTR_SYNC_RADM_CPL_TIMEOUT;

/// One pass over the interrupt-cause registers, read once and classified
/// once.
///
/// `ar9002_hw_get_isr` reads the async and sync cause registers in the same
/// pass (`ar9002_mac.c:43,50-51`) and classifies that snapshot; nothing
/// re-reads a cause register behind the pending decision. Re-reading
/// between a pending probe and the fatal check is a real hazard: a probe
/// that saw `AR_INTR_MAC_IRQ` early-returns without reading the sync
/// register, so a later sync read of the spurious all-ones value would
/// fabricate fatal causes out of bits that never latched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntrCauses {
    /// Raw `AR_INTR_ASYNC_CAUSE` (`reg.h:1098`).
    pub async_cause: u32,
    /// Raw `AR_INTR_SYNC_CAUSE` (`reg.h:1041`), unmasked.
    pub sync_cause: u32,
}

impl IntrCauses {
    /// Read both cause registers once: async first, then sync — the
    /// same pair `ar9002_hw_get_isr` reads per pass
    /// (`ar9002_mac.c:43,50-51`).
    pub fn read<M: Mmio>(mmio: &mut M) -> Self {
        IntrCauses {
            async_cause: mmio.read32(AR_INTR_ASYNC_CAUSE),
            sync_cause: mmio.read32(AR_INTR_SYNC_CAUSE),
        }
    }

    /// The async line's own causes: `AR_INTR_MAC_IRQ` (or MCI),
    /// excluding the spurious all-ones read.
    pub fn async_pending(&self) -> bool {
        (self.async_cause & (AR_INTR_MAC_IRQ | AR_INTR_ASYNC_MASK_MCI)) != 0
            && self.async_cause != AR_INTR_SPURIOUS
    }

    /// Any latched [`AR_INTR_SYNC_DEFAULT`] cause, excluding the spurious
    /// all-ones read.
    pub fn sync_pending(&self) -> bool {
        (self.sync_cause & AR_INTR_SYNC_DEFAULT) != 0 && self.sync_cause != AR_INTR_SPURIOUS
    }

    /// `ath9k_hw_intrpend` (`mac.c:758-779`) applied to this snapshot.
    pub fn pending(&self) -> bool {
        self.async_pending() || self.sync_pending()
    }

    /// The latched [`FATAL_SYNC_CAUSES`] bits — the sync causes upstream
    /// maps to `ATH9K_INT_FATAL`, the chip-reset signal
    /// (`ar9002_mac.c:176-198`), masked out of a valid (non-spurious)
    /// read of `AR_INTR_SYNC_CAUSE`. A spurious all-ones read carries no
    /// latched cause: it is rejected exactly as in
    /// [`IntrCauses::sync_pending`].
    pub fn fatal_sync(&self) -> u32 {
        if self.sync_cause == AR_INTR_SPURIOUS {
            return 0;
        }
        self.sync_cause & AR_INTR_SYNC_DEFAULT & FATAL_SYNC_CAUSES
    }

    /// The latched [`AR_INTR_SYNC_DEFAULT`] causes outside
    /// [`FATAL_SYNC_CAUSES`] — `LOCAL_TIMEOUT`, `MAC_SLEEP_ACCESS` and the
    /// non-timeout `RADM_CPL_*` aborts. Upstream acks these with the same
    /// `AR_INTR_SYNC_CAUSE_CLR` write as the fatal ones
    /// (`ar9002_mac.c:199-205`) without any reset or interrupt kill. A
    /// spurious all-ones read is rejected, and bits outside
    /// [`AR_INTR_SYNC_DEFAULT`] (e.g. `AR_INTR_SYNC_RTC_IRQ`) are never
    /// reported: this crate never enables them.
    pub fn nonfatal_sync(&self) -> u32 {
        if self.sync_cause == AR_INTR_SPURIOUS {
            return 0;
        }
        self.sync_cause & AR_INTR_SYNC_DEFAULT & !FATAL_SYNC_CAUSES
    }
}

/// `ath9k_hw_intrpend` (`mac.c:758-779`): true when the async cause has
/// `AR_INTR_MAC_IRQ` (or MCI) or the sync cause has any
/// [`AR_INTR_SYNC_DEFAULT`] bit, excluding the spurious all-ones read.
///
/// Reads both cause registers in one pass — an interrupt handler should
/// prefer [`IntrCauses::read`] so the pending decision and every later
/// classification consume the same snapshot instead of re-reading.
pub fn intrpend<M: Mmio>(mmio: &mut M) -> bool {
    IntrCauses::read(mmio).pending()
}

/// `ath9k_hw_kill_interrupts` (`mac.c:781-796`): disable the interrupt
/// enable register and zero the async/sync enables, with the read-backs
/// upstream performs.
pub fn kill_interrupts<M: Mmio>(mmio: &mut M) {
    mmio.write32(AR_IER, AR_IER_DISABLE);
    let _ = mmio.read32(AR_IER);
    // AR5416 is not AR_SREV_9100 (`reg.h:778` = 0x14; the AR5416 is 0xC/0xD,
    // `reg.h:773-774`), so the async/sync enables exist.
    mmio.write32(AR_INTR_ASYNC_ENABLE, 0);
    let _ = mmio.read32(AR_INTR_ASYNC_ENABLE);
    mmio.write32(AR_INTR_SYNC_ENABLE, 0);
    let _ = mmio.read32(AR_INTR_SYNC_ENABLE);
}

/// `__ath9k_hw_enable_interrupts` (`mac.c:809-836`, MSI path skipped):
/// enable `AR_IER`, route `AR_INTR_MAC_IRQ` (plus MCI when asked) on the
/// async line, and enable/mask the fatal sync causes.
pub fn enable_interrupts<M: Mmio>(mmio: &mut M, mci: bool) {
    let mut async_mask = AR_INTR_MAC_IRQ;
    if mci {
        async_mask |= AR_INTR_ASYNC_MASK_MCI;
    }
    mmio.write32(AR_IER, AR_IER_ENABLE);
    mmio.write32(AR_INTR_ASYNC_ENABLE, async_mask);
    mmio.write32(AR_INTR_ASYNC_MASK, async_mask);
    mmio.write32(AR_INTR_SYNC_ENABLE, AR_INTR_SYNC_DEFAULT);
    mmio.write32(AR_INTR_SYNC_MASK, AR_INTR_SYNC_DEFAULT);
}

/// `ath9k_hw_init_interrupt_masks` (`hw.c:930-1003`, non-9300 path, no MSI):
/// program `AR_IMR`, clear any latched sync cause, enable the fatal sync
/// causes and leave the sync mask at 0 (matching upstream).
pub fn init_interrupt_masks<M: Mmio>(mmio: &mut M, imr: u32) {
    mmio.write32(AR_IMR, imr);
    mmio.write32(AR_INTR_SYNC_CAUSE, AR_INTR_SPURIOUS);
    mmio.write32(AR_INTR_SYNC_ENABLE, AR_INTR_SYNC_DEFAULT);
    mmio.write32(AR_INTR_SYNC_MASK, 0);
}

/// Ack all pending interrupts: `REG_WRITE(ah, AR_ISR, ~0)` (`hw.c:1721`).
///
/// Reset-context write only. An interrupt handler must use [`ack_mask`]
/// instead: the all-ones write also clears latched causes the handler does
/// not service (TX, `BCNMISC`, `RXORN`), which is exactly the
/// silent-consumption defect this module's [`RX_DRAIN_IMR`] mask removes.
pub fn ack<M: Mmio>(mmio: &mut M) {
    mmio.write32(AR_ISR, !0);
}

/// Ack exactly the pending causes in `mask`: `AR_ISR` is
/// write-1-to-clear (`reg.h:179`), so only the written bits clear. A
/// latched cause outside `mask` (e.g. a TX bit) survives on the cause
/// register — it is not silently consumed. Whether it re-raises the line
/// is decided by its own `AR_IMR` mask bit, not by this write: with
/// [`RX_DRAIN_IMR`] programmed, the TX/`BCNMISC`/`RXORN` causes are masked,
/// so their latched bits neither fire now nor re-raise until an owner
/// unmasks them; a cause whose mask bit is set re-raises as soon as the
/// handler returns.
pub fn ack_mask<M: Mmio>(mmio: &mut M, mask: u32) {
    mmio.write32(AR_ISR, mask);
}

/// Ack exactly the reported synchronous causes in `mask`:
/// `REG_WRITE(ah, AR_INTR_SYNC_CAUSE_CLR(ah), sync_cause)` plus the
/// defensive read-back (`ar9002_mac.c:204-205`). Read and clear share the
/// address (`reg.h:1041-1042`) and the register is write-1-to-clear, so
/// only the written bits are consumed — the caller reports what it acked
/// ([`IrqOutcome::Fatal`](crate::rx::IrqOutcome::Fatal) or
/// [`IrqOutcome::SyncAcked`](crate::rx::IrqOutcome::SyncAcked)) first.
/// This is the same single write upstream uses for a fatal and a
/// non-fatal pass alike (`ar9002_mac.c:204-205`), so a fatal report may
/// include the non-fatal bits latched alongside. Bits outside
/// [`AR_INTR_SYNC_DEFAULT`] (e.g. `AR_INTR_SYNC_RTC_IRQ`) are never
/// enabled by this crate and stay latched.
pub fn ack_sync<M: Mmio>(mmio: &mut M, mask: u32) {
    mmio.write32(AR_INTR_SYNC_CAUSE, mask);
    let _ = mmio.read32(AR_INTR_SYNC_CAUSE);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regs::{
        AR_INTR_SYNC_HOST1_PERR, AR_INTR_SYNC_LOCAL_TIMEOUT, AR_INTR_SYNC_MAC_SLEEP_ACCESS,
        AR_INTR_SYNC_RADM_CPL_DLLP_ABORT, AR_INTR_SYNC_RADM_CPL_ECRC_ERR, AR_INTR_SYNC_RADM_CPL_EP,
        AR_INTR_SYNC_RADM_CPL_TLP_ABORT,
    };
    use crate::test_support::MockMmio;

    #[test]
    fn default_imr_matches_the_ar5416_non9300_path() {
        // hw.c:935-963: errors + BCNMISC + RXOK (LP) + TXOK, no mitigation.
        assert_eq!(
            DEFAULT_IMR,
            AR_IMR_TXERR
                | AR_IMR_TXURN
                | AR_IMR_RXERR
                | AR_IMR_RXORN
                | AR_IMR_BCNMISC
                | AR_IMR_RXOK
                | AR_IMR_TXOK
        );
        assert_eq!(DEFAULT_IMR & AR_IMR_RXOK, AR_IMR_RXOK);
        assert_eq!(DEFAULT_IMR & AR_IMR_TXOK, AR_IMR_TXOK);
    }

    #[test]
    fn intrpend_reads_both_cause_registers() {
        let mut mmio = MockMmio::default();
        mmio.set_reg(AR_INTR_ASYNC_CAUSE, 0);
        mmio.set_reg(AR_INTR_SYNC_CAUSE, 0);
        assert!(!intrpend(&mut mmio));

        // Async MAC IRQ pending.
        mmio.set_reg(AR_INTR_ASYNC_CAUSE, AR_INTR_MAC_IRQ);
        assert!(intrpend(&mut mmio));

        // Spurious all-ones async read is not a real interrupt.
        mmio.set_reg(AR_INTR_ASYNC_CAUSE, AR_INTR_SPURIOUS);
        mmio.set_reg(AR_INTR_SYNC_CAUSE, 0);
        assert!(!intrpend(&mut mmio));

        // Sync fatal cause pending.
        mmio.set_reg(AR_INTR_ASYNC_CAUSE, 0);
        mmio.set_reg(AR_INTR_SYNC_CAUSE, AR_INTR_SYNC_DEFAULT & 0x20);
        assert!(intrpend(&mut mmio));

        // Sync cause with only a non-default bit is not pending.
        mmio.set_reg(AR_INTR_SYNC_CAUSE, 0x1); // AR_INTR_SYNC_RTC_IRQ
        assert!(!intrpend(&mut mmio));

        // Spurious sync read.
        mmio.set_reg(AR_INTR_SYNC_CAUSE, AR_INTR_SPURIOUS);
        assert!(!intrpend(&mut mmio));
    }

    #[test]
    fn kill_interrupts_disables_ier_and_zeroes_the_enables() {
        let mut mmio = MockMmio::default();
        kill_interrupts(&mut mmio);
        let writes = mmio.writes();
        assert!(writes.contains(&(AR_IER, AR_IER_DISABLE)));
        assert!(writes.contains(&(AR_INTR_ASYNC_ENABLE, 0)));
        assert!(writes.contains(&(AR_INTR_SYNC_ENABLE, 0)));
        // The read-backs upstream performs (`mac.c:784,787,790`).
        assert!(mmio.read_log.contains(&AR_IER));
        assert!(mmio.read_log.contains(&AR_INTR_ASYNC_ENABLE));
        assert!(mmio.read_log.contains(&AR_INTR_SYNC_ENABLE));
    }

    #[test]
    fn enable_interrupts_programs_ier_async_and_sync() {
        let mut mmio = MockMmio::default();
        enable_interrupts(&mut mmio, false);
        let writes = mmio.writes();
        assert!(writes.contains(&(AR_IER, AR_IER_ENABLE)));
        assert!(writes.contains(&(AR_INTR_ASYNC_ENABLE, AR_INTR_MAC_IRQ)));
        assert!(writes.contains(&(AR_INTR_ASYNC_MASK, AR_INTR_MAC_IRQ)));
        assert!(writes.contains(&(AR_INTR_SYNC_ENABLE, AR_INTR_SYNC_DEFAULT)));
        assert!(writes.contains(&(AR_INTR_SYNC_MASK, AR_INTR_SYNC_DEFAULT)));
    }

    #[test]
    fn enable_interrupts_with_mci_adds_the_mci_bit() {
        let mut mmio = MockMmio::default();
        enable_interrupts(&mut mmio, true);
        assert!(mmio.writes().contains(&(
            AR_INTR_ASYNC_ENABLE,
            AR_INTR_MAC_IRQ | AR_INTR_ASYNC_MASK_MCI
        )));
    }

    #[test]
    fn init_masks_writes_imr_clears_sync_cause_and_enables_fatals() {
        let mut mmio = MockMmio::default();
        init_interrupt_masks(&mut mmio, DEFAULT_IMR);
        let writes = mmio.writes();
        assert!(writes.contains(&(AR_IMR, DEFAULT_IMR)));
        // hw.c:988: REG_WRITE(ah, AR_INTR_SYNC_CAUSE(ah), 0xFFFFFFFF)
        assert!(writes.contains(&(AR_INTR_SYNC_CAUSE, AR_INTR_SPURIOUS)));
        assert!(writes.contains(&(AR_INTR_SYNC_ENABLE, AR_INTR_SYNC_DEFAULT)));
        assert!(writes.contains(&(AR_INTR_SYNC_MASK, 0)));
    }

    #[test]
    fn ack_writes_all_ones_to_ar_isr() {
        let mut mmio = MockMmio::default();
        ack(&mut mmio);
        assert!(mmio.writes().contains(&(AR_ISR, !0)));
    }

    #[test]
    fn rx_drain_imr_covers_only_serviced_rx_causes() {
        // The handler drains completed RX descriptors: RXOK + RXDESC +
        // RXERR (`reg.h:267-271`). TX, BCNMISC and RXORN have no owner in
        // this crate and must stay masked.
        assert_eq!(RX_DRAIN_IMR, AR_IMR_RXOK | AR_IMR_RXDESC | AR_IMR_RXERR);
        assert_eq!(
            RX_DRAIN_IMR
                & (AR_IMR_TXOK | AR_IMR_TXERR | AR_IMR_TXURN | AR_IMR_BCNMISC | AR_IMR_RXORN),
            0
        );
    }

    #[test]
    fn ack_mask_clears_only_the_written_bits() {
        // Write-1-to-clear (`reg.h:179`): the written value names exactly
        // the cleared causes, so a latched TX/error bit is not consumed.
        let mut mmio = MockMmio::default();
        ack_mask(&mut mmio, RX_DRAIN_IMR);
        assert!(mmio.writes().contains(&(AR_ISR, RX_DRAIN_IMR)));
        assert_eq!(RX_DRAIN_IMR & AR_IMR_TXOK, 0);
        assert_eq!(RX_DRAIN_IMR & AR_IMR_TXERR, 0);
    }

    #[test]
    fn sync_default_matches_the_upstream_enable_mask() {
        // reg.h:1071-1080 — the mask upstream programs into
        // AR_INTR_SYNC_ENABLE/AR_INTR_SYNC_MASK (`mac.c:809-836`) and acks
        // with (`ar9002_mac.c:50-51,204`). It is NOT a fatal-only mask:
        // only the FATAL_SYNC_CAUSES subset is a chip-reset signal, so
        // every DEFAULT bit is either fatal or acked-without-reset and
        // nothing in between is dropped.
        assert_eq!(AR_INTR_SYNC_DEFAULT, 0x0002_3F60);
        assert_eq!(AR_INTR_SYNC_DEFAULT & 0x1, 0); // RTC_IRQ not included
    }

    #[test]
    fn every_sync_default_bit_is_classified_as_upstream_classifies_it() {
        // ar9002_mac.c:173-206: HOST1_FATAL/HOST1_PERR set `fatal_int`
        // (:176-190) and RADM_CPL_TIMEOUT maps to ATH9K_INT_FATAL through
        // its AR_RC_HOSTIF bounce (:192-198). LOCAL_TIMEOUT is only logged
        // (:199-202); the remaining RADM_CPL_* aborts and
        // MAC_SLEEP_ACCESS get no special handling — all of them are
        // acked (:204-205) while interrupts keep running. Exactly three
        // of the nine DEFAULT bits are fatal.
        let bits = [
            (AR_INTR_SYNC_HOST1_FATAL, true),
            (AR_INTR_SYNC_HOST1_PERR, true),
            (AR_INTR_SYNC_RADM_CPL_EP, false),
            (AR_INTR_SYNC_RADM_CPL_DLLP_ABORT, false),
            (AR_INTR_SYNC_RADM_CPL_TLP_ABORT, false),
            (AR_INTR_SYNC_RADM_CPL_ECRC_ERR, false),
            (AR_INTR_SYNC_RADM_CPL_TIMEOUT, true),
            (AR_INTR_SYNC_LOCAL_TIMEOUT, false),
            (AR_INTR_SYNC_MAC_SLEEP_ACCESS, false),
        ];
        let mut covered = 0;
        for (bit, fatal) in bits {
            covered |= bit;
            let causes = IntrCauses {
                async_cause: 0,
                sync_cause: bit,
            };
            assert_eq!(
                causes.fatal_sync(),
                if fatal { bit } else { 0 },
                "fatal classification of bit {bit:#x}"
            );
            assert_eq!(
                causes.nonfatal_sync(),
                if fatal { 0 } else { bit },
                "nonfatal classification of bit {bit:#x}"
            );
            assert!(causes.pending(), "bit {bit:#x} alone must read pending");
        }
        // The table covers every DEFAULT bit — no cause can fall through
        // the fatal/nonfatal split unhandled.
        assert_eq!(covered, AR_INTR_SYNC_DEFAULT);
        // And the const agrees with the table it is pinned against.
        assert_eq!(
            FATAL_SYNC_CAUSES,
            AR_INTR_SYNC_HOST1_FATAL | AR_INTR_SYNC_HOST1_PERR | AR_INTR_SYNC_RADM_CPL_TIMEOUT
        );
    }

    #[test]
    fn fatal_sync_rejects_spurious_reads_and_non_default_bits() {
        // A spurious all-ones sync read carries no latched cause: it must
        // not fabricate fatal bits out of never-latched registers (the
        // same exclusion `ath9k_hw_intrpend` applies, `mac.c:758-779`).
        let causes = IntrCauses {
            async_cause: 0,
            sync_cause: AR_INTR_SPURIOUS,
        };
        assert_eq!(causes.fatal_sync(), 0);
        assert_eq!(causes.nonfatal_sync(), 0);
        assert!(!causes.pending());

        // Bits outside AR_INTR_SYNC_DEFAULT (RTC_IRQ = 0x1) are never
        // enabled by this crate and are never reported.
        let causes = IntrCauses {
            async_cause: 0,
            sync_cause: AR_INTR_SYNC_HOST1_FATAL | 0x1,
        };
        assert_eq!(causes.fatal_sync(), AR_INTR_SYNC_HOST1_FATAL);
        assert_eq!(causes.nonfatal_sync(), 0);

        // A fatal and a non-fatal cause latched together split exactly.
        let causes = IntrCauses {
            async_cause: 0,
            sync_cause: AR_INTR_SYNC_HOST1_FATAL | AR_INTR_SYNC_LOCAL_TIMEOUT,
        };
        assert_eq!(causes.fatal_sync(), AR_INTR_SYNC_HOST1_FATAL);
        assert_eq!(causes.nonfatal_sync(), AR_INTR_SYNC_LOCAL_TIMEOUT);

        // A real MAC_IRQ pending alongside an all-ones sync read still
        // reads pending (async branch) without any fatal fabrication.
        let causes = IntrCauses {
            async_cause: AR_INTR_MAC_IRQ,
            sync_cause: AR_INTR_SPURIOUS,
        };
        assert!(causes.pending());
        assert_eq!(causes.fatal_sync(), 0);
    }

    #[test]
    fn ack_sync_writes_the_reported_bits_and_reads_back() {
        // `ar9002_mac.c:204-205`: the ack writes the reported cause value
        // and reads the register back. Write-1-to-clear consumes only the
        // written bits, so the non-DEFAULT bit stays latched — asserted by
        // re-reading the register after the ack.
        let mut mmio = MockMmio::default();
        mmio.set_reg(
            AR_INTR_SYNC_CAUSE,
            AR_INTR_SYNC_HOST1_FATAL | 0x1, // 0x1 = AR_INTR_SYNC_RTC_IRQ
        );
        ack_sync(&mut mmio, AR_INTR_SYNC_HOST1_FATAL);
        assert!(
            mmio.writes()
                .contains(&(AR_INTR_SYNC_CAUSE, AR_INTR_SYNC_HOST1_FATAL))
        );
        // The read-back upstream performs (`ar9002_mac.c:205`).
        assert!(mmio.read_log.contains(&AR_INTR_SYNC_CAUSE));
        // The acked bit is cleared; the never-enabled RTC_IRQ bit stays
        // latched on the cause register (write-1-to-clear, reg.h:1042).
        assert_eq!(mmio.read32(AR_INTR_SYNC_CAUSE), 0x1);
    }
}
