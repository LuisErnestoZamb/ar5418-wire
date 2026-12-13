//! Station address programming: `AR_STA_ID0`/`AR_STA_ID1` and the BSSID mask.
//!
//! Ports:
//!
//! - `ath_hw_setbssidmask` (`ath/hw.c:118-130`, shared ath code): writes
//!   `AR_STA_ID0 = le32(mac[0..4])` and `AR_STA_ID1 = (read & ~SADH_MASK) |
//!   le16(mac[4..6])`, then the BSSID mask registers. Called from
//!   `ath9k_hw_reset_opmode` (`ath9k/hw.c:1718`) on every reset, and from
//!   `recv.c:100` / `main.c:1170,1206`.
//! - `ath9k_hw_reset_opmode` (`ath9k/hw.c:1713-1717`): the STA_ID1 high bits
//!   are `AR_STA_ID1_RTS_USE_DEF | ah->sta_id1_defaults` where the defaults
//!   are `AR_STA_ID1_CRPT_MIC_ENABLE | AR_STA_ID1_MCAST_KSRCH`
//!   (`hw.c:464-465`), and `macStaId1` preserves `AR_STA_ID1_BASE_RATE_11B`
//!   (`hw.c:1917`).
//! - `ath9k_hw_set_operating_mode` (`hw.c:1265-1294`): a STA sets
//!   `AR_STA_ID1_KSRCH_MODE` and clears `AR_STA_ID1_STA_AP | AR_STA_ID1_ADHOC`.
//! - `common->bssidmask` is all-ones for a single-BSS station
//!   (`ath_hw_setbssidmask` doc comment, `ath/hw.c:88-117`): in station mode
//!   every bit of the BSSID matters.
//!
//! Register addresses are from the shared `ath/reg.h:26-34`; the STA_ID1 bit
//! values from `ath9k/reg.h:1619-1635`.

use crate::platform::Mmio;
use crate::regs::{
    AR_BSSMSKL, AR_BSSMSKU, AR_STA_ID0, AR_STA_ID1, AR_STA_ID1_ADHOC, AR_STA_ID1_BASE_RATE_11B,
    AR_STA_ID1_CRPT_MIC_ENABLE, AR_STA_ID1_KSRCH_MODE, AR_STA_ID1_MCAST_KSRCH,
    AR_STA_ID1_RTS_USE_DEF, AR_STA_ID1_SADH_MASK, AR_STA_ID1_STA_AP,
};

/// The STA_ID1 high bits a station mode sets at reset:
/// `RTS_USE_DEF | CRPT_MIC_ENABLE | MCAST_KSRCH | KSRCH_MODE`
/// (`hw.c:1713-1717,464-465` + `hw.c:1268-1294` STA branch).
pub const STA_ID1_HIGH_STA: u32 = AR_STA_ID1_RTS_USE_DEF
    | AR_STA_ID1_CRPT_MIC_ENABLE
    | AR_STA_ID1_MCAST_KSRCH
    | AR_STA_ID1_KSRCH_MODE;

/// Program the station's own MAC into `AR_STA_ID0`/`AR_STA_ID1` and set an
/// all-ones BSSID mask (single-BSS station).
///
/// This is what makes the hardware accept unicast frames addressed to us
/// (block 5 of the F3 issue): `AR_RX_FILTER_UCAST` filters on STA_ID0/1.
///
/// `preserve_base_rate_11b` mirrors `hw.c:1917`: when true, the
/// `AR_STA_ID1_BASE_RATE_11B` bit of the current register value is kept.
pub fn program_station_mac<M: Mmio>(mmio: &mut M, mac: &[u8; 6], preserve_base_rate_11b: bool) {
    let id0 = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
    mmio.write32(AR_STA_ID0, id0);

    // `ath_hw_setbssidmask` (`ath/hw.c:124-126`) keeps the high bits and
    // replaces only the SADH half; `ath9k_hw_reset_opmode` then RMWs with
    // mask `~AR_STA_ID1_SADH_MASK` (`hw.c:1714-1717`) — i.e. it clears the
    // high bits and re-sets the mode/default bits. Combined here:
    let cur = mmio.read32(AR_STA_ID1);
    let mut id1 = (cur & !AR_STA_ID1_SADH_MASK) | u32::from(u16::from_le_bytes([mac[4], mac[5]]));
    id1 &= !(AR_STA_ID1_STA_AP | AR_STA_ID1_ADHOC | AR_STA_ID1_BASE_RATE_11B);
    if preserve_base_rate_11b {
        id1 |= cur & AR_STA_ID1_BASE_RATE_11B; // `hw.c:1917`
    }
    id1 |= STA_ID1_HIGH_STA; // station mode: `hw.c:1268-1294` STA branch
    mmio.write32(AR_STA_ID1, id1);

    // Single-BSS station: every BSSID bit matters (`ath/hw.c:88-117`).
    mmio.write32(AR_BSSMSKL, 0xFFFF_FFFF);
    mmio.write32(AR_BSSMSKU, 0x0000_FFFF);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::MockMmio;

    #[test]
    fn writes_sta_id0_as_le32_of_mac_and_id1_with_sta_bits() {
        let mut mmio = MockMmio::default();
        let mac = [0x00, 0x19, 0xE3, 0x39, 0xF4, 0xA2];
        program_station_mac(&mut mmio, &mac, false);

        // `ath/hw.c:123`: AR_STA_ID0 = le32(mac[0..4]).
        assert!(
            mmio.writes()
                .contains(&(AR_STA_ID0, u32::from_le_bytes([0x00, 0x19, 0xE3, 0x39])))
        );
        // `ath/hw.c:124-126`: low 16 bits = le16(mac[4..6]), high bits set.
        let id1 = mmio
            .writes()
            .iter()
            .find(|(r, _)| *r == AR_STA_ID1)
            .map(|(_, v)| *v)
            .unwrap();
        assert_eq!(id1 & AR_STA_ID1_SADH_MASK, 0xA2F4);
        assert_eq!(id1 & STA_ID1_HIGH_STA, STA_ID1_HIGH_STA);
        assert_eq!(id1 & (AR_STA_ID1_STA_AP | AR_STA_ID1_ADHOC), 0);
        // BSSID mask all ones (`ath/hw.c:128-129` + station mode).
        assert!(mmio.writes().contains(&(AR_BSSMSKL, 0xFFFF_FFFF)));
        assert!(mmio.writes().contains(&(AR_BSSMSKU, 0x0000_FFFF)));
    }

    #[test]
    fn preserves_base_rate_11b_when_asked() {
        let mut mmio = MockMmio::default();
        mmio.set_reg(AR_STA_ID1, AR_STA_ID1_BASE_RATE_11B | 0x1234);
        program_station_mac(&mut mmio, &[0; 6], true);
        let id1 = mmio
            .writes()
            .iter()
            .find(|(r, _)| *r == AR_STA_ID1)
            .map(|(_, v)| *v)
            .unwrap();
        assert_eq!(id1 & AR_STA_ID1_BASE_RATE_11B, AR_STA_ID1_BASE_RATE_11B);
        assert_eq!(id1 & AR_STA_ID1_SADH_MASK, 0); // mac[4..6] = 0

        let mut mmio = MockMmio::default();
        mmio.set_reg(AR_STA_ID1, AR_STA_ID1_BASE_RATE_11B | 0x1234);
        program_station_mac(&mut mmio, &[0; 6], false);
        let id1 = mmio
            .writes()
            .iter()
            .find(|(r, _)| *r == AR_STA_ID1)
            .map(|(_, v)| *v)
            .unwrap();
        assert_eq!(id1 & AR_STA_ID1_BASE_RATE_11B, 0);
    }
}
