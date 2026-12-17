//! Register offsets, bit fields and SREV decoding for the AR5418.
//!
//! Every constant cites Linux v6.6 ath9k (`reg.h` / `phy.h` / `ath/reg.h`
//! line numbers). AR5418 = AR5416 family; both SREV variants (`0xC` PCIe,
//! `0xD` PCI) are accepted, other revisions are rejected.

use core::fmt;

/// `AR_SREV` (`reg.h:753`) — chip revision register.
pub const AR_SREV: u32 = 0x4020;
/// `AR_SREV_ID` mask (`reg.h:757`) — low byte holds version/revision.
pub const AR_SREV_ID: u32 = 0x0000_00FF;
/// `AR_SREV_VERSION` mask (`reg.h:759`).
pub const AR_SREV_VERSION: u32 = 0x0000_00F0;
/// `AR_SREV_VERSION_S` (`reg.h:760`).
pub const AR_SREV_VERSION_SHIFT: u32 = 4;
/// `AR_SREV_REVISION` mask (`reg.h:761`).
pub const AR_SREV_REVISION: u32 = 0x0000_0007;

/// `AR_SREV_VERSION2` (`reg.h:764`) — new-format version field.
pub const AR_SREV_VERSION2: u32 = 0xFFFC_0000;
/// `AR_SREV_VERSION2_S` (`reg.h:765`).
pub const AR_SREV_VERSION2_SHIFT: u32 = 18;
/// `AR_SREV_TYPE2_HOST_MODE` (`reg.h:769`) — 1 means non-PCIe.
pub const AR_SREV_TYPE2_HOST_MODE: u32 = 0x0000_2000;
/// `AR_SREV_REVISION2` (`reg.h:770`).
pub const AR_SREV_REVISION2: u32 = 0x0000_0F00;
/// `AR_SREV_REVISION2_S` (`reg.h:771`).
pub const AR_SREV_REVISION2_SHIFT: u32 = 8;

/// `AR_SREV_VERSION_5416_PCIE` (`reg.h:774`) — AR5418 (PCIe).
pub const SREV_VERSION_5416_PCIE: u16 = 0xC;
/// `AR_SREV_VERSION_5416_PCI` (`reg.h:773`) — AR5416 PCI sibling.
pub const SREV_VERSION_5416_PCI: u16 = 0xD;
/// `AR_SREV_REVISION_5416_10` (`reg.h:775`).
pub const SREV_REVISION_5416_10: u8 = 0;
/// `AR_SREV_REVISION_5416_20` (`reg.h:776`).
pub const SREV_REVISION_5416_20: u8 = 1;
/// `AR_SREV_REVISION_5416_22` (`reg.h:777`).
pub const SREV_REVISION_5416_22: u8 = 2;

/// `AR_RC` (`reg.h:697`) — host-bridge control.
pub const AR_RC: u32 = 0x4000;
/// `AR_RC_AHB` (`reg.h:698`).
pub const AR_RC_AHB: u32 = 0x0000_0001;
/// `AR_RC_HOSTIF` (`reg.h:700`).
pub const AR_RC_HOSTIF: u32 = 0x0000_0100;

/// `AR_RTC_RC` (`reg.h:1342`) — reset-control state.
pub const AR_RTC_RC: u32 = 0x7000;
/// `AR_RTC_RC_M` (`reg.h:1344`) — reset bits being applied.
pub const AR_RTC_RC_M: u32 = 0x0000_0003;
/// `AR_RTC_RC_MAC_WARM` (`reg.h:1345`).
pub const AR_RTC_RC_MAC_WARM: u32 = 0x0000_0001;
/// `AR_RTC_RC_MAC_COLD` (`reg.h:1346`).
pub const AR_RTC_RC_MAC_COLD: u32 = 0x0000_0002;
/// `AR_RTC_RC_COLD_RESET` (`reg.h:1347`).
pub const AR_RTC_RC_COLD_RESET: u32 = 0x0000_0004;
/// `AR_RTC_RC_WARM_RESET` (`reg.h:1348`).
pub const AR_RTC_RC_WARM_RESET: u32 = 0x0000_0008;

/// `AR_RTC_RESET` (`reg.h:1381`).
pub const AR_RTC_RESET: u32 = 0x7040;
/// `AR_RTC_RESET_EN` (`reg.h:1383`).
pub const AR_RTC_RESET_EN: u32 = 0x0000_0001;
/// `AR_RTC_STATUS` (`reg.h:1385`).
pub const AR_RTC_STATUS: u32 = 0x7044;
/// `AR_RTC_STATUS_M` (`reg.h:1388`).
pub const AR_RTC_STATUS_M: u32 = 0x0000_000F;
/// `AR_RTC_STATUS_SHUTDOWN` (`reg.h:1393`).
pub const AR_RTC_STATUS_SHUTDOWN: u32 = 0x0000_0001;
/// `AR_RTC_STATUS_ON` (`reg.h:1394`).
pub const AR_RTC_STATUS_ON: u32 = 0x0000_0002;
/// `AR_RTC_STATUS_SLEEP` (`reg.h:1395`).
pub const AR_RTC_STATUS_SLEEP: u32 = 0x0000_0004;
/// `AR_RTC_STATUS_WAKEUP` (`reg.h:1396`).
pub const AR_RTC_STATUS_WAKEUP: u32 = 0x0000_0008;
/// `AR_RTC_FORCE_WAKE` (`reg.h:1403`).
pub const AR_RTC_FORCE_WAKE: u32 = 0x704C;
/// `AR_RTC_FORCE_WAKE_EN` (`reg.h:1405`).
pub const AR_RTC_FORCE_WAKE_EN: u32 = 0x0000_0001;
/// `AR_RTC_FORCE_WAKE_ON_INT` (`reg.h:1406`).
pub const AR_RTC_FORCE_WAKE_ON_INT: u32 = 0x0000_0002;

/// `AR_IER` (`reg.h:54`).
pub const AR_IER: u32 = 0x0024;
/// `AR_IER_ENABLE` (`reg.h:55`).
pub const AR_IER_ENABLE: u32 = 0x0000_0001;
/// `AR_IER_DISABLE` (`reg.h:56`).
pub const AR_IER_DISABLE: u32 = 0x0000_0000;

/// `AR_ISR` (`reg.h:179`) — raw interrupt status; write-1-to-clear.
pub const AR_ISR: u32 = 0x0080;
/// `AR_ISR_RXOK` (`reg.h:180`).
pub const AR_ISR_RXOK: u32 = 0x0000_0001;
/// `AR_ISR_RXDESC` (`reg.h:181`).
pub const AR_ISR_RXDESC: u32 = 0x0000_0002;
/// `AR_ISR_RXERR` (`reg.h:184`).
pub const AR_ISR_RXERR: u32 = 0x0000_0004;
/// `AR_ISR_RXORN` (`reg.h:187`).
pub const AR_ISR_RXORN: u32 = 0x0000_0020;
/// `AR_ISR_TXOK` (`reg.h:188`).
pub const AR_ISR_TXOK: u32 = 0x0000_0040;
/// `AR_ISR_TXDESC` (`reg.h:189`).
pub const AR_ISR_TXDESC: u32 = 0x0000_0080;
/// `AR_ISR_TXERR` (`reg.h:190`).
pub const AR_ISR_TXERR: u32 = 0x0000_0100;
/// `AR_ISR_TXURN` (`reg.h:193`).
pub const AR_ISR_TXURN: u32 = 0x0000_0800;
/// `AR_ISR_BCNMISC` (`reg.h:203`, shares `AR_ISR_TIM` `reg.h:204`).
pub const AR_ISR_BCNMISC: u32 = 0x0080_0000;
/// `AR_ISR_MIB` (`reg.h:194`).
pub const AR_ISR_MIB: u32 = 0x0000_1000;

/// `AR_IMR` (`reg.h:266`) — interrupt mask; same bit layout as `AR_ISR`.
pub const AR_IMR: u32 = 0x00A0;
/// `AR_IMR_RXOK` (`reg.h:267`).
pub const AR_IMR_RXOK: u32 = AR_ISR_RXOK;
/// `AR_IMR_RXDESC` (`reg.h:268`).
pub const AR_IMR_RXDESC: u32 = AR_ISR_RXDESC;
/// `AR_IMR_RXERR` (`reg.h:271`).
pub const AR_IMR_RXERR: u32 = AR_ISR_RXERR;
/// `AR_IMR_RXORN` (`reg.h:274`).
pub const AR_IMR_RXORN: u32 = AR_ISR_RXORN;
/// `AR_IMR_TXOK` (`reg.h:275`).
pub const AR_IMR_TXOK: u32 = AR_ISR_TXOK;
/// `AR_IMR_TXERR` (`reg.h:276`).
pub const AR_IMR_TXERR: u32 = AR_ISR_TXERR;
/// `AR_IMR_TXURN` (`reg.h:280`).
pub const AR_IMR_TXURN: u32 = AR_ISR_TXURN;
/// `AR_IMR_BCNMISC` (`reg.h:290`).
pub const AR_IMR_BCNMISC: u32 = AR_ISR_BCNMISC;

/// `AR_INTR_SYNC_CAUSE` (`reg.h:1041`, AR5416/non-9340 value).
pub const AR_INTR_SYNC_CAUSE: u32 = 0x4028;
/// `AR_INTR_SYNC_ENABLE` (`reg.h:1045`).
pub const AR_INTR_SYNC_ENABLE: u32 = 0x402C;
/// `AR_INTR_SYNC_MASK` (`reg.h:1093`).
pub const AR_INTR_SYNC_MASK: u32 = 0x4034;
/// `AR_INTR_ASYNC_CAUSE` (`reg.h:1098`).
pub const AR_INTR_ASYNC_CAUSE: u32 = 0x4038;
/// `AR_INTR_ASYNC_MASK` (`reg.h:1087`).
pub const AR_INTR_ASYNC_MASK: u32 = 0x4030;
/// `AR_INTR_ASYNC_ENABLE` (`reg.h:1108`).
pub const AR_INTR_ASYNC_ENABLE: u32 = 0x403C;
/// `AR_INTR_MAC_IRQ` (`reg.h:1034`).
pub const AR_INTR_MAC_IRQ: u32 = 0x0000_0002;
/// `AR_INTR_ASYNC_MASK_MCI` (`reg.h:1090`).
pub const AR_INTR_ASYNC_MASK_MCI: u32 = 0x0000_0080;
/// `AR_INTR_SPURIOUS` (`reg.h:1038`).
pub const AR_INTR_SPURIOUS: u32 = 0xFFFF_FFFF;
/// `AR_INTR_SYNC_HOST1_FATAL` (`reg.h:1055`).
pub const AR_INTR_SYNC_HOST1_FATAL: u32 = 0x0000_0020;
/// `AR_INTR_SYNC_HOST1_PERR` (`reg.h:1056`).
pub const AR_INTR_SYNC_HOST1_PERR: u32 = 0x0000_0040;
/// `AR_INTR_SYNC_RADM_CPL_EP` (`reg.h:1058`).
pub const AR_INTR_SYNC_RADM_CPL_EP: u32 = 0x0000_0100;
/// `AR_INTR_SYNC_RADM_CPL_DLLP_ABORT` (`reg.h:1059`).
pub const AR_INTR_SYNC_RADM_CPL_DLLP_ABORT: u32 = 0x0000_0200;
/// `AR_INTR_SYNC_RADM_CPL_TLP_ABORT` (`reg.h:1060`).
pub const AR_INTR_SYNC_RADM_CPL_TLP_ABORT: u32 = 0x0000_0400;
/// `AR_INTR_SYNC_RADM_CPL_ECRC_ERR` (`reg.h:1061`).
pub const AR_INTR_SYNC_RADM_CPL_ECRC_ERR: u32 = 0x0000_0800;
/// `AR_INTR_SYNC_RADM_CPL_TIMEOUT` (`reg.h:1062`).
pub const AR_INTR_SYNC_RADM_CPL_TIMEOUT: u32 = 0x0000_1000;
/// `AR_INTR_SYNC_LOCAL_TIMEOUT` (`reg.h:1063`).
pub const AR_INTR_SYNC_LOCAL_TIMEOUT: u32 = 0x0000_2000;
/// `AR_INTR_SYNC_MAC_SLEEP_ACCESS` (`reg.h:1071` line, value 0x00020000).
pub const AR_INTR_SYNC_MAC_SLEEP_ACCESS: u32 = 0x0002_0000;
/// `AR_INTR_SYNC_DEFAULT` (`reg.h:1071-1080`): the sync causes upstream
/// enables and acks by default — `mac.c:809-836` programs both
/// `AR_INTR_SYNC_ENABLE` and `AR_INTR_SYNC_MASK` with it and
/// `ar9002_mac.c:50-51,199-205` masks and acks the cause register with it.
/// Not a fatal-only mask: only `HOST1_FATAL`/`HOST1_PERR`/`RADM_CPL_TIMEOUT`
/// map to `ATH9K_INT_FATAL` (`ar9002_mac.c:176-198`); `LOCAL_TIMEOUT` is
/// only logged and the remaining bits are acked without a reset.
pub const AR_INTR_SYNC_DEFAULT: u32 = AR_INTR_SYNC_HOST1_FATAL
    | AR_INTR_SYNC_HOST1_PERR
    | AR_INTR_SYNC_RADM_CPL_EP
    | AR_INTR_SYNC_RADM_CPL_DLLP_ABORT
    | AR_INTR_SYNC_RADM_CPL_TLP_ABORT
    | AR_INTR_SYNC_RADM_CPL_ECRC_ERR
    | AR_INTR_SYNC_RADM_CPL_TIMEOUT
    | AR_INTR_SYNC_LOCAL_TIMEOUT
    | AR_INTR_SYNC_MAC_SLEEP_ACCESS;

/// `AR_STA_ID0` (`ath/reg.h:26` — shared MAC register, not ath9k/reg.h).
pub const AR_STA_ID0: u32 = 0x8000;
/// `AR_STA_ID1` (`ath/reg.h:27` — shared MAC register, not ath9k/reg.h).
pub const AR_STA_ID1: u32 = 0x8004;
/// `AR_STA_ID1_SADH_MASK` (`ath/reg.h:28`) — low 16 bits of STA_ID1 are the
/// second half of the MAC address.
pub const AR_STA_ID1_SADH_MASK: u32 = 0x0000_FFFF;
/// `AR_STA_ID1_PWR_SAV` (`reg.h:1621`).
pub const AR_STA_ID1_PWR_SAV: u32 = 0x0004_0000;
/// `AR_STA_ID1_STA_AP` (`reg.h:1619`).
pub const AR_STA_ID1_STA_AP: u32 = 0x0001_0000;
/// `AR_STA_ID1_ADHOC` (`reg.h:1620`).
pub const AR_STA_ID1_ADHOC: u32 = 0x0002_0000;
/// `AR_STA_ID1_RTS_USE_DEF` (`reg.h:1627`).
pub const AR_STA_ID1_RTS_USE_DEF: u32 = 0x0080_0000;
/// `AR_STA_ID1_BASE_RATE_11B` (`reg.h:1629`).
pub const AR_STA_ID1_BASE_RATE_11B: u32 = 0x0200_0000;
/// `AR_STA_ID1_CRPT_MIC_ENABLE` (`reg.h:1631`).
pub const AR_STA_ID1_CRPT_MIC_ENABLE: u32 = 0x0800_0000;
/// `AR_STA_ID1_KSRCH_MODE` (`reg.h:1632`).
pub const AR_STA_ID1_KSRCH_MODE: u32 = 0x1000_0000;
/// `AR_STA_ID1_MCAST_KSRCH` (`reg.h:1635`).
pub const AR_STA_ID1_MCAST_KSRCH: u32 = 0x8000_0000;
/// `AR_BSSMSKL` (`ath/reg.h:31`).
pub const AR_BSSMSKL: u32 = 0x80E0;
/// `AR_BSSMSKU` (`ath/reg.h:32`).
pub const AR_BSSMSKU: u32 = 0x80E4;

/// `AR_PHY_CHIP_ID` (`phy.h:43`) — PHY revision register read after wake.
pub const AR_PHY_CHIP_ID: u32 = 0x9818;

/// `AR5416_EEPROM_OFFSET` (`eeprom.h:68`) — EEPROM MMIO window base.
pub const AR_EEPROM_OFFSET: u32 = 0x2000;
/// `AR5416_EEPROM_S` (`eeprom.h:67`) — word-offset shift.
pub const AR_EEPROM_S: u32 = 2;
/// `AR_EEPROM_STATUS_DATA` (`reg.h:1250`, non-9300 value).
pub const AR_EEPROM_STATUS_DATA: u32 = 0x407C;
/// `AR_EEPROM_STATUS_DATA_VAL` (`reg.h:1252`).
pub const AR_EEPROM_STATUS_DATA_VAL: u32 = 0x0000_FFFF;
/// `AR_EEPROM_STATUS_DATA_BUSY` (`reg.h:1254`).
pub const AR_EEPROM_STATUS_DATA_BUSY: u32 = 0x0001_0000;
/// `AR_EEPROM_STATUS_DATA_PROT_ACCESS` (`reg.h:1256`).
pub const AR_EEPROM_STATUS_DATA_PROT_ACCESS: u32 = 0x0004_0000;
/// `AR_EEPROM_STATUS_DATA_ABSENT_ACCESS` (`reg.h:1257`).
pub const AR_EEPROM_STATUS_DATA_ABSENT_ACCESS: u32 = 0x0008_0000;
/// `AR5416_EEPROM_MAGIC` (`eeprom.h:40`).
pub const AR_EEPROM_MAGIC: u16 = 0xA55A;
/// Byte-swapped magic form, seen when the EEPROM stores words big-endian
/// (`eeprom.c:179`).
pub const AR_EEPROM_MAGIC_SWAPPED: u16 = 0x5AA5;
/// `AR5416_EEPROM_MAGIC_OFFSET` (`eeprom.h:66`).
pub const AR_EEPROM_MAGIC_OFFSET: u16 = 0x0;
/// Def-EEPROM start word (`eeprom_def.c:101`).
pub const AR_EEPROM_DEF_START: u16 = 0x100;
/// `AR5416_EEPROM_MAX` (`eeprom.h:69`).
pub const AR_EEPROM_MAX: u16 = 0xAE0;
/// `SIZE_EEPROM_DEF` = `sizeof(ar5416_eeprom_def)/2` (`eeprom_def.c:95`),
/// 3256 packed bytes / 2 = 1628 words. Cap for checksum length clamping
/// (`eeprom_def.c:281`).
pub const DEF_EEPROM_WORDS_MAX: u16 = 1628;
/// `AH_TIME_QUANTUM` (`hw.h:179`) — 10 µs poll step.
pub const AH_TIME_QUANTUM_US: u32 = 10;
/// `AH_WAIT_TIMEOUT` (`hw.h:177`) — 100 ms default deadline.
pub const AH_WAIT_TIMEOUT_US: u32 = 100_000;
/// `POWER_UP_TIME` (`hw.h:181`) — RTC wake deadline, 10 ms.
pub const POWER_UP_TIME_US: u32 = 10_000;

// ---------------------------------------------------------------------------
// F2 RX path. All values from Linux v6.6 `ath9k/reg.h`, `ath9k/mac.h` and
// `ath9k/ar9002_mac.c`; line numbers are exact for the pinned files.
// ---------------------------------------------------------------------------

/// `AR_CR` (`reg.h:22`) — MAC control/status.
pub const AR_CR: u32 = 0x0008;
/// `AR_CR_RXE` for pre-9300 MACs (`reg.h:23`; AR5416 value is `0x4`).
pub const AR_CR_RXE: u32 = 0x0000_0004;
/// `AR_CR_RXD` (`reg.h:24`) — writing this disables RX; the MAC clears
/// `AR_CR_RXE` itself (`ath9k_hw_stopdmarecv`, `mac.c:706-712`).
pub const AR_CR_RXD: u32 = 0x0000_0020;
/// `AR_RXDP` (`reg.h:27`) — RX descriptor pointer.
pub const AR_RXDP: u32 = 0x000C;
/// `AR_RXCFG` (`reg.h:99`).
pub const AR_RXCFG: u32 = 0x0034;
/// `AR_RXCFG_ZLFDMA` (`reg.h:101`) — cleared by
/// `ath9k_hw_setrxfilter` when no PHY-error filter is requested
/// (`hw.c:2899-2910`).
pub const AR_RXCFG_ZLFDMA: u32 = 0x0000_0010;
/// `AR_RXCFG_DMASZ_MASK` (`reg.h:102`).
pub const AR_RXCFG_DMASZ_MASK: u32 = 0x0000_0007;
/// `AR_RXCFG_DMASZ_128B` (`reg.h:108`) — value programmed by
/// `ath9k_hw_set_dma` (`hw.c:1192`).
pub const AR_RXCFG_DMASZ_128B: u32 = 5;
/// `AR_PHY_ERR` (`reg.h:1816`) — written to zero by
/// `ath9k_hw_setrxfilter` when `ATH9K_RX_FILTER_PHYERR` is not requested
/// (`hw.c:2896-2902`).
pub const AR_PHY_ERR: u32 = 0x810C;
/// `AR_PHY_ERR_1` (`reg.h:1853`) — OFDM PHY error counter.
pub const AR_PHY_ERR_1: u32 = 0x812C;
/// `AR_PHY_ERR_1_COUNT` (`reg.h:1854`) — mask for OFDM PHY error count.
pub const AR_PHY_ERR_1_COUNT: u32 = 0x00FF_FFFF;
/// `AR_PHY_ERR_MASK_1` (`reg.h:1855`) — OFDM PHY error mask.
pub const AR_PHY_ERR_MASK_1: u32 = 0x8130;
/// `AR_PHY_ERR_2` (`reg.h:1857`) — CCK PHY error counter.
pub const AR_PHY_ERR_2: u32 = 0x8134;
/// `AR_PHY_ERR_2_COUNT` (`reg.h:1858`) — mask for CCK PHY error count.
pub const AR_PHY_ERR_2_COUNT: u32 = 0x00FF_FFFF;
/// `AR_PHY_ERR_MASK_2` (`reg.h:1859`) — CCK PHY error mask.
pub const AR_PHY_ERR_MASK_2: u32 = 0x8138;
/// `AR_PHY_ERR_OFDM_TIMING` (`reg.h:1820`) — OFDM timing error bit.
pub const AR_PHY_ERR_OFDM_TIMING: u32 = 0x0002_0000;
/// `AR_PHY_ERR_CCK_TIMING` (`reg.h:1821`) — CCK timing error bit.
pub const AR_PHY_ERR_CCK_TIMING: u32 = 0x0200_0000;
/// `AR_FILT_OFDM` (`reg.h:1847`) — OFDM filter register.
pub const AR_FILT_OFDM: u32 = 0x8124;
/// `AR_FILT_OFDM_COUNT` (`reg.h:1848`) — OFDM filter count mask.
pub const AR_FILT_OFDM_COUNT: u32 = 0x00FF_FFFF;
/// `AR_FILT_CCK` (`reg.h:1850`) — CCK filter register.
pub const AR_FILT_CCK: u32 = 0x8128;
/// `AR_FILT_CCK_COUNT` (`reg.h:1851`) — CCK filter count mask.
pub const AR_FILT_CCK_COUNT: u32 = 0x00FF_FFFF;
/// `AR_MIBC` (`reg.h:40` ath/reg.h) — MIB control register.
pub const AR_MIBC: u32 = 0x0040;
/// `AR_MIBC_COW` (`reg.h:41` ath/reg.h) — counter overflow wrap.
pub const AR_MIBC_COW: u32 = 0x0000_0001;
/// `AR_MIBC_FMC` (`reg.h:42` ath/reg.h) — freeze MIB counters.
pub const AR_MIBC_FMC: u32 = 0x0000_0002;
/// `AR_MIBC_CMC` (`reg.h:43` ath/reg.h) — clear MIB counters.
pub const AR_MIBC_CMC: u32 = 0x0000_0004;
/// `AR_MIBC_MCS` (`reg.h:44` ath/reg.h) — MIB counter strobe.
pub const AR_MIBC_MCS: u32 = 0x0000_0008;
/// `AR_CCCNT` (`reg.h:49` ath/reg.h) — cycle counter.
pub const AR_CCCNT: u32 = 0x80F8;
/// `AR_RCCNT` (`reg.h:48` ath/reg.h) — receive cycle counter.
pub const AR_RCCNT: u32 = 0x80F4;
/// `AR_RFCNT` (`reg.h:47` ath/reg.h) — receive frame counter.
pub const AR_RFCNT: u32 = 0x80F0;
/// `AR_TFCNT` (`reg.h:46` ath/reg.h) — transmit frame counter.
pub const AR_TFCNT: u32 = 0x80EC;
/// `AR_RTS_OK` (`reg.h:1767`) — RTS success counter.
pub const AR_RTS_OK: u32 = 0x8088;
/// `AR_RTS_FAIL` (`reg.h:1768`) — RTS failure counter.
pub const AR_RTS_FAIL: u32 = 0x808C;
/// `AR_ACK_FAIL` (`reg.h:1769`) — ACK failure counter.
pub const AR_ACK_FAIL: u32 = 0x8090;
/// `AR_FCS_FAIL` (`reg.h:1770`) — FCS failure counter.
pub const AR_FCS_FAIL: u32 = 0x8094;
/// `AR_BEACON_CNT` (`reg.h:1771`) — beacon counter.
pub const AR_BEACON_CNT: u32 = 0x8098;
/// `AR_RX_FILTER` (`reg.h:1675`) — PCU receive filter.
pub const AR_RX_FILTER: u32 = 0x803C;
/// `ATH9K_RX_FILTER_UCAST` (`mac.h:643`).
pub const AR_RX_FILTER_UCAST: u32 = 0x0000_0001;
/// `ATH9K_RX_FILTER_MCAST` (`mac.h:644`).
pub const AR_RX_FILTER_MCAST: u32 = 0x0000_0002;
/// `ATH9K_RX_FILTER_BCAST` (`mac.h:645`).
pub const AR_RX_FILTER_BCAST: u32 = 0x0000_0004;
/// `ATH9K_RX_FILTER_CONTROL` (`mac.h:646`).
pub const AR_RX_FILTER_CONTROL: u32 = 0x0000_0008;
/// `ATH9K_RX_FILTER_BEACON` (`mac.h:647`).
pub const AR_RX_FILTER_BEACON: u32 = 0x0000_0010;
/// `ATH9K_RX_FILTER_PROM` (`mac.h:645`) — promiscuous (monitor mode).
pub const AR_RX_FILTER_PROM: u32 = 0x0000_0020;
/// `ATH9K_RX_FILTER_PROBEREQ` (`mac.h:649`).
pub const AR_RX_FILTER_PROBEREQ: u32 = 0x0000_0080;
/// `ATH9K_RX_FILTER_PHYERR` (`mac.h:650`).
pub const AR_RX_FILTER_PHYERR: u32 = 0x0000_0100;
/// `AR_DIAG_SW` (`reg.h:1689`) — MAC diagnostic switches.
pub const AR_DIAG_SW: u32 = 0x8048;
/// `AR_DIAG_RX_DIS` (`reg.h:1695`) — block the RX block.
pub const AR_DIAG_RX_DIS: u32 = 0x0000_0020;
/// `AR_DIAG_RX_ABORT` (`reg.h:1711`) — force an RX abort.
pub const AR_DIAG_RX_ABORT: u32 = 0x0200_0000;
/// `AR_OBS_BUS_1` (`reg.h:1745`) — MAC observation bus.
pub const AR_OBS_BUS_1: u32 = 0x806C;
/// `AR_OBS_BUS_1_RX_STATE` (`reg.h:1760`).
pub const AR_OBS_BUS_1_RX_STATE: u32 = 0x01F0_0000;
/// `AR_OBS_BUS_1_RX_STATE_S` (`reg.h:1761`).
pub const AR_OBS_BUS_1_RX_STATE_S: u32 = 20;
/// `AR_MACMISC` (`reg.h:128`) — MAC miscellaneous register.
pub const AR_MACMISC: u32 = 0x0058;
/// `AR_MACMISC_DMA_OBS_LINE_8` (`reg.h:140`) — DMA observation bus line.
pub const AR_MACMISC_DMA_OBS_LINE_8: u32 = 8;
/// `AR_MACMISC_DMA_OBS_S` (`reg.h:131`) — shift of the DMA observation line.
pub const AR_MACMISC_DMA_OBS_S: u32 = 5;
/// `AR_MACMISC_MISC_OBS_BUS_1` (`reg.h:147`) — MAC observation bus 1.
pub const AR_MACMISC_MISC_OBS_BUS_1: u32 = 1;
/// `AR_MACMISC_MISC_OBS_BUS_MSB_S` (`reg.h:146`) — shift of the MAC
/// observation bus selector.
pub const AR_MACMISC_MISC_OBS_BUS_MSB_S: u32 = 15;
/// Value `ath9k_hw_stopdmarecv` writes to `AR_MACMISC` to enable access to
/// the DMA and MAC observation buses (`mac.c:700-704`).
pub const AR_MACMISC_OBS_ENABLE: u32 = (AR_MACMISC_DMA_OBS_LINE_8 << AR_MACMISC_DMA_OBS_S)
    | (AR_MACMISC_MISC_OBS_BUS_1 << AR_MACMISC_MISC_OBS_BUS_MSB_S);

/// `AR_RxIntrReq` (`mac.h:519`) — request an interrupt for this descriptor,
/// bit 13 of `ds_ctl1` (`ath9k_hw_setuprxdesc`, `ar9002_mac.c:412-413`).
/// Set by `RxConfig::interrupt`; clear by default (polled RX).
pub const AR_RX_INTR_REQ: u32 = 0x0000_2000;

/// `AR_DMADBG_7` (`reg.h:366`) — DMA debug register 7. While the MAC is
/// wedged, the MAC status field (bits 10:4) reads `0x1c0`
/// (`mac.c:713-721`).
pub const AR_DMADBG_7: u32 = 0x00fc;
/// MAC status field mask in `AR_DMADBG_7` (bits 10:4, `mac.c:713`).
pub const AR_MC_STATUS: u32 = 0x0000_07F0;
/// Stuck MAC status value: `mac_status == 0x1c0` (`mac.c:713-715`).
pub const AR_MC_STATUS_STUCK: u32 = 0x1C0;
/// `AR_BufLen` (`ar9002_mac.c:20`) — RX buffer length field in `ds_ctl1`
/// (`ath9k_hw_setuprxdesc`, `ar9002_mac.c:406-417`).
pub const AR_BUF_LEN: u32 = 0x0000_0FFF;

/// RX descriptor word indices for the AR5416 non-EDMA layout
/// (`struct ar5416_desc`, `mac.h:276-305`): four control words then nine
/// receive-status words.
pub const RX_DESC_LINK: usize = 0;
/// `ds_data` — packet buffer physical address (`mac.h:278`).
pub const RX_DESC_DATA: usize = 1;
/// `ds_ctl0` (`mac.h:279`).
pub const RX_DESC_CTL0: usize = 2;
/// `ds_ctl1` — buffer length / `AR_RxIntrReq` (`mac.h:280`).
pub const RX_DESC_CTL1: usize = 3;
/// `u.rx.status0` (`mac.h:293`) — rate and antenna RSSIs.
pub const RX_STATUS0: usize = 4;
/// `u.rx.status1` (`mac.h:294`) — `AR_DataLen` and `AR_RxMore`.
pub const RX_STATUS1: usize = 5;
/// `u.rx.status2` (`mac.h:295`) — 32-bit receive timestamp.
pub const RX_STATUS2: usize = 6;
/// `u.rx.status3` (`mac.h:296`) — antenna, GI and 20/40 flags.
pub const RX_STATUS3: usize = 7;
/// `u.rx.status4` (`mac.h:297`) — antenna 1 RSSIs and combined RSSI.
pub const RX_STATUS4: usize = 8;
/// `u.rx.status8` (`mac.h:301`) — `AR_RxDone` and error flags.
pub const RX_STATUS8: usize = 12;

/// `AR_DataLen` (`mac.h:532`) — received frame length, FCS included.
pub const AR_DATA_LEN: u32 = 0x0000_0FFF;
/// `AR_RxMore` (`mac.h:533`) — more fragments follow.
pub const AR_RX_MORE: u32 = 0x0000_1000;
/// `AR_RxRate` (`mac.h:528`) — rate index in bits 24..31 of status0.
pub const AR_RX_RATE: u32 = 0xFF00_0000;
/// `AR_RxRate_S` (`mac.h:529`).
pub const AR_RX_RATE_S: u32 = 24;
/// Rate indexes above this are invalid: only MCS16 is supported
/// (`ath9k_hw_rxprocdesc`, `mac.c:620-622`).
pub const AR_RX_RATE_INVALID: u8 = 0x90;
/// `AR_RxRSSICombined` (`mac.h:555`) — combined RSSI in bits 24..31 of
/// status4.
pub const AR_RX_RSSI_COMBINED: u32 = 0xFF00_0000;
/// `AR_RxRSSICombined_S` (`mac.h:556`).
pub const AR_RX_RSSI_COMBINED_S: u32 = 24;
/// `AR_RxRSSIAnt00` (`mac.h:522`) — chain-0 RSSI, bits 0..7 of status0.
pub const AR_RX_RSSI_ANT00: u32 = 0x0000_00FF;
/// `AR_RxRSSIAnt00_S` (`mac.h:523`).
pub const AR_RX_RSSI_ANT00_S: u32 = 0;
/// `AR_RxRSSIAnt01` (`mac.h:524`) — chain-1 RSSI, bits 8..15 of status0.
pub const AR_RX_RSSI_ANT01: u32 = 0x0000_FF00;
/// `AR_RxRSSIAnt01_S` (`mac.h:525`).
pub const AR_RX_RSSI_ANT01_S: u32 = 8;
/// `AR_RxRSSIAnt02` (`mac.h:526`) — chain-2 RSSI, bits 16..23 of status0.
pub const AR_RX_RSSI_ANT02: u32 = 0x00FF_0000;
/// `AR_RxRSSIAnt02_S` (`mac.h:527`).
pub const AR_RX_RSSI_ANT02_S: u32 = 16;
/// `AR_RxRSSIAnt10` (`mac.h:549`) — chain-0 RSSI, bits 0..7 of status4.
pub const AR_RX_RSSI_ANT10: u32 = 0x0000_00FF;
/// `AR_RxRSSIAnt10_S` (`mac.h:550`).
pub const AR_RX_RSSI_ANT10_S: u32 = 0;
/// `AR_RxRSSIAnt11` (`mac.h:551`) — chain-1 RSSI, bits 8..15 of status4.
pub const AR_RX_RSSI_ANT11: u32 = 0x0000_FF00;
/// `AR_RxRSSIAnt11_S` (`mac.h:552`).
pub const AR_RX_RSSI_ANT11_S: u32 = 8;
/// `AR_RxRSSIAnt12` (`mac.h:553`) — chain-2 RSSI, bits 16..23 of status4.
pub const AR_RX_RSSI_ANT12: u32 = 0x00FF_0000;
/// `AR_RxRSSIAnt12_S` (`mac.h:554`).
pub const AR_RX_RSSI_ANT12_S: u32 = 16;
/// `AR_RxDone` (`mac.h:562`) — descriptor complete.
pub const AR_RX_DONE: u32 = 0x0000_0001;
/// `AR_RxFrameOK` (`mac.h:563`) — frame passed CRC/decrypt checks.
pub const AR_RX_FRAME_OK: u32 = 0x0000_0002;
/// `AR_CRCErr` (`mac.h:564`).
pub const AR_RX_CRC_ERR: u32 = 0x0000_0004;
/// `AR_DecryptCRCErr` (`mac.h:565`).
pub const AR_RX_DECRYPT_CRC_ERR: u32 = 0x0000_0008;
/// `AR_PHYErr` (`mac.h:566`).
pub const AR_RX_PHY_ERR: u32 = 0x0000_0010;
/// `AR_MichaelErr` (`mac.h:567`).
pub const AR_RX_MICHAEL_ERR: u32 = 0x0000_0020;
/// `AR_PreDelimCRCErr` (`mac.h:568`).
pub const AR_RX_PRE_DELIM_CRC_ERR: u32 = 0x0000_0040;
/// `AR_PostDelimCRCErr` (`mac.h:577`).
pub const AR_RX_POST_DELIM_CRC_ERR: u32 = 0x0004_0000;
/// `AR_KeyMiss` (`mac.h:581`).
pub const AR_RX_KEY_MISS: u32 = 0x8000_0000;
/// `ATH9K_RSSI_BAD` (`hw.h:74`) — RSSI value used when the hardware could
/// not measure the signal (`mac.c:544-551`).
pub const ATH9K_RSSI_BAD: i8 = -128;
/// Mask of status8 bits that make a frame unusable (`mac.h:562-581`).
pub const AR_RX_ERRORS: u32 = AR_RX_CRC_ERR
    | AR_RX_DECRYPT_CRC_ERR
    | AR_RX_PHY_ERR
    | AR_RX_MICHAEL_ERR
    | AR_RX_PRE_DELIM_CRC_ERR
    | AR_RX_KEY_MISS;

// ---------------------------------------------------------------------------
// F2 PHY path. Values from Linux v6.6 ath9k `phy.h`, `ar9002_phy.h`,
// `reg.h` and `hw.h`.
// ---------------------------------------------------------------------------

/// `AR_PHY_BASE` (`phy.h:24`) — base of the PHY register window.
pub const AR_PHY_BASE: u32 = 0x9800;

/// `AR_PHY(n)` (`phy.h:25`) — PHY register `n` (word index).
pub const fn phy_reg(n: u32) -> u32 {
    AR_PHY_BASE + (n << 2)
}

/// `AR_PHY_TURBO` (`ar9002_phy.h:23`).
pub const AR_PHY_TURBO: u32 = 0x9804;
/// `AR_PHY_FC_DYN2040_EN` (`ar9002_phy.h:26`).
pub const AR_PHY_FC_DYN2040_EN: u32 = 0x0000_0004;
/// `AR_PHY_FC_DYN2040_PRI_CH` (`ar9002_phy.h:28`).
pub const AR_PHY_FC_DYN2040_PRI_CH: u32 = 0x0000_0010;
/// `AR_PHY_FC_HT_EN` (`ar9002_phy.h:31`).
pub const AR_PHY_FC_HT_EN: u32 = 0x0000_0040;
/// `AR_PHY_FC_SHORT_GI_40` (`ar9002_phy.h:32`).
pub const AR_PHY_FC_SHORT_GI_40: u32 = 0x0000_0080;
/// `AR_PHY_FC_WALSH` (`ar9002_phy.h:33`).
pub const AR_PHY_FC_WALSH: u32 = 0x0000_0100;
/// `AR_PHY_FC_SINGLE_HT_LTF1` (`ar9002_phy.h:34`).
pub const AR_PHY_FC_SINGLE_HT_LTF1: u32 = 0x0000_0200;
/// `AR_PHY_ACTIVE` (`ar9002_phy.h:50`).
pub const AR_PHY_ACTIVE: u32 = 0x981C;
/// `AR_PHY_ACTIVE_EN` (`ar9002_phy.h:51`).
pub const AR_PHY_ACTIVE_EN: u32 = 0x0000_0001;
/// `AR_PHY_ADC_SERIAL_CTL` (`ar9002_phy.h:75`).
pub const AR_PHY_ADC_SERIAL_CTL: u32 = 0x9830;
/// `AR_PHY_SEL_INTERNAL_ADDAC` (`ar9002_phy.h:76`).
pub const AR_PHY_SEL_INTERNAL_ADDAC: u32 = 0x0000_0000;
/// `AR_PHY_SEL_EXTERNAL_RADIO` (`ar9002_phy.h:77`).
pub const AR_PHY_SEL_EXTERNAL_RADIO: u32 = 0x0000_0001;
/// `AR_PHY_RX_DELAY` (`ar9002_phy.h:186`).
pub const AR_PHY_RX_DELAY: u32 = 0x9914;
/// `AR_PHY_RX_DELAY_DELAY` (`ar9002_phy.h:188`).
pub const AR_PHY_RX_DELAY_DELAY: u32 = 0x0000_3FFF;
/// `AR_PHY_RX_CHAINMASK` (`ar9002_phy.h:304`).
pub const AR_PHY_RX_CHAINMASK: u32 = 0x99A4;
/// `AR_PHY_CCK_TX_CTRL` (`ar9002_phy.h:413`).
pub const AR_PHY_CCK_TX_CTRL: u32 = 0xA204;
/// `AR_PHY_CCK_TX_CTRL_JAPAN` (`ar9002_phy.h:414`).
pub const AR_PHY_CCK_TX_CTRL_JAPAN: u32 = 0x0000_0010;
/// `AR_PHY_FIND_SIG` (`ar9002_phy.h:113`).
pub const AR_PHY_FIND_SIG: u32 = 0x9858;
/// `AR_PHY_FIND_SIG_FIRSTEP` (`ar9002_phy.h:114`).
pub const AR_PHY_FIND_SIG_FIRSTEP: u32 = 0x0003_F000;
/// `AR_PHY_FIND_SIG_FIRSTEP_S` (`ar9002_phy.h:115`).
pub const AR_PHY_FIND_SIG_FIRSTEP_S: u32 = 12;
/// `AR_PHY_CCK_DETECT` (`ar9002_phy.h:418`).
pub const AR_PHY_CCK_DETECT: u32 = 0xA208;
/// `AR_PHY_CCK_DETECT_WEAK_SIG_THR_CCK` (`ar9002_phy.h:419`).
pub const AR_PHY_CCK_DETECT_WEAK_SIG_THR_CCK: u32 = 0x0000_003F;
/// `AR_PHY_CCK_DETECT_WEAK_SIG_THR_CCK_S` (`ar9002_phy.h:420`).
pub const AR_PHY_CCK_DETECT_WEAK_SIG_THR_CCK_S: u32 = 0;
/// `AR_PHY_ANALOG_SWAP` (`ar9002_phy.h:540`).
pub const AR_PHY_ANALOG_SWAP: u32 = 0xA268;
/// `AR_PHY_SWAP_ALT_CHAIN` (`ar9002_phy.h:541`).
pub const AR_PHY_SWAP_ALT_CHAIN: u32 = 0x0000_0040;
/// `AR_PHY_CAL_CHAINMASK` (`ar9002_phy.h:563`).
pub const AR_PHY_CAL_CHAINMASK: u32 = 0xA39C;
/// `AR_PHY_MODE` (`ar9002_phy.h:401`).
pub const AR_PHY_MODE: u32 = 0xA200;
/// `AR_PHY_MODE_OFDM` (`ar9002_phy.h:410`).
pub const AR_PHY_MODE_OFDM: u32 = 0x00;
/// `AR_PHY_MODE_DYNAMIC` (`ar9002_phy.h:406`).
pub const AR_PHY_MODE_DYNAMIC: u32 = 0x04;
/// `AR_PHY_MODE_RF2GHZ` (`ar9002_phy.h:407`).
pub const AR_PHY_MODE_RF2GHZ: u32 = 0x02;
/// `AR_PHY_MODE_RF5GHZ` (`ar9002_phy.h:408`).
pub const AR_PHY_MODE_RF5GHZ: u32 = 0x00;
/// `AR9002_PHY_AGC_CONTROL` (`reg.h:2115`) — the AR5416 AGC control register.
pub const AR9002_PHY_AGC_CONTROL: u32 = 0x9860;
/// `AR_PHY_AGC_CONTROL_CAL` (`reg.h:2118`) — start the offset calibration.
pub const AR_PHY_AGC_CONTROL_CAL: u32 = 0x0000_0001;
/// `AR_SELFGEN_MASK` (`reg.h:2033`).
pub const AR_SELFGEN_MASK: u32 = 0x832C;
/// `AR_2040_MODE` (`reg.h:2027`).
pub const AR_2040_MODE: u32 = 0x8318;
/// `AR_2040_JOINED_RX_CLEAR` (`reg.h:2028`).
pub const AR_2040_JOINED_RX_CLEAR: u32 = 0x0000_0001;
/// `AR_GTXTO` (`reg.h:160`).
pub const AR_GTXTO: u32 = 0x0064;
/// `AR_GTXTO_TIMEOUT_LIMIT_S` (`reg.h:163`).
pub const AR_GTXTO_TIMEOUT_LIMIT_S: u32 = 16;
/// `AR_CST` (`reg.h:171`).
pub const AR_CST: u32 = 0x006C;
/// `AR_CST_TIMEOUT_LIMIT_S` (`reg.h:174`).
pub const AR_CST_TIMEOUT_LIMIT_S: u32 = 16;
/// `BASE_ACTIVATE_DELAY` (`hw.h:164`) — microseconds added to the synth
/// delay after `AR_PHY_ACTIVE` (`ar9002_phy.h:50`) is enabled
/// (`hw.c:97-108`).
pub const BASE_ACTIVATE_DELAY_US: u32 = 100;

/// `AR5416_EEP_MINOR_VER_2` (`eeprom.h:137`) — first revision with per-band
/// OB/DB calibration (`ar5008_phy.c:549`).
pub const AR5416_EEP_MINOR_VER_2: u16 = 2;

/// Decoded SREV identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacRevision {
    /// MAC version nibble (`AR_SREV_VERSION`) or 14-bit type2 version.
    pub version: u16,
    /// MAC revision bits (`AR_SREV_REVISION` or `AR_SREV_REVISION2`).
    pub revision: u8,
    /// True when the chip reports PCIe (type2 host-mode inverse / version `0xC`).
    pub pcie: bool,
    /// Raw SREV dword, kept for logging.
    pub raw: u32,
}

impl MacRevision {
    /// True for the AR5416 family (`AR_SREV_5416`, `reg.h:831`).
    pub const fn is_5416(self) -> bool {
        matches!(self.version, SREV_VERSION_5416_PCIE | SREV_VERSION_5416_PCI)
    }

    /// `AR_SREV_5416_22_OR_LATER` (`reg.h:832-835`): an AR5416 whose hardware
    /// revision is 2.2 or later.
    ///
    /// This is the *hardware* revision from `AR_SREV`, not the EEPROM version.
    /// It selects the unmodified ADDAC table (`ar9002_hw.c:81-97`).
    pub const fn is_5416_22_or_later(self) -> bool {
        self.is_5416() && self.revision >= SREV_REVISION_5416_22
    }
}

impl fmt::Display for MacRevision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#x}.{}", self.version, self.revision)
    }
}

/// Decode the SREV dword the way `ath9k_hw_read_revisions` does
/// (`hw.c:254-307`): all-ones means the BAR is not decoding; a low byte of
/// `0xff` selects the new type2 layout, otherwise the old nibble layout.
pub const fn decode_srev(raw: u32) -> Option<MacRevision> {
    if raw == u32::MAX {
        return None;
    }
    let val = raw & AR_SREV_ID;
    if val == 0xFF {
        let version = ((raw & AR_SREV_VERSION2) >> AR_SREV_VERSION2_SHIFT) as u16;
        let revision = ((raw & AR_SREV_REVISION2) >> AR_SREV_REVISION2_SHIFT) as u8;
        let pcie = raw & AR_SREV_TYPE2_HOST_MODE == 0;
        Some(MacRevision {
            version,
            revision,
            pcie,
            raw,
        })
    } else {
        let version = ((val & AR_SREV_VERSION) >> AR_SREV_VERSION_SHIFT) as u16;
        let revision = (val & AR_SREV_REVISION) as u8;
        let pcie = version == SREV_VERSION_5416_PCIE;
        Some(MacRevision {
            version,
            revision,
            pcie,
            raw,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_5416_pcie_old_format() {
        // AR5418: version 0xC, revision 2 (0xC2).
        let rev = decode_srev(0x0000_00C2).unwrap();
        assert_eq!(rev.version, SREV_VERSION_5416_PCIE);
        assert_eq!(rev.revision, SREV_REVISION_5416_22);
        assert!(rev.pcie);
        assert!(rev.is_5416());
        assert_eq!(std::format!("{rev}"), "0xc.2");
    }

    #[test]
    fn decodes_5416_pci_old_format() {
        let rev = decode_srev(0x0000_00D1).unwrap();
        assert_eq!(rev.version, SREV_VERSION_5416_PCI);
        assert_eq!(rev.revision, SREV_REVISION_5416_20);
        assert!(!rev.pcie);
        assert!(rev.is_5416());
    }

    #[test]
    fn decodes_type2_format() {
        // AR9280-style: version2 0x80, host-mode 0 (PCIe), revision2 1.
        let raw = (0x80u32 << AR_SREV_VERSION2_SHIFT) | (1u32 << AR_SREV_REVISION2_SHIFT) | 0xFF;
        let rev = decode_srev(raw).unwrap();
        assert_eq!(rev.version, 0x80);
        assert_eq!(rev.revision, 1);
        assert!(rev.pcie);
        assert!(!rev.is_5416());

        // Host-mode set -> not PCIe.
        let raw = raw | AR_SREV_TYPE2_HOST_MODE;
        let rev = decode_srev(raw).unwrap();
        assert!(!rev.pcie);
    }

    #[test]
    fn type2_version_keeps_high_bits() {
        // AR9300 family versions exceed 8 bits; must not truncate.
        let raw = (0x1C0u32 << AR_SREV_VERSION2_SHIFT) | 0xFF;
        let rev = decode_srev(raw).unwrap();
        assert_eq!(rev.version, 0x1C0);
        assert!(!rev.is_5416());
    }

    #[test]
    fn all_ones_is_failure() {
        assert!(decode_srev(u32::MAX).is_none());
    }
}
