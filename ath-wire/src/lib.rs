//! Pure, host-testable bring-up logic for the Atheros AR5418 Wi-Fi chip
//! (PCI `168c:0024`, class `0280`) in the from-scratch `reemplazo` kernel.
//!
//! F1 identifies the chip, resets it, reads the on-chip EEPROM, validates the
//! base header, extracts the MAC address and reports the supported
//! bands/channels. F2 adds the non-EDMA RX ring, descriptor status decoding,
//! 802.11 beacon/probe-response parsing and a fixed-capacity BSS cache, plus
//! the AR5416 PHY bring-up (static initvals, analog banks, channel tuning and
//! the AGC offset calibration). The crate contains no `unsafe` code and no
//! dependencies; the MMIO/PCI/DMA glue lives in the kernel, behind the
//! [`Mmio`], [`PciConfig`], [`Delay`] and [`RxDma`] traits.
//!
//! # Sources — no register here is remembered or invented
//!
//! Register and sequence truth comes from Linux v6.6 `ath9k`, fetched from
//! the pinned URLs below. Line numbers in `file.c:NNNN` comments refer to
//! exactly these files (SHA-256 prefixes shown):
//!
//! | file | SHA-256 | used for |
//! |---|---|---|
//! | `ath9k/reg.h` | `629a6df177d63b2a99202ab97a3641c488b5f1ac738f6f15612c7b4ebacebade` | SREV, RTC reset, EEPROM status, PCIe IDs |
//! | `ath9k/hw.c` | `8c3930144d5b8390e73d4b10855447143fb75daa36a14fdb84597f6328593817` | revision decode, reset/wake sequences, DMA burst/trigger, queue init |
//! | `ath9k/eeprom.h` | `b6bc5f1bffd56f5b8828d14635eac4846487ff6f2ef06344d474ac4c1c11b7b0` | magic, offsets, def base header |
//! | `ath9k/eeprom_def.c` | `b30a55af8531c9e3dd8c13280b1e8ebef08d650aa17f0a92478fbb2efd20d097` | def EEPROM read/checksum/MAC |
//! | `ath9k/eeprom.c` | `097a787babd59c38317fce0f4ad8462d3d62bf6cbdf05e23a271c61e261004ed` | magic swap, checksum, version |
//! | `ath9k/pci.c` | `c4213a730e09c01d0eefa7eab5533fc35c54cb1c879b5448c34f90843bc5763e` | PCI probe, EEPROM access |
//! | `ath9k/common-init.c` | `087a0d90d0918d1a3b012292958492e2dc33a1ad843eb20808489b584e90d888` | 2 GHz / 5 GHz channel tables, legacy rate codes |
//! | `ath9k/phy.h` | `edab45a51cfa37c1226a90d59d1f7474a65758802518b0d00f6e34fd93ddddf2` | `AR_PHY_CHIP_ID` |
//! | `ath9k/mac.h` | `0d4c129e6e49a04962ac583928c5ab53efbf50f40f77f3856f16617ed2e2cad9` | RX/TX descriptor layout, status bits, RX/TX filter bits |
//! | `ath9k/mac.c` | `58267e6ca24c00e4fe0b15bdbbbe9b708c0a8e5dc9a1865f3e94a64225df3b9f` | RX/TX abort/stop, descriptor status decode, queue reset |
//! | `ath9k/ar9002_mac.c` | `abae5a5e8b717d8110cb95406641a56f0148aa24a4a1264665f96e44ff20ae12` | `setuprxdesc`, `settxdesc`, `AR_CR_RXE` |
//! | `ath9k/recv.c` | `a5f124122dd9f44d81a07c2a1a7f6430a2aa564480462c97e96a3e51650309ea` | RX ring setup, buffer size, scan filter |
//! | `ath9k/init.c` | `11f6d99e80a2ea585f47a70c15ddd891115c5ab633587307a7c7f63c2773562` | `RX_INCLUDES_FCS` |
//! | `ath9k/ath9k.h` | `253bd71ae31a4867529dfb40c0a0aff174402151aaa0e34e1076593000d6cd4e` | `IEEE80211_MAX_MPDU_LEN` |
//! | `ath9k/hw.h` | `e8d59af29f0e60ecdf59c4e02b81b42e61794bbcd718ca8ce68b9b34b556808c` | `AH_WAIT_TIMEOUT` |
//! | `ath9k/ar5008_phy.c` | `1042af18f89aec9df5b2c60abac02b5f4c35509266ea32bbdcc44fbb565e078e` | PHY initvals sequence, channel tuning, analog banks |
//! | `ath9k/ar5008_initvals.h` | `2505592036abbe2302c6341b50364ee25690ee99a00b2f45300691551f351e30` | `ar5416Modes`, `ar5416Common`, `ar5416Addac`, `ar5416Bank6TPC` |
//! | `ath9k/ar9002_hw.c` | `bd9fa7a5003ae5aa45a59497db8f3f5cddcd672fee1e80d93b90ff5e859b598b` | AR5416 table selection |
//! | `ath9k/ar9002_calib.c` | `3629a1647d4577c81be321558ac1c29b2f5a8a72d2cd96388e0b63aa33a2d54b` | AGC offset calibration |
//! | `ath9k/ar9002_phy.h` | `d2cceaa4340087d8bd961f9704d4361d9e22e737d038076294f1b172deb8f5fd` | PHY register addresses |
//! | `ath9k/calib.h` | `f4316b58727cb50f7ce6d7c2ad827700a899cb329857c0d44b0e9f5e69d2121d` | `INI_RA` initval table access |
//! | `ath9k/xmit.c` | `6d93ba4be1aab7e7f45a07e88057c7ecc52314e8a53455b877e8f979823adbc9` | TX descriptor processing, holding descriptor, NO_ACK mapping |
//! | `ath9k/ani.c` | `db4ff8464619881a728f093daa347afa7edc8ee1c9bfeb2086f0ca95f34e5663` | ANI level tables, ANI control/monitor, ANI reset |
//! | `ath9k/common.c` | `10e4c464733608e1982847eef6eb5e749222b84dd434488da59d8b1ca2edf96e` | `rxs->signal = ah->noise + rs_rssi` |
//! | `ath9k/calib.c` | `f4ae3ffbada0ea19a19cd88dec90ab592fb793fcd16bbabfbf1dbc6aba9674e6` | NF calibration, `ath9k_hw_getchan_noise` |
//! | `ath/reg.h` | `e719ccdd6f97dd727f158573a8a1ee20ca232acdf4564448514a2494a2a38464` | `AR_STA_ID0/1`, `AR_BSSMSK*` (shared MAC registers) |
//! | `ath/hw.c` | `179d6c0e50c243fa9ac54169954c3a48a152b0b0a917cc8577923cb5748fc4a0` | `ath_hw_setbssidmask` (STA_ID0/1 + BSSID mask write) |
//! | `ath/regd.h` | `17ddca22d3e35d396cc6dc9005f364157dc34937d609156c80c48d37c7afc73f` | regulatory domain enum (CTL_FCC/CTL_MKK/CTL_ETSI), SKU masks |
//! | `ath/regd.c` | `928582bfaa3d72574eb40a69e6bc8f268ff7d37f87de805ec21c2c24beedc5c4` | regulatory domain initialization, NO_IR/DFS channel flags |
//! | `ath/regd_common.h` | `95eca0ec1ab9e7ea248b4b9cc4ad3081cc9f61eb036e7faa9959acb49b356941` | `EnumRd` values (FCC1_FCCA=0x10, ETSI4_WORLD=0x30, MKK1_MKKA=0x40, …) |
//!
//! Pinned URLs:
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/ath9k/reg.h`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/ath9k/hw.c`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/ath9k/eeprom_def.c`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/ath9k/pci.c`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/ath9k/common-init.c`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/ath9k/mac.h`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/ath9k/mac.c`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/ath9k/recv.c`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/ath9k/ar5008_phy.c`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/ath9k/ar5008_initvals.h`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/ath9k/ar9002_hw.c`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/ath9k/ar9002_calib.c`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/ath9k/ar9002_phy.h`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/ath9k/calib.h`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/ath9k/xmit.c`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/ath9k/ani.c`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/ath9k/common.c`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/ath9k/calib.c`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/reg.h`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/hw.c`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/regd.h`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/regd.c`
//! - `https://raw.githubusercontent.com/torvalds/linux/v6.6/drivers/net/wireless/ath/regd_common.h`
//!
//! # Hardware facts assumed by the probe
//!
//! - AR5418 is the PCIe member of the AR5416 family:
//!   `AR5416_DEVID_PCIE = 0x0024` (`pci.c:28`), SREV version `0xC`
//!   (`reg.h:774`). The PCI (non-PCIe) sibling is `0x0023` / version `0xD`.
//! - SREV lives at `0x4020` (`reg.h:753`); all-ones means the BAR is not
//!   decoding.
//! - The AR5416 family uses the **def** EEPROM layout (`eeprom.c:676-680`);
//!   its base header starts at EEPROM word `0x100` (`eeprom_def.c:101`).
//! - EEPROM accesses are triggered by a *read* of
//!   `0x2000 + (word << 2)` (`eeprom.h:68`, `pci.c:805`) and complete when
//!   the busy/protect bits in `0x407c` clear (`reg.h:1250-1257`).
//!
//! # Deliberate deviations from Linux
//!
//! - **Fail closed.** Linux replaces an invalid EEPROM MAC with a random one
//!   (`hw.c:486-511`). This crate returns [`Error::BadMac`] instead: F1 must
//!   prove the real MAC is readable, not paper over it.
//! - **Surface `ABSENT_ACCESS`.** Linux ignores the status bit and later fails
//!   on the magic. We report [`Error::EepromAbsent`] so a missing EEPROM/OTP
//!   variant is diagnosable.
//! - **No flash/OTP/platform-data path yet.** F1 reads the chip EEPROM only;
//!   `AH_USE_EEPROM` / flash variants are a later phase.
//!
//! # Status
//!
//! F0 (scaffold), F1 (identity, probe/EEPROM/MAC/channels) and F2 (RX ring,
//! descriptor decode, beacon parsing, BSS cache) are implemented and
//! host-tested. The boot path uses the staged F1 entry point
//! [`probe_identity_only`]: PCI identity plus one `AR_SREV` read, no reset and
//! no EEPROM access — those run only behind their own bring-up step, because
//! they are the unvalidated-on-silicon part. The full [`probe`] stays
//! available for that step. The static AR5416 PHY bring-up (initvals, analog
//! banks, channel tuning, AGC offset calibration) is ported in [`phy`] and
//! [`phy_initvals`].
//!
//! F2 is **not** validated on hardware yet: a real beacon counter has never
//! been observed (QEMU does not emulate the AR5418). The dynamic PHY is now
//! ported in [`ani`] (ANI control/monitor, noise-floor calibration,
//! spur mitigation, delta slope, board values, MIB counters) and
//! [`Phy::bring_up`] runs it in the `ath9k_hw_reset` order
//! (`hw.c:1963,1967,1984-1986,1990,2034,2048`). On real hardware,
//! [`RxRing::start`] plus [`Phy::bring_up`] are necessary but not sufficient
//! until a beacon is actually seen; see `DESIGN.md`.
//!
//! [`PhyConfig::from_device_info`] wires a probed card into the PHY bring-up
//! without mixing up the hardware revision and the EEPROM version — the
//! unmodified ADDAC table is selected by the `AR_SREV` hardware revision
//! (`AR_SREV_5416_22_OR_LATER`), not by the EEPROM version.
//!
//! TX (F3) is implemented in [`crate::tx`] and host-tested; association (F4)
//! is not. F5 is implemented and host-tested on its host-testable half:
//! WPA2-PSK key derivation ([`wpa`]: PMK = PBKDF2-HMAC-SHA1, PTK = PRF-512)
//! and the supplicant 4-Way Handshake ([`eapol`], with [`keywrap`] for M3's
//! AES-Key-Wrapped key data). Installing keys in the AR5416 key table and the
//! CCMP offload decision are the remaining F5 blocks, and the acceptance
//! criterion (encrypted DHCP/ping/TCP over the association) stays
//! hardware-gated. QEMU does not emulate this chip, so the [`DeviceInfo`]
//! log line and the RX/scan counters from the real MacBook2,1 remain the
//! observable acceptance for the hardware phases.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(test)]
extern crate std;
#[cfg(test)]
mod test_support;

pub mod ani;
pub mod channel;
pub mod eapol;
pub mod eeprom;
pub mod error;
pub mod frame;
pub mod intr;
pub mod keywrap;
pub mod pci;
pub mod phy;
pub mod phy_initvals;
pub mod platform;
pub mod probe;
pub mod regdom;
pub mod regs;
pub mod rx;
pub mod scan;
pub mod sta;
pub mod tx;
pub mod wlan;
pub mod wpa;

pub use ani::{
    ATH_DEFAULT_NOISE_FLOOR, ATH9K_NF_CAL_NOISE_THRESH, AniCmd, AniConfig, AniDefault,
    AniMonitorInput, AniMonitorOutput, AniState, AniStats, BoardValues, CycleCounters, MibStats,
    NF_LIMITS_5416_2GHZ, NF_LIMITS_5416_5GHZ, NUM_NF_READINGS, NfChannel, NfLimits, ani_control,
    ani_init, ani_monitor, ani_reset, chan_noise, default_nf, disable_mib_counters,
    enable_mib_counters, getnf, loadnf, parse_board_values, read_board_values, set_board_values,
    set_delta_slope, spur_mitigate, start_nfcal,
};
pub use channel::{Band, Bands, CHANNELS_2GHZ, CHANNELS_5GHZ, Channel};
pub use eapol::{
    EapolKeyError, EapolKeyFrame, GtkKde, HandshakeError, HandshakeStep, InstalledKeys,
    KeyInformation, Supplicant, SupplicantState, TxFrame, eapol_key_mic, encode_signed,
    parse_gtk_kde, verify_mic,
};
pub use eeprom::{EepromBaseHeader, EepromInfo, ModalCal};
pub use error::Error;
pub use frame::{
    FrameBuildError, ProbeRequest, ProbeResponse, ProbeResponseSink, dispatch_probe_response,
};
pub use intr::{
    DEFAULT_IMR, FATAL_SYNC_CAUSES, IntrCauses, ack, enable_interrupts, init_interrupt_masks,
    intrpend, kill_interrupts,
};
pub use keywrap::{KeyWrapError, MAX_KEY_DATA_LEN, unwrap as key_unwrap, wrap as key_wrap};
pub use pci::{PciId, is_target, mem_bar_address};
pub use phy::{Phy, PhyConfig, PhyMode};
pub use platform::{Delay, DmaDir, Mmio, PciConfig, RxDma};
pub use probe::{DeviceInfo, IdentityInfo, ProbeConfig, probe, probe_identity_only};
pub use regdom::{ChannelFlags, RegDomain, RegulatoryDomain};
pub use regs::{MacRevision, decode_srev};
pub use rx::{
    IrqOutcome, MAX_ISR_DESCRIPTORS, MONITOR_RX_FILTER, RxConfig, RxDrain, RxFrameInfo, RxRing,
    RxStats, SCAN_RX_FILTER,
};
pub use scan::{BssEntry, MAX_BSS, ScanCache, ScanUpdate};
pub use sta::{STA_ID1_HIGH_STA, program_station_mac};
pub use tx::{TxConfig, TxDma, TxError, TxRing, TxStats, TxStatus};
pub use wlan::{BeaconInfo, FrameError, RsnInfo, Ssid};
pub use wpa::{CcmpKeys, CcmpPn, PMK_LEN, PTK_LEN, WpaError, compute_pmk, compute_ptk};
