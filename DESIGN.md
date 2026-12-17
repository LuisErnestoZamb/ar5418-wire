# DESIGN — F1 probe + F2 RX/scan + AR5416 PHY init + F3 TX (ath-wire)

Scope: PCI identification → SREV decode → power-on/warm reset → def-EEPROM
read/validate → MAC + bands/channels (F1); non-EDMA RX ring → descriptor
decode → beacon/probe-response parse → BSS cache (F2); AR5416 static
baseband initvals, analog bank programming, channel tuning and the AGC
offset calibration (the F2 PHY prerequisite). All host-tested with mock
MMIO/DMA. Reference: Linux v6.6 ath9k (pinned URLs + SHA-256 in
`src/lib.rs`).

## What F1 does

1. **PCI** (`pci.rs`): read `168c:0024` + revision from config space, enable
   memory space + bus master (RMW so other command bits survive).
   `mem_bar_address` decodes 32/64-bit memory BARs for the kernel to map.
2. **SREV** (`regs.rs`): read `0x4020`. All-ones → `SrevReadFailed` (BAR not
   decoding). Old nibble layout (version/revision) or new type2 layout
   (14-bit version); only AR5416 versions `0xC`/`0xD` accepted.
3. **Reset** (`probe.rs::power_on_reset`): force-wake, release `AR_RTC_RESET`,
   wait `AR_RTC_STATUS_ON`, then warm MAC reset via `AR_RTC_RC` (mirrors
   `hw.c:1455-1445` for non-9100/non-9300). Every wait has a deadline
   (`ProbeConfig`, default 100 ms, 10 µs steps).
4. **Wake** (`wake_and_clear_power_save`): bounded `POWER_UP_TIME` loop, then
   clear `AR_STA_ID1_PWR_SAV` (`hw.c:2187-2226`).
5. **EEPROM** (`eeprom.rs`): magic at word 0 (`0xa55a` / `0x5aa5` swapped),
   base header 32 words at `0x100`, XOR checksum over `length/2` words
   clamped to 1628 (`SIZE_EEPROM_DEF`), version `0xE.1+`. Accesses are *reads* of
   `0x2000 + (word << 2)`; status at `0x407c`. The per-band analog
   calibration bytes (`ob`/`db`) are read from the two modal headers.
6. **Result** (`DeviceInfo`): one `Display` line, e.g.
   `pci=168c:0024 rev=3 mac=00:19:e3:39:f4:a2 srev=0xc.2 pcie=true phy=0x80
   eeprom=def len=64 magic=0xa55a swap=false ver=0xe.13 op=0x03
   regd=0x0010,0x0000 txmask=0x07 rxmask=0x07 bands=2g+5g ch=14+24`

## What F2 does

F2 is split at the MAC/DMA boundary so the pure logic is testable and the
unfinished parts of the dynamic PHY cannot be mistaken for done.

1. **DMA contract** (`platform::RxDma`): descriptor/buffer physical
   addresses, volatile descriptor words, buffer copy, and a `DmaDir`
   ownership barrier. The kernel owns allocation, mapping and every `unsafe`
   operation. The AR5416 descriptor fields are 32-bit, so addresses above
   `u32::MAX` fail with `Error::DmaAddressTooHigh` instead of truncating.
2. **Descriptor layout** (`rx.rs`): `struct ar5416_desc` (`mac.h:276-305`),
   96-byte stride, words 0..=3 = `ds_link`/`ds_data`/`ds_ctl0`/`ds_ctl1`,
   words 4..=12 = `status0..status8`. `ds_ctl1 = buf_len & AR_BufLen`
   (`ar9002_mac.c:406-417`), `ds_ctl0 = 0`, no `AR_RxIntrReq` because F2
   polls. Linux allocates `sizeof(struct ath_desc)` instead
   (`init.c:299`); the ring is walked through the `ds_link` pointers, so only
   the kernel's own allocation has to agree with the 96-byte stride.
3. **Open ring**: every descriptor points at the next, the last stays
   `ds_link = 0`. After a frame is consumed the descriptor is **unlinked
   first**, then its status words are cleared, a `ToDevice` barrier runs, and
   the old tail links to it. This mirrors `ath_rx_buf_link`/`ath_startrecv`
   (`recv.c:37-69`, `recv.c:441-470`) and never lets the device write a
   descriptor the CPU still owns.
4. **Start/stop**: `AR_RXDP = desc0`; `AR_RXCFG` gets 128-byte DMA bursts
   and loses `ZLFDMA`; `AR_PHY_ERR = 0`; `AR_RX_FILTER` gets the scan set;
   `AR_CR = AR_CR_RXE`; then `AR_DIAG_SW` drops `RX_DIS|RX_ABORT`. Stop
   asserts `RX_DIS|RX_ABORT`, clears the PCU filter (`AR_RX_FILTER = 0`,
   `AR_PHY_ERR = 0`, `ZLFDMA` cleared — `ath9k_hw_setrxfilter(ah, 0)`,
   `hw.c:2891-2912`), routes the observation bus out (`AR_MACMISC`,
   `mac.c:700-704`), writes `AR_CR_RXD`, and polls `AR_CR_RXE` and
   `AR_OBS_BUS_1_RX_STATE` with deadlines (`recv.c:480-492`,
   `mac.c:639-667`, `mac.c:693-741`).
5. **Frame extraction** (`ath9k_hw_rxprocdesc`, `mac.c:524-629`): `AR_DataLen`
   includes the 4-byte FCS (`init.c:961`), so the ring reports and copies
   `len - 4`. Frames with `AR_RxFrameOK` clear, error bits set, a rate index
   of `0x90` or above (`mac.c:620-622`), `AR_RxMore` (fragments) or lengths
   outside the buffer are dropped and counted; the descriptor is still
   recycled. RSSI is `ah->noise + raw` (`common.c:271`), and `ah->noise`
   starts at `ATH_DEFAULT_NOISE_FLOOR` = `-95` (`hw.h:72`) until
   `ani::loadnf`/`getnf` + `ani::chan_noise` (`calib.c:72-89`) provide a
   measured value through `RxRing::set_noise_floor`; per-antenna RSSI comes
   from status0 (`mac.h:522-527`). An `AR_PostDelimCRCErr` reports
   `ATH9K_RSSI_BAD` instead (`mac.c:544-551`).
6. **Parsing** (`wlan.rs`): beacon/probe-response only; SSID (inline
   `Ssid`, max 32), DS channel, capability, interval, TSF, HT presence and a
   bounded RSN summary (version, group cipher, up to four pairwise/AKM
   selectors, capabilities). Malformed elements fail the frame; a malformed
   RSN element does not hide an otherwise valid beacon. The RSN element
   follows the on-air layout of IEEE 802.11-2016 table 9-34, **including the
   two reserved bytes between the group cipher suite and the pairwise
   count**; ath9k itself does not parse RSN (mac80211 does), so this is an
   original implementation.
7. **Cache** (`scan.rs`): fixed 16-entry `ScanCache`, dedup by BSSID,
   refresh RSSI/TSF/counters, strongest-wins eviction when full.
   `on_frame` parses and records in one call.

## The AR5416 PHY slice (`phy.rs`, `phy_initvals.rs`)

`RxRing::start` enables MAC RX and DMA, but the radio only delivers frames
when the baseband is programmed. This slice ports the *static* part of
Linux's AR5416 PHY bring-up, in the order `ath9k_hw_reset` uses
(`hw.c:1963,1967,1990,2034,2040,2048`):

1. **Table selection** (`ar9002_hw.c:26-97`): an AR5416 revision 2.2 or
   later uses `ar5416Modes`, `ar5416Common`, `ar5416Addac` (unmodified —
   the `CLKDRV` override only applies below 2.2), `ar5416BB_RfGain` and
   `ar5416Bank6TPC`. The tables are **generated** from the pinned Linux
   sources (`ar5008_initvals.h`, `ar5008_phy.c`), never hand-transcribed;
   `phy_initvals.rs` records the SHA-256 of both. The revision tested is the
   **hardware** revision from `AR_SREV` (`AR_SREV_5416_22_OR_LATER`,
   `reg.h:832-835`), not the EEPROM version — the target AR5418 reports
   `srev=0xc.2` with EEPROM `0xe.13`, and gating on the EEPROM version would
   refuse the real card.
2. **`process_ini`** (`ar5008_phy.c:722-824`): `AR_PHY(0) = 7`, the ADDAC
   table between the external/internal `AR_PHY_ADC_SERIAL_CTL` selects, the
   mode column (`modesIndex` 1 = 5 GHz HT20, 2 = 5 GHz HT40, 3 = 2 GHz HT40,
   4 = 2 GHz HT20), the common table, the RF-gain column (`freqIndex`
   1 = 5 GHz, 2 = 2 GHz), then `override_ini` (RX stays disabled and the
   baseband clock gate is turned off), `set_channel_regs`, the chain masks
   and the analog banks.
3. **Analog banks** (`ar5008_phy.c:524-576`): banks 0/1/2, bank 3 by
   frequency, bank 6 and bank 7. Bank 6 is kept in a shadow buffer because
   the EEPROM `ob`/`db` bits are swizzled into it
   (`ar5008_hw_phy_modify_rx_buffer`, `ar5008_phy.c:111-135`): 3 bits at
   197/194 for 2.4 GHz and 203/200 for 5 GHz. The swizzle may straddle a
   row boundary, exactly as in Linux. Every bank-6 row but the last targets
   the same register (`0x989c`), so the *order* of those writes carries the
   bank contents (`ar5008_write_bank6`, `ar5008_phy.c:89-103`).
4. **RF mode** (`ar5008_phy.c:826-846`): `AR_PHY_MODE` = dynamic + RF2GHZ in
   2.4 GHz, OFDM + RF5GHZ in 5 GHz.
5. **Channel tuning** (`ar5008_phy.c:203-273`): the 2.4 GHz and 5 GHz
   `channelSel` formulas, `aModeRefSel = reverse_bits(1, 2)` for the
   AR5416, the channel-14 "Japan" CCK bit, and the 2.4 GHz orientation fix
   (`ar5008_hw_force_bias`, `ar5008_phy.c:164-194`) which re-swizzles bank 6
   after it was written.
6. **Baseband** (`ar5008_phy.c:578-588`): `AR_PHY_ACTIVE` is enabled and
   the synthesizer delay (`AR_PHY_RX_DELAY / 10 + 100 µs`) is waited.
7. **Calibration** (`ar9002_calib.c:845-886`): for an AR5416 this is the AGC
   offset calibration only — set `AR_PHY_AGC_CONTROL_CAL` and wait for the
   hardware to clear it. The wait is **bounded**; on expiry the call
   returns `Error::PhyCalTimeout`.
8. **Chain-mask restore** (`ar5008_restore_chainmask`, `ar5008_phy.c:903-911`):
   after the calibration, the RX and calibration chain masks are rewritten
   for a 0x3/0x5 chain mask.

`Phy::bring_up` runs exactly that sequence. The EEPROM `ob`/`db` bytes come
from the two modal headers of the def image (`eeprom.h:338-379,568-571`):
`modalHeader[0]` is 5 GHz and `modalHeader[1]` is 2.4 GHz, `ob` is byte 47
and `db` byte 48 of each header.

`PhyConfig::from_device_info` builds the configuration from a validated
`DeviceInfo`, so the hardware revision, the EEPROM minor revision, the chain
masks and the modal calibration bytes cannot be mixed up by the caller.

### The dynamic PHY (`ani.rs`) — ported

The pieces that used to be "not ported" are now in `ani.rs`, each citing its
pinned source:

- **ANI** (`ani.c`): `ani_init`, `ani_reset`, `ani_control`, `ani_monitor`
  with the OFDM/CCK level tables; upstream calls `ath9k_hw_ani_init` from the
  op-start path (`hw.c:540`) and `ath9k_hw_ani_cache_ini_regs` between
  `rf_set_freq` and `init_bb` (`hw.c:1998`), so the kernel calls these at RX
  start, not inside `Phy::bring_up`.
- **Noise-floor calibration** (`calib.c`): `start_nfcal`, `loadnf`, `getnf`
  (`ath9k_hw_start_nfcal`/`ath9k_hw_loadnf`, `calib.c:229-368`), called after
  reset/channel switch (`hw.c:1839-1840,2064-2065`).
- **Spur mitigation**: `spur_mitigate` (`ar5008_hw_cmn_spur_mitigate`,
  `ar5008_phy.c:275-431`, and `ar5008_hw_spur_mitigate`, `ar5008_phy.c:433-491`).
- **Delta slope**: `set_delta_slope` (`ar5008_hw_set_delta_slope`,
  `ar5008_phy.c:853-886`; `ath9k_hw_get_delta_slope_vals`, `hw.c:1297-1314`).
- **Board values**: `read_board_values`/`parse_board_values` (modal header,
  `eeprom.h:338-379`) and `set_board_values` (`ath9k_hw_def_set_board_values`,
  `eeprom_def.c:466-616`, AR5416 branches only).
- **MIB counters**: `enable_mib_counters`/`disable_mib_counters`
  (`ath9k_hw_startpcureceive` clears them, `mac.c:675-682`).

`Phy::bring_up` runs the full `ath9k_hw_reset` order (`hw.c:1963,1967,
1984-1986,1990,2034,2048`): `process_ini → set_rf_mode → set_delta_slope →
spur_mitigate → set_board_values → set_channel → init_bb → init_cal →
restore_chainmask`, with the board-value steps skipped when no
`BoardValues` are supplied.

### What the PHY slice deliberately does not port

- **TX power / OLC / IQ calibration**: TX-only, belongs to F3.

## What F3 does (TX probe)

- **Frame build** (`frame.rs`): `ProbeRequest::build` emits a byte-exact
  802.11 probe request (fc, duration, DA=broadcast, SA=own MAC, BSSID=
  broadcast, seq, SSID IE — wildcard or directed); host tests compare the
  exact bytes.
- **TX ring** (`tx.rs`): `TxDma` trait + `TxRing` (descriptor layout
  `struct ar5416_desc` `mac.h:276-316`, `ath9k_hw_set_txdesc`
  `ar9002_mac.c`), `submit`/`send_probe_request`/`poll`/`flush`/`stop` with
  bounded waits and `TxError::TxRingFull` fail-closed. `AR_TX_INTR_REQ`
  (`mac.h`) / `AR_NO_ACK` (`xmit.c`) are set per descriptor.
- **Own-MAC programming** (`sta.rs`): `program_station_mac` ports
  `ath_hw_setbssidmask` (`ath/hw.c:118-130`) — `AR_STA_ID0 = le32(mac[0..4])`,
  `AR_STA_ID1` keeps high bits and takes `le16(mac[4..6])` — combined with
  the reset-time mode bits (`hw.c:1713-1717,1917,1268-1294`): station sets
  `KSRCH_MODE | RTS_USE_DEF | CRPT_MIC_ENABLE | MCAST_KSRCH`, clears
  `STA_AP | ADHOC`, optional `BASE_RATE_11B` preserve. All-ones BSSID mask
  for a single-BSS station. This is what lets `AR_RX_FILTER_UCAST` accept
  frames addressed to us.
- **RX filter for the probe exchange**: [`SCAN_RX_FILTER`] already receives
  probe *responses* — mac80211 maps `FIF_BCN_PRBRESP_PROMISC` to the BEACON
  bit (`recv.c:402-407`). `ATH9K_RX_FILTER_PROBEREQ` (`mac.h:649`) is the
  *probe-request* bit (`recv.c:386-387`, `FIF_PROBE_REQ`), exposed via
  [`MONITOR_RX_FILTER`] for the monitor-mode question (issue #14).

## Deviations from Linux (deliberate, fail-closed)

- Invalid MAC → `Error::BadMac`, never a random MAC (`hw.c:486-511` fallback).
- `ABSENT_ACCESS` status bit → `Error::EepromAbsent` instead of a later
  confusing bad-magic error.
- EEPROM flash/OTP/platform-data paths are not implemented (chip EEPROM only).
- RX-stop timeout leaves `RX_DIS|RX_ABORT` asserted; Linux clears them and
  returns. A half-stopped MAC could keep DMAing into a ring the driver no
  longer trusts, so the caller must reset the chip.
- `ds_link` is written as a full 32-bit address; Linux's
  `ath9k_hw_set_desc_link` does the same for non-EDMA.
- Hardware revisions older than 2.2 → `Error::UnsupportedPhyRevision`: they
  need the patched ADDAC table (`ar9002_hw.c:93-96`), which this crate does
  not implement. The check is on the `AR_SREV` hardware revision, not on the
  EEPROM version.
- The AGC calibration timeout is reported as an error instead of Linux's
  "offset calibration failed to complete in %d ms" warning plus `-EIO`.
- A truncated information element fails the whole frame; mac80211 stops
  parsing at that point and keeps the elements it already found. The crate
  is stricter on purpose (fail closed), and a real beacon is well formed.
- The RSN element is parsed by this crate, not by ath9k: ath9k hands the
  frame to mac80211, which owns the RSN parsing. The crate follows the
  on-air layout of IEEE 802.11-2016 table 9-34.
- An odd EEPROM `length` is rejected (`Error::BadEepromLength`); upstream
  truncates it (`eeprom_def.c:281` divides by `sizeof(u16)`) and checksums
  one word less. The crate fails closed instead of silently shortening the
  checksum.

## Risks / open items for F3+

- **TX power calibration is not ported** (spec §8 risk): `set_txpower`,
  OLC and TX IQ calibration are TX-only and stay unported. A probe request
  can be emitted with wrong power and get no answer for that reason, not
  for a software bug — on real hardware, if F3 shows no probe responses,
  first check the EEPROM power table / `set_board_values` path and the
  regulatory gate ([`Phy::set_channel_checked`]), then suspect TX power.
- **Real-hardware reception is still unproven.** The static PHY slice, the
  dynamic PHY (`ani.rs`) and the ring/parse/cache logic are all ported and
  host-tested, but QEMU does not emulate the AR5418, so a real beacon
  counter has never been observed. F2 acceptance (beacons > 0 on the
  MacBook2,1) remains open and is tracked in its own issue.
- **Antenna/RSSI mapping**: `RxFrameInfo` carries the combined RSSI plus
  per-antenna `rssi_ant[3]` from `AR_RxRSSIAnt00/01/02` (status0,
  `mac.h:522-527`), all converted with `noise + raw` (`common.c:271`). The
  noise floor defaults to `ATH_DEFAULT_NOISE_FLOOR` = -95 (`hw.h:72`) and is
  raised from a measured NF via `RxRing::set_noise_floor(ani::chan_noise(
  getnf(...), limits))` (`calib.c:72-89`); `NfLimits.cal[]` is the per-chain
  EEPROM override hook (`calib.c:60-70`). No hardware reading has validated
  the numbers yet — that is the F2 hardware issue.
- **IRQ path**: `intr.rs` provides the register-level logic —
  `intrpend` (`ath9k_hw_intrpend`, `mac.c:758-779`), `kill_interrupts`
  (`mac.c:781-796`), `enable_interrupts` (`__ath9k_hw_enable_interrupts`,
  `mac.c:809-836`, MSI skipped), `init_interrupt_masks`
  (`ath9k_hw_init_interrupt_masks`, `hw.c:930-1003`), `ack`
  (`REG_WRITE(AR_ISR, ~0)`, `hw.c:1721`, reset context only), the
  `IntrCauses` snapshot (`ar9002_mac.c:43,50-51` — both cause registers
  read once and classified once) and the sync pair
  (`FATAL_SYNC_CAUSES`/`ack_sync`, `ar9002_mac.c:176-205`) — and
  `RxConfig::interrupt` sets
  `AR_RxIntrReq` in `ds_ctl1` (`mac.h:519`, `ar9002_mac.c:412-413`). An
  interrupt-configured ring programs `RX_DRAIN_IMR` — only the RX causes
  the handler services; `DEFAULT_IMR`'s TX/BCNMISC/RXORN causes have no
  owner and stay masked — and enables interrupts in `RxRing::start` (mask
  before IER) and kills interrupts first in `RxRing::stop`; a polled ring
  programs neither. The shared-line composition is
  `RxRing::handle_interrupt`: cause snapshot + `intrpend` gate (spurious
  all-ones read excluded → `IrqOutcome::NotOurs`, no ack, ring untouched)
  → fatal-sync check (a latched `FATAL_SYNC_CAUSES` bit — only
  `HOST1_FATAL`/`HOST1_PERR` and `RADM_CPL_TIMEOUT`, `ar9002_mac.c:176-198`
  — is a PCIe link failure: `kill_interrupts` silences the line, the
  latched causes are acked and `IrqOutcome::Fatal` carries the fatal bits
  for the kernel's chip reset; no `AR_ISR` ack and no drain on that path)
  → nonfatal-sync ack (the remaining `AR_INTR_SYNC_DEFAULT` causes —
  `LOCAL_TIMEOUT` logged only upstream, `MAC_SLEEP_ACCESS`, the
  non-timeout `RADM_CPL_*` aborts — are acked
  (`ar9002_mac.c:199-205`) without killing the enables: sync-only passes
  return `IrqOutcome::SyncAcked` with the line armed, and alongside async
  RX work the ack folds into the normal pass) → `ack_mask` before draining
  (only the serviced RX causes; `AR_ISR` is write-1-to-clear, so a frame
  arriving mid-drain re-pends and unowned latched causes are not consumed)
  → bounded drain via `RxRing::process_isr_limited`
  whose `RxDrain.more_pending` hands leftovers to the bounded poll
  fallback (`process_isr` caps at `MAX_ISR_DESCRIPTORS`; `next()` in
  task context is the same fallback for polled rings). A polling-configured
  ring fails closed with `Error::RxInterruptNotEnabled`. The ISR
  registration/dispatch itself lives in the kernel
  (`#![forbid(unsafe_code)]` here; issue #10 keeps the kernel-side
  wiring and real-hardware validation open); until the kernel calls it,
  F2 polls `RxRing::next()`.
- **Buffer size**: 1926 bytes (`IEEE80211_MAX_MPDU_LEN / 2`); the AR5416 has
  `ATH9K_HW_CAP_4KB_SPLITTRANS` (`hw.c:2600-2603`), so neither the buffers
  nor the descriptors need 4 KiB alignment.
- **Regulatory filtering** is applied in [`crate::regdom`] (F3): both EEPROM
  `regDmn[2]` words are decoded, but only `regDmn[0]` gates channels —
  exactly like upstream (`EEP_REG_0`, `eeprom_def.c:352-353`;
  `current_rd`, `hw.c:2493-2494`; `regDmn[1]` is informational,
  `eeprom_def.c:228`). `RegDomain::from_regdmn0` implements
  `ath_regd_get_eepromRD`/`is_wwr_sku` (`regd.c:195-207`): world SKUs
  (0x60-0x6F, `regd.h:44-45`), `CTRY_DEFAULT` → World, `CTL_FCC`/`CTL_ETSI`/
  `CTL_MKK` (`regd.h:26-28`), and `COUNTRY_ERD_FLAG` (0x8000) decodes to
  Unknown because the `allCountries` table is not ported — **fail closed**.
  Channel gating enforces DFS NO_IR on 5260-5700 MHz unconditionally
  (`ath_is_radar_freq`, `regd.c:257-264`; `ath_reg_apply_radar_flags`,
  `regd.c:403-432`), NO_IR on 2.4 GHz 12-14 for world/FCC
  (`ath_reg_apply_ir_flags` driver branch, `regd.c:385-401`) while ETSI
  keeps 1-13 and MKK keeps 1-14, and no UNII-2e/3 above ch 64 outside FCC.
  TX goes through `Phy::set_channel_checked` /
  `DeviceInfo::tx_allowed`, which return `Error::RegDomainDeny` on a denied
  channel before any synthesizer write; the raw `Phy::set_channel` stays
  available for passive RX scans. Unknown domains deny all TX.
- **Fragmentation/AMPDU**: fragments are dropped, aggregation is a non-goal.
- **Wedged-MAC detection**: `RxRing::stop` samples `AR_DMADBG_7 & 0x7f0`
  on every poll quantum (`mac.c:713-721`) and returns `Error::MacStuck`
  after two consecutive `0x1c0` reads; it still leaves
  `AR_DIAG_RX_DIS|RX_ABORT` asserted, and the kernel decides whether to
  reset the chip. The `MacStuck` error variant is produced in `rx.rs`
  (slice #13); it is defined in `error.rs` for cross-crate visibility.

## Verification status

Host: `cargo test` (173 tests), `fmt --check`, `clippy -D warnings`,
`cargo check --target x86_64-unknown-none`. Hardware: **pending** — QEMU does
not emulate AR5418; F1 acceptance is the log line on the MacBook2,1 and F2
acceptance is a non-zero beacon/scan counter on real hardware.
