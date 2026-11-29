# AGENTS.md — ath-wire

Atheros AR5418 (`168c:0024`, class `0280`) bring-up for the from-scratch
`reemplazo` kernel. The full project spec is `ath-wire-prompt.txt` (Spanish;
milestones F0–F6 and non-goals live there). This is a **standalone Cargo
workspace** with one crate, `ath-wire/` — it is *not* part of the `reemplazo`
workspace.

## Hard constraints (violations are bugs)

- **CPU is a 2007 Core2 Duo T7400**: baseline x86-64-v1, SSSE3 at most, no
  SSE4/AVX/POPCNT. **Never `-C target-cpu=native`** (the build host is a modern
  Mac). `.cargo/config.toml` already pins `target-cpu=x86-64` for
  `x86_64-unknown-none`; do not override it.
- Crate is `no_std`, **zero dependencies**, `#![forbid(unsafe_code)]`.
  MMIO/PCI/DMA `unsafe` glue belongs in the kernel, not here.
- Every hardware register constant must cite its source
  (`file.c:NNNN` from Linux v6.6 ath9k). No remembered or invented registers.
- All hardware waits are bounded: each poll has a deadline; never a boot-time
  infinite loop. See `Delay` + timeout args in `probe`.
- Fail closed: bad magic/checksum/version/MAC returns `Error`, never a
  fabricated MAC (deviation from Linux's random-MAC fallback, documented in
  `src/lib.rs`).

## Commands

Toolchain is pinned in `rust-toolchain.toml` (1.98.1, auto-installs
`x86_64-unknown-none`). Run before every commit, in this order:

```sh
cargo fmt --all --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo check -p ath-wire --target x86_64-unknown-none   # proves no_std
```

Single test: `cargo test -p ath-wire <test_name_substring>`.

## Architecture

- `ath-wire/src/` is **pure logic only** (host-tested): register constants,
  SREV decode, EEPROM parse/checksum, channel tables, BAR math, bounded
  `probe` state machine, RX descriptor/ring logic, beacon parser, BSS cache
  and the AR5416 PHY init slice (initvals, analog banks, channel tuning,
  AGC offset calibration). I/O is injected through
  `platform::{Mmio, PciConfig, Delay, RxDma}`.
- Status: F0 + F1 (`probe` → `DeviceInfo`) and F2 (`rx` → `wlan` → `scan`,
  plus `phy` → `phy_initvals`) implemented, 96 host tests green. **F2
  hardware RX is still unproven**: the MAC/DMA ring works and the static
  AR5416 PHY bring-up is ported, but the dynamic PHY (ANI/noise floor, spur
  mitigation, delta slope, board values) is not, so real hardware reception
  is not yet demonstrated. F3+ (TX, association, WPA2, `net::Nic` bridge)
  are **not implemented**. Per spec: abort and document rather than ship half
  a phase. Design notes and risks: `DESIGN.md`.
- The kernel (`reemplazo/kernel/src/…`) will implement those traits over its
  PCI/MMIO/timer code and own all `unsafe`. Integration is a path dependency:
  `ath-wire = { path = "../ar5418-wire/ath-wire" }`, then `probe(...)` and
  log the resulting `DeviceInfo`.
- `DeviceInfo` implements `Display` as one stable log line; F1 acceptance is
  that line from real hardware: `pci=168c:0024 rev=… mac=… srev=0xc.…
  eeprom=… ver=… bands=… ch=…`.

## Register sources

Truth is Linux v6.6 `drivers/net/wireless/ath/ath9k` (pinned URLs and SHA-256
hashes in `src/lib.rs`). Key offsets for AR5418 (AR5416 PCIe, version `0xC`):
SREV `0x4020`, RTC reset `0x7040`/status `0x7044`, EEPROM window
`0x2000 + (word << 2)`, EEPROM status `0x407c`, EEPROM def base header at word
`0x100`, magic `0xa55a` (byte-swapped form `0x5aa5`), def EEPROM size cap
1628 words (`SIZE_EEPROM_DEF`, `eeprom_def.c:95`). RX path: `AR_CR 0x0008` (`RXE=0x4`,
`RXD=0x20`), `AR_RXDP 0x000C`, `AR_RXCFG 0x0034`, `AR_RX_FILTER 0x803C`,
`AR_DIAG_SW 0x8048`, `AR_OBS_BUS_1 0x806C`; descriptor stride 96 bytes, RX
status in words 4..=12, `AR_DataLen` includes the 4-byte FCS (`mac.h`,
`recv.c`). PHY path: `AR_PHY_BASE 0x9800`, `AR_PHY(n) = 0x9800 + (n << 2)`,
`AR_PHY_TURBO 0x9804`, `AR_PHY_ADC_SERIAL_CTL 0x9830`,
`AR9002_PHY_AGC_CONTROL 0x9860`, `AR_PHY_RX_DELAY 0x9914`,
`AR_PHY_RX_CHAINMASK 0x99A4`, `AR_PHY_CCK_TX_CTRL 0xA204`,
`AR_PHY_ANALOG_SWAP 0xA268`, `AR_PHY_CAL_CHAINMASK 0xA39C`
(`phy.h`, `ar9002_phy.h`, `reg.h`).

The AR5416 initval tables in `src/phy_initvals.rs` are **generated** from the
pinned `ar5008_initvals.h` / `ar5008_phy.c`; regenerate them, never retype
them by hand.

## Validation

**QEMU does not emulate the AR5418.** Host tests prove the pure logic; F1+
acceptance is the persistent-log line on the real MacBook2,1
(`REEMPLAZO-LOG-v1` region, `cargo xtask readlog` / `provisionlog` in the
kernel repo). F2 acceptance is a non-zero beacon/scan counter: the static PHY
slice is ported, but do not report hardware RX working until the dynamic PHY
items are ported *and* the counter is observed on the real card. Network
credentials/AP details are not available yet; monitor mode is the planned
diagnostic fallback.

## Non-goals (from spec)

No WPA3/SAE, roaming, power save, AMPDU, AP/hostapd, multi-SSID, or full
mac80211 port. Optional second crate if needed: `wlan-mgmt` (802.11 state +
auth/assoc + WPA2).
