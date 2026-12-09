# ath-wire

Pure, `no_std`, zero-dependency Rust crate for bringing up an Atheros AR5418
Wi-Fi chip (PCI `168c:0024`, class `0280`) in a from-scratch kernel.

- `no_std`, **zero dependencies**, `#![forbid(unsafe_code)]` (MMIO/PCI/DMA
  `unsafe` glue lives in the kernel behind traits).
- Every hardware register constant cites its Linux v6.6 ath9k source; nothing
  is remembered or invented.

## Current status (honest)

- **F0 + F1 + F2 implemented, host-tested.** 100 lib tests pass (`cargo test`:
  100 passed, 0 failed; no doc-tests). F1 covers identity/EEPROM/MAC/channels;
  F2 covers the non-EDMA RX ring, descriptor decode, 802.11 beacon/probe parsing,
  a fixed BSS cache, and static AR5416 PHY bring-up (initvals, analog banks,
  channel tuning, AGC offset calibration).
- **Not validated on real hardware yet.** F1 is staged as identity-only until a
  validated bring-up step runs; F2 has **no observed beacons on real hardware**
  (dynamic PHY — ANI/noise floor, spur mitigation, delta slope, board values —
  is still missing) so real RX is not demonstrated.
- **No TX.** F3–F6 (TX, association, WPA2, `net::Nic` bridge) are not
  implemented. QEMU does not emulate the AR5418.
- Roadmap / open work: the 15 open issues in this repo track the remaining
  bring-up and validation.

## Hardware target

- 2007 MacBook2,1, Core2 Duo T7400 (x86-64-v1, SSSE3 max — never
  `-C target-cpu=native`; `.cargo/config.toml` pins `target-cpu=x86-64`).
- Card: Atheros AR5418 (`168c:0024`). Acceptance is the `DeviceInfo` log line
  and RX/scan counters from the real machine (the `reemplazo` kernel's
  `REEMPLAZO-LOG-v1` region, read via `cargo xtask readlog` / `provisionlog`).

## Gates

Toolchain pinned in `rust-toolchain.toml` (1.98.1, installs
`x86_64-unknown-none`). Run before every commit, in order:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo check -p ath-wire --target x86_64-unknown-none   # proves no_std
```

CI runs the same four gates on push/PR (`.github/workflows/ci.yml`).

## More

- [`DESIGN.md`](DESIGN.md) — phase design, register sources, risks.
- [`ath-wire-prompt.txt`](ath-wire-prompt.txt) — original bring-up spec (Spanish,
  milestones F0–F6 and non-goals).
- [`AGENTS.md`](AGENTS.md) — hard constraints and contributor workflow.
