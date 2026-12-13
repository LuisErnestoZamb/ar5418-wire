//! AR5416 (AR5418) PHY initialization: static baseband initvals, analog
//! bank programming, channel tuning and the AGC offset calibration.
//!
//! This is the F2 hardware prerequisite: without the PHY running, the MAC can
//! move DMA descriptors but the radio never delivers a frame.
//!
//! # Scope
//!
//! Ported from Linux v6.6 ath9k for the AR5416 family **only**:
//!
//! - table selection: `ar9002_hw_init_mode_regs` (`ar9002_hw.c:26-97`) picks
//!   `ar5416Modes`, `ar5416Common`, `ar5416Addac`, `ar5416BB_RfGain` and
//!   `ar5416Bank6TPC` for an AR5416 revision 2.2 or later. For older
//!   revisions the ADDAC table is patched (`ar9002_hw.c:93-96`); this crate
//!   targets revision 2.2+ and rejects anything older. The revision is the
//!   *hardware* revision from `AR_SREV` (`AR_SREV_5416_22_OR_LATER`,
//!   `reg.h:832-835`), not the EEPROM version.
//! - `ar5008_hw_process_ini` (`ar5008_phy.c:722-824`), installed as the
//!   `process_ini` op by `ar5008_hw_attach_phy_ops` (`ar5008_phy.c:1366`),
//! - `ar5008_hw_set_rf_regs` (`ar5008_phy.c:524-576`),
//! - `ar5008_hw_set_channel` (`ar5008_phy.c:203-273`),
//! - `ar5008_hw_force_bias` (`ar5008_phy.c:164-194`),
//! - `ar5008_hw_set_rfmode` (`ar5008_phy.c:826-846`),
//! - `ar5008_hw_init_bb` (`ar5008_phy.c:578-588`),
//! - `ar9002_hw_init_cal` (`ar9002_calib.c:845-886`) — for an AR5416 this is
//!   the AGC offset calibration only.
//!
//! # Deliberately not ported
//!
//! These belong to the dynamic PHY and remain open work:
//!
//! - ANI / noise-floor tracking (`ani.c`), needed for a correct CCA threshold.
//! - Spur mitigation (`ar5008_hw_cmn_spur_mitigate`, `ar5008_phy.c:275-431`).
//! - Delta slope (`ar5008_hw_set_delta_slope`, `ar5008_phy.c:853-886`).
//! - Board values from the EEPROM (`eep_ops->set_board_values`).
//! - TX power tables, OLC and IQ calibration (TX-only; F3+).
//!
//! See `DESIGN.md` for how this slices into F2.

use crate::channel::Channel;
use crate::eeprom::ModalCal;
use crate::error::Error;
use crate::phy_initvals::{
    AR5416_ADDAC, AR5416_BANK0, AR5416_BANK1, AR5416_BANK2, AR5416_BANK3, AR5416_BANK6_TPC,
    AR5416_BANK7, AR5416_BB_RF_GAIN, AR5416_COMMON, AR5416_MODES,
};
use crate::platform::{Delay, Mmio};
use crate::regdom::RegDomain;
use crate::regs::{
    AH_TIME_QUANTUM_US, AR_2040_JOINED_RX_CLEAR, AR_2040_MODE, AR_CST, AR_CST_TIMEOUT_LIMIT_S,
    AR_DIAG_RX_ABORT, AR_DIAG_RX_DIS, AR_DIAG_SW, AR_GTXTO, AR_GTXTO_TIMEOUT_LIMIT_S,
    AR_PHY_ACTIVE, AR_PHY_ACTIVE_EN, AR_PHY_ADC_SERIAL_CTL, AR_PHY_AGC_CONTROL_CAL,
    AR_PHY_ANALOG_SWAP, AR_PHY_BASE, AR_PHY_CAL_CHAINMASK, AR_PHY_CCK_TX_CTRL,
    AR_PHY_CCK_TX_CTRL_JAPAN, AR_PHY_FC_DYN2040_EN, AR_PHY_FC_HT_EN, AR_PHY_FC_SHORT_GI_40,
    AR_PHY_FC_SINGLE_HT_LTF1, AR_PHY_FC_WALSH, AR_PHY_MODE, AR_PHY_MODE_DYNAMIC, AR_PHY_MODE_OFDM,
    AR_PHY_MODE_RF2GHZ, AR_PHY_MODE_RF5GHZ, AR_PHY_RX_CHAINMASK, AR_PHY_RX_DELAY,
    AR_PHY_RX_DELAY_DELAY, AR_PHY_SEL_EXTERNAL_RADIO, AR_PHY_SEL_INTERNAL_ADDAC,
    AR_PHY_SWAP_ALT_CHAIN, AR_PHY_TURBO, AR_SELFGEN_MASK, AR5416_EEP_MINOR_VER_2,
    AR9002_PHY_AGC_CONTROL, BASE_ACTIVATE_DELAY_US, SREV_REVISION_5416_22,
};

/// Number of analog bank 6 registers (`ar5416Bank6TPC` rows).
pub const BANK6_ROWS: usize = AR5416_BANK6_TPC.len();

/// The radio mode a channel needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PhyMode {
    /// 5 GHz, 20 MHz (HT20).
    G5Ht20,
    /// 5 GHz, 40 MHz (HT40).
    G5Ht40,
    /// 2.4 GHz, 40 MHz (HT40).
    G2Ht40,
    /// 2.4 GHz, 20 MHz (HT20).
    G2Ht20,
}

impl PhyMode {
    /// Build the mode from a band and a channel width.
    pub const fn new(five_ghz: bool, ht40: bool) -> Self {
        match (five_ghz, ht40) {
            (true, false) => PhyMode::G5Ht20,
            (true, true) => PhyMode::G5Ht40,
            (false, true) => PhyMode::G2Ht40,
            (false, false) => PhyMode::G2Ht20,
        }
    }

    /// `modesIndex` (`ar5008_phy.c:729-735`): the column of
    /// [`AR5416_MODES`].
    pub const fn modes_index(self) -> usize {
        match self {
            PhyMode::G5Ht20 => 1,
            PhyMode::G5Ht40 => 2,
            PhyMode::G2Ht40 => 3,
            PhyMode::G2Ht20 => 4,
        }
    }

    /// `freqIndex` (`ar5008_phy.c:729-735`): the column of
    /// [`AR5416_BB_RF_GAIN`], [`AR5416_BANK6_TPC`] and [`AR5416_BANK3`]
    /// (1 = 5 GHz, 2 = 2.4 GHz).
    pub const fn freq_index(self) -> usize {
        match self {
            PhyMode::G5Ht20 | PhyMode::G5Ht40 => 1,
            PhyMode::G2Ht40 | PhyMode::G2Ht20 => 2,
        }
    }

    /// True for the 5 GHz band.
    pub const fn is_5ghz(self) -> bool {
        matches!(self, PhyMode::G5Ht20 | PhyMode::G5Ht40)
    }

    /// True for a 40 MHz channel.
    pub const fn is_ht40(self) -> bool {
        matches!(self, PhyMode::G5Ht40 | PhyMode::G2Ht40)
    }
}

/// Static configuration of the PHY bring-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhyConfig {
    /// Radio mode for the first channel.
    pub mode: PhyMode,
    /// Receive chain mask (from the EEPROM `rxMask`).
    pub rx_chainmask: u8,
    /// Transmit chain mask (from the EEPROM `txMask`).
    pub tx_chainmask: u8,
    /// Hardware revision from `AR_SREV` (`MacRevision::revision`).
    ///
    /// The AR5416 PHY init path needs revision 2.2 or later
    /// (`AR_SREV_5416_22_OR_LATER`, `reg.h:832-835`). This is the *hardware*
    /// revision and has nothing to do with the EEPROM version.
    pub mac_rev: u8,
    /// EEPROM minor revision (`ar5008_phy.c:543,549`).
    ///
    /// Only revision 2 and later carry the per-band OB/DB calibration bytes
    /// (`AR5416_EEP_MINOR_VER_2`, `eeprom.h:137`).
    pub eep_minor_rev: u16,
    /// Per-band analog calibration bits.
    pub modal: ModalCal,
    /// Regulatory domain from the EEPROM `regDmn[0]` (`hw.c:2493-2494`);
    /// gates the TX channel switch ([`Phy::set_channel_checked`]).
    pub reg_domain: RegDomain,
}

impl PhyConfig {
    /// Build the configuration from a validated [`crate::probe::DeviceInfo`].
    ///
    /// This is the intended entry point: it copies the hardware revision, the
    /// EEPROM minor revision, the chain masks and the modal calibration bytes
    /// from the probe result, so the caller cannot mix them up.
    pub fn from_device_info(info: &crate::probe::DeviceInfo, mode: PhyMode) -> Self {
        PhyConfig {
            mode,
            rx_chainmask: info.eeprom.base.rx_mask,
            tx_chainmask: info.eeprom.base.tx_mask,
            mac_rev: info.revision.revision,
            eep_minor_rev: info.eeprom.base.version_minor(),
            modal: info.eeprom.modal,
            reg_domain: info.regulatory.domain,
        }
    }
}

/// AR5416 PHY state.
///
/// The struct owns the analog bank 6 shadow buffer because the 2.4 GHz bias
/// fix-up (`ar5008_hw_force_bias`) patches it after the bank was written
/// (`ar5008_phy.c:190-193`).
#[derive(Debug, Clone)]
pub struct Phy {
    config: PhyConfig,
    bank6: [u32; BANK6_ROWS],
}

impl Phy {
    /// Create the PHY state for a configuration.
    pub fn new(config: PhyConfig) -> Self {
        Phy {
            config,
            bank6: [0; BANK6_ROWS],
        }
    }

    /// The configuration this PHY was created with.
    pub const fn config(&self) -> &PhyConfig {
        &self.config
    }

    /// Switch the radio mode (5 GHz / 2.4 GHz, HT20 / HT40).
    ///
    /// The mode only selects table columns; the caller re-runs
    /// [`Phy::process_ini`] afterwards.
    pub fn set_mode(&mut self, mode: PhyMode) {
        self.config.mode = mode;
    }

    /// Program the static baseband initialization values.
    ///
    /// Port of `ar5008_hw_process_ini` (`ar5008_phy.c:722-824`) restricted to
    /// an AR5416 revision 2.2 or later: the ADDAC table is used unmodified
    /// and `set_addac` is a no-op (it only applies to AR9160,
    /// `eeprom_def.c:645-646`).
    ///
    /// Older hardware revisions are rejected because Linux patches the ADDAC
    /// `CLKDRV` value for them (`ar9002_hw.c:93-96`), which this crate does
    /// not implement.
    pub fn process_ini<M: Mmio>(&mut self, mmio: &mut M) -> Result<(), Error> {
        if self.config.mac_rev < SREV_REVISION_5416_22 {
            return Err(Error::UnsupportedPhyRevision {
                mac_rev: self.config.mac_rev,
            });
        }

        // "Set correct baseband to analog shift setting to access analog
        // chips." (`ar5008_phy.c:741`)
        mmio.write32(AR_PHY_BASE, 0x0000_0007);

        // Write ADDAC shifts (`ar5008_phy.c:744-749`).
        mmio.write32(AR_PHY_ADC_SERIAL_CTL, AR_PHY_SEL_EXTERNAL_RADIO);
        for row in AR5416_ADDAC.iter() {
            mmio.write32(row[0], row[1]);
        }
        mmio.write32(AR_PHY_ADC_SERIAL_CTL, AR_PHY_SEL_INTERNAL_ADDAC);

        // Mode-specific values (`ar5008_phy.c:753-769`).
        let modes_index = self.config.mode.modes_index();
        for row in AR5416_MODES.iter() {
            mmio.write32(row[0], row[modes_index]);
        }

        // Common values (`ar5008_phy.c:788-801`).
        for row in AR5416_COMMON.iter() {
            mmio.write32(row[0], row[1]);
        }

        // Baseband RF gain (`ar5008_phy.c:805`).
        let freq_index = self.config.mode.freq_index();
        for row in AR5416_BB_RF_GAIN.iter() {
            mmio.write32(row[0], row[freq_index]);
        }

        self.override_ini(mmio)?;
        self.set_channel_regs(mmio);
        self.init_chain_masks(mmio);
        self.set_rf_regs(mmio)?;
        Ok(())
    }

    /// `ar5008_hw_override_ini` (`ar5008_phy.c:635-686`).
    ///
    /// The AR5416 keeps the RX block disabled until the MAC enables RXE
    /// (`ar5008_phy.c:640-645`) and needs the baseband clock gate disabled
    /// (`ar5008_phy.c:669-675`).
    fn override_ini<M: Mmio>(&self, mmio: &mut M) -> Result<(), Error> {
        let diag = mmio.read32(AR_DIAG_SW);
        mmio.write32(AR_DIAG_SW, diag | AR_DIAG_RX_DIS | AR_DIAG_RX_ABORT);
        // "Disable BB clock gating, necessary to avoid issues on AR5416 2.0"
        // (`ar5008_phy.c:671-675`): 0x9800 + (651 << 2) = 0xA22C.
        mmio.write32(AR_PHY_BASE + (651 << 2), 0x0000_0011);
        Ok(())
    }

    /// `ar5008_hw_set_channel_regs` (`ar5008_phy.c:688-719`).
    fn set_channel_regs<M: Mmio>(&self, mmio: &mut M) {
        // The DAC FIFO bit only exists from AR9285 1.2 on
        // (`ar5008_phy.c:694-696`), so it is always zero here.
        let mut phymode =
            AR_PHY_FC_HT_EN | AR_PHY_FC_SHORT_GI_40 | AR_PHY_FC_SINGLE_HT_LTF1 | AR_PHY_FC_WALSH;
        if self.config.mode.is_ht40() {
            phymode |= AR_PHY_FC_DYN2040_EN;
        }
        mmio.write32(AR_PHY_TURBO, phymode);

        // `ath9k_hw_set11nmac2040` (`hw.c:3065-3075`).
        let macmode = if self.config.mode.is_ht40() {
            AR_2040_JOINED_RX_CLEAR
        } else {
            0
        };
        mmio.write32(AR_2040_MODE, macmode);

        mmio.write32(AR_GTXTO, 25 << AR_GTXTO_TIMEOUT_LIMIT_S);
        mmio.write32(AR_CST, 0xF << AR_CST_TIMEOUT_LIMIT_S);
    }

    /// `ar5008_hw_init_chain_masks` (`ar5008_phy.c:590-633`).
    fn init_chain_masks<M: Mmio>(&self, mmio: &mut M) {
        let rx = self.config.rx_chainmask;
        match rx {
            0x5 => {
                let swap = mmio.read32(AR_PHY_ANALOG_SWAP);
                mmio.write32(AR_PHY_ANALOG_SWAP, swap | AR_PHY_SWAP_ALT_CHAIN);
                mmio.write32(AR_PHY_RX_CHAINMASK, u32::from(rx));
                mmio.write32(AR_PHY_CAL_CHAINMASK, u32::from(rx));
            }
            0x1 | 0x2 | 0x3 | 0x7 => {
                mmio.write32(AR_PHY_RX_CHAINMASK, u32::from(rx));
                mmio.write32(AR_PHY_CAL_CHAINMASK, u32::from(rx));
            }
            _ => {}
        }

        mmio.write32(AR_SELFGEN_MASK, u32::from(self.config.tx_chainmask));

        if self.config.tx_chainmask == 0x5 {
            let swap = mmio.read32(AR_PHY_ANALOG_SWAP);
            mmio.write32(AR_PHY_ANALOG_SWAP, swap | AR_PHY_SWAP_ALT_CHAIN);
        }
    }

    /// `ar5008_hw_set_rf_regs` (`ar5008_phy.c:524-576`).
    fn set_rf_regs<M: Mmio>(&mut self, mmio: &mut M) -> Result<(), Error> {
        let freq_index = self.config.mode.freq_index();

        // Bank 6 shadow: the mode column of `ar5416Bank6TPC`.
        for (slot, row) in AR5416_BANK6_TPC.iter().enumerate() {
            self.bank6[slot] = row[freq_index];
        }

        // Per-band OB/DB calibration, only from EEPROM revision 2 on
        // (`ar5008_phy.c:549-565`).
        if self.config.eep_minor_rev >= AR5416_EEP_MINOR_VER_2 {
            let (ob, db) = self.config.modal.for_band(self.config.mode.is_5ghz());
            if self.config.mode.is_5ghz() {
                modify_rx_buffer(&mut self.bank6, u32::from(ob), 3, 203, 0);
                modify_rx_buffer(&mut self.bank6, u32::from(db), 3, 200, 0);
            } else {
                modify_rx_buffer(&mut self.bank6, u32::from(ob), 3, 197, 0);
                modify_rx_buffer(&mut self.bank6, u32::from(db), 3, 194, 0);
            }
        }

        for row in AR5416_BANK0.iter() {
            mmio.write32(row[0], row[1]);
        }
        for row in AR5416_BANK1.iter() {
            mmio.write32(row[0], row[1]);
        }
        for row in AR5416_BANK2.iter() {
            mmio.write32(row[0], row[1]);
        }
        for row in AR5416_BANK3.iter() {
            mmio.write32(row[0], row[freq_index]);
        }
        self.write_bank6(mmio);
        for row in AR5416_BANK7.iter() {
            mmio.write32(row[0], row[1]);
        }
        Ok(())
    }

    /// `ar5008_write_bank6` (`ar5008_phy.c:89-103`).
    ///
    /// The address column comes from `INI_RA(array, r, 0)` (`calib.h:48-49`).
    /// Every bank-6 row but the last targets the same register (`0x989c`),
    /// so the *order* of these writes carries the bank contents.
    fn write_bank6<M: Mmio>(&self, mmio: &mut M) {
        for (slot, row) in AR5416_BANK6_TPC.iter().enumerate() {
            mmio.write32(row[0], self.bank6[slot]);
        }
    }

    /// `ar5008_restore_chainmask` (`ar5008_phy.c:903-911`).
    ///
    /// The calibration may clear the chain masks; upstream restores them
    /// after `init_cal`.
    fn restore_chainmask<M: Mmio>(&self, mmio: &mut M) {
        let rx = self.config.rx_chainmask;
        if rx == 0x3 || rx == 0x5 {
            mmio.write32(AR_PHY_RX_CHAINMASK, u32::from(rx));
            mmio.write32(AR_PHY_CAL_CHAINMASK, u32::from(rx));
        }
    }

    /// Bring the PHY up on `freq_mhz`.
    ///
    /// The order is the one Linux uses in `ath9k_hw_reset`
    /// (`hw.c:1963,1967,1984-1986,1990,2034,2040,2048`):
    ///
    /// 1. `process_ini` — static baseband values (`hw.c:1963`),
    /// 2. `set_rf_mode` — RF band of the analog front end (`hw.c:1967`),
    /// 3. `set_delta_slope` — fractional-N coefficients (`hw.c:1984`,
    ///    [`crate::ani::set_delta_slope`]),
    /// 4. `spur_mitigate` + `set_board_values` — EEPROM board data
    ///    (`hw.c:1985-1986`, [`crate::ani::spur_mitigate`] /
    ///    [`crate::ani::set_board_values`]); skipped when `board` is `None`,
    /// 5. `set_channel` — tune the synthesizer (`hw.c:1990`),
    /// 6. `init_bb` — enable the baseband and wait the synthesizer delay,
    /// 7. `init_cal` — AGC offset calibration (bounded),
    /// 8. `restore_chainmask` — undo any calibration side effect
    ///    (`hw.c:2048`).
    ///
    /// ANI itself is *not* started here: upstream calls
    /// `ath9k_hw_ani_init` from the op-start path (`hw.c:540`) and
    /// `ath9k_hw_ani_cache_ini_regs` between `rf_set_freq` and `init_bb`
    /// (`hw.c:1998`); both are exported from [`crate::ani`] for the kernel
    /// to call at RX start, together with the noise-floor calibration
    /// (`ath9k_hw_loadnf`/`ath9k_hw_start_nfcal`, `hw.c:2064-2065`).
    pub fn bring_up<M: Mmio, D: Delay>(
        &mut self,
        mmio: &mut M,
        delay: &mut D,
        freq_mhz: u16,
        timeout_us: u32,
        board: Option<&crate::ani::BoardValues>,
    ) -> Result<(), Error> {
        self.process_ini(mmio)?;
        self.set_rf_mode(mmio);
        crate::ani::set_delta_slope(mmio, freq_mhz)?;
        if let Some(board) = board {
            let five_ghz = self.config.mode.is_5ghz();
            crate::ani::spur_mitigate(mmio, board, freq_mhz);
            crate::ani::set_board_values(
                mmio,
                board,
                five_ghz,
                false,
                self.config.rx_chainmask,
                self.config.tx_chainmask,
                self.config.eep_minor_rev,
            );
        }
        self.set_channel(mmio, freq_mhz)?;
        self.init_bb(mmio, delay)?;
        self.init_cal(mmio, delay, timeout_us)?;
        self.restore_chainmask(mmio);
        Ok(())
    }

    /// `ar5008_hw_set_rfmode` (`ar5008_phy.c:826-846`).
    ///
    /// Selects the RF band of the analog front end. For an AR5416 the
    /// "dynamic" (CCK/OFDM) mode bit is set in 2.4 GHz and the band bit
    /// distinguishes RF2GHZ from RF5GHZ.
    pub fn set_rf_mode<M: Mmio>(&self, mmio: &mut M) {
        // 2.4 GHz uses the dynamic (CCK/OFDM) mode, 5 GHz plain OFDM
        // (`ar5008_phy.c:833-836`); the band bit distinguishes RF2GHZ from
        // RF5GHZ (`ar5008_phy.c:838-840`).
        let mut rf_mode = if self.config.mode.is_5ghz() {
            AR_PHY_MODE_OFDM
        } else {
            AR_PHY_MODE_DYNAMIC
        };
        rf_mode |= if self.config.mode.is_5ghz() {
            AR_PHY_MODE_RF5GHZ
        } else {
            AR_PHY_MODE_RF2GHZ
        };
        mmio.write32(AR_PHY_MODE, rf_mode);
    }

    /// Tune the synthesizer to `freq_mhz`.
    ///
    /// Port of `ar5008_hw_set_channel` (`ar5008_phy.c:203-273`), the
    /// `rf_set_freq` implementation for the AR5008 family.
    pub fn set_channel<M: Mmio>(&mut self, mmio: &mut M, freq_mhz: u16) -> Result<(), Error> {
        let freq = i32::from(freq_mhz);
        let mut channel_sel: u32;
        let mut b_mode_synth: u32 = 0;
        let mut a_mode_ref_sel: u32 = 0;

        if freq < 4800 {
            if (freq - 2192) % 5 == 0 {
                channel_sel = (((freq - 672) * 2 - 3040) / 10) as u32;
                b_mode_synth = 0;
            } else if (freq - 2224) % 5 == 0 {
                channel_sel = (((freq - 704) * 2 - 3040) / 10) as u32;
                b_mode_synth = 1;
            } else {
                return Err(Error::InvalidChannel { freq_mhz });
            }
            channel_sel = (channel_sel << 2) & 0xff;
            channel_sel = reverse_bits(channel_sel, 8);

            // Channel 14 (2484 MHz) uses the "Japan" CCK setting
            // (`ar5008_phy.c:233-241`).
            let txctl = mmio.read32(AR_PHY_CCK_TX_CTRL);
            if freq_mhz == 2484 {
                mmio.write32(AR_PHY_CCK_TX_CTRL, txctl | AR_PHY_CCK_TX_CTRL_JAPAN);
            } else {
                mmio.write32(AR_PHY_CCK_TX_CTRL, txctl & !AR_PHY_CCK_TX_CTRL_JAPAN);
            }
        } else if freq % 20 == 0 && freq >= 5120 {
            channel_sel = reverse_bits((((freq - 4800) / 20) as u32) << 2, 8);
            // AR5416 uses reference select 1 (AR9100/AR9160 would use 2,
            // `ar5008_phy.c:250-253`).
            a_mode_ref_sel = reverse_bits(1, 2);
        } else if freq % 10 == 0 {
            channel_sel = reverse_bits((((freq - 4800) / 10) as u32) << 1, 8);
            a_mode_ref_sel = reverse_bits(1, 2);
        } else if freq % 5 == 0 {
            channel_sel = reverse_bits(((freq - 4800) / 5) as u32, 8);
            a_mode_ref_sel = reverse_bits(1, 2);
        } else {
            return Err(Error::InvalidChannel { freq_mhz });
        }

        // 2.4 GHz orientation fix-up (`ar5008_hw_force_bias`,
        // `ar5008_phy.c:164-194`).
        if freq < 3000 {
            let new_bias: u32 = if freq < 2412 {
                0
            } else if freq < 2422 {
                1
            } else {
                2
            };
            let tmp_reg = reverse_bits(new_bias, 3);
            modify_rx_buffer(&mut self.bank6, tmp_reg, 3, 181, 3);
            self.write_bank6(mmio);
        }

        let reg32 =
            (channel_sel << 8) | (a_mode_ref_sel << 2) | (b_mode_synth << 1) | (1 << 5) | 0x1;
        mmio.write32(crate::regs::phy_reg(0x37), reg32);
        Ok(())
    }

    /// TX-channel switch with the regulatory gate applied.
    ///
    /// [`Phy::set_channel`] itself stays ungated because the same synthesizer
    /// programming is used for passive RX (scanning NO_IR/DFS channels is
    /// legal; transmitting on them is not). The TX path must call this
    /// instead: it resolves `freq_mhz` to a [`Channel`], asks the EEPROM
    /// domain whether TX is allowed (`regd.c:385-401,403-432`) and fails
    /// closed with [`Error::RegDomainDeny`] — an unknown domain denies every
    /// channel.
    pub fn set_channel_checked<M: Mmio>(
        &mut self,
        mmio: &mut M,
        freq_mhz: u16,
    ) -> Result<(), Error> {
        match Channel::from_freq_mhz(freq_mhz) {
            Some(ch) if !self.config.reg_domain.allows_channel(&ch) => Err(Error::RegDomainDeny {
                channel: ch.ieee,
                domain: self.config.reg_domain,
            }),
            _ => self.set_channel(mmio, freq_mhz),
        }
    }

    /// `ar5008_hw_init_bb` (`ar5008_phy.c:578-588`).
    ///
    /// Enables the baseband and waits the synthesizer delay.
    pub fn init_bb<M: Mmio, D: Delay>(&mut self, mmio: &mut M, delay: &mut D) -> Result<(), Error> {
        let synth_delay = mmio.read32(AR_PHY_RX_DELAY) & AR_PHY_RX_DELAY_DELAY;
        mmio.write32(AR_PHY_ACTIVE, AR_PHY_ACTIVE_EN);
        // `ath9k_hw_synth_delay` (`hw.c:97-108`): the register value is in
        // units of 10 ns and the baseband needs `BASE_ACTIVATE_DELAY` more.
        delay.delay_us(synth_delay / 10 + BASE_ACTIVATE_DELAY_US);
        Ok(())
    }

    /// `ar9002_hw_init_cal` (`ar9002_calib.c:845-886`).
    ///
    /// For an AR5416 this is the AGC offset calibration: set `CAL`, wait for
    /// the hardware to clear it. The wait is bounded.
    pub fn init_cal<M: Mmio, D: Delay>(
        &mut self,
        mmio: &mut M,
        delay: &mut D,
        timeout_us: u32,
    ) -> Result<(), Error> {
        let agc = mmio.read32(AR9002_PHY_AGC_CONTROL);
        mmio.write32(AR9002_PHY_AGC_CONTROL, agc | AR_PHY_AGC_CONTROL_CAL);

        let mut waited = 0u32;
        while mmio.read32(AR9002_PHY_AGC_CONTROL) & AR_PHY_AGC_CONTROL_CAL != 0 {
            if waited >= timeout_us {
                return Err(Error::PhyCalTimeout);
            }
            delay.delay_us(AH_TIME_QUANTUM_US);
            waited = waited.saturating_add(AH_TIME_QUANTUM_US);
        }
        Ok(())
    }

    /// The analog bank 6 shadow buffer (diagnostics/tests).
    pub fn bank6(&self) -> &[u32; BANK6_ROWS] {
        &self.bank6
    }
}

/// `ath9k_hw_reverse_bits` (`hw.c:154-164`).
fn reverse_bits(val: u32, n: u32) -> u32 {
    let mut retval = 0u32;
    let mut val = val;
    for _ in 0..n {
        retval = (retval << 1) | (val & 1);
        val >>= 1;
    }
    retval
}

/// `ar5008_hw_phy_modify_rx_buffer` (`ar5008_phy.c:111-135`).
///
/// Swizzles `num_bits` of `reg32` into the analog buffer at `first_bit`
/// (1-based bit index) and byte `column`.
///
/// The Linux code uses signed counters so that `bitsLeft` may go negative
/// when the last field straddles a byte boundary; the signed arithmetic is
/// reproduced here.
fn modify_rx_buffer(rf_buf: &mut [u32], reg32: u32, num_bits: u32, first_bit: u32, column: u32) {
    let mut tmp32 = reverse_bits(reg32, num_bits);
    let mut array_entry = ((first_bit - 1) / 8) as usize;
    let mut bit_position = ((first_bit - 1) % 8) as i32;
    let mut bits_left = num_bits as i32;

    while bits_left > 0 {
        let last_bit = if bit_position + bits_left > 8 {
            8
        } else {
            bit_position + bits_left
        };
        let mask = (((1u32 << last_bit) - 1) ^ ((1u32 << bit_position) - 1)) << (column * 8);
        if let Some(word) = rf_buf.get_mut(array_entry) {
            *word &= !mask;
            *word |= ((tmp32 << bit_position) << (column * 8)) & mask;
        }
        bits_left -= 8 - bit_position;
        tmp32 >>= (8 - bit_position) as u32;
        bit_position = 0;
        array_entry += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::regs::{
        AR_PHY_CAL_CHAINMASK as CAL_CHAINMASK, AR_PHY_RX_CHAINMASK as RX_CHAINMASK,
        AR_SELFGEN_MASK as SELFGEN_MASK,
    };
    use crate::test_support::{MockDelay, MockMmio, MockPci, sample_eeprom};

    fn config(mode: PhyMode) -> PhyConfig {
        PhyConfig {
            mode,
            rx_chainmask: 0x3,
            tx_chainmask: 0x3,
            mac_rev: SREV_REVISION_5416_22,
            eep_minor_rev: 0x13,
            modal: ModalCal {
                ob_5g: 3,
                db_5g: 2,
                ob_2g: 7,
                db_2g: 9,
            },
            reg_domain: RegDomain::Us,
        }
    }

    fn new_phy(mode: PhyMode) -> Phy {
        Phy::new(config(mode))
    }

    #[test]
    fn mode_indices_match_linux() {
        assert_eq!(PhyMode::G5Ht20.modes_index(), 1);
        assert_eq!(PhyMode::G5Ht40.modes_index(), 2);
        assert_eq!(PhyMode::G2Ht40.modes_index(), 3);
        assert_eq!(PhyMode::G2Ht20.modes_index(), 4);
        assert_eq!(PhyMode::G5Ht20.freq_index(), 1);
        assert_eq!(PhyMode::G5Ht40.freq_index(), 1);
        assert_eq!(PhyMode::G2Ht40.freq_index(), 2);
        assert_eq!(PhyMode::G2Ht20.freq_index(), 2);
    }

    #[test]
    fn reverse_bits_matches_linux() {
        assert_eq!(reverse_bits(1, 3), 4);
        assert_eq!(reverse_bits(0b101, 3), 0b101);
        assert_eq!(reverse_bits(0xB0, 8), 0x0D);
        assert_eq!(reverse_bits(1, 2), 0b10);
        assert_eq!(reverse_bits(9, 3), 0b100);
    }

    #[test]
    fn accepts_the_real_ar5418_revision_and_eeprom_version() {
        // The AR5418 in the MacBook2,1 reports `srev=0xc.2` (hardware
        // revision 2.2) but an EEPROM minor revision of 0x13 (19). Linux
        // gates the unmodified ADDAC table on the *hardware* revision
        // (`AR_SREV_5416_22_OR_LATER`, `reg.h:832-835`), so this must be
        // accepted: gating on the EEPROM version would refuse the real card.
        let mut phy = Phy::new(PhyConfig {
            mac_rev: SREV_REVISION_5416_22,
            eep_minor_rev: 0x13,
            ..config(PhyMode::G2Ht20)
        });
        let mut mmio = MockMmio::default();
        assert!(phy.process_ini(&mut mmio).is_ok());
    }

    #[test]
    fn a_probed_ar5418_can_bring_the_phy_up() {
        // End-to-end: the F1 probe result must be enough to program the PHY.
        // The mock card is an AR5418 (`srev=0xc.2`, EEPROM `0xe.13`), which
        // is exactly the target hardware.
        let mut pci = MockPci::ar5418();
        let mut mmio = MockMmio::with_eeprom(sample_eeprom());
        let mut delay = MockDelay::default();
        let info = crate::probe::probe(
            &mut pci,
            &mut mmio,
            &mut delay,
            &crate::probe::ProbeConfig::default(),
        )
        .unwrap();

        let config = PhyConfig::from_device_info(&info, PhyMode::G2Ht20);
        assert_eq!(config.mac_rev, SREV_REVISION_5416_22);
        assert_eq!(config.eep_minor_rev, 0x13);
        assert_eq!(config.rx_chainmask, 0x7);
        assert_eq!(config.tx_chainmask, 0x7);
        assert_eq!(config.modal, info.eeprom.modal);

        let mut phy = Phy::new(config);
        phy.bring_up(&mut mmio, &mut delay, 2437, 1_000, None)
            .unwrap();
    }

    #[test]
    fn rejects_old_hardware_revisions() {
        // Hardware revision 2.0 needs the patched ADDAC table
        // (`ar9002_hw.c:93-96`), which this crate does not implement.
        for mac_rev in [
            crate::regs::SREV_REVISION_5416_10,
            crate::regs::SREV_REVISION_5416_20,
        ] {
            let mut phy = Phy::new(PhyConfig {
                mac_rev,
                ..config(PhyMode::G2Ht20)
            });
            let mut mmio = MockMmio::default();
            assert!(matches!(
                phy.process_ini(&mut mmio),
                Err(Error::UnsupportedPhyRevision { mac_rev: r }) if r == mac_rev
            ));
        }
    }

    #[test]
    fn old_eeprom_revisions_skip_the_ob_db_calibration() {
        // `AR5416_EEP_MINOR_VER_2` (`eeprom.h:137`): before it, the EEPROM
        // carries no per-band OB/DB bytes, so bank 6 keeps the raw table
        // values (`ar5008_phy.c:549`).
        let mut phy = Phy::new(PhyConfig {
            eep_minor_rev: 1,
            ..config(PhyMode::G5Ht20)
        });
        let mut mmio = MockMmio::default();
        phy.process_ini(&mut mmio).unwrap();

        assert_eq!(phy.bank6()[24], AR5416_BANK6_TPC[24][1]);
        assert_eq!(phy.bank6()[25], AR5416_BANK6_TPC[25][1]);
    }

    #[test]
    fn bank6_is_written_as_an_ordered_sequence() {
        // Every bank-6 row but the last targets the same register
        // (`0x989c`) — the ADDAC and bank-7 tables use it too — so the
        // *order* of the writes carries the bank contents
        // (`ar5008_write_bank6`, `ar5008_phy.c:89-103`).
        let mut phy = new_phy(PhyMode::G5Ht20);
        let mut mmio = MockMmio::default();
        phy.process_ini(&mut mmio).unwrap();

        let writes = mmio.writes();
        let matches = writes.windows(AR5416_BANK6_TPC.len()).any(|window| {
            window
                .iter()
                .zip(AR5416_BANK6_TPC.iter())
                .enumerate()
                .all(|(i, (write, row))| write.0 == row[0] && write.1 == phy.bank6()[i])
        });
        assert!(matches, "no contiguous bank 6 write sequence found");
    }

    #[test]
    fn process_ini_writes_the_expected_registers() {
        let mut phy = new_phy(PhyMode::G2Ht20);
        let mut mmio = MockMmio::default();
        phy.process_ini(&mut mmio).unwrap();

        let writes = mmio.writes();
        assert_eq!(writes[0], (AR_PHY_BASE, 0x0000_0007));

        // ADDAC: external radio selected, then the table, then internal
        // (`ar5008_phy.c:744-749`).
        assert_eq!(
            writes[1],
            (AR_PHY_ADC_SERIAL_CTL, AR_PHY_SEL_EXTERNAL_RADIO)
        );
        for (i, row) in AR5416_ADDAC.iter().enumerate() {
            assert_eq!(writes[2 + i], (row[0], row[1]));
        }
        assert_eq!(
            writes[2 + AR5416_ADDAC.len()],
            (AR_PHY_ADC_SERIAL_CTL, AR_PHY_SEL_INTERNAL_ADDAC)
        );

        // The first mode row is written with the 2 GHz HT20 column
        // (`ar5416Modes[0]`, `ar5008_initvals.h:17-82`).
        assert!(writes.contains(&(0x0000_1030, 0x0000_0160)));
        // The first common row is mode independent.
        assert!(writes.contains(&(0x0000_000C, 0x0000_0000)));
        // Baseband RF gain uses the 2 GHz column.
        assert!(writes.contains(&(0x0000_9A00, 0x0000_0000)));

        // The RX block is disabled until the MAC enables RXE. The common
        // table also touches `AR_DIAG_SW`, so the last write is the one that
        // matters.
        let diag = writes
            .iter()
            .rev()
            .find(|&(reg, _)| *reg == AR_DIAG_SW)
            .unwrap()
            .1;
        assert_eq!(
            diag & (AR_DIAG_RX_DIS | AR_DIAG_RX_ABORT),
            AR_DIAG_RX_DIS | AR_DIAG_RX_ABORT
        );

        // Baseband clock gating disabled: `0x9800 + (651 << 2)` = 0xA22C
        // (`ar5008_phy.c:675`).
        assert!(writes.contains(&(0x0000_A22C, 0x0000_0011)));

        // Chain masks.
        assert!(writes.contains(&(RX_CHAINMASK, 0x3)));
        assert!(writes.contains(&(CAL_CHAINMASK, 0x3)));
        assert!(writes.contains(&(SELFGEN_MASK, 0x3)));

        // HT20 has no dynamic 20/40 and no joined RX.
        let turbo = writes
            .iter()
            .rev()
            .find(|&(reg, _)| *reg == AR_PHY_TURBO)
            .unwrap()
            .1;
        assert_eq!(turbo & AR_PHY_FC_DYN2040_EN, 0);
        assert_eq!(turbo & AR_PHY_FC_HT_EN, AR_PHY_FC_HT_EN);
    }

    #[test]
    fn process_ini_selects_the_5ghz_columns() {
        let mut phy = new_phy(PhyMode::G5Ht20);
        let mut mmio = MockMmio::default();
        phy.process_ini(&mut mmio).unwrap();

        let writes = mmio.writes();
        // 5 GHz HT20 column of `ar5416Modes`.
        assert!(writes.contains(&(0x0000_1030, 0x0000_0230)));
        // 5 GHz column of `ar5416BB_RfGain`.
        assert!(writes.contains(&(0x0000_9A04, 0x0000_0040)));
    }

    #[test]
    fn ht40_sets_the_dynamic_2040_bits() {
        let mut phy = new_phy(PhyMode::G5Ht40);
        let mut mmio = MockMmio::default();
        phy.process_ini(&mut mmio).unwrap();

        let writes = mmio.writes();
        let turbo = writes
            .iter()
            .rev()
            .find(|&(reg, _)| *reg == AR_PHY_TURBO)
            .unwrap()
            .1;
        assert_eq!(turbo & AR_PHY_FC_DYN2040_EN, AR_PHY_FC_DYN2040_EN);
        let macmode = writes
            .iter()
            .rev()
            .find(|&(reg, _)| *reg == AR_2040_MODE)
            .unwrap()
            .1;
        assert_eq!(macmode, AR_2040_JOINED_RX_CLEAR);
    }

    #[test]
    fn bank6_is_patched_with_the_eeprom_ob_db() {
        // 2 GHz: `ob` at bit 197 (row 24, byte 0, bits 4..6) and `db` at bit
        // 194 (row 24, byte 0, bits 1..3) — `ar5008_phy.c:553-556`.
        let mut phy = new_phy(PhyMode::G2Ht20);
        let mut mmio = MockMmio::default();
        phy.process_ini(&mut mmio).unwrap();

        // Base value `ar5416Bank6TPC[24]` is 0x003000f2.
        assert_eq!(AR5416_BANK6_TPC[24][2], 0x0030_00f2);
        // ob = 7 -> bits 4..6 = 0b111; db = 9 -> reverse_bits(9, 3) = 0b100
        // placed at bit 1 -> bits 1..3 = 0b100.
        assert_eq!(phy.bank6()[24], 0x0030_00f8);

        // The bank 6 registers are written with the patched values.
        let writes = mmio.writes();
        assert!(writes.contains(&(0x0000_989C, 0x0030_00f8)));
    }

    #[test]
    fn bank6_is_patched_with_the_5ghz_ob_db() {
        // 5 GHz: `ob` at bit 203 (row 25, byte 0, bits 2..4) and `db` at bit
        // 200 (row 24, byte 0, bit 7) — `ar5008_phy.c:560-563`.
        let mut phy = new_phy(PhyMode::G5Ht20);
        let mut mmio = MockMmio::default();
        phy.process_ini(&mut mmio).unwrap();

        // Base values `ar5416Bank6TPC[24]` = 0x003000f2, `[25]` = 0x00440016.
        assert_eq!(AR5416_BANK6_TPC[24][1], 0x0030_00f2);
        assert_eq!(AR5416_BANK6_TPC[25][1], 0x0044_0016);
        // ob = 3 -> reverse_bits(3, 3) = 0b110 placed at bit 2 -> bits 2..4
        // of row 25 become 0b110.
        //
        // db = 2 -> reverse_bits(2, 3) = 0b010 placed at bit 7 of row 24. The
        // field straddles the row boundary, so the swizzle continues into
        // row 25 (`ar5008_phy.c:122-134`): the two remaining bits land in
        // bits 0..1 of row 25.
        assert_eq!(phy.bank6()[24], 0x0030_0072);
        assert_eq!(phy.bank6()[25], 0x0044_0019);
    }

    #[test]
    fn set_channel_computes_the_synthesizer_values() {
        // 2.4 GHz: channel 6 (2437 MHz).
        let mut phy = new_phy(PhyMode::G2Ht20);
        let mut mmio = MockMmio::default();
        phy.set_channel(&mut mmio, 2437).unwrap();
        let synth = mmio
            .writes()
            .iter()
            .find(|(reg, _)| *reg == crate::regs::phy_reg(0x37))
            .unwrap()
            .1;
        // channelSel = reverse_bits((49 << 2) & 0xff, 8) = reverse_bits(196)
        let expected_sel = reverse_bits(196, 8);
        assert_eq!(synth & 0xff00, expected_sel << 8);
        assert_eq!(synth & 0x04, 0, "2 GHz uses no reference select");
        assert_eq!(synth & 0x02, 0, "channel 6 is not in the second synth mode");

        // 5 GHz: channel 36 (5180 MHz) is a 20 MHz channel centre.
        let mut phy = new_phy(PhyMode::G5Ht20);
        let mut mmio = MockMmio::default();
        phy.set_channel(&mut mmio, 5180).unwrap();
        let synth = mmio
            .writes()
            .iter()
            .find(|(reg, _)| *reg == crate::regs::phy_reg(0x37))
            .unwrap()
            .1;
        let expected_sel = reverse_bits(((5180 - 4800) / 20) << 2, 8);
        assert_eq!(synth & 0xff00, expected_sel << 8);
        // `aModeRefSel = reverse_bits(1, 2) = 2` (`ar5008_phy.c:246`).
        assert_eq!(synth & 0x0C, reverse_bits(1, 2) << 2);
    }

    #[test]
    fn set_channel_rejects_impossible_frequencies() {
        let mut phy = new_phy(PhyMode::G2Ht20);
        let mut mmio = MockMmio::default();
        assert_eq!(
            phy.set_channel(&mut mmio, 2436),
            Err(Error::InvalidChannel { freq_mhz: 2436 })
        );
        assert_eq!(
            phy.set_channel(&mut mmio, 5181),
            Err(Error::InvalidChannel { freq_mhz: 5181 })
        );
    }

    #[test]
    fn set_channel_checked_enforces_the_regulatory_domain() {
        // US domain (the test config): ch 6 OK, ch 12 NO_IR, ch 52 DFS,
        // ch 14 not in domain — all denied before any synthesizer write.
        let mut phy = new_phy(PhyMode::G2Ht20);
        let mut mmio = MockMmio::default();
        phy.set_channel_checked(&mut mmio, 2437).unwrap();
        assert!(
            mmio.writes()
                .iter()
                .any(|(r, _)| *r == crate::regs::phy_reg(0x37))
        );

        // (US domain denies ch 12/14 NO_IR and ch 52 DFS; ch 149 @5745 is allowed.)
        for (freq, ch) in [(2467u16, 12u8), (2484, 14), (5260, 52)] {
            let mut phy = new_phy(PhyMode::G2Ht20);
            let mut mmio = MockMmio::default();
            assert_eq!(
                phy.set_channel_checked(&mut mmio, freq),
                Err(Error::RegDomainDeny {
                    channel: ch,
                    domain: RegDomain::Us
                })
            );
            // Fail closed: nothing reached the synthesizer register.
            assert!(
                !mmio
                    .writes()
                    .iter()
                    .any(|(r, _)| *r == crate::regs::phy_reg(0x37))
            );
        }

        // Unknown domain denies everything, even channel 1.
        let mut phy = Phy::new(PhyConfig {
            reg_domain: RegDomain::Unknown,
            ..config(PhyMode::G2Ht20)
        });
        let mut mmio = MockMmio::default();
        assert!(matches!(
            phy.set_channel_checked(&mut mmio, 2412),
            Err(Error::RegDomainDeny {
                channel: 1,
                domain: RegDomain::Unknown
            })
        ));

        // But the raw RX-path switch stays available for passive scans.
        let mut phy = new_phy(PhyMode::G2Ht20);
        let mut mmio = MockMmio::default();
        phy.set_channel(&mut mmio, 2467).unwrap();

        // And an allowed 5 GHz channel passes the gate in US domain.
        let mut phy = new_phy(PhyMode::G5Ht20);
        let mut mmio = MockMmio::default();
        phy.set_channel_checked(&mut mmio, 5745).unwrap();
    }

    #[test]
    fn channel_14_sets_the_japan_cck_bit() {
        let mut phy = new_phy(PhyMode::G2Ht20);
        let mut mmio = MockMmio::default();
        mmio.set_reg(AR_PHY_CCK_TX_CTRL, 0);
        phy.set_channel(&mut mmio, 2484).unwrap();
        let cck = mmio
            .writes()
            .iter()
            .rev()
            .find(|&(reg, _)| *reg == AR_PHY_CCK_TX_CTRL)
            .unwrap()
            .1;
        assert_eq!(cck & AR_PHY_CCK_TX_CTRL_JAPAN, AR_PHY_CCK_TX_CTRL_JAPAN);
    }

    #[test]
    fn the_2ghz_bias_fixup_patches_bank6() {
        // `ar5008_hw_force_bias` (`ar5008_phy.c:164-194`) pre-reverses the
        // bias and swizzles `rf_pwd_icsyndiv` into bank 6 row 22, byte 3,
        // bits 4..6. The swizzle reverses the bits a second time, so the
        // field ends up bit-reversed twice.
        let mut phy = new_phy(PhyMode::G2Ht20);
        let mut mmio = MockMmio::default();
        phy.process_ini(&mut mmio).unwrap();
        let before = phy.bank6()[22];

        // Channel 1 (2412 MHz) uses bias 1 -> 0b001 in bits 4..6.
        phy.set_channel(&mut mmio, 2412).unwrap();
        let after = phy.bank6()[22];
        assert_eq!(after & 0x7000_0000, 0x1000_0000);
        assert_eq!(after & !0x7000_0000, before & !0x7000_0000);

        // Channel 6 (2437 MHz) uses bias 2 -> 0b010 in bits 4..6.
        let mut phy = new_phy(PhyMode::G2Ht20);
        let mut mmio = MockMmio::default();
        phy.process_ini(&mut mmio).unwrap();
        phy.set_channel(&mut mmio, 2437).unwrap();
        assert_eq!(phy.bank6()[22] & 0x7000_0000, 0x2000_0000);
    }

    #[test]
    fn set_rf_mode_selects_the_band() {
        let phy = new_phy(PhyMode::G2Ht20);
        let mut mmio = MockMmio::default();
        phy.set_rf_mode(&mut mmio);
        let mode = mmio
            .writes()
            .iter()
            .find(|(reg, _)| *reg == AR_PHY_MODE)
            .unwrap()
            .1;
        assert_eq!(mode, AR_PHY_MODE_DYNAMIC | AR_PHY_MODE_RF2GHZ);

        let phy = new_phy(PhyMode::G5Ht20);
        let mut mmio = MockMmio::default();
        phy.set_rf_mode(&mut mmio);
        let mode = mmio
            .writes()
            .iter()
            .find(|(reg, _)| *reg == AR_PHY_MODE)
            .unwrap()
            .1;
        assert_eq!(mode, AR_PHY_MODE_OFDM | AR_PHY_MODE_RF5GHZ);
    }

    #[test]
    fn init_bb_enables_the_baseband_and_waits() {
        let mut phy = new_phy(PhyMode::G2Ht20);
        let mut mmio = MockMmio::default();
        mmio.set_reg(AR_PHY_RX_DELAY, 0x0000_1234);
        let mut delay = MockDelay::default();
        phy.init_bb(&mut mmio, &mut delay).unwrap();
        assert!(mmio.writes().contains(&(AR_PHY_ACTIVE, AR_PHY_ACTIVE_EN)));
        // 0x1234 / 10 + 100 us.
        assert_eq!(delay.total_us, 0x1234 / 10 + BASE_ACTIVATE_DELAY_US);
    }

    #[test]
    fn bring_up_runs_the_linux_reset_order() {
        let mut phy = new_phy(PhyMode::G2Ht20);
        let mut mmio = MockMmio::default();
        let mut delay = MockDelay::default();
        phy.bring_up(&mut mmio, &mut delay, 2437, 1_000, None)
            .unwrap();

        let writes = mmio.writes();
        // Some of these registers are also part of the initval tables, so the
        // last write is the one that carries the bring-up step.
        let last_of = |reg: u32| writes.iter().rposition(|(r, _)| *r == reg).unwrap();
        // process_ini -> set_rf_mode -> delta_slope -> set_channel ->
        // init_bb -> init_cal.
        assert!(last_of(AR_PHY_BASE) < last_of(AR_PHY_MODE));
        assert!(last_of(AR_PHY_MODE) < last_of(crate::ani::AR_PHY_TIMING3));
        assert!(last_of(crate::ani::AR_PHY_TIMING3) < last_of(crate::regs::phy_reg(0x37)));
        assert!(last_of(crate::regs::phy_reg(0x37)) < last_of(AR_PHY_ACTIVE));
        assert!(last_of(AR_PHY_ACTIVE) < last_of(AR9002_PHY_AGC_CONTROL));
    }

    #[test]
    fn bring_up_with_board_values_runs_the_full_reset_order() {
        // With EEPROM board values the dynamic steps Linux runs between
        // `set_rfmode` and `rf_set_freq` (`hw.c:1984-1990`) must appear in
        // order: delta slope, spur mitigation, board values, then the
        // synthesizer tune.
        let mut phy = new_phy(PhyMode::G2Ht20);
        let mut mmio = MockMmio::default();
        let mut delay = MockDelay::default();
        let board = crate::ani::BoardValues {
            ant_ctrl_chain: [0x1111_1111, 0x2222_2222, 0x3333_3333],
            ant_ctrl_common: 0x4444_4444,
            switch_settling: 0x52,
            tx_rx_atten_ch: [23, 23, 23],
            rx_tx_margin_ch: [1, 1, 1],
            adc_desired_size: 0,
            pga_desired_size: 0,
            tx_end_to_xpa_off: 0,
            tx_end_to_rx_on: 0,
            tx_frame_to_xpa_on: 0,
            thresh_62: 0x40,
            iq_cal_i_ch: [0, 0, 0],
            iq_cal_q_ch: [0, 0, 0],
            tx_frame_to_data_start: 0,
            tx_frame_to_pa_on: 0,
            bsw_atten: [0, 0, 0],
            bsw_margin: [0, 0, 0],
            sw_settle_ht40: 0,
            // One spur at 2437.0 MHz (units of 100 kHz, `eeprom.h:332-336`),
            // then the `AR_NO_SPUR` terminator (`ani.rs:112`).
            spur_chans: [24370, crate::ani::AR_NO_SPUR, 0, 0, 0],
        };
        phy.bring_up(&mut mmio, &mut delay, 2437, 1_000, Some(&board))
            .unwrap();

        let writes = mmio.writes();
        let last_of = |reg: u32| writes.iter().rposition(|(r, _)| *r == reg).unwrap();
        assert!(last_of(AR_PHY_BASE) < last_of(AR_PHY_MODE));
        // delta slope programs AR_PHY_TIMING3 (`ar5008_phy.c:866-871`).
        assert!(last_of(AR_PHY_MODE) < last_of(crate::ani::AR_PHY_TIMING3));
        // spur mitigation programs the spur register (`ar5008_phy.c:433-491`).
        assert!(last_of(crate::ani::AR_PHY_TIMING3) < last_of(crate::ani::AR_PHY_SPUR_REG));
        // board values program the analog switch common register
        // (`eeprom_def.c:478-479`).
        assert!(last_of(crate::ani::AR_PHY_SPUR_REG) < last_of(crate::ani::AR_PHY_SWITCH_COM));
        // ... then the synthesizer tune (`ar5008_hw_set_channel`).
        assert!(last_of(crate::ani::AR_PHY_SWITCH_COM) < last_of(crate::regs::phy_reg(0x37)));
        assert!(last_of(crate::regs::phy_reg(0x37)) < last_of(AR_PHY_ACTIVE));
        assert!(last_of(AR_PHY_ACTIVE) < last_of(AR9002_PHY_AGC_CONTROL));
        // Board values really landed.
        assert!(writes.contains(&(crate::ani::AR_PHY_SWITCH_COM, 0x4444)));
    }

    #[test]
    fn init_cal_waits_for_the_hardware_and_is_bounded() {
        let mut phy = new_phy(PhyMode::G2Ht20);
        let mut mmio = MockMmio::default();
        phy.init_cal(&mut mmio, &mut MockDelay::default(), 1_000)
            .unwrap();
        assert!(
            mmio.writes()
                .contains(&(AR9002_PHY_AGC_CONTROL, AR_PHY_AGC_CONTROL_CAL))
        );

        // The hardware never clears CAL: the wait must expire.
        let mut mmio = MockMmio {
            agc_cal_stuck: true,
            ..MockMmio::default()
        };
        let mut delay = MockDelay::default();
        assert_eq!(
            phy.init_cal(&mut mmio, &mut delay, 1_000),
            Err(Error::PhyCalTimeout)
        );
        assert!(delay.total_us >= 1_000);
    }
}
