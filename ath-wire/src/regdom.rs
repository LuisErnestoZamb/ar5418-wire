//! Regulatory domain filtering from the EEPROM `regDmn` words.
//!
//! The AR5416/AR5418 stores two regulatory-domain words in the def EEPROM
//! base header, `baseEepHeader.regDmn[2]` (`eeprom.h:289`). Upstream reads
//! only `regDmn[0]` (`EEP_REG_0`, `eeprom_def.c:352-353`) into
//! `regulatory->current_rd` (`hw.c:2493-2494`) and prints `regDmn[1]` as
//! "RegDomain2" (`eeprom_def.c:227-228`); this module decodes both, but
//! only `regDmn[0]` gates channels, exactly like upstream.
//!
//! Channel gating models `ath/regd.c`: the world-SKU and country-ERD masks
//! (`regd.h:40-45`), the `ctl_group` classes (`regd.h:25-29`), NO_IR on
//! 2.4 GHz channels 12-13 (`regd.c:385-401`), channel 14 Japan-only, and
//! DFS (radar) frequencies 5260-5700 MHz which a STA without radar support
//! must not initiate radiation on (`regd.c:257-264,403-432`). Everything
//! unrecognized fails closed: unknown domains deny all TX.
//!
//! # Reference
//!
//! - `ath/regd.h` (v6.6) — `enum ctl_group`, SKU/ERD masks
//! - `ath/regd_common.h` (v6.6) — `EnumRd` values
//! - `ath/regd.c` (v6.6) — `ath_regd_get_eepromRD`, `is_wwr_sku`,
//!   `ath_is_radar_freq`, NO_IR/DFS flag application
//! - `ath9k/hw.c:2493-2505` — `current_rd` from `EEP_REG_0`
//! - `ath9k/eeprom_def.c:227-228,352-353` — `regDmn[0]`/`regDmn[1]`, `EEP_REG_0`

use crate::channel::{Band, CHANNELS_2GHZ, CHANNELS_5GHZ, Channel};
use crate::eeprom::EepromBaseHeader;
use crate::error::Error;

/// `COUNTRY_ERD_FLAG` (`ath/regd.h:40`) — `regDmn[0]` is a country code,
/// not a `ctl_group`.
pub const COUNTRY_ERD_FLAG: u16 = 0x8000;
/// `WORLDWIDE_ROAMING_FLAG` (`ath/regd.h:41`) — stripped before decode
/// (`ath_regd_get_eepromRD`, `regd.c:205-207`).
pub const WORLDWIDE_ROAMING_FLAG: u16 = 0x4000;
/// `WORLD_SKU_MASK` (`ath/regd.h:44`).
pub const WORLD_SKU_MASK: u16 = 0x00F0;
/// `WORLD_SKU_PREFIX` (`ath/regd.h:45`).
pub const WORLD_SKU_PREFIX: u16 = 0x0060;
/// `WORLD` (`regd.c:226` — `case 0x60` in the world-regdomain switch).
pub const WORLD: u16 = 0x60;
/// `CTRY_DEFAULT` (`ath/regd.h:31`) — no country, restrictive default.
pub const CTRY_DEFAULT: u16 = 0x0000;
/// `CTL_FCC` (`ath/regd.h:26`).
pub const CTL_FCC: u16 = 0x10;
/// `CTL_ETSI` (`ath/regd.h:28`).
pub const CTL_ETSI: u16 = 0x30;
/// `CTL_MKK` (`ath/regd.h:27`).
pub const CTL_MKK: u16 = 0x40;

/// Regulatory domain class decoded from the EEPROM `regDmn` words.
///
/// Values correspond to `ath/regd.h` `ctl_group` (`regd.h:25-29`) plus the
/// world SKU (`regd.h:44-45`, `regd.c:195-199`) and `CTRY_DEFAULT`
/// (`regd.h:31`), which maps to the world-restrictive default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegDomain {
    /// World default (`CTRY_DEFAULT` = 0x0000 or a world SKU 0x60-0x6F).
    /// Restrictive: 2.4 GHz 1-11, 5 GHz 36-48 (52-64 are DFS).
    World,
    /// United States / FCC (`CTL_FCC` = 0x10). 2.4 GHz 1-11, 5 GHz 36-48 and
    /// 149-165 (52-140 are DFS and denied for a STA).
    Us,
    /// ETSI (`CTL_ETSI` = 0x30). 2.4 GHz 1-13, 5 GHz 36-48.
    Etsi,
    /// Japan / MKK (`CTL_MKK` = 0x40). 2.4 GHz 1-14 (ch 14 B-only), 5 GHz
    /// 36-48.
    Japan,
    /// Unknown or unrecognized domain — including country-ERD values, whose
    /// `allCountries` table is not ported. Handled fail-closed (deny all).
    Unknown,
}

impl RegDomain {
    /// Decode a 16-bit `regDmn[0]` word into a regulatory domain.
    ///
    /// Follows `ath_regd_get_eepromRD` (`regd.c:205-207`, strips
    /// `WORLDWIDE_ROAMING_FLAG`), `is_wwr_sku` (`regd.c:195-199`, world SKU
    /// mask/prefix and `WORLD`) and the `ctl_group` enum (`regd.h:25-29`).
    /// A `COUNTRY_ERD_FLAG` value is a country code, not a class — the
    /// `allCountries` lookup is not ported, so it decodes to
    /// [`RegDomain::Unknown`] and denies all TX (fail closed).
    pub const fn from_regdmn0(regdmn0: u16) -> Self {
        let v = regdmn0 & !WORLDWIDE_ROAMING_FLAG;
        if v & COUNTRY_ERD_FLAG != 0 {
            return RegDomain::Unknown;
        }
        if (v & WORLD_SKU_MASK) == WORLD_SKU_PREFIX || v == WORLD {
            return RegDomain::World;
        }
        match v {
            CTRY_DEFAULT => RegDomain::World,
            CTL_FCC => RegDomain::Us,
            CTL_ETSI => RegDomain::Etsi,
            CTL_MKK => RegDomain::Japan,
            _ => RegDomain::Unknown,
        }
    }

    /// TX permission flags for one channel in this domain.
    ///
    /// - 5 GHz radar frequencies 5260-5700 MHz are DFS and get NO_IR for a
    ///   STA without radar support — unconditionally
    ///   (`ath_is_radar_freq`, `regd.c:257-264`; `ath_reg_apply_radar_flags`,
    ///   `regd.c:403-432`).
    /// - 2.4 GHz channels 12-14 (2467/2472/2484 MHz) are NO_IR for the
    ///   driver-set world/FCC domains (`ath_reg_apply_ir_flags` default
    ///   branch, `regd.c:385-401`) but 12-13 are allowed in ETSI and 14 is
    ///   MKK-only.
    /// - Non-FCC domains have no UNII-2e/3 (channels above 64), matching the
    ///   world/ETSI/MKK regdomain rules (`regd.c:223-235`, `regd_common.h`).
    /// - An unknown domain flags every channel NO_IR (fail closed).
    pub fn channel_flags(&self, channel: &Channel) -> ChannelFlags {
        let mut flags = ChannelFlags {
            no_ir: false,
            dfs: false,
        };
        if *self == RegDomain::Unknown {
            flags.no_ir = true;
            return flags;
        }
        if channel.band == Band::Ghz5 {
            if (5260..=5700).contains(&channel.freq_mhz) {
                flags.dfs = true;
                flags.no_ir = true; // regd.c:430-432
            }
            if *self != RegDomain::Us && channel.ieee > 64 {
                flags.no_ir = true; // not in the domain at all
            }
        } else {
            match self {
                RegDomain::Etsi | RegDomain::Japan => {}
                _ => {
                    // regd.c:399-401 (driver-set world/FCC): 2467/2472 NO_IR,
                    // and ch 14 is MKK-only.
                    if channel.ieee >= 12 {
                        flags.no_ir = true;
                    }
                }
            }
        }
        flags
    }

    /// True when this domain allows **transmitting** on `channel`.
    ///
    /// NO_IR (passive scan only) and DFS (radar detection required, not
    /// supported here) both deny TX; unknown domains deny everything
    /// (fail closed).
    pub fn allows_channel(&self, channel: &Channel) -> bool {
        if self.channel_flags(channel).no_ir {
            return false;
        }
        // Band membership per domain class.
        match self {
            RegDomain::Unknown => false,
            RegDomain::World | RegDomain::Us => {
                (channel.band == Band::Ghz2 && channel.ieee <= 11)
                    || (channel.band == Band::Ghz5 && (36..=48).contains(&channel.ieee))
                    || (*self == RegDomain::Us
                        && channel.band == Band::Ghz5
                        && (149..=165).contains(&channel.ieee))
            }
            RegDomain::Etsi => {
                (channel.band == Band::Ghz2 && (1..=13).contains(&channel.ieee))
                    || (channel.band == Band::Ghz5 && (36..=48).contains(&channel.ieee))
            }
            RegDomain::Japan => {
                (channel.band == Band::Ghz2 && (1..=14).contains(&channel.ieee))
                    || (channel.band == Band::Ghz5 && (36..=48).contains(&channel.ieee))
            }
        }
    }

    /// TX-allowed 2.4 GHz channels for this domain.
    pub fn channels_2ghz(&self) -> &'static [Channel] {
        match self {
            RegDomain::World | RegDomain::Us => &CHANNELS_2GHZ[..11], // 1-11
            RegDomain::Etsi => &CHANNELS_2GHZ[..13],                  // 1-13
            RegDomain::Japan => &CHANNELS_2GHZ[..],                   // 1-14
            RegDomain::Unknown => &[],
        }
    }

    /// TX-allowed 5 GHz channels for this domain.
    pub fn channels_5ghz(&self) -> &'static [Channel] {
        match self {
            RegDomain::Us => &TX_5GHZ_US, // 36-48, 149-165
            RegDomain::World | RegDomain::Etsi | RegDomain::Japan => &CHANNELS_5GHZ[..4], // 36-48
            RegDomain::Unknown => &[],
        }
    }
}

/// TX permission flags of one channel (`ath/regd.c` channel flags).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChannelFlags {
    /// `IEEE80211_CHAN_NO_IR` — passive scan only, no TX.
    pub no_ir: bool,
    /// `IEEE80211_CHAN_RADAR` — DFS, radar detection required.
    pub dfs: bool,
}

/// The FCC TX-allowed 5 GHz set (36-48 and 149-165; 52-140 are DFS):
/// non-contiguous in [`CHANNELS_5GHZ`], so it is built once at compile time.
static TX_5GHZ_US: [Channel; 9] = {
    let mut out = [CHANNELS_5GHZ[0]; 9];
    let mut n = 0;
    let mut i = 0;
    while i < CHANNELS_5GHZ.len() {
        let ch = CHANNELS_5GHZ[i];
        if (ch.ieee >= 36 && ch.ieee <= 48) || (ch.ieee >= 149 && ch.ieee <= 165) {
            out[n] = ch;
            n += 1;
        }
        i += 1;
    }
    out
};

impl core::fmt::Display for RegDomain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RegDomain::World => f.write_str("World"),
            RegDomain::Us => f.write_str("US/FCC"),
            RegDomain::Etsi => f.write_str("ETSI"),
            RegDomain::Japan => f.write_str("Japan/MKK"),
            RegDomain::Unknown => f.write_str("Unknown"),
        }
    }
}

/// Regulatory domain derived from the EEPROM `regDmn[2]` words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegulatoryDomain {
    /// Raw `regDmn[0]` value from EEPROM.
    pub raw0: u16,
    /// Raw `regDmn[1]` value from EEPROM (secondary domain word).
    pub raw1: u16,
    /// Decoded domain from `regDmn[0]` — the word upstream actually uses
    /// (`EEP_REG_0`, `eeprom_def.c:352-353`; `hw.c:2493-2494`).
    pub domain: RegDomain,
    /// Decoded secondary domain from `regDmn[1]` ("RegDomain2",
    /// `eeprom_def.c:228`); informational only — upstream does not gate
    /// channels on it.
    pub secondary: RegDomain,
}

impl RegulatoryDomain {
    /// Parse the regulatory domain pair from the EEPROM base header.
    pub fn from_eeprom(header: &EepromBaseHeader) -> Self {
        let raw0 = header.reg_domain[0];
        let raw1 = header.reg_domain[1];
        RegulatoryDomain {
            raw0,
            raw1,
            domain: RegDomain::from_regdmn0(raw0),
            secondary: RegDomain::from_regdmn0(raw1),
        }
    }

    /// Check that a channel may be used for TX in this domain.
    ///
    /// Returns `Ok(())` if allowed, `Err(Error::RegDomainDeny)` otherwise —
    /// fail closed, never a silent pass.
    pub fn check_channel(&self, channel: &Channel) -> Result<(), Error> {
        if self.domain.allows_channel(channel) {
            Ok(())
        } else {
            Err(Error::RegDomainDeny {
                channel: channel.ieee,
                domain: self.domain,
            })
        }
    }
}

impl Channel {
    /// Check if this channel is TX-allowed by the given regulatory domain.
    pub fn allows(&self, domain: &RegDomain) -> bool {
        domain.allows_channel(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn us_domain_allows_36_48_and_149_165_but_not_dfs() {
        let domain = RegDomain::Us;
        // 2.4 GHz: 1-11 allowed (12-13 NO_IR, 14 not allowed)
        assert!(domain.allows_channel(&CHANNELS_2GHZ[0])); // ch 1
        assert!(domain.allows_channel(&CHANNELS_2GHZ[10])); // ch 11
        assert!(!domain.allows_channel(&CHANNELS_2GHZ[11])); // ch 12 NO_IR
        assert!(!domain.allows_channel(&CHANNELS_2GHZ[12])); // ch 13 NO_IR
        assert!(!domain.allows_channel(&CHANNELS_2GHZ[13])); // ch 14
        // 5 GHz: 36-48 allowed
        assert!(domain.allows_channel(&CHANNELS_5GHZ[0])); // ch 36
        assert!(domain.allows_channel(&CHANNELS_5GHZ[3])); // ch 48
        // 52-140 are DFS (5260-5700 MHz) → denied for a STA (regd.c:257-264,430-432)
        assert!(!domain.allows_channel(&CHANNELS_5GHZ[4])); // ch 52
        assert!(!domain.allows_channel(&CHANNELS_5GHZ[18])); // ch 140
        // 149-165 allowed in FCC
        assert!(domain.allows_channel(&CHANNELS_5GHZ[19])); // ch 149
        assert!(domain.allows_channel(&CHANNELS_5GHZ[23])); // ch 165
    }

    #[test]
    fn world_domain_restricts_channels() {
        let domain = RegDomain::World;
        assert!(domain.allows_channel(&CHANNELS_2GHZ[10])); // ch 11
        assert!(!domain.allows_channel(&CHANNELS_2GHZ[11])); // ch 12 NO_IR
        assert!(!domain.allows_channel(&CHANNELS_2GHZ[13])); // ch 14
        // 5 GHz: only 36-48 (52-64 DFS, above 64 not in domain)
        assert!(domain.allows_channel(&CHANNELS_5GHZ[3])); // ch 48
        assert!(!domain.allows_channel(&CHANNELS_5GHZ[4])); // ch 52 DFS
        assert!(!domain.allows_channel(&CHANNELS_5GHZ[19])); // ch 149 not in domain
    }

    #[test]
    fn etsi_allows_13_and_no_5ghz_beyond_48() {
        let domain = RegDomain::Etsi;
        assert!(domain.allows_channel(&CHANNELS_2GHZ[12])); // ch 13
        assert!(!domain.allows_channel(&CHANNELS_2GHZ[13])); // ch 14
        assert!(domain.allows_channel(&CHANNELS_5GHZ[3])); // ch 48
        assert!(!domain.allows_channel(&CHANNELS_5GHZ[4])); // ch 52 DFS
        assert!(!domain.allows_channel(&CHANNELS_5GHZ[19])); // ch 149
    }

    #[test]
    fn japan_allows_ch14() {
        let domain = RegDomain::Japan;
        assert!(domain.allows_channel(&CHANNELS_2GHZ[13])); // ch 14
        assert!(domain.allows_channel(&CHANNELS_5GHZ[3])); // ch 48
        assert!(!domain.allows_channel(&CHANNELS_5GHZ[19])); // ch 149
    }

    #[test]
    fn unknown_domain_fails_closed() {
        let domain = RegDomain::Unknown;
        assert!(!domain.allows_channel(&CHANNELS_2GHZ[0]));
        assert!(!domain.allows_channel(&CHANNELS_5GHZ[0]));
        assert!(domain.channels_2ghz().is_empty());
        assert!(domain.channels_5ghz().is_empty());
    }

    #[test]
    fn from_regdmn0_decodes_classes_skus_and_flags() {
        assert_eq!(RegDomain::from_regdmn0(0x0010), RegDomain::Us); // CTL_FCC
        assert_eq!(RegDomain::from_regdmn0(0x0030), RegDomain::Etsi); // CTL_ETSI
        assert_eq!(RegDomain::from_regdmn0(0x0040), RegDomain::Japan); // CTL_MKK
        assert_eq!(RegDomain::from_regdmn0(0x0000), RegDomain::World); // CTRY_DEFAULT
        // World SKUs (`regd.h:44-45`, `regd.c:195-199`)
        assert_eq!(RegDomain::from_regdmn0(0x0060), RegDomain::World);
        assert_eq!(RegDomain::from_regdmn0(0x0064), RegDomain::World);
        // Worldwide-roaming flag is stripped first (`regd.c:205-207`)
        assert_eq!(RegDomain::from_regdmn0(0x4010), RegDomain::Us);
        // Country-ERD values are country codes, not classes: fail closed
        assert_eq!(RegDomain::from_regdmn0(0xFFFF), RegDomain::Unknown);
        assert_eq!(RegDomain::from_regdmn0(0x8003), RegDomain::Unknown);
        // Other EnumRd variants (FCC2=0x20, APL=0x50...) are not ported
        assert_eq!(RegDomain::from_regdmn0(0x0020), RegDomain::Unknown);
    }

    #[test]
    fn tx_channel_lists_match_the_domain() {
        assert_eq!(RegDomain::Us.channels_2ghz().len(), 11);
        assert_eq!(RegDomain::Etsi.channels_2ghz().len(), 13);
        assert_eq!(RegDomain::Japan.channels_2ghz().len(), 14);
        assert_eq!(RegDomain::World.channels_2ghz().len(), 11);
        // US 5 GHz TX set: 36,40,44,48,149,153,157,161,165 (9 channels)
        let us5 = RegDomain::Us.channels_5ghz();
        assert_eq!(us5.len(), 9);
        assert_eq!(us5[0].ieee, 36);
        assert_eq!(us5[3].ieee, 48);
        assert_eq!(us5[4].ieee, 149);
        assert_eq!(us5[8].ieee, 165);
        assert_eq!(RegDomain::World.channels_5ghz().len(), 4); // 36-48
        assert_eq!(RegDomain::Etsi.channels_5ghz()[3].ieee, 48);
    }

    #[test]
    fn reg_domain_from_eeprom_decodes_both_words() {
        let header = EepromBaseHeader {
            length_bytes: 64,
            checksum: 0,
            version: 0xE013,
            op_cap_flags: 0x03,
            eep_misc: 0,
            reg_domain: [0x0010, 0x0060],
            mac: [0x00, 0x19, 0xE3, 0x39, 0xF4, 0xA2],
            rx_mask: 7,
            tx_mask: 7,
            rf_silent: 0,
            bluetooth_options: 0,
            device_cap: 0,
            bin_build_number: 0,
            device_type: 0,
            pwr_table_offset: 0,
        };
        let regdom = RegulatoryDomain::from_eeprom(&header);
        assert_eq!(regdom.raw0, 0x0010);
        assert_eq!(regdom.raw1, 0x0060);
        assert_eq!(regdom.domain, RegDomain::Us);
        assert_eq!(regdom.secondary, RegDomain::World);
    }

    #[test]
    fn check_channel_returns_error_for_denied_channel() {
        let header = EepromBaseHeader {
            length_bytes: 64,
            checksum: 0,
            version: 0xE013,
            op_cap_flags: 0x03,
            eep_misc: 0,
            reg_domain: [0x0000, 0x0000], // World domain (CTRY_DEFAULT)
            mac: [0x00, 0x19, 0xE3, 0x39, 0xF4, 0xA2],
            rx_mask: 7,
            tx_mask: 7,
            rf_silent: 0,
            bluetooth_options: 0,
            device_cap: 0,
            bin_build_number: 0,
            device_type: 0,
            pwr_table_offset: 0,
        };
        let regdom = RegulatoryDomain::from_eeprom(&header);

        // Channel 1 should be allowed
        assert!(regdom.check_channel(&CHANNELS_2GHZ[0]).is_ok());

        // Channel 12 should be denied in World domain (NO_IR)
        assert!(matches!(
            regdom.check_channel(&CHANNELS_2GHZ[11]),
            Err(Error::RegDomainDeny {
                channel: 12,
                domain: RegDomain::World
            })
        ));

        // Channel 52 is DFS in every domain → denied for TX
        assert!(matches!(
            regdom.check_channel(&CHANNELS_5GHZ[4]),
            Err(Error::RegDomainDeny {
                channel: 52,
                domain: RegDomain::World
            })
        ));
    }

    #[test]
    fn display_impl() {
        assert_eq!(std::format!("{}", RegDomain::Us), "US/FCC");
        assert_eq!(std::format!("{}", RegDomain::Etsi), "ETSI");
        assert_eq!(std::format!("{}", RegDomain::World), "World");
        assert_eq!(std::format!("{}", RegDomain::Japan), "Japan/MKK");
        assert_eq!(std::format!("{}", RegDomain::Unknown), "Unknown");
    }
}
