//! Regulatory domain filtering from EEPROM `regDmn` fields.
//!
//! The AR5416/AR5418 reads regulatory domain from EEPROM `baseEepHeader.regDmn[2]`
//! (words 4 and 5 in the def base header). This module decodes that field and
//! provides channel allowlisting per domain.
//!
//! # Reference
//!
//! - `ath/regd.h` (v6.6) — `enum ctl_group { CTL_FCC=0x10, CTL_MKK=0x40, CTL_ETSI=0x30 }`
//! - `ath/regd.c` (v6.6) — `ath9k_regd_init`, channel flags `NO_IR`, `DFS`
//! - `ath9k/eeprom.h:289` — `regDmn[2]` field
//! - IEEE 802.11d — regulatory domain handling

use crate::channel::{Band, CHANNELS_2GHZ, CHANNELS_5GHZ, Channel};
use crate::eeprom::EepromBaseHeader;
use crate::error::Error;

/// Regulatory domain identifier from EEPROM `regDmn[0]`.
///
/// Values correspond to `ath/regd.h` `ctl_group` enum:
/// `CTL_FCC=0x10` (US/FCC), `CTL_ETSI=0x30` (ETSI), `CTL_MKK=0x40` (Japan/MKK).
/// `0x0000` (CTRY_DEFAULT) maps to the world-restrictive default (2.4 GHz 1-11,
/// 5 GHz 36-64), not to US-permissive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegDomain {
    /// World default (CTRY_DEFAULT = 0x0000). Restrictive: 2.4 GHz 1-11,
    /// 5 GHz 36-64 only. Channels 12-14 and UNII-2e/3 are NO_IR.
    World,
    /// United States / FCC (CTL_FCC = 0x10). All 2.4 GHz 1-11, 5 GHz all.
    /// Channels 12-13 are NO_IR in FCC; 14 is not allowed.
    Us,
    /// ETSI (CTL_ETSI = 0x30). 2.4 GHz 1-13, 5 GHz 36-64 only (no UNII-2e).
    Etsi,
    /// Japan / MKK (CTL_MKK = 0x40). 2.4 GHz 1-14 (ch 14 B-only), 5 GHz 36-64.
    Japan,
    /// Unknown or unrecognized domain. Handled fail-closed (deny all).
    Unknown,
}

impl RegDomain {
    /// Decode a 16-bit `regDmn[0]` word into a regulatory domain.
    ///
    /// The EEPROM stores `regDmn[0]` in the low word; the high word `regDmn[1]`
    /// may contain additional flags but is not used for domain identification
    /// in the basic interpretation. Mapping follows `ath/regd.h` `ctl_group`.
    pub const fn from_regdmn0(regdmn0: u16) -> Self {
        match regdmn0 {
            0x0000 => RegDomain::World, // CTRY_DEFAULT → world-restrictive
            0x0010 => RegDomain::Us,    // CTL_FCC
            0x0030 => RegDomain::Etsi,  // CTL_ETSI
            0x0040 => RegDomain::Japan, // CTL_MKK
            _ => RegDomain::Unknown,    // Fail closed on unknown
        }
    }

    /// Returns true if this domain allows the given channel for TX.
    ///
    /// Models `ath/regd.c` channel flags: `NO_IR` (no-initiate-radiation,
    /// i.e. passive scan only) and `DFS` (radar detection required) both
    /// deny TX. Unknown domains deny all (fail-closed).
    pub fn allows_channel(&self, channel: &Channel) -> bool {
        match self {
            RegDomain::Unknown => false,
            RegDomain::World => {
                // World: 2.4 GHz 1-11 only (12-14 NO_IR), 5 GHz 36-64 only
                if channel.band == Band::Ghz2 {
                    channel.ieee >= 1 && channel.ieee <= 11
                } else {
                    channel.ieee >= 36 && channel.ieee <= 64
                }
            }
            RegDomain::Us => {
                // FCC: 2.4 GHz 1-11 (12-13 NO_IR, 14 not allowed), 5 GHz all
                if channel.band == Band::Ghz2 {
                    channel.ieee >= 1 && channel.ieee <= 11
                } else {
                    true
                }
            }
            RegDomain::Etsi => {
                // ETSI: 2.4 GHz 1-13, 5 GHz 36-64 (UNII-2e/3 NO_IR/DFS)
                if channel.band == Band::Ghz2 {
                    channel.ieee >= 1 && channel.ieee <= 13
                } else {
                    channel.ieee >= 36 && channel.ieee <= 64
                }
            }
            RegDomain::Japan => {
                // MKK: 2.4 GHz 1-14 (ch 14 B-only), 5 GHz 36-64
                if channel.band == Band::Ghz2 {
                    channel.ieee >= 1 && channel.ieee <= 14
                } else {
                    channel.ieee >= 36 && channel.ieee <= 64
                }
            }
        }
    }

    /// Returns the allowed 2.4 GHz channels for this regulatory domain.
    pub fn channels_2ghz(&self) -> &'static [Channel] {
        match self {
            RegDomain::World => &CHANNELS_2GHZ[..11], // channels 1-11
            RegDomain::Etsi => &CHANNELS_2GHZ[..13],  // channels 1-13
            RegDomain::Japan => &CHANNELS_2GHZ[..],   // channels 1-14
            _ => &CHANNELS_2GHZ[..11],                // US: 1-11 (12-13 NO_IR)
        }
    }

    /// Returns the allowed 5 GHz channels for this regulatory domain.
    pub fn channels_5ghz(&self) -> &'static [Channel] {
        match self {
            // CHANNELS_5GHZ has a gap: 36-64 (indices 0-7), then 100-140 (8-19),
            // then 149-165 (20-23). 36-64 is `..8`.
            RegDomain::World | RegDomain::Etsi | RegDomain::Japan => &CHANNELS_5GHZ[..8], // 36-64
            RegDomain::Us => &CHANNELS_5GHZ[..],                                          // all
            _ => &[],
        }
    }
}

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

/// Regulatory domain derived from EEPROM data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegulatoryDomain {
    /// Raw `regDmn[0]` value from EEPROM.
    pub raw: u16,
    /// Decoded domain.
    pub domain: RegDomain,
}

impl RegulatoryDomain {
    /// Parse regulatory domain from EEPROM base header.
    ///
    /// Returns an error if the EEPROM data cannot provide a valid domain
    /// identifier, or fail-closed with an unknown domain error.
    pub fn from_eeprom(header: &EepromBaseHeader) -> Self {
        let raw = header.reg_domain[0];
        let domain = RegDomain::from_regdmn0(raw);
        RegulatoryDomain { raw, domain }
    }

    /// Check if a channel is allowed for this regulatory domain.
    ///
    /// Returns `Ok(())` if allowed, `Err(Error::RegDomainDeny)` if denied
    /// due to regulatory restrictions.
    pub fn check_channel(&self, channel: &Channel) -> Result<(), Error> {
        if channel.allows(&self.domain) {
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
    /// Check if this channel is allowed by the given regulatory domain.
    pub fn allows(&self, domain: &RegDomain) -> bool {
        domain.allows_channel(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn us_domain_allows_all_5ghz_restricts_2ghz() {
        let domain = RegDomain::Us;
        // 2.4 GHz: 1-11 allowed (12-13 NO_IR, 14 not allowed)
        assert!(domain.allows_channel(&CHANNELS_2GHZ[0])); // ch 1
        assert!(domain.allows_channel(&CHANNELS_2GHZ[10])); // ch 11
        assert!(!domain.allows_channel(&CHANNELS_2GHZ[11])); // ch 12 NO_IR
        assert!(!domain.allows_channel(&CHANNELS_2GHZ[12])); // ch 13 NO_IR
        assert!(!domain.allows_channel(&CHANNELS_2GHZ[13])); // ch 14 not allowed
        // 5 GHz: all allowed
        assert!(domain.allows_channel(&CHANNELS_5GHZ[0])); // ch 36
        assert!(domain.allows_channel(&CHANNELS_5GHZ[23])); // ch 165
    }

    #[test]
    fn world_domain_restricts_2ghz_to_11() {
        let domain = RegDomain::World;
        // 2.4 GHz channels 1-11 should be allowed
        assert!(domain.allows_channel(&CHANNELS_2GHZ[0])); // ch 1
        assert!(domain.allows_channel(&CHANNELS_2GHZ[10])); // ch 11
        // 2.4 GHz channels 12-14 should be denied
        assert!(!domain.allows_channel(&CHANNELS_2GHZ[11])); // ch 12
        assert!(!domain.allows_channel(&CHANNELS_2GHZ[12])); // ch 13
        assert!(!domain.allows_channel(&CHANNELS_2GHZ[13])); // ch 14
    }

    #[test]
    fn world_domain_restricts_5ghz_to_36_64() {
        let domain = RegDomain::World;
        // 5 GHz channels 36-64 should be allowed
        assert!(domain.allows_channel(&CHANNELS_5GHZ[0])); // ch 36
        assert!(domain.allows_channel(&CHANNELS_5GHZ[7])); // ch 64
        // 5 GHz channels 100+, 149+ should be denied
        assert!(!domain.allows_channel(&CHANNELS_5GHZ[8])); // ch 100
        assert!(!domain.allows_channel(&CHANNELS_5GHZ[19])); // ch 149
    }

    #[test]
    fn etsi_domain_restricts_5ghz() {
        let domain = RegDomain::Etsi;
        // 2.4 GHz 1-13 allowed
        assert!(domain.allows_channel(&CHANNELS_2GHZ[0])); // ch 1
        assert!(domain.allows_channel(&CHANNELS_2GHZ[12])); // ch 13
        // 2.4 GHz 14 denied (not ETSI)
        assert!(!domain.allows_channel(&CHANNELS_2GHZ[13])); // ch 14
        // 5 GHz 36-64 allowed
        assert!(domain.allows_channel(&CHANNELS_5GHZ[0])); // ch 36
        assert!(domain.allows_channel(&CHANNELS_5GHZ[7])); // ch 64
        // 5 GHz above 64 denied
        assert!(!domain.allows_channel(&CHANNELS_5GHZ[8])); // ch 100
    }

    #[test]
    fn japan_domain_allows_ch14_and_restricts_5ghz() {
        let domain = RegDomain::Japan;
        // 2.4 GHz 1-14 allowed (ch 14 B-only)
        assert!(domain.allows_channel(&CHANNELS_2GHZ[0])); // ch 1
        assert!(domain.allows_channel(&CHANNELS_2GHZ[13])); // ch 14
        // 5 GHz 36-64 only
        assert!(domain.allows_channel(&CHANNELS_5GHZ[0])); // ch 36
        assert!(domain.allows_channel(&CHANNELS_5GHZ[7])); // ch 64
        assert!(!domain.allows_channel(&CHANNELS_5GHZ[8])); // ch 100
    }

    #[test]
    fn unknown_domain_fails_closed() {
        let domain = RegDomain::Unknown;
        // All channels denied for unknown domain
        assert!(!domain.allows_channel(&CHANNELS_2GHZ[0]));
        assert!(!domain.allows_channel(&CHANNELS_5GHZ[0]));
    }

    #[test]
    fn from_regdmn0_decodes_correctly() {
        assert_eq!(RegDomain::from_regdmn0(0x0010), RegDomain::Us); // CTL_FCC
        assert_eq!(RegDomain::from_regdmn0(0x0030), RegDomain::Etsi); // CTL_ETSI
        assert_eq!(RegDomain::from_regdmn0(0x0040), RegDomain::Japan); // CTL_MKK
        assert_eq!(RegDomain::from_regdmn0(0x0000), RegDomain::World); // CTRY_DEFAULT
        assert_eq!(RegDomain::from_regdmn0(0x0020), RegDomain::Unknown); // not a ctl_group
        assert_eq!(RegDomain::from_regdmn0(0x0060), RegDomain::Unknown); // not a ctl_group
        assert_eq!(RegDomain::from_regdmn0(0xFFFF), RegDomain::Unknown);
    }

    #[test]
    fn reg_domain_from_eeprom() {
        let header = EepromBaseHeader {
            length_bytes: 64,
            checksum: 0,
            version: 0xE013,
            op_cap_flags: 0x03,
            eep_misc: 0,
            reg_domain: [0x0010, 0x0000],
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
        assert_eq!(regdom.raw, 0x0010);
        assert_eq!(regdom.domain, RegDomain::Us);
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

        // Channel 12 should be denied in World domain
        assert!(matches!(
            regdom.check_channel(&CHANNELS_2GHZ[11]),
            Err(Error::RegDomainDeny {
                channel: 12,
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
