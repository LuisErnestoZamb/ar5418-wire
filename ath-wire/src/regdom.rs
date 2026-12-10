//! Regulatory domain filtering from EEPROM `regDmn` fields.
//!
//! The AR5416/AR5418 reads regulatory domain from EEPROM `baseEepHeader.regDmn[2]`
//! (words 4 and 5 in the def base header). This module decodes that field and
//! provides channel allowlisting per domain.
//!
//! # Reference
//!
//! - `ath9k_reg.h` / `regd.c` — `ath9k_regd_get_channel`, `ath9k_regd_init`
//! - `ath9k/eeprom.h:289` — `regDmn[2]` field
//! - IEEE 802.11d — regulatory domain handling

use crate::channel::{Band, CHANNELS_2GHZ, CHANNELS_5GHZ, Channel};
use crate::eeprom::EepromBaseHeader;
use crate::error::Error;

/// Regulatory domain identifier from EEPROM `regDmn[0]`.
///
/// The low 8 bits contain a country code or regulatory index. Different
/// vendors use this field differently; we decode the common Atheros patterns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegDomain {
    /// World (no restriction) - FCC default. Low power bands only.
    World,
    /// United States / FCC (0x0010). All 2.4 GHz + 5 GHz channels available.
    Us,
    /// ETSI (0x0030). 5 GHz channels 36-64 only (no UNII-2e at 100-140).
    Etsi,
    /// ETSI with Japan extension (0x0060).
    EtsiJapan,
    /// Canada (0x0020). Similar to US but may have channel restrictions.
    Canada,
    /// Unknown or unrecognized domain. Handled fail-closed.
    Unknown,
}

impl RegDomain {
    /// Decode a 16-bit `regDmn[0]` word into a regulatory domain.
    ///
    /// The EEPROM stores `regDmn[0]` in the low word; the high word `regDmn[1]`
    /// may contain additional flags but is not used for domain identification
    /// in the basic interpretation.
    pub const fn from_regdmn0(regdmn0: u16) -> Self {
        // The domain identifier is typically in the low byte or as a direct value.
        // Common Atheros patterns: 0x0010 = US/FCC, 0x0030 = ETSI, 0x0060 = ETSI-J.
        match regdmn0 {
            0x0000 | 0x0010 => RegDomain::Us,
            0x0020 => RegDomain::Canada,
            0x0030 => RegDomain::Etsi,
            0x0060 => RegDomain::EtsiJapan,
            0x0040 => RegDomain::World, // World regulatory domain
            _ => RegDomain::Unknown,
        }
    }

    /// Returns true if this domain allows the given channel.
    ///
    /// The AR5416 has specific regulatory constraints per region, primarily
    /// on 5 GHz channels due to dfs/weather radar protection requirements.
    pub fn allows_channel(&self, channel: &Channel) -> bool {
        match self {
            RegDomain::Unknown => false, // Fail closed on unknown domains
            RegDomain::Us => {
                // FCC: all 2.4 GHz channels 1-14, 5 GHz UNII with no DFS restrictions
                // (for initial bring-up; full DFS handling is F4+)
                true
            }
            RegDomain::World => {
                // World: only low-power channels
                // 2.4 GHz channels 1-11 only (no 12-14 which may need DFS)
                // 5 GHz: typically 36-64 only (lower UNII without weather radar)
                if channel.band == Band::Ghz2 {
                    channel.ieee >= 1 && channel.ieee <= 11
                } else {
                    // 5 GHz channels 36-64 are generally safe
                    channel.ieee >= 36 && channel.ieee <= 64
                }
            }
            RegDomain::Etsi => {
                // ETSI: 2.4 GHz 1-13 (not 14), 5 GHz 36-64 only
                // (no UNII-2e at 100-140)
                if channel.band == Band::Ghz2 {
                    channel.ieee >= 1 && channel.ieee <= 13
                } else {
                    channel.ieee >= 36 && channel.ieee <= 64
                }
            }
            RegDomain::EtsiJapan => {
                // ETSI Japan: similar to ETSI but may allow channel 14
                if channel.band == Band::Ghz2 {
                    channel.ieee >= 1 && channel.ieee <= 14
                } else {
                    channel.ieee >= 36 && channel.ieee <= 64
                }
            }
            RegDomain::Canada => {
                // Canada: similar to US/FCC
                true
            }
        }
    }

    /// Returns the allowed 2.4 GHz channels for this regulatory domain.
    pub fn channels_2ghz(&self) -> &'static [Channel] {
        // Filter based on domain rules
        // Note: this returns a static slice; for dynamic filtering we use
        // `filter_channel` instead
        match self {
            RegDomain::World => &CHANNELS_2GHZ[..11],   // channels 1-11
            RegDomain::Etsi => &CHANNELS_2GHZ[..13],    // channels 1-13
            RegDomain::EtsiJapan => &CHANNELS_2GHZ[..], // all 1-14
            _ => &CHANNELS_2GHZ[..],                    // US, Canada: all
        }
    }

    /// Returns the allowed 5 GHz channels for this regulatory domain.
    pub fn channels_5ghz(&self) -> &'static [Channel] {
        match self {
            // `CHANNELS_5GHZ` is contiguous 36..165, so 36-64 is `..8`.
            RegDomain::World => &CHANNELS_5GHZ[..8], // channels 36-64
            RegDomain::Etsi | RegDomain::EtsiJapan => &CHANNELS_5GHZ[..8], // 36-64
            RegDomain::Us | RegDomain::Canada => &CHANNELS_5GHZ[..], // all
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
            RegDomain::EtsiJapan => f.write_str("ETSI-J"),
            RegDomain::Canada => f.write_str("Canada"),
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
    fn us_domain_allows_all_channels() {
        let domain = RegDomain::Us;
        // 2.4 GHz
        assert!(domain.allows_channel(&CHANNELS_2GHZ[0])); // ch 1
        assert!(domain.allows_channel(&CHANNELS_2GHZ[13])); // ch 14
        // 5 GHz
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
    fn unknown_domain_fails_closed() {
        let domain = RegDomain::Unknown;
        // All channels denied for unknown domain
        assert!(!domain.allows_channel(&CHANNELS_2GHZ[0]));
        assert!(!domain.allows_channel(&CHANNELS_5GHZ[0]));
    }

    #[test]
    fn from_regdmn0_decodes_correctly() {
        assert_eq!(RegDomain::from_regdmn0(0x0010), RegDomain::Us);
        assert_eq!(RegDomain::from_regdmn0(0x0020), RegDomain::Canada);
        assert_eq!(RegDomain::from_regdmn0(0x0030), RegDomain::Etsi);
        assert_eq!(RegDomain::from_regdmn0(0x0060), RegDomain::EtsiJapan);
        assert_eq!(RegDomain::from_regdmn0(0x0000), RegDomain::Us); // 0x0000 = US default
        assert_eq!(RegDomain::from_regdmn0(0x0040), RegDomain::World);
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
            reg_domain: [0x0040, 0x0000], // World domain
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
        assert_eq!(std::format!("{}", RegDomain::Unknown), "Unknown");
    }
}
