//! 802.11 management-frame parsing for F2.
//!
//! Only what the RX scan path needs: beacon/probe-response headers, SSID, DS
//! channel, capability bits and the RSN element summary. Frame layout follows
//! IEEE 802.11-2020 §9.3.3 (beacon) and §9.4.2 (elements).
//!
//! The caller must strip the 4-byte FCS: AR5416 RX buffers include it
//! (`ieee80211_hw_set(hw, RX_INCLUDES_FCS)`, `init.c:961`). Parsing is
//! allocation-free and never indexes past the supplied slice.

use core::fmt;

/// Length of the 802.11 FCS appended by the hardware.
pub const FCS_LEN: usize = 4;
/// Management-frame MAC header length (no HT control).
pub const MGMT_HEADER_LEN: usize = 24;
/// Beacon/probe-response fixed fields: timestamp + interval + capability.
pub const BEACON_FIXED_LEN: usize = 12;
/// Maximum SSID length (IEEE 802.11 §9.4.2.2).
pub const MAX_SSID_LEN: usize = 32;

/// Element IDs used by the scan path.
const IE_SSID: u8 = 0;
const IE_DS_PARAMETER: u8 = 3;
const IE_HT_CAPABILITIES: u8 = 45;
const IE_RSN: u8 = 48;

/// Capability information bits (`IEEE80211_CAP_*`).
pub const CAP_ESS: u16 = 0x0001;
/// IBSS capability bit.
pub const CAP_IBSS: u16 = 0x0002;
/// Privacy (encryption required) capability bit.
pub const CAP_PRIVACY: u16 = 0x0010;

/// WPA2 cipher suite selector `00:0f:ac:01` (WEP-40).
pub const CIPHER_WEP40: u32 = 0x000F_AC01;
/// WPA2 cipher suite selector `00:0f:ac:02` (TKIP).
pub const CIPHER_TKIP: u32 = 0x000F_AC02;
/// WPA2 cipher suite selector `00:0f:ac:04` (CCMP).
pub const CIPHER_CCMP: u32 = 0x000F_AC04;
/// WPA2 cipher suite selector `00:0f:ac:05` (WEP-104).
pub const CIPHER_WEP104: u32 = 0x000F_AC05;
/// AKM suite selector `00:0f:ac:01` (802.1X).
pub const AKM_8021X: u32 = 0x000F_AC01;
/// AKM suite selector `00:0f:ac:02` (PSK).
pub const AKM_PSK: u32 = 0x000F_AC02;

/// Beacon subtype (`IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_BEACON`).
pub const SUBTYPE_BEACON: u8 = 8;
/// Probe-response subtype.
pub const SUBTYPE_PROBE_RESPONSE: u8 = 5;

/// A service-set identifier, stored inline (no allocation).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Ssid {
    bytes: [u8; MAX_SSID_LEN],
    len: u8,
}

impl Ssid {
    /// The empty (hidden) SSID.
    pub const fn empty() -> Self {
        Ssid {
            bytes: [0; MAX_SSID_LEN],
            len: 0,
        }
    }

    /// Copy up to [`MAX_SSID_LEN`] bytes, rejecting longer values.
    pub fn new(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_SSID_LEN {
            return None;
        }
        let mut out = [0u8; MAX_SSID_LEN];
        out[..bytes.len()].copy_from_slice(bytes);
        Some(Ssid {
            bytes: out,
            len: bytes.len() as u8,
        })
    }

    /// The SSID bytes as transmitted (may be empty for a hidden network).
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }

    /// SSID length in bytes.
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// True for the hidden/empty SSID.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl fmt::Debug for Ssid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Ssid").field(&self.as_bytes()).finish()
    }
}

impl fmt::Display for Ssid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for &byte in self.as_bytes() {
            if (0x20..=0x7E).contains(&byte) {
                write!(f, "{}", byte as char)?;
            } else {
                write!(f, "\\x{byte:02x}")?;
            }
        }
        Ok(())
    }
}

/// A parsed RSN element (`IEEE 802.11 §9.4.2.25`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RsnInfo {
    /// RSN version (1 for WPA2).
    pub version: u16,
    /// Group-data cipher selector.
    pub group_cipher: u32,
    /// First four pairwise cipher selectors.
    pub pairwise: [u32; 4],
    /// Number of valid entries in [`RsnInfo::pairwise`] (capped at 4).
    pub pairwise_len: u8,
    /// First four AKM selectors.
    pub akm: [u32; 4],
    /// Number of valid entries in [`RsnInfo::akm`] (capped at 4).
    pub akm_len: u8,
    /// RSN capabilities word, when present.
    pub capabilities: u16,
    /// True when the RSN capabilities word was present.
    pub has_capabilities: bool,
}

impl RsnInfo {
    /// Parse an RSN element body (without the element id/length bytes).
    ///
    /// The layout is IEEE 802.11-2016 table 9-34: version (2), group cipher
    /// suite (4), **reserved (2)**, pairwise cipher suite count (2), pairwise
    /// list (4 each), AKM suite count (2), AKM list (4 each) and the optional
    /// RSN capabilities word (2).
    ///
    /// Returns `None` when the element is truncated or self-inconsistent.
    pub fn parse(ie: &[u8]) -> Option<Self> {
        if ie.len() < 2 {
            return None;
        }
        let version = u16::from_le_bytes([ie[0], ie[1]]);
        let mut pos = 2;

        let group_cipher = read_suite(ie, &mut pos)?;

        // Two reserved bytes follow the group cipher suite (table 9-34).
        // mac80211's `ieee80211_parse_rsnp` skips them the same way.
        pos = pos.checked_add(2)?;
        if pos > ie.len() {
            return None;
        }

        let pairwise_count = read_u16(ie, &mut pos)? as usize;
        if pairwise_count > 32 {
            return None;
        }
        let pairwise_bytes = pairwise_count.checked_mul(4)?;
        if pos.checked_add(pairwise_bytes)? > ie.len() {
            return None;
        }
        let mut pairwise = [0u32; 4];
        let pairwise_len = pairwise_count.min(4);
        for slot in pairwise.iter_mut().take(pairwise_len) {
            *slot = read_suite(ie, &mut pos)?;
        }
        // Skip selectors beyond the four we store.
        pos += (pairwise_count - pairwise_len) * 4;

        let akm_count = read_u16(ie, &mut pos)? as usize;
        if akm_count > 32 {
            return None;
        }
        let akm_bytes = akm_count.checked_mul(4)?;
        if pos.checked_add(akm_bytes)? > ie.len() {
            return None;
        }
        let mut akm = [0u32; 4];
        let akm_len = akm_count.min(4);
        for slot in akm.iter_mut().take(akm_len) {
            *slot = read_suite(ie, &mut pos)?;
        }
        pos += (akm_count - akm_len) * 4;

        let (capabilities, has_capabilities) = if pos + 2 <= ie.len() {
            (u16::from_le_bytes([ie[pos], ie[pos + 1]]), true)
        } else {
            (0, false)
        };

        Some(RsnInfo {
            version,
            group_cipher,
            pairwise,
            pairwise_len: pairwise_len as u8,
            akm,
            akm_len: akm_len as u8,
            capabilities,
            has_capabilities,
        })
    }

    /// True when a PSK AKM selector is present.
    pub fn has_psk(&self) -> bool {
        self.akm[..self.akm_len as usize].contains(&AKM_PSK)
    }

    /// True when a CCMP pairwise selector is present.
    pub fn has_ccmp(&self) -> bool {
        self.pairwise[..self.pairwise_len as usize].contains(&CIPHER_CCMP)
    }
}

fn read_u16(bytes: &[u8], pos: &mut usize) -> Option<u16> {
    let end = pos.checked_add(2)?;
    let value = bytes.get(*pos..end)?;
    *pos = end;
    Some(u16::from_le_bytes([value[0], value[1]]))
}

fn read_suite(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let end = pos.checked_add(4)?;
    let value = bytes.get(*pos..end)?;
    *pos = end;
    Some(u32::from_be_bytes([value[0], value[1], value[2], value[3]]))
}

/// Parsed beacon or probe response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BeaconInfo {
    /// Management subtype (8 beacon, 5 probe response).
    pub subtype: u8,
    /// BSSID (address 3 of the MAC header).
    pub bssid: [u8; 6],
    /// Transmitter address (address 2 of the MAC header).
    pub transmitter: [u8; 6],
    /// SSID element; empty for a hidden network.
    pub ssid: Ssid,
    /// Channel from the DS parameter element, when present.
    pub channel: Option<u8>,
    /// Capability information word.
    pub capability: u16,
    /// Beacon interval in time units.
    pub beacon_interval: u16,
    /// 64-bit TSF timestamp from the fixed fields.
    pub timestamp: u64,
    /// Parsed RSN element, if present and well-formed.
    pub rsn: Option<RsnInfo>,
    /// True when an RSN element was present (even if malformed).
    pub rsn_present: bool,
    /// True when an HT Capabilities element was present.
    pub has_ht: bool,
}

impl BeaconInfo {
    /// Parse a beacon or probe response **without** its FCS.
    pub fn parse(frame: &[u8]) -> Result<Self, FrameError> {
        let need = MGMT_HEADER_LEN + BEACON_FIXED_LEN;
        if frame.len() < need {
            return Err(FrameError::TooShort {
                len: frame.len(),
                need,
            });
        }

        let fc = u16::from_le_bytes([frame[0], frame[1]]);
        let frame_type = ((fc >> 2) & 0x3) as u8;
        if frame_type != 0 {
            return Err(FrameError::NotManagement { frame_type });
        }
        let subtype = ((fc >> 4) & 0xF) as u8;
        if subtype != SUBTYPE_BEACON && subtype != SUBTYPE_PROBE_RESPONSE {
            return Err(FrameError::NotBeaconOrProbeResponse { subtype });
        }

        let mut transmitter = [0u8; 6];
        transmitter.copy_from_slice(&frame[10..16]);
        let mut bssid = [0u8; 6];
        bssid.copy_from_slice(&frame[16..22]);

        let timestamp = u64::from_le_bytes([
            frame[24], frame[25], frame[26], frame[27], frame[28], frame[29], frame[30], frame[31],
        ]);
        let beacon_interval = u16::from_le_bytes([frame[32], frame[33]]);
        let capability = u16::from_le_bytes([frame[34], frame[35]]);

        let mut ssid = Ssid::empty();
        let mut channel = None;
        let mut rsn = None;
        let mut rsn_present = false;
        let mut has_ht = false;

        let mut pos = need;
        while pos + 2 <= frame.len() {
            let id = frame[pos];
            let len = frame[pos + 1] as usize;
            let body = pos + 2;
            let end = match body.checked_add(len) {
                Some(end) if end <= frame.len() => end,
                _ => {
                    return Err(FrameError::TruncatedIe { id, offset: pos });
                }
            };
            let ie = &frame[body..end];
            match id {
                IE_SSID => {
                    ssid = Ssid::new(ie).ok_or(FrameError::BadSsid { len })?;
                }
                IE_DS_PARAMETER => {
                    if ie.len() == 1 {
                        channel = Some(ie[0]);
                    }
                }
                IE_RSN => {
                    rsn_present = true;
                    rsn = RsnInfo::parse(ie);
                }
                IE_HT_CAPABILITIES => has_ht = true,
                _ => {}
            }
            pos = end;
        }

        if pos != frame.len() {
            // A lone trailing byte cannot be a complete element header.
            return Err(FrameError::TruncatedIe {
                id: frame[pos],
                offset: pos,
            });
        }

        Ok(BeaconInfo {
            subtype,
            bssid,
            transmitter,
            ssid,
            channel,
            capability,
            beacon_interval,
            timestamp,
            rsn,
            rsn_present,
            has_ht,
        })
    }

    /// True for a beacon frame.
    pub const fn is_beacon(&self) -> bool {
        self.subtype == SUBTYPE_BEACON
    }

    /// True for a probe response.
    pub const fn is_probe_response(&self) -> bool {
        self.subtype == SUBTYPE_PROBE_RESPONSE
    }

    /// True when the privacy capability bit is set.
    pub const fn privacy(&self) -> bool {
        self.capability & CAP_PRIVACY != 0
    }
}

/// Why a frame was not accepted as a beacon/probe response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameError {
    /// The frame is shorter than the MAC header plus fixed fields.
    TooShort { len: usize, need: usize },
    /// Not a management frame.
    NotManagement { frame_type: u8 },
    /// A management frame that is neither a beacon nor a probe response.
    NotBeaconOrProbeResponse { subtype: u8 },
    /// An element header or body runs past the end of the frame.
    TruncatedIe { id: u8, offset: usize },
    /// The SSID element exceeds 32 bytes.
    BadSsid { len: usize },
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::TooShort { len, need } => {
                write!(f, "frame too short: {len} bytes, need {need}")
            }
            FrameError::NotManagement { frame_type } => {
                write!(f, "not a management frame (type {frame_type})")
            }
            FrameError::NotBeaconOrProbeResponse { subtype } => {
                write!(
                    f,
                    "management subtype {subtype} is not beacon/probe-response"
                )
            }
            FrameError::TruncatedIe { id, offset } => {
                write!(f, "element {id} at offset {offset} runs past the frame")
            }
            FrameError::BadSsid { len } => write!(f, "SSID length {len} exceeds 32"),
        }
    }
}

impl core::error::Error for FrameError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    const BSSID: [u8; 6] = [0x00, 0x19, 0xE3, 0x39, 0xF4, 0xA2];

    fn element(id: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![id, body.len() as u8];
        out.extend_from_slice(body);
        out
    }

    fn management_frame(
        subtype: u8,
        ssid: &[u8],
        channel: Option<u8>,
        rsn: Option<&[u8]>,
    ) -> Vec<u8> {
        let fc: u16 = u16::from(subtype) << 4;
        let mut frame = Vec::new();
        frame.extend_from_slice(&fc.to_le_bytes());
        frame.extend_from_slice(&[0, 0]); // duration
        frame.extend_from_slice(&[0xFF; 6]); // DA
        frame.extend_from_slice(&BSSID); // SA
        frame.extend_from_slice(&BSSID); // BSSID
        frame.extend_from_slice(&[0x10, 0x00]); // sequence
        frame.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        frame.extend_from_slice(&100u16.to_le_bytes());
        frame.extend_from_slice(&(CAP_ESS | CAP_PRIVACY).to_le_bytes());
        frame.extend(element(IE_SSID, ssid));
        if let Some(channel) = channel {
            frame.extend(element(IE_DS_PARAMETER, &[channel]));
        }
        if let Some(rsn) = rsn {
            frame.extend(element(IE_RSN, rsn));
        }
        frame.extend(element(IE_HT_CAPABILITIES, &[0u8; 26]));
        frame
    }

    /// A WPA2-PSK/CCMP RSN element, in the on-air layout of IEEE 802.11-2016
    /// table 9-34.
    fn psk_ccmp_rsn() -> Vec<u8> {
        vec![
            0x01, 0x00, // version 1
            0x00, 0x0F, 0xAC, 0x04, // group CCMP
            0x00, 0x00, // reserved
            0x01, 0x00, // pairwise count 1
            0x00, 0x0F, 0xAC, 0x04, // pairwise CCMP
            0x01, 0x00, // AKM count 1
            0x00, 0x0F, 0xAC, 0x02, // AKM PSK
            0x00, 0x00, // capabilities
        ]
    }

    #[test]
    fn parses_beacon_fields() {
        let frame = management_frame(
            SUBTYPE_BEACON,
            b"ath-wire-test",
            Some(6),
            Some(&psk_ccmp_rsn()),
        );
        let beacon = BeaconInfo::parse(&frame).unwrap();
        assert!(beacon.is_beacon());
        assert_eq!(beacon.bssid, BSSID);
        assert_eq!(beacon.transmitter, BSSID);
        assert_eq!(beacon.ssid.as_bytes(), b"ath-wire-test");
        assert_eq!(beacon.channel, Some(6));
        assert_eq!(beacon.capability & CAP_ESS, CAP_ESS);
        assert!(beacon.privacy());
        assert_eq!(beacon.beacon_interval, 100);
        assert_eq!(beacon.timestamp, 0x0102_0304_0506_0708);
        assert!(beacon.has_ht);

        let rsn = beacon.rsn.expect("RSN element should parse");
        assert_eq!(rsn.version, 1);
        assert_eq!(rsn.group_cipher, CIPHER_CCMP);
        assert_eq!(rsn.pairwise_len, 1);
        assert!(rsn.has_ccmp());
        assert!(rsn.has_psk());
        assert_eq!(rsn.akm_len, 1);
        assert_eq!(rsn.akm[0], AKM_PSK);
        assert!(rsn.has_capabilities);
        assert_eq!(rsn.capabilities, 0);
    }

    #[test]
    fn parses_probe_response() {
        let frame = management_frame(SUBTYPE_PROBE_RESPONSE, b"probe", Some(11), None);
        let beacon = BeaconInfo::parse(&frame).unwrap();
        assert!(beacon.is_probe_response());
        assert!(!beacon.is_beacon());
        assert_eq!(beacon.channel, Some(11));
        assert!(!beacon.rsn_present);
    }

    #[test]
    fn rejects_non_management_frames() {
        // Data frame: type 2, subtype 0.
        let mut frame = management_frame(SUBTYPE_BEACON, b"x", None, None);
        frame[0] = 0x08;
        frame[1] = 0x00;
        assert_eq!(
            BeaconInfo::parse(&frame),
            Err(FrameError::NotManagement { frame_type: 2 })
        );
    }

    #[test]
    fn rejects_other_management_frames() {
        // Authentication: subtype 11.
        let frame = management_frame(11, b"x", None, None);
        assert_eq!(
            BeaconInfo::parse(&frame),
            Err(FrameError::NotBeaconOrProbeResponse { subtype: 11 })
        );
    }

    #[test]
    fn rejects_truncated_element() {
        let mut frame = management_frame(SUBTYPE_BEACON, b"x", None, None);
        frame.extend_from_slice(&[IE_SSID, 10, 1, 2, 3]);
        let err = BeaconInfo::parse(&frame).unwrap_err();
        assert!(matches!(err, FrameError::TruncatedIe { id: IE_SSID, .. }));
    }

    #[test]
    fn rejects_trailing_byte() {
        let mut frame = management_frame(SUBTYPE_BEACON, b"x", None, None);
        frame.push(0x00);
        assert!(matches!(
            BeaconInfo::parse(&frame),
            Err(FrameError::TruncatedIe { offset, .. }) if offset + 1 == frame.len()
        ));
    }

    #[test]
    fn rejects_oversized_ssid() {
        let frame = management_frame(SUBTYPE_BEACON, &[b'a'; 33], None, None);
        assert_eq!(
            BeaconInfo::parse(&frame),
            Err(FrameError::BadSsid { len: 33 })
        );
    }

    #[test]
    fn hidden_ssid_is_empty() {
        let frame = management_frame(SUBTYPE_BEACON, b"", Some(1), None);
        let beacon = BeaconInfo::parse(&frame).unwrap();
        assert!(beacon.ssid.is_empty());
        assert_eq!(beacon.ssid.len(), 0);
    }

    #[test]
    fn malformed_rsn_does_not_hide_the_beacon() {
        let frame = management_frame(SUBTYPE_BEACON, b"ap", Some(1), Some(&[0x01, 0x00]));
        let beacon = BeaconInfo::parse(&frame).unwrap();
        assert!(beacon.rsn_present);
        assert!(beacon.rsn.is_none());
    }

    #[test]
    fn rsn_enterprise_akm_is_not_psk() {
        let rsn = vec![
            0x01, 0x00, // version
            0x00, 0x0F, 0xAC, 0x04, // group CCMP
            0x00, 0x00, // reserved
            0x01, 0x00, // pairwise count
            0x00, 0x0F, 0xAC, 0x04, // pairwise CCMP
            0x01, 0x00, // AKM count
            0x00, 0x0F, 0xAC, 0x01, // AKM 802.1X
        ];
        let info = RsnInfo::parse(&rsn).unwrap();
        assert!(info.has_ccmp());
        assert!(!info.has_psk());
        assert!(!info.has_capabilities);
    }

    #[test]
    fn rsn_reserved_field_after_the_group_cipher_is_skipped() {
        // The two reserved bytes between the group cipher suite and the
        // pairwise count are mandatory in the on-air element (IEEE 802.11-2016
        // table 9-34). Skipping them is what makes the pairwise and AKM
        // lists land on the right offsets.
        let rsn = vec![
            0x01, 0x00, // version
            0x00, 0x0F, 0xAC, 0x04, // group CCMP
            0x00, 0x00, // reserved
            0x01, 0x00, // pairwise count
            0x00, 0x0F, 0xAC, 0x02, // pairwise TKIP
            0x01, 0x00, // AKM count
            0x00, 0x0F, 0xAC, 0x02, // AKM PSK
        ];
        let info = RsnInfo::parse(&rsn).unwrap();
        assert_eq!(info.version, 1);
        assert_eq!(info.group_cipher, CIPHER_CCMP);
        assert_eq!(info.pairwise_len, 1);
        assert_eq!(info.pairwise[0], CIPHER_TKIP);
        assert_eq!(info.akm_len, 1);
        assert_eq!(info.akm[0], AKM_PSK);
        assert!(info.has_psk());
    }

    #[test]
    fn rejects_truncated_rsn() {
        assert!(RsnInfo::parse(&[]).is_none());
        assert!(RsnInfo::parse(&[0x01, 0x00]).is_none());
        // Group cipher present, but the reserved field is cut short.
        assert!(RsnInfo::parse(&[0x01, 0x00, 0x00, 0x0F, 0xAC, 0x04, 0x05]).is_none());
    }

    #[test]
    fn ssid_display_escapes_non_printable() {
        let ssid = Ssid::new(b"a\x00b").unwrap();
        assert_eq!(std::format!("{ssid}"), "a\\x00b");
    }
}
