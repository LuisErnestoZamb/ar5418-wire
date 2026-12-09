//! 802.11 probe-request marshalling and probe-response dispatch for F3.
//!
//! The frame layout follows IEEE 802.11-2020 §9.3.3.10 (probe request) and
//! §9.4.2 (elements). The descriptor that carries the frame, the TX ring and
//! the queue registers live in [`crate::tx`]; this module only owns the bytes
//! and the response callback.
//!
//! Everything here is allocation-free: the caller supplies the output slice,
//! the builder never writes past it, and parsing reuses the F2
//! [`BeaconInfo`] parser (a probe response is a beacon-shaped management
//! frame with subtype 5).

use core::fmt;

use crate::wlan::{BeaconInfo, MGMT_HEADER_LEN, Ssid};

/// Probe-request management subtype (IEEE 802.11-2020 table 9-1).
pub const SUBTYPE_PROBE_REQUEST: u8 = 4;
/// Frame control of a probe request: protocol version 0, management type 0,
/// subtype 4, no flags (`0x0040` little-endian on air).
pub const PROBE_REQUEST_FC: u16 = 0x0040;
/// Broadcast address, used for DA and BSSID of a scan probe.
pub const BROADCAST: [u8; 6] = [0xFF; 6];

/// Element id of the SSID element (IEEE 802.11-2020 §9.4.2.2).
const IE_SSID: u8 = 0;
/// Element id of the supported-rates element (§9.4.2.3).
const IE_SUPPORTED_RATES: u8 = 1;

/// Sequence-control layout (§9.2.4.1.3): 12-bit sequence number, 4-bit
/// fragment number.
const SEQ_MASK: u16 = 0x0FFF;
const SEQ_SHIFT: u16 = 4;

/// Supported rates advertised by the scan probe: 1, 2, 5.5 and 11 Mbps CCK
/// (basic, `0x80` bit set) and 6, 9, 12, 18 Mbps OFDM. These are the legacy
/// rates every 2.4 GHz AP understands; the hardware rate code used to
/// transmit the probe itself is [`crate::tx::RATE_CCK_1M`].
pub const SUPPORTED_RATES: [u8; 8] = [0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24];

/// Length of a wildcard probe request: MAC header, empty SSID element and
/// the supported-rates element.
pub const WILDCARD_PROBE_LEN: usize = MGMT_HEADER_LEN + 2 + 2 + SUPPORTED_RATES.len();

/// A probe request ready to be marshalled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeRequest {
    ssid: Ssid,
}

impl ProbeRequest {
    /// A wildcard scan probe: the SSID element is empty and every BSS that
    /// hears it should answer.
    pub const fn wildcard() -> Self {
        ProbeRequest {
            ssid: Ssid::empty(),
        }
    }

    /// A directed probe for one SSID (hidden networks need this form).
    pub const fn directed(ssid: Ssid) -> Self {
        ProbeRequest { ssid }
    }

    /// The SSID element body (empty for a wildcard probe).
    pub const fn ssid(&self) -> Ssid {
        self.ssid
    }

    /// Exact on-air length in bytes (FCS not included: the hardware appends
    /// it).
    pub const fn frame_len(&self) -> usize {
        MGMT_HEADER_LEN + 2 + self.ssid.len() + 2 + SUPPORTED_RATES.len()
    }

    /// Marshal the probe request into `out`, returning its length.
    ///
    /// `mac` is our station address (SA); DA and BSSID are the broadcast
    /// address. `seq` is the 12-bit sequence number; the fragment number is
    /// zero. Nothing is written when the buffer is too small.
    pub fn build(&self, mac: [u8; 6], seq: u16, out: &mut [u8]) -> Result<usize, FrameBuildError> {
        let len = self.frame_len();
        if out.len() < len {
            return Err(FrameBuildError::BufferTooSmall {
                need: len,
                capacity: out.len(),
            });
        }

        out[0..2].copy_from_slice(&PROBE_REQUEST_FC.to_le_bytes());
        out[2..4].copy_from_slice(&[0, 0]); // duration
        out[4..10].copy_from_slice(&BROADCAST); // DA
        out[10..16].copy_from_slice(&mac); // SA
        out[16..22].copy_from_slice(&BROADCAST); // BSSID
        let seq_ctl = (seq & SEQ_MASK) << SEQ_SHIFT;
        out[22..24].copy_from_slice(&seq_ctl.to_le_bytes());

        let mut pos = MGMT_HEADER_LEN;
        out[pos] = IE_SSID;
        out[pos + 1] = self.ssid.len() as u8;
        pos += 2;
        let ssid = self.ssid.as_bytes();
        out[pos..pos + ssid.len()].copy_from_slice(ssid);
        pos += ssid.len();

        out[pos] = IE_SUPPORTED_RATES;
        out[pos + 1] = SUPPORTED_RATES.len() as u8;
        pos += 2;
        out[pos..pos + SUPPORTED_RATES.len()].copy_from_slice(&SUPPORTED_RATES);
        pos += SUPPORTED_RATES.len();

        debug_assert_eq!(pos, len);
        Ok(pos)
    }
}

/// Why a frame could not be marshalled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameBuildError {
    /// The caller's buffer cannot hold the whole frame.
    BufferTooSmall { need: usize, capacity: usize },
}

impl fmt::Display for FrameBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameBuildError::BufferTooSmall { need, capacity } => {
                write!(f, "frame needs {need} bytes, buffer holds {capacity}")
            }
        }
    }
}

impl core::error::Error for FrameBuildError {}

/// A probe response observed on the RX path, already parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeResponse {
    /// BSSID (address 3 of the management header).
    pub bssid: [u8; 6],
    /// Transmitter address (address 2).
    pub transmitter: [u8; 6],
    /// SSID element; empty for a hidden network.
    pub ssid: Ssid,
    /// Channel from the DS parameter element, when present.
    pub channel: Option<u8>,
    /// Combined RSSI of the frame in dBm.
    pub rssi: i8,
    /// 32-bit TSF snapshot taken by the RX descriptor.
    pub tsf: u32,
}

/// Callback the F3 acceptance harness (and later the scan engine) implements
/// to be told about a probe response.
pub trait ProbeResponseSink {
    fn on_probe_response(&mut self, response: ProbeResponse);
}

/// Parse `frame` (FCS already stripped by the RX ring) as a probe response.
///
/// Returns `None` for beacons, other management frames, data frames and
/// malformed frames: the RX path delivers everything, and only a probe
/// response is interesting here.
pub fn probe_response_from(frame: &[u8], rssi: i8, tsf: u32) -> Option<ProbeResponse> {
    let info = BeaconInfo::parse(frame).ok()?;
    if !info.is_probe_response() {
        return None;
    }
    Some(ProbeResponse {
        bssid: info.bssid,
        transmitter: info.transmitter,
        ssid: info.ssid,
        channel: info.channel,
        rssi,
        tsf,
    })
}

/// Invoke `sink.on_probe_response` when `frame` is a probe response.
///
/// Returns `true` when the callback ran. This is the "send probe → expect
/// probe-response callback" half of the F3 acceptance criterion that can be
/// wired today; the radio half is validated on hardware.
pub fn dispatch_probe_response<S: ProbeResponseSink>(
    sink: &mut S,
    frame: &[u8],
    rssi: i8,
    tsf: u32,
) -> bool {
    match probe_response_from(frame, rssi, tsf) {
        Some(response) => {
            sink.on_probe_response(response);
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const MAC: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    const BSSID: [u8; 6] = [0x00, 0x19, 0xE3, 0x39, 0xF4, 0xA2];

    /// Hand-built wildcard probe request, byte for byte:
    /// MAC header (24), SSID element (2, wildcard), supported rates (2 + 8).
    const EXPECTED_WILDCARD: [u8; WILDCARD_PROBE_LEN] = [
        0x40, 0x00, // frame control: management, probe request
        0x00, 0x00, // duration
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // DA: broadcast
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // SA: our MAC
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // BSSID: broadcast
        0x00, 0x00, // sequence control
        0x00, 0x00, // SSID element: wildcard
        0x01, 0x08, // supported rates element
        0x82, 0x84, 0x8B, 0x96, 0x0C, 0x12, 0x18, 0x24,
    ];

    fn probe_response_frame(ssid: &[u8], channel: u8) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0x50, 0x00]); // mgmt, probe response
        frame.extend_from_slice(&[0, 0]); // duration
        frame.extend_from_slice(&[0xFF; 6]); // DA
        frame.extend_from_slice(&BSSID); // SA
        frame.extend_from_slice(&BSSID); // BSSID
        frame.extend_from_slice(&[0x10, 0x00]); // sequence
        frame.extend_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes()); // TSF
        frame.extend_from_slice(&100u16.to_le_bytes()); // beacon interval
        frame.extend_from_slice(&0x0001u16.to_le_bytes()); // capability (ESS)
        frame.extend_from_slice(&[0, ssid.len() as u8]);
        frame.extend_from_slice(ssid);
        frame.extend_from_slice(&[3, 1, channel]); // DS parameter
        frame
    }

    #[test]
    fn wildcard_probe_request_is_byte_exact() {
        let mut out = [0u8; WILDCARD_PROBE_LEN];
        let len = ProbeRequest::wildcard().build(MAC, 0, &mut out).unwrap();
        assert_eq!(len, WILDCARD_PROBE_LEN);
        assert_eq!(out, EXPECTED_WILDCARD);
    }

    #[test]
    fn directed_probe_request_carries_the_ssid() {
        let ssid = Ssid::new(b"ath-wire").unwrap();
        let request = ProbeRequest::directed(ssid);
        let mut out = [0u8; WILDCARD_PROBE_LEN + 8];
        let len = request.build(MAC, 0, &mut out).unwrap();
        assert_eq!(len, WILDCARD_PROBE_LEN + 8);
        assert_eq!(request.ssid().as_bytes(), b"ath-wire");
        // SSID element header sits right after the MAC header.
        assert_eq!(out[MGMT_HEADER_LEN], IE_SSID);
        assert_eq!(out[MGMT_HEADER_LEN + 1], 8);
        assert_eq!(&out[MGMT_HEADER_LEN + 2..MGMT_HEADER_LEN + 10], b"ath-wire");
        // ... and the rates element follows it.
        assert_eq!(out[MGMT_HEADER_LEN + 10], IE_SUPPORTED_RATES);
        assert_eq!(&out[MGMT_HEADER_LEN + 12..len], &SUPPORTED_RATES[..]);
    }

    #[test]
    fn sequence_number_is_masked_and_shifted() {
        let mut out = [0u8; WILDCARD_PROBE_LEN];
        ProbeRequest::wildcard()
            .build(MAC, 0x1234, &mut out)
            .unwrap();
        // 12-bit sequence 0x234, fragment 0.
        assert_eq!([out[22], out[23]], [0x40, 0x23]);
    }

    #[test]
    fn rejects_a_short_buffer_without_writing() {
        let mut out = [0xAAu8; 8];
        let err = ProbeRequest::wildcard()
            .build(MAC, 0, &mut out)
            .unwrap_err();
        assert_eq!(
            err,
            FrameBuildError::BufferTooSmall {
                need: WILDCARD_PROBE_LEN,
                capacity: 8,
            }
        );
        assert_eq!(out, [0xAA; 8]);
    }

    #[test]
    fn dispatches_a_probe_response_to_the_sink() {
        #[derive(Default)]
        struct Sink {
            responses: Vec<ProbeResponse>,
        }
        impl ProbeResponseSink for Sink {
            fn on_probe_response(&mut self, response: ProbeResponse) {
                self.responses.push(response);
            }
        }

        let frame = probe_response_frame(b"ath-wire-ap", 6);
        let mut sink = Sink::default();
        assert!(dispatch_probe_response(&mut sink, &frame, -42, 0x1234_5678));
        assert_eq!(sink.responses.len(), 1);
        let response = sink.responses[0];
        assert_eq!(response.bssid, BSSID);
        assert_eq!(response.transmitter, BSSID);
        assert_eq!(response.ssid.as_bytes(), b"ath-wire-ap");
        assert_eq!(response.channel, Some(6));
        assert_eq!(response.rssi, -42);
        assert_eq!(response.tsf, 0x1234_5678);
    }

    #[test]
    fn a_beacon_does_not_run_the_callback() {
        let mut frame = probe_response_frame(b"ap", 1);
        frame[0] = 0x80; // subtype 8: beacon
        let mut count = 0u32;
        struct Counter<'a>(&'a mut u32);
        impl ProbeResponseSink for Counter<'_> {
            fn on_probe_response(&mut self, _response: ProbeResponse) {
                *self.0 += 1;
            }
        }
        assert!(!dispatch_probe_response(
            &mut Counter(&mut count),
            &frame,
            0,
            0
        ));
        assert_eq!(count, 0);
    }

    #[test]
    fn garbage_and_truncated_frames_are_ignored() {
        let mut count = 0u32;
        struct Counter<'a>(&'a mut u32);
        impl ProbeResponseSink for Counter<'_> {
            fn on_probe_response(&mut self, _response: ProbeResponse) {
                *self.0 += 1;
            }
        }
        let mut sink = Counter(&mut count);
        assert!(!dispatch_probe_response(&mut sink, &[], 0, 0));
        assert!(!dispatch_probe_response(&mut sink, &[0xFF; 7], 0, 0));
        let mut truncated = probe_response_frame(b"ap", 1);
        truncated.truncate(30);
        assert!(!dispatch_probe_response(&mut sink, &truncated, 0, 0));
        assert_eq!(count, 0);
    }
}
