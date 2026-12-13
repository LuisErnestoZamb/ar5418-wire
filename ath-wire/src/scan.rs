//! Fixed-capacity BSS cache for the F2 scan path.
//!
//! The cache is deliberately small and allocation-free: F2 only needs to prove
//! that beacons are received and decoded. Association (F4) will consume the
//! same entries. [`MAX_BSS`] is a driver policy limit, not a hardware limit.
//!
//! Deduplication is by BSSID, matching how mac80211 keys scan results
//! (`cfg80211_inform_bss`). Repeated beacons refresh RSSI and counters; a new
//! BSSID is inserted until the table is full, after which a stronger signal
//! evicts the weakest entry. Ties keep the older entry so the cache is
//! deterministic.

use crate::wlan::{BeaconInfo, FrameError};

/// Number of BSS entries the cache can hold.
pub const MAX_BSS: usize = 16;

/// One scanned BSS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BssEntry {
    /// Most recent beacon or probe response from this BSSID.
    pub info: BeaconInfo,
    /// Smoothed RSSI in dBm (last sample in F2).
    pub rssi: i8,
    /// Beacons/probe responses accepted from this BSSID.
    pub beacons: u32,
    /// TSF of the last accepted frame.
    pub last_tsf: u32,
}

/// What [`ScanCache::update`] did with a frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanUpdate {
    /// A new BSSID was added.
    Inserted,
    /// An existing BSSID was refreshed.
    Refreshed,
    /// The table was full and a stronger signal replaced the weakest entry.
    Replaced {
        /// BSSID that was evicted.
        bssid: [u8; 6],
        /// RSSI of the evicted entry.
        rssi: i8,
    },
    /// The table was full and the new signal was not stronger than the weakest.
    Full {
        /// RSSI of the weakest entry.
        weakest_rssi: i8,
    },
}

/// Fixed-size BSS table.
#[derive(Debug)]
pub struct ScanCache {
    entries: [Option<BssEntry>; MAX_BSS],
    len: usize,
    beacons: u32,
    dropped: u32,
}

impl Default for ScanCache {
    fn default() -> Self {
        ScanCache::new()
    }
}

impl ScanCache {
    /// An empty cache.
    pub const fn new() -> Self {
        ScanCache {
            entries: [None; MAX_BSS],
            len: 0,
            beacons: 0,
            dropped: 0,
        }
    }

    /// Parse a beacon/probe response (FCS already stripped by the RX ring) and
    /// record it.
    pub fn on_frame(&mut self, frame: &[u8], rssi: i8, tsf: u32) -> Result<ScanUpdate, FrameError> {
        let info = BeaconInfo::parse(frame)?;
        Ok(self.update(info, rssi, tsf))
    }

    /// Record an already-parsed beacon or probe response.
    pub fn update(&mut self, info: BeaconInfo, rssi: i8, tsf: u32) -> ScanUpdate {
        self.beacons = self.beacons.saturating_add(1);

        if let Some(index) = self.index_of(&info.bssid) {
            let entry = self.entries[index]
                .as_mut()
                .expect("index came from the table");
            entry.info = info;
            entry.rssi = rssi;
            entry.beacons = entry.beacons.saturating_add(1);
            entry.last_tsf = tsf;
            return ScanUpdate::Refreshed;
        }

        let entry = BssEntry {
            info,
            rssi,
            beacons: 1,
            last_tsf: tsf,
        };

        if let Some(index) = self.entries.iter().position(Option::is_none) {
            self.entries[index] = Some(entry);
            self.len += 1;
            return ScanUpdate::Inserted;
        }

        let weakest = self
            .entries
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| slot.map(|entry| (index, entry.rssi)))
            .fold(None, |acc: Option<(usize, i8)>, (index, rssi)| match acc {
                Some((_, best)) if best <= rssi => acc,
                _ => Some((index, rssi)),
            })
            .expect("a full table has entries");

        if rssi > weakest.1 {
            let evicted = self.entries[weakest.0]
                .replace(entry)
                .expect("slot is occupied");
            ScanUpdate::Replaced {
                bssid: evicted.info.bssid,
                rssi: evicted.rssi,
            }
        } else {
            self.dropped = self.dropped.saturating_add(1);
            ScanUpdate::Full {
                weakest_rssi: weakest.1,
            }
        }
    }

    /// Look up a BSSID.
    pub fn find(&self, bssid: &[u8; 6]) -> Option<&BssEntry> {
        self.index_of(bssid).map(|index| {
            self.entries[index]
                .as_ref()
                .expect("index came from the table")
        })
    }

    /// Iterate over the populated entries in insertion/eviction order.
    pub fn iter(&self) -> impl Iterator<Item = &BssEntry> + '_ {
        self.entries.iter().flatten()
    }

    /// Entry with the strongest RSSI, if any.
    pub fn best(&self) -> Option<&BssEntry> {
        self.iter().max_by_key(|entry| entry.rssi)
    }

    /// Number of populated entries.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// True when no beacon has been recorded.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Beacons/probe responses offered to [`ScanCache::update`].
    pub const fn beacons(&self) -> u32 {
        self.beacons
    }

    /// Frames rejected because the table was full and they were not stronger.
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Forget every entry and reset the counters.
    pub fn clear(&mut self) {
        self.entries = [None; MAX_BSS];
        self.len = 0;
        self.beacons = 0;
        self.dropped = 0;
    }

    fn index_of(&self, bssid: &[u8; 6]) -> Option<usize> {
        self.entries.iter().position(|slot| {
            slot.as_ref()
                .is_some_and(|entry| &entry.info.bssid == bssid)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wlan::{BeaconInfo, CAP_ESS, SUBTYPE_BEACON};
    use std::vec::Vec;

    fn beacon_frame(bssid: [u8; 6], ssid: &[u8], channel: u8) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&(u16::from(SUBTYPE_BEACON) << 4).to_le_bytes());
        frame.extend_from_slice(&[0, 0]);
        frame.extend_from_slice(&[0xFF; 6]);
        frame.extend_from_slice(&bssid);
        frame.extend_from_slice(&bssid);
        frame.extend_from_slice(&[0x10, 0x00]);
        frame.extend_from_slice(&0u64.to_le_bytes());
        frame.extend_from_slice(&100u16.to_le_bytes());
        frame.extend_from_slice(&CAP_ESS.to_le_bytes());
        frame.extend_from_slice(&[0, ssid.len() as u8]);
        frame.extend_from_slice(ssid);
        frame.extend_from_slice(&[3, 1, channel]);
        frame
    }

    fn beacon(bssid: [u8; 6], ssid: &[u8], channel: u8) -> BeaconInfo {
        BeaconInfo::parse(&beacon_frame(bssid, ssid, channel)).expect("test beacon parses")
    }

    fn bssid(last: u8) -> [u8; 6] {
        [0x00, 0x11, 0x22, 0x33, 0x44, last]
    }

    #[test]
    fn inserts_and_refreshes_by_bssid() {
        let mut cache = ScanCache::new();
        assert!(cache.is_empty());

        let first = beacon(bssid(1), b"one", 1);
        assert_eq!(cache.update(first, -40, 100), ScanUpdate::Inserted);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.beacons(), 1);

        let refreshed = beacon(bssid(1), b"one", 6);
        assert_eq!(cache.update(refreshed, -30, 200), ScanUpdate::Refreshed);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.beacons(), 2);

        let entry = cache.find(&bssid(1)).expect("entry exists");
        assert_eq!(entry.rssi, -30);
        assert_eq!(entry.beacons, 2);
        assert_eq!(entry.last_tsf, 200);
        assert_eq!(entry.info.channel, Some(6));
    }

    #[test]
    fn keeps_distinct_bssids() {
        let mut cache = ScanCache::new();
        cache.update(beacon(bssid(1), b"one", 1), -50, 0);
        cache.update(beacon(bssid(2), b"two", 6), -60, 0);
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.iter().count(), 2);
        assert_eq!(cache.best().unwrap().info.ssid.as_bytes(), b"one");
    }

    #[test]
    fn rejects_weaker_frames_when_full() {
        let mut cache = ScanCache::new();
        for index in 0..MAX_BSS {
            let rssi = -30 - index as i8;
            assert_eq!(
                cache.update(beacon(bssid(index as u8), b"ap", 1), rssi, 0),
                ScanUpdate::Inserted
            );
        }
        assert_eq!(cache.len(), MAX_BSS);

        let update = cache.update(beacon(bssid(0xFF), b"weak", 1), -120, 0);
        assert_eq!(update, ScanUpdate::Full { weakest_rssi: -45 });
        assert_eq!(cache.len(), MAX_BSS);
        assert_eq!(cache.dropped(), 1);
        assert!(cache.find(&bssid(0xFF)).is_none());
    }

    #[test]
    fn stronger_frame_evicts_the_weakest() {
        let mut cache = ScanCache::new();
        for index in 0..MAX_BSS {
            let rssi = -30 - index as i8;
            cache.update(beacon(bssid(index as u8), b"ap", 1), rssi, 0);
        }

        let update = cache.update(beacon(bssid(0xFF), b"strong", 11), -10, 0);
        assert_eq!(
            update,
            ScanUpdate::Replaced {
                bssid: bssid(MAX_BSS as u8 - 1),
                rssi: -45,
            }
        );
        assert_eq!(cache.len(), MAX_BSS);
        assert!(cache.find(&bssid(0xFF)).is_some());
        assert!(cache.find(&bssid(MAX_BSS as u8 - 1)).is_none());
        assert_eq!(cache.best().unwrap().rssi, -10);
    }

    #[test]
    fn clear_resets_everything() {
        let mut cache = ScanCache::new();
        cache.update(beacon(bssid(1), b"one", 1), -40, 0);
        cache.clear();
        assert!(cache.is_empty());
        assert_eq!(cache.len(), 0);
        assert_eq!(cache.beacons(), 0);
        assert_eq!(cache.dropped(), 0);
        assert!(cache.iter().next().is_none());
        assert!(cache.best().is_none());
    }

    #[test]
    fn rx_ring_feeds_the_scan_cache() {
        use crate::rx::{RxConfig, RxRing};
        use crate::test_support::{MockDma, MockMmio};

        let mut ring = RxRing::new(
            MockDma::new(4, 512),
            &RxConfig {
                entries: 4,
                buf_len: 512,
                timeout_us: 1_000,
                interrupt: false,
            },
        )
        .expect("ring config is valid");
        let mut mmio = MockMmio::default();
        ring.start(&mut mmio).unwrap();

        // `inject_frame` models the hardware: it reports `payload + FCS` in
        // `AR_DataLen`, so the ring must strip the four FCS bytes.
        let frame = beacon_frame(bssid(7), b"pipeline", 11);
        ring.dma_mut().inject_frame(0, &frame, 0x0B, 0xB0, 42);

        let mut out = [0u8; 256];
        let info = ring.next(&mut out).unwrap().expect("frame arrives");
        assert_eq!(info.len, frame.len());

        let mut cache = ScanCache::new();
        let update = cache
            .on_frame(&out[..info.len], info.rssi, info.tsf)
            .expect("beacon parses");
        assert_eq!(update, ScanUpdate::Inserted);

        let entry = cache.find(&bssid(7)).expect("BSS recorded");
        assert_eq!(entry.info.ssid.as_bytes(), b"pipeline");
        assert_eq!(entry.info.channel, Some(11));
        assert_eq!(entry.last_tsf, 42);
        assert_eq!(entry.beacons, 1);
    }
}
