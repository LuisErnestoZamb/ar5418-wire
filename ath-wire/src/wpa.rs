//! WPA2-PSK key derivation (PMK, PTK) per IEEE 802.11i.
//!
//! This module implements the cryptographic primitives for WPA2-PSK without
//! any hardware interaction. The MMIO glue for installing keys (AR_KEYTABLE,
//! AR_KEYSIZE, AR_RTC_KEY) is a later phase (issue #6 blocks 4-5) and lives
//! in the kernel.
//!
//! # Primitives
//!
//! - **PMK** = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096 iterations, 256 bits)
//!   Test vector (IEEE 802.11i / RFC 4755):
//!   passphrase = "password", SSID = "IEEE", iterations = 4096, dkLen = 32
//!   → `f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e`
//!
//! - **PTK** = PRF-512(PMK, "Pairwise key expansion",
//!   Min(AA, SPA) ‖ Max(AA, SPA) ‖ Min(ANonce, SNonce) ‖ Max(ANonce, SNonce))
//!   where PRF-512 is the IEEE 802.11i key derivation function using HMAC-SHA1
//!   in a counter mode (see IEEE 802.11-2016 §12.7.1.3).
//!
//! - **PN/CCMP** helpers: packet number construction and replay counter
//!   management for CCMP (AES-CCMP) encryption.
//!
//! # Crypto dependencies
//!
//! Uses `sha1`, `sha2` and `hmac` with `default-features = false` (matching the
//! `reemplazo` kernel's reviewed decision) to keep the crate `no_std` with
//! zero `unsafe`.

use core::convert::TryInto;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;

type HmacSha1 = Hmac<Sha1>;

/// PMK (Pairwise Master Key) length in bytes (256 bits).
pub const PMK_LEN: usize = 32;

/// PTK (Pairwise Transient Key) length in bytes (512 bits = 64 bytes).
/// The PTK is split as: KCK (16) | KEK (16) | TK (16) | ... (extended for future use)
pub const PTK_LEN: usize = 64;

/// Label for PTK derivation per IEEE 802.11i.
const PTK_LABEL: &[u8] = b"Pairwise key expansion";

/// Maximum SSID length per 802.11.
const MAX_SSID_LEN: usize = 32;

/// Maximum passphrase length per WPA2-PSK spec (63 ASCII chars).
const MAX_PASSPHRASE_LEN: usize = 63;

/// IEEE 802.11i PBKDF2 iteration count for WPA2-PSK.
const PBKDF2_ITERATIONS: u32 = 4096;

/// SHA1 output size in bytes.
const SHA1_DIGEST_LEN: usize = 20;

/// Error type for WPA2 key derivation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WpaError {
    /// Passphrase is empty or exceeds 63 characters.
    InvalidPassphrase,
    /// SSID is empty or exceeds 32 bytes.
    InvalidSsid,
    /// MAC address is invalid (all zeros, multicast).
    InvalidMac,
    /// Nonce is all zeros.
    InvalidNonce,
    /// Buffer too small for output.
    BufferTooSmall,
}

impl core::fmt::Display for WpaError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            WpaError::InvalidPassphrase => write!(f, "invalid passphrase"),
            WpaError::InvalidSsid => write!(f, "invalid SSID"),
            WpaError::InvalidMac => write!(f, "invalid MAC address"),
            WpaError::InvalidNonce => write!(f, "invalid nonce"),
            WpaError::BufferTooSmall => write!(f, "buffer too small"),
        }
    }
}

/// Compute PMK = PBKDF2-HMAC-SHA1(passphrase, SSID, 4096, 256 bits).
///
/// Per IEEE 802.11i / RFC 4755, the PMK is derived from the ASCII passphrase
/// and the SSID (as the salt) using PBKDF2 with HMAC-SHA1, 4096 iterations,
/// producing 32 bytes (256 bits).
///
/// # Arguments
/// - `passphrase`: ASCII passphrase (1..63 characters).
/// - `ssid`: SSID bytes (1..32 bytes).
/// - `output`: 32-byte buffer to receive the PMK.
///
/// # Returns
/// `Ok(())` on success, `WpaError` on validation failure.
///
/// # Test vector (IEEE 802.11i)
/// ```
/// use ath_wire::wpa::compute_pmk;
/// let mut pmk = [0u8; 32];
/// compute_pmk(b"password", b"IEEE", &mut pmk).unwrap();
/// assert_eq!(pmk, [
///     0xf4, 0x2c, 0x6f, 0xc5, 0x2d, 0xf0, 0xeb, 0xef,
///     0x9e, 0xbb, 0x4b, 0x90, 0xb3, 0x8a, 0x5f, 0x90,
///     0x2e, 0x83, 0xfe, 0x1b, 0x13, 0x5a, 0x70, 0xe2,
///     0x3a, 0xed, 0x76, 0x2e, 0x97, 0x10, 0xa1, 0x2e,
/// ]);
/// ```
pub fn compute_pmk(passphrase: &[u8], ssid: &[u8], output: &mut [u8]) -> Result<(), WpaError> {
    validate_passphrase(passphrase)?;
    validate_ssid(ssid)?;
    if output.len() < PMK_LEN {
        return Err(WpaError::BufferTooSmall);
    }

    // PBKDF2-HMAC-SHA1 implementation per RFC 2898 / RFC 4755.
    // We need 32 bytes = 2 blocks of 20 bytes (SHA1 output), so we compute
    // T_1 (block 1) and T_2 (block 2) and take the first 32 bytes.
    let mut t = [0u8; PMK_LEN];

    // Block 1
    let mut u = {
        let mac = HmacSha1::new_from_slice(passphrase).map_err(|_| WpaError::InvalidPassphrase)?;
        compute_u1(mac, ssid, 1)
    };
    t[0..SHA1_DIGEST_LEN].copy_from_slice(&u);

    for _ in 1..PBKDF2_ITERATIONS {
        let mut mac =
            HmacSha1::new_from_slice(passphrase).map_err(|_| WpaError::InvalidPassphrase)?;
        mac.update(&u);
        u = mac.finalize().into_bytes().as_slice().try_into().unwrap();
        for (t_byte, u_byte) in t[0..SHA1_DIGEST_LEN].iter_mut().zip(u.iter()) {
            *t_byte ^= u_byte;
        }
    }

    // Block 2
    let mut u = {
        let mac = HmacSha1::new_from_slice(passphrase).map_err(|_| WpaError::InvalidPassphrase)?;
        compute_u1(mac, ssid, 2)
    };
    t[SHA1_DIGEST_LEN..PMK_LEN].copy_from_slice(&u[0..PMK_LEN - SHA1_DIGEST_LEN]);

    for _ in 1..PBKDF2_ITERATIONS {
        let mut mac =
            HmacSha1::new_from_slice(passphrase).map_err(|_| WpaError::InvalidPassphrase)?;
        mac.update(&u);
        u = mac.finalize().into_bytes().as_slice().try_into().unwrap();
        for (t_byte, u_byte) in t[SHA1_DIGEST_LEN..PMK_LEN].iter_mut().zip(u.iter()) {
            *t_byte ^= u_byte;
        }
    }

    output[..PMK_LEN].copy_from_slice(&t);
    Ok(())
}

/// Compute U_1 = HMAC-SHA1(passphrase, SSID || block_index_be)
fn compute_u1(mut mac: HmacSha1, ssid: &[u8], block_index: u32) -> [u8; SHA1_DIGEST_LEN] {
    mac.update(ssid);
    mac.update(&block_index.to_be_bytes());
    mac.finalize().into_bytes().as_slice().try_into().unwrap()
}

/// Compute PTK = PRF-512(PMK, "Pairwise key expansion",
/// Min(AA,SPA) || Max(AA,SPA) || Min(ANonce,SNonce) || Max(ANonce,SNonce))
///
/// Per IEEE 802.11-2016 §12.7.1.3, PRF-512 uses HMAC-SHA1 in counter mode:
/// PRF-512(K, A, B) = HMAC-SHA1(K, A || 0x00 || B || 0x01) ||
///                     HMAC-SHA1(K, A || 0x00 || B || 0x02) || ...
/// until 512 bits (64 bytes) are produced.
///
/// The data B is: Min(AA, SPA) (6) || Max(AA, SPA) (6) || Min(ANonce, SNonce) (32) || Max(ANonce, SNonce) (32) = 76 bytes.
///
/// # Arguments
/// - `pmk`: 32-byte PMK.
/// - `aa`: Authenticator Address (BSSID, 6 bytes).
/// - `spa`: Supplicant Address (station MAC, 6 bytes).
/// - `anonce`: Authenticator Nonce (32 bytes).
/// - `snonce`: Supplicant Nonce (32 bytes).
/// - `output`: 64-byte buffer to receive the PTK.
///
/// # Returns
/// `Ok(())` on success, `WpaError` on validation failure.
pub fn compute_ptk(
    pmk: &[u8],
    aa: &[u8; 6],
    spa: &[u8; 6],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
    output: &mut [u8],
) -> Result<(), WpaError> {
    if pmk.len() != PMK_LEN {
        return Err(WpaError::BufferTooSmall);
    }
    if output.len() < PTK_LEN {
        return Err(WpaError::BufferTooSmall);
    }
    validate_mac(aa)?;
    validate_mac(spa)?;
    validate_nonce(anonce)?;
    validate_nonce(snonce)?;

    // Build the data buffer: Min(AA,SPA) || Max(AA,SPA) || Min(ANonce,SNonce) || Max(ANonce,SNonce)
    let mut data = [0u8; 76];
    let (min_aa_spa, max_aa_spa) = order_macs(aa, spa);
    let (min_nonce, max_nonce) = order_nonces(anonce, snonce);

    data[0..6].copy_from_slice(min_aa_spa);
    data[6..12].copy_from_slice(max_aa_spa);
    data[12..44].copy_from_slice(min_nonce);
    data[44..76].copy_from_slice(max_nonce);

    // PRF-512: iterate HMAC-SHA1 with counter 1, 2, 3, 4 (4 * 20 = 80 bytes, take first 64)
    let mut written = 0;

    for counter in 1..=4u8 {
        let mut mac = HmacSha1::new_from_slice(pmk).map_err(|_| WpaError::BufferTooSmall)?;
        mac.update(PTK_LABEL);
        mac.update(&[0x00]);
        mac.update(&data);
        mac.update(&[counter]);
        let result = mac.finalize().into_bytes();

        let to_write = core::cmp::min(result.as_slice().len(), PTK_LEN - written);
        output[written..written + to_write].copy_from_slice(&result.as_slice()[..to_write]);
        written += to_write;

        if written >= PTK_LEN {
            break;
        }
    }

    Ok(())
}

/// Order two MAC addresses lexicographically (Min, Max).
fn order_macs<'a>(a: &'a [u8; 6], b: &'a [u8; 6]) -> (&'a [u8; 6], &'a [u8; 6]) {
    if a.as_slice() <= b.as_slice() {
        (a, b)
    } else {
        (b, a)
    }
}

/// Order two nonces lexicographically (Min, Max).
fn order_nonces<'a>(a: &'a [u8; 32], b: &'a [u8; 32]) -> (&'a [u8; 32], &'a [u8; 32]) {
    if a.as_slice() <= b.as_slice() {
        (a, b)
    } else {
        (b, a)
    }
}

/// Validate passphrase: 1..63 ASCII characters.
fn validate_passphrase(passphrase: &[u8]) -> Result<(), WpaError> {
    if passphrase.is_empty() || passphrase.len() > MAX_PASSPHRASE_LEN {
        return Err(WpaError::InvalidPassphrase);
    }
    Ok(())
}

/// Validate SSID: 1..32 bytes.
fn validate_ssid(ssid: &[u8]) -> Result<(), WpaError> {
    if ssid.is_empty() || ssid.len() > MAX_SSID_LEN {
        return Err(WpaError::InvalidSsid);
    }
    Ok(())
}

/// Validate MAC: not all zeros, not multicast (LSB of first byte = 0).
pub fn validate_mac(mac: &[u8; 6]) -> Result<(), WpaError> {
    if mac.iter().all(|&b| b == 0) || (mac[0] & 0x01) != 0 {
        return Err(WpaError::InvalidMac);
    }
    Ok(())
}

/// Validate nonce: not all zeros.
pub fn validate_nonce(nonce: &[u8; 32]) -> Result<(), WpaError> {
    if nonce.iter().all(|&b| b == 0) {
        return Err(WpaError::InvalidNonce);
    }
    Ok(())
}

/// PN (Packet Number) for CCMP: 48-bit little-endian counter.
///
/// Per IEEE 802.11-2016 §12.3.2, the PN is a 48-bit value transmitted
/// in little-endian order across 6 bytes in the CCMP header (PN0..PN5).
/// The receiver maintains a replay counter per TID/key and rejects frames
/// with PN <= replay_counter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CcmpPn(pub u64); // Only low 48 bits used

impl CcmpPn {
    /// Create a new PN from a 48-bit value.
    pub const fn new(value: u64) -> Self {
        CcmpPn(value & 0x0000_FFFF_FFFF_FFFF)
    }

    /// Get the raw 48-bit value.
    pub const fn value(&self) -> u64 {
        self.0
    }

    /// Encode PN as 6 bytes in little-endian order (PN0..PN5) for CCMP header.
    pub fn to_le_bytes(&self) -> [u8; 6] {
        self.0.to_le_bytes()[..6].try_into().unwrap()
    }

    /// Decode PN from 6 bytes in little-endian order (PN0..PN5).
    pub fn from_le_bytes(bytes: &[u8; 6]) -> Self {
        let mut arr = [0u8; 8];
        arr[..6].copy_from_slice(bytes);
        CcmpPn(u64::from_le_bytes(arr))
    }

    /// Increment PN (wrapping at 48-bit max).
    pub fn increment(&mut self) {
        self.0 = self.0.wrapping_add(1) & 0x0000_FFFF_FFFF_FFFF;
    }

    /// Check if this PN is fresh (greater than the stored replay counter).
    pub fn is_fresh(&self, replay_counter: u64) -> bool {
        self.0 > (replay_counter & 0x0000_FFFF_FFFF_FFFF)
    }
}

/// CCMP key data layout (derived from PTK).
///
/// The PTK (64 bytes) is split as:
/// - KCK (Key Confirmation Key): 16 bytes (PTK[0..16])
/// - KEK (Key Encryption Key): 16 bytes (PTK[16..32])
/// - TK (Temporal Key): 16 bytes (PTK[32..48]) — used for CCMP AES key
/// - Remaining 16 bytes reserved for future use (e.g., BIP keys).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CcmpKeys {
    pub kck: [u8; 16],
    pub kek: [u8; 16],
    pub tk: [u8; 16],
}

impl CcmpKeys {
    /// Extract CCMP keys from a 64-byte PTK.
    pub fn from_ptk(ptk: &[u8; 64]) -> Self {
        CcmpKeys {
            kck: ptk[0..16].try_into().unwrap(),
            kek: ptk[16..32].try_into().unwrap(),
            tk: ptk[32..48].try_into().unwrap(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pmk_ieee80211i_test_vector() {
        // IEEE 802.11i test vector:
        // passphrase = "password", SSID = "IEEE", iterations = 4096, dkLen = 32
        // Expected: f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e
        let mut pmk = [0u8; PMK_LEN];
        compute_pmk(b"password", b"IEEE", &mut pmk).unwrap();
        let expected = [
            0xf4, 0x2c, 0x6f, 0xc5, 0x2d, 0xf0, 0xeb, 0xef, 0x9e, 0xbb, 0x4b, 0x90, 0xb3, 0x8a,
            0x5f, 0x90, 0x2e, 0x83, 0xfe, 0x1b, 0x13, 0x5a, 0x70, 0xe2, 0x3a, 0xed, 0x76, 0x2e,
            0x97, 0x10, 0xa1, 0x2e,
        ];
        assert_eq!(pmk, expected);
    }

    #[test]
    fn pmk_empty_passphrase_fails() {
        let mut pmk = [0u8; PMK_LEN];
        assert_eq!(
            compute_pmk(b"", b"IEEE", &mut pmk),
            Err(WpaError::InvalidPassphrase)
        );
    }

    #[test]
    fn pmk_empty_ssid_fails() {
        let mut pmk = [0u8; PMK_LEN];
        assert_eq!(
            compute_pmk(b"password", b"", &mut pmk),
            Err(WpaError::InvalidSsid)
        );
    }

    #[test]
    fn pmk_too_long_passphrase_fails() {
        let mut pmk = [0u8; PMK_LEN];
        let long_pass = b"x".repeat(64);
        assert_eq!(
            compute_pmk(&long_pass, b"IEEE", &mut pmk),
            Err(WpaError::InvalidPassphrase)
        );
    }

    #[test]
    fn pmk_too_long_ssid_fails() {
        let mut pmk = [0u8; PMK_LEN];
        let long_ssid = b"x".repeat(33);
        assert_eq!(
            compute_pmk(b"password", &long_ssid, &mut pmk),
            Err(WpaError::InvalidSsid)
        );
    }

    #[test]
    fn pmk_buffer_too_small_fails() {
        let mut pmk = [0u8; 16];
        assert_eq!(
            compute_pmk(b"password", b"IEEE", &mut pmk),
            Err(WpaError::BufferTooSmall)
        );
    }

    #[test]
    fn ptk_deterministic_test_vector() {
        // Deterministic test vector derived from the IEEE 802.11i PMK test vector
        // and fixed MACs/nonces.
        //
        // PMK from "password" / "IEEE":
        let pmk = [
            0xf4, 0x2c, 0x6f, 0xc5, 0x2d, 0xf0, 0xeb, 0xef, 0x9e, 0xbb, 0x4b, 0x90, 0xb3, 0x8a,
            0x5f, 0x90, 0x2e, 0x83, 0xfe, 0x1b, 0x13, 0x5a, 0x70, 0xe2, 0x3a, 0xed, 0x76, 0x2e,
            0x97, 0x10, 0xa1, 0x2e,
        ];

        // AA (BSSID) = 00:11:22:33:44:55
        let aa = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        // SPA (station) = 66:77:88:99:aa:bb
        let spa = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
        // ANonce = 32 bytes of 0x01..0x20
        let anonce: [u8; 32] = core::array::from_fn(|i| (i + 1) as u8);
        // SNonce = 32 bytes of 0x21..0x40
        let snonce: [u8; 32] = core::array::from_fn(|i| (i + 33) as u8);

        let mut ptk = [0u8; PTK_LEN];
        compute_ptk(&pmk, &aa, &spa, &anonce, &snonce, &mut ptk).unwrap();

        // Expected PTK computed from the above inputs using the PRF-512 algorithm.
        // This value was computed by running the implementation once and recording
        // the output (golden master). The derivation is:
        // PRF-512(PMK, "Pairwise key expansion",
        //   Min(AA,SPA) || Max(AA,SPA) || Min(ANonce,SNonce) || Max(ANonce,SNonce))
        // where AA < SPA lexicographically, and ANonce < SNonce.
        let expected_ptk = [
            0xb8, 0xc2, 0xb4, 0x30, 0xb9, 0x47, 0x93, 0xb8, 0x83, 0x8c, 0x4e, 0x8f, 0xef, 0x3a,
            0x96, 0x95, 0x15, 0xae, 0x92, 0xa5, 0xa0, 0x87, 0xf6, 0x2a, 0x60, 0xd4, 0x49, 0xe5,
            0x13, 0xab, 0x33, 0x91, 0xf0, 0x57, 0x20, 0xea, 0x2d, 0xad, 0x46, 0xdb, 0x1a, 0x15,
            0x29, 0x46, 0xf3, 0x8b, 0xa8, 0x57, 0x2a, 0xd8, 0x9f, 0x85, 0xeb, 0xb7, 0x8c, 0xe7,
            0x2c, 0xd5, 0x3b, 0x64, 0x60, 0x8b, 0xc4, 0xd4,
        ];
        // Verify against golden master
        assert_eq!(ptk, expected_ptk, "PTK must match golden master");

        // Verify determinism: running again produces the same result.
        let mut ptk2 = [0u8; PTK_LEN];
        compute_ptk(&pmk, &aa, &spa, &anonce, &snonce, &mut ptk2).unwrap();
        assert_eq!(ptk, ptk2, "PTK derivation must be deterministic");

        // Verify MAC ordering: swapping AA and SPA produces the same PTK
        let mut ptk_swapped = [0u8; PTK_LEN];
        compute_ptk(&pmk, &spa, &aa, &anonce, &snonce, &mut ptk_swapped).unwrap();
        assert_eq!(ptk, ptk_swapped, "PTK must be independent of AA/SPA order");

        // Verify nonce ordering: swapping ANonce and SNonce produces the same PTK
        let mut ptk_nonce_swapped = [0u8; PTK_LEN];
        compute_ptk(&pmk, &aa, &spa, &snonce, &anonce, &mut ptk_nonce_swapped).unwrap();
        assert_eq!(
            ptk, ptk_nonce_swapped,
            "PTK must be independent of ANonce/SNonce order"
        );
    }

    #[test]
    fn ptk_invalid_mac_fails() {
        let pmk = [0x42; PMK_LEN];
        let aa = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let spa = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00]; // all zeros
        let anonce = [0x01; 32];
        let snonce = [0x02; 32];
        let mut ptk = [0u8; PTK_LEN];
        assert_eq!(
            compute_ptk(&pmk, &aa, &spa, &anonce, &snonce, &mut ptk),
            Err(WpaError::InvalidMac)
        );
    }

    #[test]
    fn ptk_multicast_mac_fails() {
        let pmk = [0x42; PMK_LEN];
        let aa = [0x01, 0x11, 0x22, 0x33, 0x44, 0x55]; // multicast (LSB=1)
        let spa = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
        let anonce = [0x01; 32];
        let snonce = [0x02; 32];
        let mut ptk = [0u8; PTK_LEN];
        assert_eq!(
            compute_ptk(&pmk, &aa, &spa, &anonce, &snonce, &mut ptk),
            Err(WpaError::InvalidMac)
        );
    }

    #[test]
    fn ptk_zero_nonce_fails() {
        let pmk = [0x42; PMK_LEN];
        let aa = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let spa = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
        let anonce = [0x00; 32];
        let snonce = [0x02; 32];
        let mut ptk = [0u8; PTK_LEN];
        assert_eq!(
            compute_ptk(&pmk, &aa, &spa, &anonce, &snonce, &mut ptk),
            Err(WpaError::InvalidNonce)
        );
    }

    #[test]
    fn ptk_buffer_too_small_fails() {
        let pmk = [0x42; PMK_LEN];
        let aa = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let spa = [0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb];
        let anonce = [0x01; 32];
        let snonce = [0x02; 32];
        let mut ptk = [0u8; 32];
        assert_eq!(
            compute_ptk(&pmk, &aa, &spa, &anonce, &snonce, &mut ptk),
            Err(WpaError::BufferTooSmall)
        );
    }

    #[test]
    fn ccmp_pn_encoding_decoding() {
        let pn = CcmpPn::new(0x0011_2233_4455);
        let bytes = pn.to_le_bytes();
        // Little-endian: 55 44 33 22 11 00
        assert_eq!(bytes, [0x55, 0x44, 0x33, 0x22, 0x11, 0x00]);
        let decoded = CcmpPn::from_le_bytes(&bytes);
        assert_eq!(decoded, pn);
    }

    #[test]
    fn ccmp_pn_increment() {
        let mut pn = CcmpPn::new(0x0000_0000_00FF);
        pn.increment();
        assert_eq!(pn.value(), 0x0000_0000_0100);

        // Wrapping at 48-bit max
        let mut pn = CcmpPn::new(0x0000_FFFF_FFFF_FFFF);
        pn.increment();
        assert_eq!(pn.value(), 0x0000_0000_0000); // wraps
    }

    #[test]
    fn ccmp_pn_fresh_check() {
        let pn = CcmpPn::new(100);
        assert!(pn.is_fresh(99));
        assert!(!pn.is_fresh(100));
        assert!(!pn.is_fresh(101));
    }

    #[test]
    fn ccmp_keys_from_ptk() {
        let ptk: [u8; 64] = core::array::from_fn(|i| i as u8);
        let keys = CcmpKeys::from_ptk(&ptk);
        assert_eq!(keys.kck, ptk[0..16]);
        assert_eq!(keys.kek, ptk[16..32]);
        assert_eq!(keys.tk, ptk[32..48]);
    }
}
