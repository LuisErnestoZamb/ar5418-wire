//! AES-128 and RFC 3394 AES Key Wrap/Unwrap for the 4-Way Handshake.
//!
//! EAPOL-Key message 3 encrypts its Key Data field with AES Key Wrap
//! (RFC 3394) under the PTK's KEK for key descriptor version 1
//! (IEEE 802.11-2016 §12.7.2.2, Key Data Encapsulation; wpa_supplicant
//! `wpa_supplicant_decrypt_key_data` calls `aes_unwrap`). The supplicant
//! needs the inverse path, so this module implements both directions.
//!
//! The AES-128 core and the RFC 3394 modes are implemented here from the
//! published specifications — no new dependency, no `unsafe`, no allocation.
//! The S-box is *computed* (GF(2^8) multiplicative inverse plus the FIPS-197
//! §5.1.1 affine transform) instead of transcribed, so a mis-typed table
//! byte cannot ship; the inverse S-box is derived as the inverse permutation
//! of the computed S-box. Both published test-vector families (FIPS-197
//! Appendix C.1 and RFC 3394 §4.2.3) pin the implementation in the tests.
//!
//! # Sources
//!
//! - AES-128 cipher: FIPS-197, "Advanced Encryption Standard" (2001),
//!   §3-5 (state, key expansion, Cipher, InvCipher). ECB known-answer test:
//!   FIPS-197 Appendix C.1.
//! - Key Wrap/Unwrap: RFC 3394 §2.2.1 / §2.2.2; test vectors §4.2.3.1 and
//!   §4.2.3.2.
//! - EAPOL-Key key-data encryption with the KEK: IEEE 802.11-2016 §12.7.2.2;
//!   wpa_supplicant `src/rsn_supp/wpa.c::wpa_supplicant_decrypt_key_data`
//!   (AES Key Wrap for key descriptor version 1).

/// KEK length for the supplicant's 4-Way Handshake (CCMP-128 PTK splits
/// KCK 16 | KEK 16 | TK 16; see [`crate::wpa::CcmpKeys`]).
pub const KEK_LEN: usize = 16;
/// RFC 3394 block size in bytes (64 bits).
pub const BLOCK_LEN: usize = 8;
/// RFC 3394 integrity check register initial value (`A6` × 8, RFC 3394 §2.2.3).
pub const KEY_WRAP_IV: u64 = 0xA6A6_A6A6_A6A6_A6A6;
/// Upper bound on Key Data handled here. A real M3 carries one GTK KDE
/// (26 bytes plaintext) and optionally the AP's RSN IE (~30 bytes); the cap
/// bounds the unwrap loop at 16 blocks.
pub const MAX_KEY_DATA_LEN: usize = 128;

/// Why a Key Wrap/Unwrap operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyWrapError {
    /// Input length is not a multiple of the 64-bit block size.
    NotBlockAligned { len: usize },
    /// Unwrap input is shorter than one integrity block plus one data block.
    TooShort { len: usize },
    /// Input exceeds [`MAX_KEY_DATA_LEN`] of payload.
    TooLong { len: usize },
    /// Output buffer is smaller than the wrapped/unwrapped length requires.
    BufferTooSmall { len: usize, need: usize },
    /// The integrity check register did not return to the RFC 3394 IV value:
    /// the ciphertext was corrupted or the KEK is wrong.
    IntegrityCheckFailed,
}

impl core::fmt::Display for KeyWrapError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            KeyWrapError::NotBlockAligned { len } => {
                write!(f, "key wrap input of {len} bytes is not 8-byte aligned")
            }
            KeyWrapError::TooShort { len } => {
                write!(f, "key wrap input of {len} bytes is too short")
            }
            KeyWrapError::TooLong { len } => write!(f, "key wrap input of {len} bytes is too long"),
            KeyWrapError::BufferTooSmall { len, need } => {
                write!(f, "buffer of {len} bytes, need {need}")
            }
            KeyWrapError::IntegrityCheckFailed => write!(f, "key wrap integrity check failed"),
        }
    }
}

impl core::error::Error for KeyWrapError {}

// ---------------------------------------------------------------------------
// GF(2^8) arithmetic and S-box construction (FIPS-197 §4, §5.1.1)
// ---------------------------------------------------------------------------

/// Multiply in GF(2^8) modulo the AES polynomial x^8+x^4+x^3+x+1 (FIPS-197 §4.2).
const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    let mut i = 0;
    while i < 8 {
        if b & 1 != 0 {
            p ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= 0x1B;
        }
        b >>= 1;
        i += 1;
    }
    p
}

/// `a` raised to `n` by square-and-multiply; `a^254` is the multiplicative
/// inverse of every non-zero element of GF(2^8).
const fn gf_pow(mut a: u8, mut n: u32) -> u8 {
    let mut r = 1u8;
    while n > 0 {
        if n & 1 != 0 {
            r = gf_mul(r, a);
        }
        a = gf_mul(a, a);
        n >>= 1;
    }
    r
}

/// FIPS-197 §5.1.1 affine transform over the GF(2^8) inverse.
const fn sbox_affine(inv: u8) -> u8 {
    inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63
}

const fn build_sbox() -> [u8; 256] {
    let mut sbox = [0u8; 256];
    sbox[0] = 0x63; // 0 has no inverse; FIPS-197 defines S(0) = 0x63
    let mut x = 1usize;
    while x < 256 {
        sbox[x] = sbox_affine(gf_pow(x as u8, 254));
        x += 1;
    }
    sbox
}

const SBOX: [u8; 256] = build_sbox();

const fn build_inv_sbox() -> [u8; 256] {
    let mut inv = [0u8; 256];
    let mut x = 0usize;
    while x < 256 {
        inv[SBOX[x] as usize] = x as u8;
        x += 1;
    }
    inv
}

const INV_SBOX: [u8; 256] = build_inv_sbox();

// ---------------------------------------------------------------------------
// AES-128 (FIPS-197 §5.1/§5.2, Nk = Nb = 4, Nr = 10)
// ---------------------------------------------------------------------------

/// Round constants for the key expansion (FIPS-197 §5.2, Rcon).
const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36];

const NR: usize = 10;

/// Expand a 128-bit key into the `Nr + 1` round keys (FIPS-197 §5.2).
fn expand_key(key: &[u8; 16], round_keys: &mut [[u8; 16]; NR + 1]) {
    let mut w = [[0u8; 4]; 44];
    let mut i = 0;
    while i < 4 {
        w[i][0] = key[4 * i];
        w[i][1] = key[4 * i + 1];
        w[i][2] = key[4 * i + 2];
        w[i][3] = key[4 * i + 3];
        i += 1;
    }
    while i < 44 {
        let mut temp = w[i - 1];
        if i % 4 == 0 {
            // RotWord ‖ SubWord ‖ Rcon (FIPS-197 fig. 11).
            temp = [
                SBOX[temp[1] as usize],
                SBOX[temp[2] as usize],
                SBOX[temp[3] as usize],
                SBOX[temp[0] as usize],
            ];
            temp[0] ^= RCON[i / 4 - 1];
        }
        w[i][0] = w[i - 4][0] ^ temp[0];
        w[i][1] = w[i - 4][1] ^ temp[1];
        w[i][2] = w[i - 4][2] ^ temp[2];
        w[i][3] = w[i - 4][3] ^ temp[3];
        i += 1;
    }
    let mut r = 0;
    while r <= NR {
        let mut c = 0;
        while c < 4 {
            round_keys[r][4 * c] = w[4 * r + c][0];
            round_keys[r][4 * c + 1] = w[4 * r + c][1];
            round_keys[r][4 * c + 2] = w[4 * r + c][2];
            round_keys[r][4 * c + 3] = w[4 * r + c][3];
            c += 1;
        }
        r += 1;
    }
}

fn add_round_key(state: &mut [u8; 16], round_key: &[u8; 16]) {
    let mut i = 0;
    while i < 16 {
        state[i] ^= round_key[i];
        i += 1;
    }
}

fn sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = SBOX[*byte as usize];
    }
}

fn inv_sub_bytes(state: &mut [u8; 16]) {
    for byte in state.iter_mut() {
        *byte = INV_SBOX[*byte as usize];
    }
}

/// FIPS-197 §5.1.2 ShiftRows; the state byte index is 4·column + row.
fn shift_rows(state: &mut [u8; 16]) {
    let t = *state;
    state[1] = t[5];
    state[5] = t[9];
    state[9] = t[13];
    state[13] = t[1];
    state[2] = t[10];
    state[6] = t[14];
    state[10] = t[2];
    state[14] = t[6];
    state[3] = t[15];
    state[7] = t[3];
    state[11] = t[7];
    state[15] = t[11];
}

/// FIPS-197 §5.3.1 InvShiftRows.
fn inv_shift_rows(state: &mut [u8; 16]) {
    let t = *state;
    state[5] = t[1];
    state[9] = t[5];
    state[13] = t[9];
    state[1] = t[13];
    state[10] = t[2];
    state[14] = t[6];
    state[2] = t[10];
    state[6] = t[14];
    state[3] = t[7];
    state[7] = t[11];
    state[11] = t[15];
    state[15] = t[3];
}

/// FIPS-197 §5.1.3 MixColumns with the {02,03} column polynomial.
fn mix_columns(state: &mut [u8; 16]) {
    let mut c = 0;
    while c < 4 {
        let i = 4 * c;
        let a = [state[i], state[i + 1], state[i + 2], state[i + 3]];
        state[i] = gf_mul(a[0], 2) ^ gf_mul(a[1], 3) ^ a[2] ^ a[3];
        state[i + 1] = a[0] ^ gf_mul(a[1], 2) ^ gf_mul(a[2], 3) ^ a[3];
        state[i + 2] = a[0] ^ a[1] ^ gf_mul(a[2], 2) ^ gf_mul(a[3], 3);
        state[i + 3] = gf_mul(a[0], 3) ^ a[1] ^ a[2] ^ gf_mul(a[3], 2);
        c += 1;
    }
}

/// FIPS-197 §5.3.3 InvMixColumns with the {0b,0d,09,0e} column polynomial.
fn inv_mix_columns(state: &mut [u8; 16]) {
    let mut c = 0;
    while c < 4 {
        let i = 4 * c;
        let a = [state[i], state[i + 1], state[i + 2], state[i + 3]];
        state[i] = gf_mul(a[0], 14) ^ gf_mul(a[1], 11) ^ gf_mul(a[2], 13) ^ gf_mul(a[3], 9);
        state[i + 1] = gf_mul(a[0], 9) ^ gf_mul(a[1], 14) ^ gf_mul(a[2], 11) ^ gf_mul(a[3], 13);
        state[i + 2] = gf_mul(a[0], 13) ^ gf_mul(a[1], 9) ^ gf_mul(a[2], 14) ^ gf_mul(a[3], 11);
        state[i + 3] = gf_mul(a[0], 11) ^ gf_mul(a[1], 13) ^ gf_mul(a[2], 9) ^ gf_mul(a[3], 14);
        c += 1;
    }
}

/// Encrypt one 16-byte block with AES-128 (FIPS-197 §5.1, Cipher).
pub fn encrypt_block(key: &[u8; KEK_LEN], block: &mut [u8; 16]) {
    let mut round_keys = [[0u8; 16]; NR + 1];
    expand_key(key, &mut round_keys);
    add_round_key(block, &round_keys[0]);
    let mut round = 1;
    while round < NR {
        sub_bytes(block);
        shift_rows(block);
        mix_columns(block);
        add_round_key(block, &round_keys[round]);
        round += 1;
    }
    sub_bytes(block);
    shift_rows(block);
    add_round_key(block, &round_keys[NR]);
}

/// Decrypt one 16-byte block with AES-128 (FIPS-197 §5.3, InvCipher).
pub fn decrypt_block(key: &[u8; KEK_LEN], block: &mut [u8; 16]) {
    let mut round_keys = [[0u8; 16]; NR + 1];
    expand_key(key, &mut round_keys);
    add_round_key(block, &round_keys[NR]);
    let mut round = NR - 1;
    while round >= 1 {
        inv_shift_rows(block);
        inv_sub_bytes(block);
        add_round_key(block, &round_keys[round]);
        inv_mix_columns(block);
        round -= 1;
    }
    inv_shift_rows(block);
    inv_sub_bytes(block);
    add_round_key(block, &round_keys[0]);
}

// ---------------------------------------------------------------------------
// RFC 3394 AES Key Wrap / Unwrap
// ---------------------------------------------------------------------------

/// Wrap `plaintext` with the KEK per RFC 3394 §2.2.1.
///
/// `plaintext` must be a non-empty multiple of [`BLOCK_LEN`] bytes and at
/// most [`MAX_KEY_DATA_LEN`]; `out` must hold `plaintext.len() + 8` bytes.
/// Returns the number of bytes written.
pub fn wrap(kek: &[u8; KEK_LEN], plaintext: &[u8], out: &mut [u8]) -> Result<usize, KeyWrapError> {
    if plaintext.is_empty() || !plaintext.len().is_multiple_of(BLOCK_LEN) {
        return Err(KeyWrapError::NotBlockAligned {
            len: plaintext.len(),
        });
    }
    if plaintext.len() > MAX_KEY_DATA_LEN {
        return Err(KeyWrapError::TooLong {
            len: plaintext.len(),
        });
    }
    let need = plaintext.len() + BLOCK_LEN;
    if out.len() < need {
        return Err(KeyWrapError::BufferTooSmall {
            len: out.len(),
            need,
        });
    }

    let n = plaintext.len() / BLOCK_LEN;
    let mut r = [[0u8; BLOCK_LEN]; MAX_KEY_DATA_LEN / BLOCK_LEN];
    let mut i = 0;
    while i < n {
        r[i][0] = plaintext[8 * i];
        r[i][1] = plaintext[8 * i + 1];
        r[i][2] = plaintext[8 * i + 2];
        r[i][3] = plaintext[8 * i + 3];
        r[i][4] = plaintext[8 * i + 4];
        r[i][5] = plaintext[8 * i + 5];
        r[i][6] = plaintext[8 * i + 6];
        r[i][7] = plaintext[8 * i + 7];
        i += 1;
    }

    let mut a = KEY_WRAP_IV;
    let mut j = 0u64;
    while j < 6 {
        let mut i = 0usize;
        while i < n {
            let mut block = [0u8; 16];
            block[..8].copy_from_slice(&a.to_be_bytes());
            block[8..].copy_from_slice(&r[i]);
            encrypt_block(kek, &mut block);
            let b = u64::from_be_bytes([
                block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
            ]);
            a = b ^ ((n as u64) * j + i as u64 + 1);
            r[i][0] = block[8];
            r[i][1] = block[9];
            r[i][2] = block[10];
            r[i][3] = block[11];
            r[i][4] = block[12];
            r[i][5] = block[13];
            r[i][6] = block[14];
            r[i][7] = block[15];
            i += 1;
        }
        j += 1;
    }

    out[..8].copy_from_slice(&a.to_be_bytes());
    let mut i = 0;
    while i < n {
        out[8 * (i + 1)..8 * (i + 2)].copy_from_slice(&r[i]);
        i += 1;
    }
    Ok(need)
}

/// Unwrap `wrapped` with the KEK per RFC 3394 §2.2.2.
///
/// `wrapped` must be a multiple of [`BLOCK_LEN`] of at least 2 blocks and at
/// most [`MAX_KEY_DATA_LEN`] + 8 bytes; `out` must hold
/// `wrapped.len() - 8` bytes. Returns the number of bytes written, or
/// [`KeyWrapError::IntegrityCheckFailed`] when the integrity check register
/// does not return to the RFC 3394 IV value.
pub fn unwrap(kek: &[u8; KEK_LEN], wrapped: &[u8], out: &mut [u8]) -> Result<usize, KeyWrapError> {
    if !wrapped.len().is_multiple_of(BLOCK_LEN) {
        return Err(KeyWrapError::NotBlockAligned { len: wrapped.len() });
    }
    if wrapped.len() < 2 * BLOCK_LEN {
        return Err(KeyWrapError::TooShort { len: wrapped.len() });
    }
    if wrapped.len() > MAX_KEY_DATA_LEN + BLOCK_LEN {
        return Err(KeyWrapError::TooLong { len: wrapped.len() });
    }
    let need = wrapped.len() - BLOCK_LEN;
    if out.len() < need {
        return Err(KeyWrapError::BufferTooSmall {
            len: out.len(),
            need,
        });
    }

    let n = wrapped.len() / BLOCK_LEN - 1;
    let mut a = u64::from_be_bytes([
        wrapped[0], wrapped[1], wrapped[2], wrapped[3], wrapped[4], wrapped[5], wrapped[6],
        wrapped[7],
    ]);
    let mut r = [[0u8; BLOCK_LEN]; MAX_KEY_DATA_LEN / BLOCK_LEN];
    let mut i = 0;
    while i < n {
        let base = 8 * (i + 1);
        r[i][0] = wrapped[base];
        r[i][1] = wrapped[base + 1];
        r[i][2] = wrapped[base + 2];
        r[i][3] = wrapped[base + 3];
        r[i][4] = wrapped[base + 4];
        r[i][5] = wrapped[base + 5];
        r[i][6] = wrapped[base + 6];
        r[i][7] = wrapped[base + 7];
        i += 1;
    }

    let mut j = 5i64;
    while j >= 0 {
        let mut i = n;
        while i >= 1 {
            let t = (n as u64) * (j as u64) + i as u64;
            let a_xor_t = a ^ t;
            let mut block = [0u8; 16];
            block[..8].copy_from_slice(&a_xor_t.to_be_bytes());
            block[8..].copy_from_slice(&r[i - 1]);
            decrypt_block(kek, &mut block);
            a = u64::from_be_bytes([
                block[0], block[1], block[2], block[3], block[4], block[5], block[6], block[7],
            ]);
            r[i - 1][0] = block[8];
            r[i - 1][1] = block[9];
            r[i - 1][2] = block[10];
            r[i - 1][3] = block[11];
            r[i - 1][4] = block[12];
            r[i - 1][5] = block[13];
            r[i - 1][6] = block[14];
            r[i - 1][7] = block[15];
            i -= 1;
        }
        j -= 1;
    }

    if a != KEY_WRAP_IV {
        return Err(KeyWrapError::IntegrityCheckFailed);
    }
    let mut i = 0;
    while i < n {
        out[8 * i..8 * (i + 1)].copy_from_slice(&r[i]);
        i += 1;
    }
    Ok(need)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS-197 Appendix C.1: key `000102…0f`, plaintext `00112233…ffee`,
    /// ciphertext `69c4e0d86a7b0430d8cdb78070b4c55a` (published vector).
    #[test]
    fn aes128_ecb_fips197_c1() {
        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let plaintext = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        let mut block = plaintext;
        encrypt_block(&key, &mut block);
        assert_eq!(block, expected);
        decrypt_block(&key, &mut block);
        assert_eq!(block, plaintext);
    }

    /// RFC 3394 §4.2.3.1: 128-bit KEK, 128-bit key data (published vector).
    #[test]
    fn rfc3394_wrap_128_bit_kek_128_bit_data() {
        let kek = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let plaintext = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected = [
            0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47, 0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a,
            0x7b, 0x82, 0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5,
        ];
        let mut out = [0u8; 24];
        let written = wrap(&kek, &plaintext, &mut out).unwrap();
        assert_eq!(written, 24);
        assert_eq!(out, expected);
    }

    /// RFC 3394 §4.2.3.1 in the inverse direction: the published ciphertext
    /// unwraps to the published plaintext.
    #[test]
    fn rfc3394_unwrap_128_bit_kek_128_bit_data() {
        let kek = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let wrapped = [
            0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47, 0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a,
            0x7b, 0x82, 0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5,
        ];
        let expected = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let mut out = [0u8; 16];
        let written = unwrap(&kek, &wrapped, &mut out).unwrap();
        assert_eq!(written, 16);
        assert_eq!(out, expected);
    }

    /// Multi-block cross-check with a 128-bit KEK. RFC 3394 only publishes a
    /// single data block for the 128-bit KEK (§4.1 above), so the multi-block
    /// path is pinned against the output of OpenSSL's `id-aes128-wrap`
    /// (AES-KW with the RFC 3394 default IV) for KEK = `000102…0f` and
    /// 256 bits of key data — recorded from an independent implementation.
    #[test]
    fn unwrap_128_bit_kek_256_bit_data_cross_checked_with_openssl() {
        let kek = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let wrapped = [
            0x11, 0x82, 0x68, 0x40, 0x77, 0x4d, 0x99, 0x3f, 0xf9, 0xc2, 0xfa, 0x02, 0xcc, 0xa3,
            0xce, 0xa0, 0xe9, 0x3b, 0x1e, 0x1c, 0xf9, 0x63, 0x61, 0xf9, 0x3e, 0xa6, 0xdc, 0x2f,
            0x34, 0x51, 0x94, 0xe7, 0xb3, 0x0f, 0x96, 0x4c, 0x79, 0xf9, 0xe6, 0x1d,
        ];
        let expected = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b,
            0x0c, 0x0d, 0x0e, 0x0f,
        ];
        let mut out = [0u8; 32];
        let written = unwrap(&kek, &wrapped, &mut out).unwrap();
        assert_eq!(written, 32);
        assert_eq!(out, expected);
        // The wrap direction reproduces the OpenSSL ciphertext.
        let mut back = [0u8; 40];
        let written = wrap(&kek, &expected, &mut back).unwrap();
        assert_eq!(written, 40);
        assert_eq!(&back[..40], &wrapped);
    }

    /// Corrupting any ciphertext byte must fail the integrity check.
    #[test]
    fn unwrap_rejects_corrupted_ciphertext() {
        let kek = [0x42u8; 16];
        let plaintext = [0x11u8; 32];
        let mut out = [0u8; 40];
        let written = wrap(&kek, &plaintext, &mut out).unwrap();
        let mut wrapped = [0u8; 40];
        wrapped[..written].copy_from_slice(&out[..written]);
        wrapped[9] ^= 0x01;
        let mut plain = [0u8; 32];
        assert_eq!(
            unwrap(&kek, &wrapped, &mut plain),
            Err(KeyWrapError::IntegrityCheckFailed)
        );
        // A wrong KEK must fail the same way.
        let kek2 = [0x43u8; 16];
        assert_eq!(
            unwrap(&kek2, &wrapped, &mut plain),
            Err(KeyWrapError::IntegrityCheckFailed)
        );
    }

    /// Grammar refusals: unaligned, too-short, too-long and small buffers.
    #[test]
    fn wrap_unwrap_grammar_refusals() {
        let kek = [0x42u8; 16];
        let mut out = [0u8; MAX_KEY_DATA_LEN + BLOCK_LEN];
        // Not a multiple of 8.
        assert_eq!(
            wrap(&kek, &[0u8; 7], &mut out),
            Err(KeyWrapError::NotBlockAligned { len: 7 })
        );
        // Empty.
        assert_eq!(
            wrap(&kek, &[], &mut out),
            Err(KeyWrapError::NotBlockAligned { len: 0 })
        );
        // Above the bounded maximum.
        assert_eq!(
            wrap(&kek, &[0u8; MAX_KEY_DATA_LEN + 8], &mut out),
            Err(KeyWrapError::TooLong {
                len: MAX_KEY_DATA_LEN + 8
            })
        );
        // Buffer too small.
        let mut small = [0u8; 15];
        assert_eq!(
            wrap(&kek, &[0u8; 8], &mut small),
            Err(KeyWrapError::BufferTooSmall { len: 15, need: 16 })
        );
        // Unwrap below two blocks.
        let mut plain = [0u8; MAX_KEY_DATA_LEN];
        assert_eq!(
            unwrap(&kek, &[0u8; 8], &mut plain),
            Err(KeyWrapError::TooShort { len: 8 })
        );
        // Unwrap with a too-small output buffer.
        let mut buf = [0u8; 24];
        let written = wrap(&kek, &[0x55u8; 16], &mut buf).unwrap();
        let mut tiny = [0u8; 7];
        assert_eq!(
            unwrap(&kek, &buf[..written], &mut tiny),
            Err(KeyWrapError::BufferTooSmall { len: 7, need: 16 })
        );
    }

    /// Round trip at the maximum bounded length.
    #[test]
    fn wrap_unwrap_roundtrip_at_bound() {
        let kek = [0x77u8; 16];
        let plaintext: [u8; MAX_KEY_DATA_LEN] = core::array::from_fn(|i| (i % 251) as u8);
        let mut wrapped = [0u8; MAX_KEY_DATA_LEN + BLOCK_LEN];
        let written = wrap(&kek, &plaintext, &mut wrapped).unwrap();
        assert_eq!(written, MAX_KEY_DATA_LEN + BLOCK_LEN);
        let mut plain = [0u8; MAX_KEY_DATA_LEN];
        let written = unwrap(&kek, &wrapped, &mut plain).unwrap();
        assert_eq!(written, MAX_KEY_DATA_LEN);
        assert_eq!(plain, plaintext);
    }
}
