//! DES (FIPS 46-3) and Triple DES (TDEA, SP 800-67 Rev. 2), for legacy
//! protocols (OpenPGP, SSH, TLS 1.2, PKCS#12) only. Bits are numbered as
//! FIPS 46-3 numbers them, 1 the most significant.
//!
//! Constant time without tables: the eight S-boxes are read together, one
//! per byte lane of a `u64`, by a tree of masked selects over all 64
//! entries. The permutations move bits by fixed shifts.

use crate::block::{BlockCipher64, halves64};
use crate::platform::ct;
use crate::platform::zeroize::overwrite;

/// FIPS 46-3's initial permutation `IP`.
const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];

/// `IP^-1`.
const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];

/// Permuted choice 1: the key's 56 bits, parity dropped, as `C0 || D0`.
const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];

/// Permuted choice 2: a round's 48 key bits from `C_n || D_n`.
const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];

/// The left shifts of `C` and `D` before each round.
const SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

/// FIPS 46-3's `S1` to `S8` together: entry `v` holds `S_{j+1}(v)` in byte
/// lane `j`, for the 6-bit input `v` (row `b1 b6`, column `b2 b3 b4 b5`).
/// The tests derive it from the standard's tables.
const LANES: [u64; 64] = [
    0x0d04_0c02_070a_0f0e,
    0x010d_0a0e_0d0d_0300,
    0x020b_010c_0d00_0104,
    0x0f00_0f0b_0807_0d0f,
    0x0802_0a04_0e09_080d,
    0x0d0b_0402_0b00_0407,
    0x040e_0f01_030e_0e01,
    0x0807_020c_0509_0704,
    0x060f_0907_0006_0602,
    0x0a04_0704_0603_0f0e,
    0x0f00_020a_0603_0b0f,
    0x0309_0c07_0f04_0202,
    0x0b08_060b_090f_030b,
    0x0701_090d_0006_080d,
    0x010d_0806_0a05_0408,
    0x040a_0501_030a_0e01,
    0x0a03_0008_0101_0903,
    0x0c0e_0605_0402_0c0a,
    0x090c_0d05_020d_070a,
    0x0503_0100_0708_0006,
    0x0309_0303_080c_0206,
    0x0605_0d0f_0205_010c,
    0x0e07_040f_0507_0d0c,
    0x0b0c_0e0a_0c0e_0a0b,
    0x0505_0e0d_0b0b_0c05,
    0x0002_0003_010c_0609,
    0x000a_0700_0c04_0009,
    0x0e0f_0b09_0a0b_0905,
    0x0c06_050e_0402_0500,
    0x0908_0308_0e0f_0b03,
    0x0701_0b09_0f08_0a07,
    0x0206_0806_0901_0508,
    0x0701_0904_0a0d_0004,
    0x0206_040b_0301_0d0f,
    0x0b04_0e02_0606_0e01,
    0x010b_0308_0f0a_080c,
    0x040b_0f01_0904_070e,
    0x0e0d_020c_000d_0a08,
    0x010d_050b_0009_0b08,
    0x0708_0c07_0600_0102,
    0x090c_020a_0c08_0a0d,
    0x0401_0901_0a06_0304,
    0x0c03_080d_0b0f_0406,
    0x0a04_050e_0109_0f09,
    0x0e07_0c07_0703_0d02,
    0x080a_0f02_0d08_0401,
    0x020e_0308_0d00_010b,
    0x0d07_0a0d_0807_0207,
    0x000a_070f_0f0b_050f,
    0x0f09_0b06_0904_0b05,
    0x060f_0009_0101_080c,
    0x0c05_0e0f_040f_060b,
    0x0a06_040c_0302_0c09,
    0x0900_0100_050e_0703,
    0x0d08_0a05_0e0c_0607,
    0x000f_0709_0b03_0c0e,
    0x0f00_0106_0505_0903,
    0x030e_060a_0c0b_000a,
    0x0305_0d03_020a_030a,
    0x0502_0004_0705_0500,
    0x0509_0b00_080e_0205,
    0x0603_0805_0202_0e06,
    0x0802_060e_0407_0f00,
    0x0b0c_0d03_0e0c_090d,
];

/// FIPS 46-3's permutation `P` of `f`'s S-box output, as for each output
/// bit the bit of the S-box lanes it comes from:
/// `S_{j+1}`'s output bit `b` (1 the most significant) is bit `4j + b` of
/// `P`'s input, and bit `8j + 4 - b` of the lanes.
const P_SOURCES: [u32; 32] = [
    24, 9, 32, 43, 59, 16, 48, 35, 3, 25, 41, 50, 11, 34, 57, 18, 2, 8, 40, 26, 56, 49, 1, 19, 33,
    27, 58, 10, 42, 17, 0, 51,
];

/// The low bit of each byte lane.
const LSB: u64 = 0x0101_0101_0101_0101;

/// The 4 weak and 12 semi-weak DES keys (SP 800-67 Rev. 2 §3.3.2), parity
/// bits set. Refused, as OpenSSL and AWS-LC refuse them, but whatever the
/// parity bits.
const WEAK_KEYS: [u64; 16] = [
    0x0101_0101_0101_0101,
    0xfefe_fefe_fefe_fefe,
    0xe0e0_e0e0_f1f1_f1f1,
    0x1f1f_1f1f_0e0e_0e0e,
    0x011f_011f_010e_010e,
    0x1f01_1f01_0e01_0e01,
    0x01e0_01e0_01f1_01f1,
    0xe001_e001_f101_f101,
    0x01fe_01fe_01fe_01fe,
    0xfe01_fe01_fe01_fe01,
    0x1fe0_1fe0_0ef1_0ef1,
    0xe01f_e01f_f10e_f10e,
    0x1ffe_1ffe_0efe_0efe,
    0xfe1f_fe1f_fe0e_fe0e,
    0xe0fe_e0fe_f1fe_f1fe,
    0xfee0_fee0_fef1_fef1,
];

/// A single-DES key schedule, each round's 48 key bits as eight 6-bit byte
/// lanes. Wiped on drop (best effort).
#[derive(Clone)]
pub(crate) struct Des {
    key: [u64; 16],
}

impl BlockCipher64 for Des {
    /// 8 bytes, parity bits ignored. `None` for a weak or semi-weak key.
    fn new(key: &[u8]) -> Option<Self> {
        let (&[k], []) = key.as_chunks::<8>() else {
            return None;
        };
        (!rejected(&[k])).then(|| Self { key: schedule(k) })
    }

    fn encrypt_block(&self, block: [u8; 8]) -> [u8; 8] {
        framed(block, |halves| rounds(halves, self.key.iter()))
    }

    fn decrypt_block(&self, block: [u8; 8]) -> [u8; 8] {
        framed(block, |halves| rounds(halves, self.key.iter().rev()))
    }
}

impl Drop for Des {
    fn drop(&mut self) {
        overwrite(&mut self.key, [0; 16]);
    }
}

/// A TDEA key: three DES key schedules. Wiped on drop (best effort).
#[derive(Clone)]
pub(crate) struct TripleDes {
    keys: [[u64; 16]; 3],
}

impl BlockCipher64 for TripleDes {
    /// `K1 || K2 || K3` (3TDEA) or `K1 || K2`, meaning `K1 || K2 || K1`
    /// (2TDEA), parity bits ignored. `None` for other lengths, a weak or
    /// semi-weak `Ki`, or two equal ones, which would leave single DES or
    /// 2TDEA.
    fn new(key: &[u8]) -> Option<Self> {
        let (keys, []) = key.as_chunks::<8>() else {
            return None;
        };
        let [k1, k2, k3] = match *keys {
            [k1, k2] => [k1, k2, k1],
            [k1, k2, k3] => [k1, k2, k3],
            _ => return None,
        };
        (!rejected(keys)).then(|| Self {
            keys: [schedule(k1), schedule(k2), schedule(k3)],
        })
    }

    /// `E_K3(D_K2(E_K1(x)))`: the inner `FP` and `IP` cancel.
    fn encrypt_block(&self, block: [u8; 8]) -> [u8; 8] {
        let [k1, k2, k3] = &self.keys;
        framed(block, |halves| {
            let halves = rounds(halves, k1.iter());
            let halves = rounds(halves, k2.iter().rev());
            rounds(halves, k3.iter())
        })
    }

    /// `D_K1(E_K2(D_K3(x)))`.
    fn decrypt_block(&self, block: [u8; 8]) -> [u8; 8] {
        let [k1, k2, k3] = &self.keys;
        framed(block, |halves| {
            let halves = rounds(halves, k3.iter().rev());
            let halves = rounds(halves, k2.iter());
            rounds(halves, k1.iter().rev())
        })
    }
}

#[cfg(test)]
impl TripleDes {
    /// Without `new`'s checks, for known-answer tests built on weak keys.
    pub(crate) fn unchecked(keys: [[u8; 8]; 3]) -> Self {
        Self {
            keys: keys.map(schedule),
        }
    }
}

impl Drop for TripleDes {
    fn drop(&mut self) {
        overwrite(&mut self.keys, [[0; 16]; 3]);
    }
}

/// Whether any of `keys` is weak or semi-weak, or two are equal, parity
/// bits aside: one verdict, made public only as a whole.
fn rejected(keys: &[[u8; 8]]) -> bool {
    let mut bad = 0;
    for (i, key) in keys.iter().enumerate() {
        let key = u64::from_be_bytes(*key) & !LSB;
        for weak in WEAK_KEYS {
            bad |= ct::Choice::is_zero(key ^ (weak & !LSB)).bit();
        }
        for other in keys.get(i.wrapping_add(1)..).unwrap_or_default() {
            bad |= ct::Choice::is_zero(key ^ (u64::from_be_bytes(*other) & !LSB)).bit();
        }
    }
    ct::Choice::from_bit(bad).declassify()
}

/// `IP`, then `body` on the halves, then `IP^-1`.
fn framed(block: [u8; 8], body: impl FnOnce((u32, u32)) -> (u32, u32)) -> [u8; 8] {
    let (l, r) = body(halves64(
        permute(u64::from_be_bytes(block), &IP).to_be_bytes(),
    ));
    permute(u64::from(l) << 32 | u64::from(r), &FP).to_be_bytes()
}

/// Sixteen rounds, `L_n = R_{n-1}`, `R_n = L_{n-1} ^ f(R_{n-1}, K_n)`, with
/// the halves swapped at the end: `(R_16, L_16)`, the preoutput.
fn rounds<'a>((mut l, mut r): (u32, u32), keys: impl Iterator<Item = &'a u64>) -> (u32, u32) {
    for &key in keys {
        (l, r) = (r, l ^ f(r, key));
    }
    (r, l)
}

/// The cipher function `f(R, K)`: `E`, the key, the S-boxes, `P`.
fn f(r: u32, key: u64) -> u32 {
    // `E` gives S-box `j` bits `4j` to `4j + 5` of `R`, bit 0 being bit 32.
    let r = r.rotate_right(1);
    let x = (0..8u32).fold(0, |x, j| {
        x | u64::from(r.rotate_left(j.wrapping_mul(4)) >> 26).rotate_left(j.wrapping_mul(8))
    });
    let s = sboxes(x ^ key);
    P_SOURCES.iter().fold(0, |out, &source| {
        let [bit, ..] = (s.rotate_right(source) & 1).to_le_bytes();
        out << 1 | u32::from(bit)
    })
}

/// `S_{j+1}` of byte lane `j` of `x`, in each lane's low nibble: a tree
/// of masked selects over all 64 entries, one level per input bit, lowest
/// first.
fn sboxes(x: u64) -> u64 {
    let mut entries = [0u64; 32];
    let mask = |bit: u32| (ct::opaque(x).rotate_right(bit) & LSB).wrapping_mul(0xff);
    let low = mask(0);
    for (entry, pair) in entries.iter_mut().zip(LANES.as_chunks::<2>().0) {
        let [even, odd] = *pair;
        *entry = even ^ ((even ^ odd) & low);
    }
    for (bit, len) in (1..6).zip([16, 8, 4, 2, 1]) {
        let m = mask(bit);
        for i in 0..len {
            let pair = entries.as_chunks::<2>().0.get(i).copied();
            let [even, odd] = pair.unwrap_or_default();
            if let Some(entry) = entries.get_mut(i) {
                *entry = even ^ ((even ^ odd) & m);
            }
        }
    }
    let [out, ..] = entries;
    out
}

/// The key schedule: `PC-1`, then per round the shifts of `C` and `D` and
/// `PC-2`, its 48 bits as eight 6-bit byte lanes.
///
/// Shifts by table entries are rotations here and below: the bits are the
/// same, and a shift whose amount the compiler cannot bound keeps an
/// overflow check, a panic path.
fn schedule(key: [u8; 8]) -> [u64; 16] {
    const MASK28: u64 = (1 << 28) - 1;
    // A 28-bit left rotation: rotate the half doubled, keep the middle.
    let rotate28 = |half: u64, shift: u32| ((half << 28 | half).rotate_left(shift) >> 28) & MASK28;
    let cd = permute(u64::from_be_bytes(key), &PC1);
    let (mut c, mut d) = (cd >> 28, cd & MASK28);
    let mut keys = [0; 16];
    for (k, &shift) in keys.iter_mut().zip(&SHIFTS) {
        (c, d) = (rotate28(c, shift), rotate28(d, shift));
        let bits = permute((c << 28 | d) << 8, &PC2);
        *k = (0..8u32).fold(0, |acc, j| {
            let lane = bits.rotate_right(42u32.wrapping_sub(j.wrapping_mul(6))) & 0x3f;
            acc | lane.rotate_left(j.wrapping_mul(8))
        });
    }
    keys
}

/// Output bit `i` (from the most significant) is bit `table[i]` of `x`,
/// both numbered from 1 at the top of 64 bits.
fn permute(x: u64, table: &[u8]) -> u64 {
    table
        .iter()
        .fold(0, |out, &bit| out << 1 | x.rotate_left(u32::from(bit)) & 1)
}

#[cfg(test)]
mod tests;
