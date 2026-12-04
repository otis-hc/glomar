//! Standard base64 (RFC 4648 §4), branch-free per character as in
//! `base64ct`, since private keys pass through it.

/// The 6-bit value of `c`, or a negative number if `c` isn't in the alphabet.
fn decode_char(c: u8) -> i16 {
    let c = i16::from(c);
    let in_range = |lo: u8, hi: u8| {
        let (lo, hi) = (i16::from(lo), i16::from(hi));
        (lo.wrapping_sub(1).wrapping_sub(c) & c.wrapping_sub(hi).wrapping_sub(1)) >> 8
    };
    let mut value = -1i16;
    value = value.wrapping_add(in_range(b'A', b'Z') & c.wrapping_sub(64));
    value = value.wrapping_add(in_range(b'a', b'z') & c.wrapping_sub(70));
    value = value.wrapping_add(in_range(b'0', b'9') & c.wrapping_add(5));
    value = value.wrapping_add(in_range(b'+', b'+') & 0x3f);
    value.wrapping_add(in_range(b'/', b'/') & 0x40)
}

fn encode_char(x: u8) -> u8 {
    let x = i16::from(x);
    let mut diff = 0x41i16;
    diff = diff.wrapping_add((25i16.wrapping_sub(x) >> 8) & 0x06);
    diff = diff.wrapping_sub((51i16.wrapping_sub(x) >> 8) & 0x4b);
    diff = diff.wrapping_sub((61i16.wrapping_sub(x) >> 8) & 0x0f);
    diff = diff.wrapping_add((62i16.wrapping_sub(x) >> 8) & 0x03);
    x.wrapping_add(diff).to_le_bytes()[0]
}

/// Encodes with `=` padding.
pub(crate) fn encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3).saturating_mul(4));
    for chunk in data.chunks(3) {
        let mut block = [0u8; 3];
        block.iter_mut().zip(chunk).for_each(|(b, &c)| *b = c);
        let [a, b, c] = block;
        let sextets = [
            a >> 2,
            ((a & 3) << 4) | (b >> 4),
            ((b & 15) << 2) | (c >> 6),
            c & 63,
        ];
        let used = chunk.len().saturating_add(1);
        for (i, &s) in sextets.iter().enumerate() {
            out.push(if i < used {
                char::from(encode_char(s))
            } else {
                '='
            });
        }
    }
    out
}

/// Decodes, skipping ASCII whitespace and accepting missing padding.
pub(crate) fn decode(text: &[u8]) -> Option<Vec<u8>> {
    let mut out =
        glomar::zeroize::Zeroizing::new(Vec::with_capacity(text.len().saturating_mul(3) >> 2));
    let (mut acc, mut bits, mut invalid, mut pad) = (0u32, 0u32, 0i16, 0usize);
    for &c in text {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'=' {
            pad = pad.saturating_add(1);
            continue;
        }
        if pad > 0 {
            return None;
        }
        let value = decode_char(c);
        invalid |= value;
        acc = (acc << 6) | u32::from(value.to_le_bytes()[0] & 63);
        bits = bits.saturating_add(6);
        if bits >= 8 {
            bits = bits.saturating_sub(8);
            out.push((acc >> bits).to_le_bytes()[0]);
        }
    }
    // Leftover bits must be zero and the padding canonical.
    let leftover = acc & 1u32.checked_shl(bits).map_or(0, |b| b.wrapping_sub(1));
    let canonical = pad <= 2 && (pad == 0 || usize::try_from(bits >> 1).is_ok_and(|p| p == pad));
    (invalid >= 0 && leftover == 0 && bits < 6 && canonical).then(|| core::mem::take(&mut *out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_rfc4648_vectors() {
        let vectors = [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foobar", "Zm9vYmFy"),
        ];
        for (plain, encoded) in vectors {
            assert_eq!(encode(plain.as_bytes()), encoded);
            assert_eq!(decode(encoded.as_bytes()).unwrap(), plain.as_bytes());
        }
        for _ in 0..64 {
            let data: Vec<u8> = (0..rand::random_range(0..200))
                .map(|_| rand::random())
                .collect();
            assert_eq!(decode(encode(&data).as_bytes()).unwrap(), data);
        }
        assert!(decode(b"Zm9v!").is_none());
        assert!(decode(b"Zh==").is_none());
        assert!(decode(b"Zg=a").is_none());
    }
}
