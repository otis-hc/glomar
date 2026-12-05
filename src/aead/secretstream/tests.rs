use super::*;
use crate::test_vectors::hex;
use std::vec::Vec;

fn random(len: usize) -> Vec<u8> {
    (0..len).map(|_| rand::random()).collect()
}

enum Step {
    /// Message length, AAD, tag and the chunk libsodium sealed.
    Chunk(usize, &'static str, MessageTag, &'static str),
    Rekey,
    /// The counter set to `2^32 - 1`, so the next chunk wraps it.
    Wrap,
}

/// libsodium 1.0.18's `push` from this header under key `00..1f`: the
/// padding quirk at lengths 1, 17 and 33, every tag, an explicit rekey and
/// a counter wrap.
#[test]
fn libsodium_stream() {
    use MessageTag::{Final, Message, Push, Rekey};
    let steps = [
        Step::Chunk(0, "", Message, "dc0ee259be6118d9ed23822add5485130d"),
        Step::Chunk(1, "6164", Push, "facd4c958c2a09a06ce303a3b960c209ed84"),
        Step::Chunk(
            17,
            "",
            Rekey,
            "5fe5f139a1340de59f5b4f0a509429d73da5b9c126f55c231b0af4e7f204a6b4e649",
        ),
        Step::Rekey,
        Step::Chunk(
            64,
            "000102030405060708090a0b0c0d0e0f10111213",
            Message,
            concat!(
                "960adb1da585e06821a428f9f81254e22964702189033da4e2781181b042e8c7",
                "eb9a8f2e1b09a567d22d9f8bba6485c8efabdb9ac2fe15f572fc73f75556e5be",
                "e8cb1448de2e06f94ff8b422236b8e1eee",
            ),
        ),
        Step::Wrap,
        Step::Chunk(
            100,
            "",
            Message,
            concat!(
                "d0eed50100ce05dcd7ea47cef97c879d6c6d0f5fad826e64fbb9b0b400eaffb0",
                "89630e3ed31e74ca5f86f6f1d3ed7d4ebd931bf8e00f200f5de78cb12848e16e",
                "8b9f272f1b0766426f35660a409f34d1fd67b0c92cb853470d82a17250ce0edc",
                "9e667d010773255f3efa7ddbb54c40c25f2a74811e",
            ),
        ),
        Step::Chunk(
            33,
            "",
            Final,
            concat!(
                "f76654f611e809d6779b9c6ec589293a89a7a5798a0fb538969671896e654a6e",
                "f01d0feae352525e3316d4cc801135726612",
            ),
        ),
    ];
    let key: Vec<u8> = (0..32).collect();
    let header = hex("7735fe0fa76a12115d98b05f0646fc2e1eb9e6a4e19ee23f")
        .try_into()
        .unwrap();
    let mut sealing = SealingStream(State::new(key.as_slice().try_into().unwrap(), &header));
    let mut opening = OpeningStream::new(&key, &header).unwrap();
    for step in steps {
        match step {
            Step::Chunk(len, aad, tag, chunk) => {
                let message: Vec<u8> = (0..len)
                    .map(|i| u8::try_from((i * 7 + len) & 0xff).unwrap())
                    .collect();
                let (aad, chunk) = (hex(aad), hex(chunk));
                let mut sealed = message.clone();
                sealing
                    .seal_in_place_append_tag(tag, Aad::from(&aad), &mut sealed)
                    .unwrap();
                assert_eq!(sealed, chunk);
                let (opened_tag, opened) =
                    opening.open_in_place(Aad::from(&aad), &mut sealed).unwrap();
                assert_eq!((opened_tag, &*opened), (tag, &*message));
            }
            Step::Rekey => {
                sealing.rekey();
                opening.rekey();
            }
            Step::Wrap => {
                sealing.0.nonce[..4].fill(0xff);
                opening.0.nonce[..4].fill(0xff);
            }
        }
    }
}

/// A chunk that fails to open, being tampered with, out of order or under
/// other AAD, leaves it and the stream as they were. Nothing seals or opens
/// after the final chunk.
#[test]
fn failures_leave_the_stream_usable() {
    let key = random(KEY_LEN);
    let (mut sealing, header) = SealingStream::new(&key).unwrap();
    let tags = [
        MessageTag::Message,
        MessageTag::Rekey,
        MessageTag::Push,
        MessageTag::Final,
    ];
    let messages: Vec<Vec<u8>> = tags
        .iter()
        .map(|_| random(rand::random_range(0..200)))
        .collect();
    let aad = random(rand::random_range(0..40));
    let chunks: Vec<Vec<u8>> = tags
        .iter()
        .zip(&messages)
        .map(|(&tag, message)| {
            let mut chunk = message.clone();
            sealing
                .seal_in_place_append_tag(tag, Aad::from(&aad), &mut chunk)
                .unwrap();
            assert_eq!(chunk.len(), message.len() + OVERHEAD);
            chunk
        })
        .collect();
    let mut late = random(8);
    assert!(
        sealing
            .seal_in_place_append_tag(MessageTag::Message, Aad::empty(), &mut late)
            .is_err()
    );
    assert_eq!(late.len(), 8);

    let mut opening = OpeningStream::new(&key, &header).unwrap();
    for (i, ((chunk, message), tag)) in chunks.iter().zip(&messages).zip(tags).enumerate() {
        let mut flipped = chunk.clone();
        let bit = rand::random_range(0..flipped.len() * 8);
        flipped[bit >> 3] ^= 1 << (bit & 7);
        let mut later = chunks.get(i + 1).unwrap_or(&chunks[0]).clone();
        let mut other_aad = chunk.clone();
        for (bad, aad) in [
            (&mut flipped, &aad[..]),
            (&mut later, &aad[..]),
            (&mut other_aad, b"other"),
        ] {
            let before = bad.clone();
            assert!(opening.open_in_place(Aad::from(aad), bad).is_err());
            assert_eq!(*bad, before);
        }
        let mut chunk = chunk.clone();
        let (opened_tag, opened) = opening.open_in_place(Aad::from(&aad), &mut chunk).unwrap();
        assert_eq!((opened_tag, &*opened), (tag, &message[..]));
    }
    let mut again = chunks[3].clone();
    assert!(opening.open_in_place(Aad::from(&aad), &mut again).is_err());
    assert!(SealingStream::new(&key[1..]).is_err());
}
