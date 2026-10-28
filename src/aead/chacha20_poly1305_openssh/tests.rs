use super::*;
use ring::aead::chacha20_poly1305_openssh as theirs;
use std::vec::Vec;

/// Random keys, sequence numbers and packets seal, decrypt and open as in
/// `ring`; a flipped bit in the packet or tag is rejected, leaving the
/// packet unchanged.
#[test]
fn matches_ring() {
    for _ in 0..64 {
        let (key, sequence_number): ([u8; KEY_LEN], u32) = rand::random();
        let len = rand::random_range(PACKET_LENGTH_LEN..300);
        let packet: Vec<u8> = (0..len).map(|_| rand::random()).collect();

        let (mut ours, mut tag) = (packet.clone(), [0; TAG_LEN]);
        SealingKey::new(&key).seal_in_place(sequence_number, &mut ours, &mut tag);
        let (mut expected, mut expected_tag) = (packet.clone(), [0; TAG_LEN]);
        theirs::SealingKey::new(&key).seal_in_place(
            sequence_number,
            &mut expected,
            &mut expected_tag,
        );
        assert_eq!((&ours, tag), (&expected, expected_tag));

        let opening = OpeningKey::new(&key);
        let length = ours[..PACKET_LENGTH_LEN].try_into().unwrap();
        assert_eq!(
            opening.decrypt_packet_length(sequence_number, length),
            packet[..4]
        );

        let mut forged = ours.clone();
        let mut forged_tag = tag;
        if rand::random() {
            forged[rand::random_range(0..len)] ^= 1 << rand::random_range(0..8);
        } else {
            forged_tag[rand::random_range(0..TAG_LEN)] ^= 1 << rand::random_range(0..8);
        }
        let before = forged.clone();
        assert!(
            opening
                .open_in_place(sequence_number, &mut forged, &forged_tag)
                .is_err()
        );
        assert_eq!(forged, before);

        let payload = opening
            .open_in_place(sequence_number, &mut ours, &tag)
            .unwrap();
        assert_eq!(payload, &packet[PACKET_LENGTH_LEN..]);
    }
}

/// A packet without a whole length field is zeroed with its tag when
/// sealed, where `ring` panics, and refused when opened.
#[test]
fn short_packets() {
    let key: [u8; KEY_LEN] = rand::random();
    let mut packet: [u8; PACKET_LENGTH_LEN - 1] = rand::random();
    let mut tag: [u8; TAG_LEN] = rand::random();
    SealingKey::new(&key).seal_in_place(0, &mut packet, &mut tag);
    assert_eq!((packet, tag), ([0; PACKET_LENGTH_LEN - 1], [0; TAG_LEN]));
    assert!(
        OpeningKey::new(&key)
            .open_in_place(0, &mut packet, &tag)
            .is_err()
    );
}
