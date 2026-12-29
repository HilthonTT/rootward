use super::*;
use crate::wire::Reader;

#[test]
fn type_bitmap_round_trips() {
    let types = vec![
        RecordType::A,
        RecordType::MX,
        RecordType::RRSIG,
        RecordType::NSEC,
        RecordType::Unknown(1234),
    ];
    let encoded = encode_type_bitmap(&types);
    // RFC 4034 section 4.3 example prefix: window 0, length 6.
    assert_eq!(&encoded[..2], &[0, 6]);
    assert_eq!(decode_type_bitmap(&encoded).unwrap(), types);
}

#[test]
fn type_bitmap_windows_must_increase() {
    // Window 1 (type 256) before window 0 (type A): found by fuzzing.
    // Re-encoding would reorder them and break the RRSIG over the NSEC.
    assert!(decode_type_bitmap(&[1, 1, 0x80, 0, 1, 0x40]).is_err());
    assert!(
        decode_type_bitmap(&[0, 1, 0x40, 0, 1, 0x20]).is_err(),
        "repeated window"
    );
    assert!(decode_type_bitmap(&[0, 1, 0x40, 1, 1, 0x80]).is_ok());
}

#[test]
fn rejects_rdata_length_mismatch() {
    // An A record claiming 6 bytes of rdata.
    let data = [1, 2, 3, 4, 5, 6];
    let mut r = Reader::new(&data);
    assert!(RData::decode(RecordType::A, &mut r, 6).is_err());
}

#[test]
fn unknown_types_are_preserved() {
    let data = [0xAB, 0xCD];
    let mut r = Reader::new(&data);
    let rd = RData::decode(RecordType::Unknown(65280), &mut r, 2).unwrap();
    assert_eq!(rd.to_canonical().unwrap(), data);
    assert_eq!(rd.to_string(), "\\# 2 ABCD");
}
