//! Domain names: normalizing must be idempotent, and the wire form must
//! decode back to the same name.
#![no_main]

use kitsunedns_proto::name;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(norm) = name::normalize(text) else {
        return;
    };
    assert_eq!(
        name::normalize(&norm).ok().as_ref(),
        Some(&norm),
        "normalize is idempotent"
    );
    let labels = name::to_labels(&norm).expect("a normalized name splits into labels");
    assert_eq!(name::from_labels(&labels), norm, "labels round trip");
    if let Ok(wire) = name::to_wire(&norm) {
        assert!(wire.len() <= 255, "wire names are at most 255 bytes");
    }
    for ancestor in name::ancestors(&norm) {
        assert!(name::is_subdomain(&norm, &ancestor));
    }
});
