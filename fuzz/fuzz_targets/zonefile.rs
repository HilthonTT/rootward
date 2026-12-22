//! Parses arbitrary text as a zone file. Every record must print in
//! presentation format, and that text must parse back to the same record.
#![no_main]

use libfuzzer_sys::fuzz_target;
use rootward_proto::zonefile;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(records) = zonefile::parse(text, "example.", "fuzz") else {
        return;
    };
    for rec in records {
        let line = rec.to_string();
        let parsed = zonefile::parse(&line, "example.", "fuzz")
            .unwrap_or_else(|e| panic!("printed record does not parse: {line:?}: {e}"));
        assert_eq!(parsed, vec![rec], "zone file round trip changed {line:?}");
    }
});
