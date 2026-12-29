//! NSEC and NSEC3 type bitmaps (RFC 4034 section 4.1.2).

use crate::error::{Error, Result};
use crate::types::RecordType;

pub fn decode_type_bitmap(data: &[u8]) -> Result<Vec<RecordType>> {
    let mut types = Vec::new();
    let mut i = 0;
    let mut previous: Option<u16> = None;
    while i < data.len() {
        let window = *data.get(i).ok_or(Error::EndOfBuffer)? as u16;
        let len = *data.get(i + 1).ok_or(Error::EndOfBuffer)? as usize;
        if len == 0 || len > 32 {
            return Err(Error::malformed("bad type bitmap window length"));
        }
        // RFC 4034 section 4.1.2: windows appear once, in increasing order.
        if previous.is_some_and(|p| window <= p) {
            return Err(Error::malformed("type bitmap windows out of order"));
        }
        previous = Some(window);
        let bits = data.get(i + 2..i + 2 + len).ok_or(Error::EndOfBuffer)?;
        for (byte_idx, &byte) in bits.iter().enumerate() {
            for bit in 0..8 {
                if byte & (0x80 >> bit) != 0 {
                    types.push(RecordType::from(window * 256 + byte_idx as u16 * 8 + bit));
                }
            }
        }
        i += 2 + len;
    }
    Ok(types)
}

pub fn encode_type_bitmap(types: &[RecordType]) -> Vec<u8> {
    let mut nums: Vec<u16> = types.iter().map(|t| t.to_u16()).collect();
    nums.sort_unstable();
    nums.dedup();
    let mut out = Vec::new();
    let mut idx = 0;
    while idx < nums.len() {
        let window = nums[idx] >> 8;
        let mut bitmap = [0u8; 32];
        let mut max = 0;
        while idx < nums.len() && nums[idx] >> 8 == window {
            let low = (nums[idx] & 0xFF) as usize;
            bitmap[low / 8] |= 0x80 >> (low % 8);
            max = max.max(low / 8);
            idx += 1;
        }
        out.push(window as u8);
        out.push(max as u8 + 1);
        out.extend_from_slice(&bitmap[..=max]);
    }
    out
}
