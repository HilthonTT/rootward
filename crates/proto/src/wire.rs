//! Low-level wire-format reading and writing.

use std::collections::HashMap;

use crate::error::{Error, Result};
use crate::name;

/// Upper bound on compression pointers followed while reading one name.
const MAX_POINTERS: usize = 64;

/// Bounds-checked cursor over a received message.
pub struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data, pos: 0 }
    }

    pub fn pos(&self) -> usize {
        self.pos
    }

    pub fn seek(&mut self, pos: usize) -> Result<()> {
        if pos > self.data.len() {
            return Err(Error::EndOfBuffer);
        }
        self.pos = pos;
        Ok(())
    }

    pub fn remaining(&self) -> usize {
        self.data.len() - self.pos
    }

    pub fn read_u8(&mut self) -> Result<u8> {
        let b = *self.data.get(self.pos).ok_or(Error::EndOfBuffer)?;
        self.pos += 1;
        Ok(b)
    }

    pub fn read_u16(&mut self) -> Result<u16> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    pub fn read_u32(&mut self) -> Result<u32> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn read_bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::EndOfBuffer)?;
        let out = self.data.get(self.pos..end).ok_or(Error::EndOfBuffer)?;
        self.pos = end;
        Ok(out)
    }

    /// Reads a possibly-compressed domain name. Compression pointers must
    /// point strictly backwards, which rules out loops; the pointer count is
    /// capped as a second line of defense.
    pub fn read_name(&mut self) -> Result<String> {
        Ok(name::from_labels(&self.read_labels()?))
    }

    /// Like [`Reader::read_name`], but keeps the case of the name.
    pub fn read_name_cased(&mut self) -> Result<String> {
        Ok(name::from_labels_cased(&self.read_labels()?))
    }

    fn read_labels(&mut self) -> Result<Vec<&'a [u8]>> {
        let mut labels: Vec<&'a [u8]> = Vec::new();
        let mut pos = self.pos;
        let mut jumped = false;
        let mut pointers = 0;
        let mut wire_len = 1;

        loop {
            let len = *self.data.get(pos).ok_or(Error::EndOfBuffer)? as usize;
            match len & 0xC0 {
                0xC0 => {
                    let b2 = *self.data.get(pos + 1).ok_or(Error::EndOfBuffer)? as usize;
                    let target = ((len & 0x3F) << 8) | b2;
                    if target >= pos {
                        return Err(Error::malformed("forward compression pointer"));
                    }
                    pointers += 1;
                    if pointers > MAX_POINTERS {
                        return Err(Error::malformed("too many compression pointers"));
                    }
                    if !jumped {
                        self.pos = pos + 2;
                        jumped = true;
                    }
                    pos = target;
                }
                0x00 => {
                    pos += 1;
                    if len == 0 {
                        break;
                    }
                    let label = self.data.get(pos..pos + len).ok_or(Error::EndOfBuffer)?;
                    wire_len += len + 1;
                    if wire_len > name::MAX_NAME_LEN {
                        return Err(Error::malformed("name longer than 255 bytes"));
                    }
                    labels.push(label);
                    pos += len;
                }
                _ => return Err(Error::malformed("unsupported label type")),
            }
        }

        if !jumped {
            self.pos = pos;
        }
        Ok(labels)
    }
}

/// Growable, size-limited message writer with optional name compression.
pub struct Writer {
    buf: Vec<u8>,
    limit: usize,
    names: Option<HashMap<Vec<Vec<u8>>, u16>>,
}

impl Writer {
    /// A writer that compresses names and refuses to grow past `limit`.
    pub fn new(limit: usize) -> Self {
        Writer {
            buf: Vec::with_capacity(limit.min(4096)),
            limit,
            names: Some(HashMap::new()),
        }
    }

    /// A writer without compression, for DNSSEC canonical forms.
    pub fn uncompressed() -> Self {
        Writer {
            buf: Vec::new(),
            limit: usize::MAX,
            names: None,
        }
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn write_bytes(&mut self, b: &[u8]) -> Result<()> {
        if self.buf.len() + b.len() > self.limit {
            return Err(Error::BufferFull);
        }
        self.buf.extend_from_slice(b);
        Ok(())
    }

    pub fn write_u8(&mut self, v: u8) -> Result<()> {
        self.write_bytes(&[v])
    }

    pub fn write_u16(&mut self, v: u16) -> Result<()> {
        self.write_bytes(&v.to_be_bytes())
    }

    pub fn write_u32(&mut self, v: u32) -> Result<()> {
        self.write_bytes(&v.to_be_bytes())
    }

    /// Overwrites two already-written bytes (used for length prefixes).
    pub fn patch_u16(&mut self, pos: usize, v: u16) -> Result<()> {
        let slot = self.buf.get_mut(pos..pos + 2).ok_or(Error::EndOfBuffer)?;
        slot.copy_from_slice(&v.to_be_bytes());
        Ok(())
    }

    /// Writes a name. When `compress` is set and an identical suffix was
    /// written before, a pointer to it is emitted instead.
    pub fn write_name(&mut self, name: &str, compress: bool) -> Result<()> {
        let labels = name::to_labels(name)?;
        for i in 0..labels.len() {
            if compress
                && let Some(map) = &self.names
                && let Some(&ptr) = map.get(&labels[i..])
            {
                return self.write_u16(0xC000 | ptr);
            }
            let pos = self.buf.len();
            if pos <= 0x3FFF
                && let Some(map) = &mut self.names
            {
                map.entry(labels[i..].to_vec()).or_insert(pos as u16);
            }
            self.write_u8(labels[i].len() as u8)?;
            self.write_bytes(&labels[i])?;
        }
        self.write_u8(0)
    }

    /// Writes a name uncompressed and in its original case.
    pub fn write_name_cased(&mut self, name: &str) -> Result<()> {
        for label in name::to_labels_cased(name)? {
            self.write_u8(label.len() as u8)?;
            self.write_bytes(&label)?;
        }
        self.write_u8(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_pointer_past_end() {
        let data = [0xFF, 0xFF];
        assert!(Reader::new(&data).read_name().is_err());
    }

    #[test]
    fn rejects_pointer_loops() {
        // A pointer to itself.
        let data = [0xC0, 0x00];
        assert!(Reader::new(&data).read_name().is_err());
    }

    #[test]
    fn label_ending_at_end_of_message_is_incomplete() {
        let data = [3, b'c', b'o', b'm'];
        assert!(matches!(
            Reader::new(&data).read_name(),
            Err(Error::EndOfBuffer)
        ));
    }

    #[test]
    fn compresses_repeated_suffixes() {
        let mut w = Writer::new(512);
        w.write_name("www.example.com", true).unwrap();
        let first = w.len();
        w.write_name("mail.example.com", true).unwrap();
        // "mail" label (5 bytes) + pointer (2 bytes)
        assert_eq!(w.len() - first, 7);

        let bytes = w.into_bytes();
        let mut r = Reader::new(&bytes);
        assert_eq!(r.read_name().unwrap(), "www.example.com");
        assert_eq!(r.read_name().unwrap(), "mail.example.com");
        assert_eq!(r.remaining(), 0);
    }

    #[test]
    fn root_and_trailing_dot_write_single_terminator() {
        let mut w = Writer::uncompressed();
        w.write_name("", false).unwrap();
        w.write_name("com.", false).unwrap();
        assert_eq!(w.into_bytes(), b"\x00\x03com\x00");
    }

    #[test]
    fn writer_enforces_limit() {
        let mut w = Writer::new(3);
        assert!(w.write_u16(1).is_ok());
        assert!(matches!(w.write_u16(1), Err(Error::BufferFull)));
    }
}
