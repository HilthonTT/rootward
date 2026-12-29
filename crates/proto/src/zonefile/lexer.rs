//! Splitting a zone file into lines of tokens: quotes, escapes, comments and
//! parentheses.

#[derive(Debug, Clone)]
pub(super) struct Token {
    pub(super) text: String,
    pub(super) quoted: bool,
}

pub(super) struct Line {
    pub(super) number: usize,
    pub(super) indented: bool,
    pub(super) tokens: Vec<Token>,
}

pub(super) fn tokenize(text: &str) -> std::result::Result<Vec<Line>, (usize, String)> {
    let mut lines = Vec::new();
    let mut current: Option<Line> = None;
    let mut depth = 0usize;

    for (idx, raw) in text.lines().enumerate() {
        let number = idx + 1;
        let bytes = raw.as_bytes();
        if current.is_none() {
            current = Some(Line {
                number,
                indented: bytes.first().is_some_and(|b| *b == b' ' || *b == b'\t'),
                tokens: Vec::new(),
            });
        }
        let line = current.as_mut().expect("set above");
        let mut i = 0;
        while i < bytes.len() {
            match bytes[i] {
                b' ' | b'\t' | b'\r' => i += 1,
                b';' => break,
                b'(' => {
                    depth += 1;
                    i += 1;
                }
                b')' => {
                    depth = depth
                        .checked_sub(1)
                        .ok_or((number, "unbalanced ')'".to_string()))?;
                    i += 1;
                }
                b'"' => {
                    i += 1;
                    let start = i;
                    // Escapes are kept as written (decoded later); slicing at
                    // the ASCII quotes keeps multi-byte UTF-8 text intact.
                    let end = loop {
                        match bytes.get(i) {
                            None => return Err((number, "unterminated string".into())),
                            Some(b'"') => break i,
                            Some(b'\\') => i += 2,
                            Some(_) => i += 1,
                        }
                    };
                    i = end + 1;
                    line.tokens.push(Token {
                        text: raw[start..end].to_string(),
                        quoted: true,
                    });
                }
                _ => {
                    let start = i;
                    while i < bytes.len() && !b" \t\r;()\"".contains(&bytes[i]) {
                        i += if bytes[i] == b'\\' { 2 } else { 1 };
                    }
                    let end = i.min(bytes.len());
                    line.tokens.push(Token {
                        text: raw[start..end].to_string(),
                        quoted: false,
                    });
                }
            }
        }
        if depth == 0 {
            lines.push(current.take().expect("set above"));
        }
    }
    if depth != 0 {
        return Err((text.lines().count(), "unbalanced '('".into()));
    }
    if let Some(line) = current {
        lines.push(line);
    }
    Ok(lines)
}

pub(super) fn decode_char_string(s: &str) -> std::result::Result<Vec<u8>, String> {
    let out = decode_escaped(s)?;
    if out.len() > 255 {
        return Err("character string longer than 255 bytes".into());
    }
    Ok(out)
}

/// Decodes `\c` and `\DDD` escapes, with no length limit.
pub(super) fn decode_escaped(s: &str) -> std::result::Result<Vec<u8>, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let rest = &bytes[i + 1..];
            if rest.len() >= 3 && rest[..3].iter().all(u8::is_ascii_digit) {
                let v: u16 = std::str::from_utf8(&rest[..3]).unwrap().parse().unwrap();
                out.push(u8::try_from(v).map_err(|_| "bad \\DDD escape".to_string())?);
                i += 4;
            } else if let Some(&c) = rest.first() {
                out.push(c);
                i += 2;
            } else {
                return Err("dangling backslash".into());
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}
