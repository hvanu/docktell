//! Small, bounded decoders for strace argument and result text.

pub(crate) fn arguments(text: &str) -> Vec<&str> {
    let mut result = Vec::new();
    let mut start = 0;
    let mut depth = 0_usize;
    let mut quoted = false;
    let mut descriptor = false;
    let mut escaped = false;
    for (index, byte) in text.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if quoted || descriptor {
            match byte {
                b'\\' => escaped = true,
                b'"' if quoted => quoted = false,
                b'>' if descriptor => descriptor = false,
                _ => {}
            }
            continue;
        }
        match byte {
            b'"' => quoted = true,
            b'<' if index > 0
                && text.as_bytes().get(index + 1) != Some(&b'<')
                && (text.as_bytes()[index - 1].is_ascii_digit()
                    || text[..index].ends_with("AT_FDCWD")) =>
            {
                descriptor = true;
            }
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => {
                result.push(text[start..index].trim());
                start = index + 1;
            }
            _ => {}
        }
    }
    if !text[start..].trim().is_empty() {
        result.push(text[start..].trim());
    }
    result
}

/// Decodes one complete C-quoted byte string, leaving suffixes such as `...` visible.
pub(crate) fn quoted_bytes(text: &str) -> Option<(Vec<u8>, &str)> {
    let text = text.trim_start().strip_prefix('"')?;
    let bytes = text.as_bytes();
    let mut decoded = Vec::new();
    let mut index = 0;
    while let Some(&byte) = bytes.get(index) {
        index += 1;
        match byte {
            b'"' => return Some((decoded, &text[index..])),
            b'\\' => {
                let escape = *bytes.get(index)?;
                index += 1;
                let value = match escape {
                    b'a' => 7,
                    b'b' => 8,
                    b't' => b'\t',
                    b'n' => b'\n',
                    b'v' => 11,
                    b'f' => 12,
                    b'r' => b'\r',
                    b'\\' | b'"' | b'\'' => escape,
                    b'x' => {
                        let hex = text.get(index..index + 2)?;
                        index += 2;
                        u8::from_str_radix(hex, 16).ok()?
                    }
                    b'0'..=b'7' => {
                        let mut value = u16::from(escape - b'0');
                        for _ in 0..2 {
                            let Some(&digit @ b'0'..=b'7') = bytes.get(index) else {
                                break;
                            };
                            value = value * 8 + u16::from(digit - b'0');
                            index += 1;
                        }
                        u8::try_from(value).ok()?
                    }
                    _ => return None,
                };
                decoded.push(value);
            }
            _ => decoded.push(byte),
        }
    }
    None
}

pub(crate) fn return_value(result: &str) -> (Option<i64>, &str) {
    let result = result.trim_start();
    if let Some(hex) = result.strip_prefix("0x") {
        let end = hex
            .find(|c: char| !c.is_ascii_hexdigit())
            .unwrap_or(hex.len());
        return (
            i64::from_str_radix(&hex[..end], 16).ok(),
            result[2 + end..].trim_start(),
        );
    }
    let end = result
        .bytes()
        .enumerate()
        .take_while(|(index, byte)| byte.is_ascii_digit() || (*index == 0 && *byte == b'-'))
        .count();
    if end == 0 {
        return (None, result);
    }
    (result[..end].parse().ok(), result[end..].trim_start())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_only_top_level_arguments() {
        assert_eq!(
            arguments(r#"3</tmp/a,b>, {iov=[{base="a,b", len=3}]}, htons(53)"#),
            ["3</tmp/a,b>", r#"{iov=[{base="a,b", len=3}]}"#, "htons(53)"]
        );
        assert!(arguments("").is_empty());
    }

    #[test]
    fn decodes_binary_and_escaped_strings() {
        let (bytes, rest) = quoted_bytes(r#""a\0\377\x41\n\"\\é"..."#).unwrap();
        assert_eq!(bytes, b"a\0\xffA\n\"\\\xc3\xa9");
        assert_eq!(rest, "...");
        for malformed in [r#""unterminated"#, r#""\xZ0""#, r#""\777""#, "NULL"] {
            assert!(quoted_bytes(malformed).is_none());
        }
    }

    #[test]
    fn separates_numeric_returns_from_annotations_and_errors() {
        assert_eq!(return_value("3</tmp/file>"), (Some(3), "</tmp/file>"));
        assert_eq!(
            return_value("-1 ENOENT (No such file)"),
            (Some(-1), "ENOENT (No such file)")
        );
        assert_eq!(return_value("0x10"), (Some(16), ""));
        assert_eq!(return_value("?"), (None, "?"));
    }
}
