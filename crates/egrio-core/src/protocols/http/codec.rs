use tokio::io::{AsyncRead, AsyncReadExt};

/// The largest header block either half accepts.
const MAX_HEADER_BYTES: usize = 8192;

/// Parsed and lexically validated HTTP/1.x request head (RFC 9110 §5, RFC 9112 §3/§5).
pub(super) struct ParsedRequestHead<'a> {
    pub(super) method: &'a str,
    pub(super) target: &'a str,
    pub(super) version: &'a str,
    pub(super) fields: Vec<(&'a str, &'a str)>,
}

/// RFC 9110 §5.6.2 `tchar`: visible token characters allowed in HTTP methods
/// and header field names.
#[inline]
pub(super) const fn is_tchar(byte: u8) -> bool {
    matches!(
        byte,
        b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
            | b'0'..=b'9' | b'A'..=b'Z' | b'^' | b'_' | b'`' | b'a'..=b'z' | b'|' | b'~'
    )
}

/// RFC 9110 §5.6.2 `token = 1*tchar`.
#[inline]
pub(super) fn is_http_token(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(is_tchar)
}

/// RFC 9110 §5.5 field-content / obs-text byte predicate: allows HTAB (`\t`),
/// SP..VCHAR (`0x20..=0x7e`), and `obs-text` (`0x80..=0xff`), strictly
/// forbidding `\r`, `\n`, `\0`, DEL (`0x7f`), and all other ASCII CTLs.
#[inline]
pub(super) const fn is_valid_field_value_byte(byte: u8) -> bool {
    byte == b'\t' || (byte >= 0x20 && byte != 0x7f)
}

/// Validates an HTTP header field value and trims leading/trailing OWS (`SP` / `HTAB`).
pub(super) fn validate_field_value(raw_value: &str) -> Result<&str, String> {
    if !raw_value.bytes().all(is_valid_field_value_byte) {
        return Err("HTTP header value contains invalid control character".into());
    }
    Ok(raw_value.trim_matches([' ', '\t']))
}

/// Validates an HTTP request-target (RFC 9112 §3.2): forbids whitespace,
/// `\r`, `\n`, `\0`, and any control character.
pub(super) fn validate_request_target(target: &str) -> Result<(), String> {
    if target.is_empty()
        || target.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
        || target
            .chars()
            .any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(format!(
            "HTTP request target {target:?} contains whitespace or control character"
        ));
    }
    Ok(())
}

/// Parses and validates a CRLF-terminated HTTP proxy request header block.
pub(super) fn parse_request_head(header: &str) -> Result<ParsedRequestHead<'_>, String> {
    let block = header.strip_suffix("\r\n\r\n").unwrap_or(header);
    let mut lines = block.split("\r\n");
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split(' ');
    let (method, target, version) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(m), Some(t), Some(v), None) if !m.is_empty() && !t.is_empty() && !v.is_empty() => {
            (m, t, v)
        }
        _ => return Err(format!("malformed HTTP proxy request line: {request_line}")),
    };
    if !is_http_token(method) {
        return Err(format!("invalid HTTP method token: {method:?}"));
    }
    validate_request_target(target)?;
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(format!("unsupported HTTP proxy request version {version}"));
    }

    let mut fields = Vec::new();
    for line in lines {
        if line.is_empty() {
            return Err("unexpected empty line in HTTP header block".into());
        }
        if line.starts_with([' ', '\t']) {
            return Err("obsolete HTTP header line folding is not supported".into());
        }
        let (name, raw_value) = line
            .split_once(':')
            .ok_or_else(|| format!("malformed HTTP header line: {line}"))?;
        if !is_http_token(name) {
            return Err(format!("invalid HTTP header field name: {name:?}"));
        }
        let value = validate_field_value(raw_value)?;
        fields.push((name, value));
    }

    Ok(ParsedRequestHead {
        method,
        target,
        version,
        fields,
    })
}

/// Reads one CRLF-terminated HTTP header block, byte-capped. Both halves
/// speak it: the connector reads its proxy's CONNECT response, the
/// acceptor reads its client's request. It reads in chunks, not a byte per
/// read, so it also returns the bytes that arrived after the header (a
/// request body, a tunnel's first bytes); the caller replays them to the
/// stream's next reader.
pub(crate) async fn read_http_header<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
) -> Result<(String, Vec<u8>), String> {
    read_http_header_with_prefix(stream, &[]).await
}

pub(crate) async fn read_http_header_with_prefix<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    prefix: &[u8],
) -> Result<(String, Vec<u8>), String> {
    if prefix.len() > MAX_HEADER_BYTES {
        return Err(format!("HTTP header exceeded {MAX_HEADER_BYTES} bytes"));
    }
    let mut header = Vec::new();
    if !prefix.is_empty() {
        header.extend_from_slice(prefix);
        if let Some(end) = header.windows(4).position(|window| window == b"\r\n\r\n") {
            let rest = header.split_off(end + 4);
            return String::from_utf8(header)
                .map(|header| (header, rest))
                .map_err(|error| error.to_string());
        }
    }
    let mut chunk = [0_u8; 4096];
    while header.len() < MAX_HEADER_BYTES {
        let room = chunk.len().min(MAX_HEADER_BYTES - header.len());
        let read = stream
            .read(&mut chunk[..room])
            .await
            .map_err(|error| error.to_string())?;
        if read == 0 {
            return Err("connection closed while reading HTTP header".into());
        }
        // The terminator may straddle the previous chunk.
        let searched = header.len().saturating_sub(3);
        header.extend_from_slice(&chunk[..read]);
        if let Some(end) = header[searched..]
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            let rest = header.split_off(searched + end + 4);
            return String::from_utf8(header)
                .map(|header| (header, rest))
                .map_err(|error| error.to_string());
        }
    }

    Err(format!("HTTP header exceeded {MAX_HEADER_BYTES} bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn returns_the_bytes_after_the_header_and_finds_a_split_terminator() {
        // A chain yields each part from its own read.
        let mut stream = (&b"HTTP/1.1 200 OK\r\n\r"[..]).chain(&b"\nfirst bytes"[..]);
        let (header, rest) = read_http_header(&mut stream).await.unwrap();
        assert_eq!(header, "HTTP/1.1 200 OK\r\n\r\n");
        assert_eq!(rest, b"first bytes");
    }

    #[test]
    fn lexical_rules_enforce_rfc9110_tchar_and_reject_control_characters() {
        assert!(is_http_token("GET"));
        assert!(is_http_token("X-Custom_Header.1"));
        for bad_token in [
            "",
            "Host ",
            " Host",
            "Bad\tName",
            "Bad\rName",
            "Bad\nName",
            "Bad\0Name",
            "Bad\x7fName",
            "Bad(Name)",
        ] {
            assert!(!is_http_token(bad_token), "{bad_token:?}");
        }

        assert_eq!(
            validate_field_value("  val\twith\ttabs  ").unwrap(),
            "val\twith\ttabs"
        );
        for bad_val in ["a\rb", "a\nb", "a\0b", "a\x0bb", "a\x7fb"] {
            assert!(validate_field_value(bad_val).is_err(), "{bad_val:?}");
        }

        assert!(validate_request_target("http://example.com/path?q=1").is_ok());
        for bad_target in [
            "",
            "http://a/\rb",
            "http://a/\nb",
            "http://a/\0b",
            "http://a/\tb",
            "http://a/ b",
        ] {
            assert!(
                validate_request_target(bad_target).is_err(),
                "{bad_target:?}"
            );
        }
    }
}
