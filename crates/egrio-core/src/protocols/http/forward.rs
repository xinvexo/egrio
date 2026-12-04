//! Plain `http://` requests through the HTTP proxy: the absolute-form
//! request a client sends to its configured proxy (RFC 9112 §3.2.2) is
//! rewritten for its origin and replayed ahead of the body.
//!
//! One client connection serves exactly one request to one origin. The
//! forwarded head asks the origin to close after its response, and the
//! client stream ends the message at its framing (RFC 9112 §6.3): should a
//! client reuse the connection anyway, its next request — possibly for
//! another host — never reaches this origin; the connection ends cleanly
//! at the first request's boundary and the client retries on a new one.
//!
//! An `Upgrade` request (`Connection: Upgrade` + `Upgrade: <token>`) still
//! validates and enforces the first request's body framing until the origin
//! answers with `101 Switching Protocols` (skipping any `100`/`102`/`103`
//! interim `1xx` responses). Only a `101` response unlocks bidirectional
//! raw streaming; any non-`101` final response immediately terminates the
//! upstream read side with clean EOF so pipelined bytes after a rejected
//! upgrade can never be smuggled to the origin.

use std::io;
use std::pin::Pin;
use std::task::{ready, Context, Poll, Waker};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::inbound::acceptor::BoxedInboundStream;
use crate::target::{parse_connect_authority, ConnectTarget};

use super::codec::{is_http_token, is_tchar, is_valid_field_value_byte};

const MAX_CHUNK_HEX_DIGITS: u8 = 16;
const MAX_CHUNK_EXT_BYTES: usize = 4096;
const MAX_TRAILER_BYTES: usize = 8192;
const MAX_STRAY_CRLFS: u8 = 2;
const MAX_RESPONSE_HEADER_SCAN_BYTES: usize = 65536;
const MAX_INTERIM_RESPONSES: u8 = 8;

/// A plain request for one origin, with its head rewritten for that hop.
pub(super) struct ForwardRequest {
    pub(super) target: ConnectTarget,
    head: Vec<u8>,
    body: RequestBody,
    upgrade: bool,
}

impl ForwardRequest {
    /// Parses a non-`CONNECT` request from an already lexically validated
    /// request line and header field list.
    pub(super) fn parse(
        method: &str,
        target: &str,
        version: &str,
        fields: &[(&str, &str)],
    ) -> Result<Self, String> {
        let (authority, origin_form) = split_absolute_http_target(target)?;
        let (target, host_header) = http_authority_target(authority)?;
        let (body, content_length) = RequestBody::from_fields(fields)?;
        let options: Vec<String> = values(fields, "connection")
            .map(str::to_ascii_lowercase)
            .collect();
        let upgrade =
            options.iter().any(|option| option == "upgrade") && has_valid_upgrade_tokens(fields);
        Ok(Self {
            target,
            head: rewrite_head(
                method,
                &origin_form,
                version,
                &host_header,
                fields,
                &options,
                upgrade,
                content_length,
            ),
            body,
            upgrade,
        })
    }

    /// The client stream as the origin must receive it.
    pub(super) fn into_stream(self, client: BoxedInboundStream) -> ForwardedStream {
        ForwardedStream {
            head: self.head,
            replayed: 0,
            body: self.body,
            upgrade: if self.upgrade {
                UpgradeGate::Pending(ResponseScanner::default())
            } else {
                UpgradeGate::NotUpgrade
            },
            read_waker: None,
            pending_upgrade_bytes: Vec::new(),
            pending_upgrade_pos: 0,
            ended: false,
            stray_cr: false,
            stray_crlfs: 0,
            client,
        }
    }
}

/// Validates RFC 9110 §7.8 `Upgrade` tokens (`protocol-name ["/" protocol-version]`).
/// Returns `true` when at least one non-empty valid protocol token is present and
/// every member is well-formed.
fn has_valid_upgrade_tokens(fields: &[(&str, &str)]) -> bool {
    let mut any = false;
    for (_, value) in fields
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("upgrade"))
    {
        for raw_member in value.split(',') {
            let member = raw_member.trim_matches([' ', '\t']);
            if member.is_empty() {
                return false;
            }
            let valid = match member.split_once('/') {
                None => is_http_token(member),
                Some((name, ver)) => is_http_token(name) && is_http_token(ver),
            };
            if !valid {
                return false;
            }
            any = true;
        }
    }
    any
}

/// Splits an absolute-form `http://` request target into its authority and
/// the origin-form target the origin expects (RFC 9112 §3.2.1). HTTPS goes
/// through `CONNECT`, so no other scheme is proxied in the clear.
fn split_absolute_http_target(target: &str) -> Result<(&str, String), String> {
    let rest = target
        .get(..7)
        .filter(|scheme| scheme.eq_ignore_ascii_case("http://"))
        .map(|_| &target[7..])
        .ok_or_else(|| {
            format!("expected CONNECT or an absolute http:// request target, got {target}")
        })?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, rest) = rest.split_at(end);
    if authority.is_empty() || authority.contains('@') {
        return Err(format!("invalid http:// authority in {target}"));
    }
    // A fragment never reaches the origin.
    let path = rest.split('#').next().unwrap_or_default();
    let origin_form = match path.chars().next() {
        None => "/".to_owned(),
        Some('?') => format!("/{path}"),
        Some(_) => path.to_owned(),
    };
    Ok((authority, origin_form))
}

/// Parses an `http://` authority (optional `:port` defaulting to 80) and
/// constructs the exact `Host` header value from the parsed `ConnectTarget`
/// so routing destination and rewritten `Host` header never diverge.
fn http_authority_target(authority: &str) -> Result<(ConnectTarget, String), String> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (inside, after_bracket) = rest
            .split_once(']')
            .ok_or_else(|| format!("invalid http:// authority {authority}"))?;
        if after_bracket.is_empty() {
            let target = parse_connect_authority(&format!("[{inside}]:80"))?;
            let host_header = format!("[{}]", target.host);
            Ok((target, host_header))
        } else if after_bracket.starts_with(':') {
            let target = parse_connect_authority(authority)?;
            let host_header = target.authority();
            Ok((target, host_header))
        } else {
            Err(format!("invalid http:// authority {authority}"))
        }
    } else {
        if authority.contains(['[', ']']) {
            return Err(format!("invalid http:// authority {authority}"));
        }
        if authority.contains(':') {
            let target = parse_connect_authority(authority)?;
            let host_header = target.authority();
            Ok((target, host_header))
        } else {
            let target = parse_connect_authority(&format!("{authority}:80"))?;
            let host_header = target.host.to_string();
            Ok((target, host_header))
        }
    }
}

/// The comma-separated list members of every `name` field.
fn values<'a>(fields: &'a [(&str, &str)], name: &'a str) -> impl Iterator<Item = &'a str> {
    fields
        .iter()
        .filter(move |(field, _)| field.eq_ignore_ascii_case(name))
        .flat_map(|(_, value)| value.split(','))
        .map(|member| member.trim_matches([' ', '\t']))
        .filter(|member| !member.is_empty())
}

/// The head the origin receives: origin-form target, a canonical `Host`
/// derived from the parsed `ConnectTarget` (RFC 9112 §3.2.2), a single
/// normalized `Content-Length` when present, and none of the connection
/// options or proxy fields meant for this hop (RFC 9110 §7.6.1).
#[allow(clippy::too_many_arguments)]
fn rewrite_head(
    method: &str,
    origin_form: &str,
    version: &str,
    host_header: &str,
    fields: &[(&str, &str)],
    options: &[String],
    upgrade: bool,
    content_length: Option<u64>,
) -> Vec<u8> {
    let mut head = format!("{method} {origin_form} {version}\r\nHost: {host_header}\r\n");
    let mut wrote_content_length = false;
    for (name, value) in fields {
        if name.eq_ignore_ascii_case("content-length") {
            if !wrote_content_length {
                if let Some(len) = content_length {
                    head.push_str(&format!("Content-Length: {len}\r\n"));
                }
                wrote_content_length = true;
            }
            continue;
        }
        let name_lower = name.to_ascii_lowercase();
        let framing = name_lower == "transfer-encoding";
        let hop = matches!(
            name_lower.as_str(),
            "host" | "connection" | "proxy-connection" | "keep-alive" | "proxy-authorization"
        ) || (name_lower == "upgrade" && !upgrade)
            || (options.contains(&name_lower) && name_lower != "upgrade");
        if framing || !hop {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    head.push_str(if upgrade {
        "Connection: Upgrade\r\n\r\n"
    } else {
        "Connection: close\r\n\r\n"
    });
    head.into_bytes()
}

/// Where the forwarded request's message ends.
#[derive(Debug)]
enum RequestBody {
    /// Unlocked only after the origin responds with `101 Switching Protocols`.
    Unbounded,
    /// This many body bytes remain.
    Length(u64),
    /// A chunked body (RFC 9112 §7.1), tracked byte by byte.
    Chunked(Chunked),
    /// The message is complete; only bounded stray CRLF may follow on plain HTTP.
    Complete,
}

impl RequestBody {
    /// Validates request body framing (RFC 9112 §6.3) and returns `(body, normalized_cl)`.
    /// Any `Transfer-Encoding` header (even empty) is mutually exclusive with
    /// `Content-Length` and must leave `chunked` as the single final transfer coding.
    /// Multiple `Content-Length` headers/members must all be pure ASCII decimal
    /// digits with identical numeric value.
    pub(super) fn from_fields(fields: &[(&str, &str)]) -> Result<(Self, Option<u64>), String> {
        let has_te = fields
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"));
        let has_cl = fields
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-length"));
        if has_te && has_cl {
            return Err("request carries both Transfer-Encoding and Content-Length".into());
        }
        if has_te {
            let mut codings = Vec::new();
            for (_, value) in fields
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding"))
            {
                for raw_member in value.split(',') {
                    let member = raw_member.trim_matches([' ', '\t']);
                    if member.is_empty() {
                        return Err("empty Transfer-Encoding coding is not allowed".into());
                    }
                    let coding_name = member
                        .split_once(';')
                        .map_or(member, |(name, _)| name.trim_matches([' ', '\t']));
                    if !is_http_token(coding_name) {
                        return Err(format!("invalid Transfer-Encoding coding {member:?}"));
                    }
                    codings.push((member, coding_name));
                }
            }
            let Some(&(last_full, last_name)) = codings.last() else {
                return Err("empty Transfer-Encoding header".into());
            };
            if !last_full.eq_ignore_ascii_case("chunked") {
                return Err(format!(
                    "request body's final transfer coding is {last_name}, not chunked"
                ));
            }
            if codings[..codings.len() - 1]
                .iter()
                .any(|(_, name)| name.eq_ignore_ascii_case("chunked"))
            {
                return Err("Transfer-Encoding applies chunked more than once".into());
            }
            return Ok((Self::Chunked(Chunked::default()), None));
        }
        if has_cl {
            let mut expected: Option<u64> = None;
            for (_, value) in fields
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            {
                for raw_part in value.split(',') {
                    let part = raw_part.trim_matches([' ', '\t']);
                    if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
                        return Err(format!("invalid request Content-Length {part:?}"));
                    }
                    let parsed = part
                        .parse::<u64>()
                        .map_err(|_| format!("invalid request Content-Length {part}"))?;
                    match expected {
                        None => expected = Some(parsed),
                        Some(prev) if prev == parsed => {}
                        Some(_) => {
                            return Err("request carries conflicting Content-Length values".into());
                        }
                    }
                }
            }
            let length = expected.ok_or_else(|| "empty request Content-Length".to_string())?;
            let body = if length == 0 {
                Self::Complete
            } else {
                Self::Length(length)
            };
            return Ok((body, Some(length)));
        }
        Ok((Self::Complete, None))
    }

    /// Advances over `bytes` read from the client and returns how many of
    /// them belong to the message; the rest follow it.
    fn advance(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let consumed = match self {
            Self::Unbounded => return Ok(bytes.len()),
            Self::Complete => return Ok(0),
            Self::Length(remaining) => {
                let take = usize::try_from(*remaining)
                    .unwrap_or(usize::MAX)
                    .min(bytes.len());
                *remaining -= take as u64;
                take
            }
            Self::Chunked(chunked) => chunked.advance(bytes)?,
        };
        if matches!(self, Self::Length(0))
            || matches!(self, Self::Chunked(chunked) if chunked.is_done())
        {
            *self = Self::Complete;
        }
        Ok(consumed)
    }
}

/// The chunked transfer coding's grammar (RFC 9112 §7.1):
/// `*chunk last-chunk trailer-section CRLF`.
#[derive(Debug, Default)]
enum Chunked {
    #[default]
    SizeStart,
    Size {
        size: u64,
        digits: u8,
    },
    SizeBws {
        size: u64,
        len: usize,
    },
    Extension {
        size: u64,
        len: usize,
    },
    SizeLf(u64),
    Data(u64),
    DataCr,
    DataLf,
    TrailerStart {
        bytes: usize,
    },
    TrailerName {
        bytes: usize,
    },
    TrailerValue {
        bytes: usize,
    },
    TrailerLf {
        bytes: usize,
    },
    EndLf,
    Done,
}

impl Chunked {
    fn is_done(&self) -> bool {
        matches!(self, Self::Done)
    }

    fn advance(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let mut index = 0;
        while index < bytes.len() && !self.is_done() {
            if let Self::Data(remaining) = self {
                let take = usize::try_from(*remaining)
                    .unwrap_or(usize::MAX)
                    .min(bytes.len() - index);
                *remaining -= take as u64;
                index += take;
                if *remaining == 0 {
                    *self = Self::DataCr;
                }
                continue;
            }
            let byte = bytes[index];
            index += 1;
            *self = match (&*self, byte) {
                (Self::SizeStart, _) => Self::Size {
                    size: hex_digit(byte).ok_or_else(malformed)?,
                    digits: 1,
                },
                (Self::Size { size, .. }, b'\r') => Self::SizeLf(*size),
                (Self::Size { size, .. }, b';') => Self::Extension {
                    size: *size,
                    len: 1,
                },
                (Self::Size { size, .. }, b' ' | b'\t') => Self::SizeBws {
                    size: *size,
                    len: 1,
                },
                (Self::Size { size, digits }, _) => {
                    if *digits >= MAX_CHUNK_HEX_DIGITS {
                        return Err(malformed());
                    }
                    let digit = hex_digit(byte).ok_or_else(malformed)?;
                    let next = size
                        .checked_mul(16)
                        .and_then(|v| v.checked_add(digit))
                        .ok_or_else(malformed)?;
                    Self::Size {
                        size: next,
                        digits: *digits + 1,
                    }
                }
                (Self::SizeBws { size, len }, b' ' | b'\t') if *len < MAX_CHUNK_EXT_BYTES => {
                    Self::SizeBws {
                        size: *size,
                        len: *len + 1,
                    }
                }
                (Self::SizeBws { size, len }, b';') if *len < MAX_CHUNK_EXT_BYTES => {
                    Self::Extension {
                        size: *size,
                        len: *len + 1,
                    }
                }
                (Self::Extension { size, .. }, b'\r') => Self::SizeLf(*size),
                (Self::Extension { size, len }, _)
                    if *len < MAX_CHUNK_EXT_BYTES && is_valid_field_value_byte(byte) =>
                {
                    Self::Extension {
                        size: *size,
                        len: *len + 1,
                    }
                }
                (Self::SizeLf(0), b'\n') => Self::TrailerStart { bytes: 0 },
                (Self::SizeLf(size), b'\n') => Self::Data(*size),
                (Self::DataCr, b'\r') => Self::DataLf,
                (Self::DataLf, b'\n') => Self::SizeStart,
                (Self::TrailerStart { .. }, b'\r') => Self::EndLf,
                (Self::TrailerStart { bytes }, _)
                    if *bytes < MAX_TRAILER_BYTES && is_tchar(byte) =>
                {
                    Self::TrailerName { bytes: *bytes + 1 }
                }
                (Self::TrailerName { bytes }, b':') if *bytes < MAX_TRAILER_BYTES => {
                    Self::TrailerValue { bytes: *bytes + 1 }
                }
                (Self::TrailerName { bytes }, _)
                    if *bytes < MAX_TRAILER_BYTES && is_tchar(byte) =>
                {
                    Self::TrailerName { bytes: *bytes + 1 }
                }
                (Self::TrailerValue { bytes }, b'\r') if *bytes < MAX_TRAILER_BYTES => {
                    Self::TrailerLf { bytes: *bytes + 1 }
                }
                (Self::TrailerValue { bytes }, _)
                    if *bytes < MAX_TRAILER_BYTES && is_valid_field_value_byte(byte) =>
                {
                    Self::TrailerValue { bytes: *bytes + 1 }
                }
                (Self::TrailerLf { bytes }, b'\n') if *bytes < MAX_TRAILER_BYTES => {
                    Self::TrailerStart { bytes: *bytes + 1 }
                }
                (Self::EndLf, b'\n') => Self::Done,
                _ => return Err(malformed()),
            };
        }
        Ok(index)
    }
}

fn hex_digit(byte: u8) -> Option<u64> {
    char::from(byte).to_digit(16).map(u64::from)
}

fn malformed() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "malformed chunked request body")
}

#[derive(Debug)]
enum UpgradeGate {
    NotUpgrade,
    Pending(ResponseScanner),
    Accepted,
    Rejected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpgradeVerdict {
    Pending,
    Accepted,
    Rejected,
}

/// Lightweight streaming HTTP/1.x response status scanner for gating `Upgrade`
/// streams: skips interim `1xx` (`100`, `102`, `103`, ...) header blocks,
/// unlocks only when a `101` response completes its header block, and
/// immediately rejects any non-`1xx` status or malformed response prefix.
#[derive(Debug)]
struct ResponseScanner {
    state: ResponseScanState,
    bytes_in_phase: usize,
    interims: u8,
}

impl Default for ResponseScanner {
    fn default() -> Self {
        Self {
            state: ResponseScanState::StatusLine {
                prefix: [0; 13],
                len: 0,
                saw_cr: false,
            },
            bytes_in_phase: 0,
            interims: 0,
        }
    }
}

#[derive(Debug)]
enum ResponseScanState {
    StatusLine {
        prefix: [u8; 13],
        len: u8,
        saw_cr: bool,
    },
    HeaderLineStart {
        status: u16,
    },
    HeaderLineStartLf {
        status: u16,
    },
    HeaderLine {
        status: u16,
        saw_cr: bool,
    },
}

fn parse_status_prefix(prefix: &[u8]) -> Option<u16> {
    if prefix.len() < 12 {
        return None;
    }
    if &prefix[..7] != b"HTTP/1." || !prefix[7].is_ascii_digit() || prefix[8] != b' ' {
        return None;
    }
    if !prefix[9..12].iter().all(u8::is_ascii_digit) {
        return None;
    }
    if prefix.len() == 13 && !matches!(prefix[12], b' ' | b'\t') {
        return None;
    }
    let code = u16::from(prefix[9] - b'0') * 100
        + u16::from(prefix[10] - b'0') * 10
        + u16::from(prefix[11] - b'0');
    Some(code)
}

impl ResponseScanner {
    fn advance(&mut self, bytes: &[u8]) -> UpgradeVerdict {
        for &byte in bytes {
            self.bytes_in_phase += 1;
            if self.bytes_in_phase > MAX_RESPONSE_HEADER_SCAN_BYTES {
                return UpgradeVerdict::Rejected;
            }
            match &mut self.state {
                ResponseScanState::StatusLine {
                    prefix,
                    len,
                    saw_cr,
                } => {
                    if *saw_cr {
                        if byte != b'\n' {
                            return UpgradeVerdict::Rejected;
                        }
                    } else if byte == b'\r' {
                        *saw_cr = true;
                        continue;
                    }
                    if byte == b'\n' {
                        let Some(status) = parse_status_prefix(&prefix[..usize::from(*len)]) else {
                            return UpgradeVerdict::Rejected;
                        };
                        if !(100..200).contains(&status) {
                            return UpgradeVerdict::Rejected;
                        }
                        self.state = ResponseScanState::HeaderLineStart { status };
                        continue;
                    }
                    let idx = usize::from(*len);
                    if idx < prefix.len() {
                        prefix[idx] = byte;
                        *len += 1;
                        if *len == 8 && (&prefix[..7] != b"HTTP/1." || !prefix[7].is_ascii_digit())
                        {
                            return UpgradeVerdict::Rejected;
                        }
                        if *len == 12 {
                            let Some(status) = parse_status_prefix(&prefix[..12]) else {
                                return UpgradeVerdict::Rejected;
                            };
                            if !(100..200).contains(&status) {
                                return UpgradeVerdict::Rejected;
                            }
                        }
                        if *len == 13 && !matches!(prefix[12], b' ' | b'\t') {
                            return UpgradeVerdict::Rejected;
                        }
                    }
                }
                ResponseScanState::HeaderLineStart { status } => {
                    let status = *status;
                    if byte == b'\r' {
                        self.state = ResponseScanState::HeaderLineStartLf { status };
                    } else if byte == b'\n' {
                        if let Some(verdict) = self.finish_response_head(status) {
                            return verdict;
                        }
                    } else {
                        self.state = ResponseScanState::HeaderLine {
                            status,
                            saw_cr: false,
                        };
                    }
                }
                ResponseScanState::HeaderLineStartLf { status } => {
                    let status = *status;
                    if byte != b'\n' {
                        return UpgradeVerdict::Rejected;
                    }
                    if let Some(verdict) = self.finish_response_head(status) {
                        return verdict;
                    }
                }
                ResponseScanState::HeaderLine { status, saw_cr } => {
                    let status = *status;
                    if *saw_cr {
                        if byte != b'\n' {
                            return UpgradeVerdict::Rejected;
                        }
                        self.state = ResponseScanState::HeaderLineStart { status };
                    } else if byte == b'\r' {
                        *saw_cr = true;
                    } else if byte == b'\n' {
                        self.state = ResponseScanState::HeaderLineStart { status };
                    }
                }
            }
        }
        UpgradeVerdict::Pending
    }

    fn finish_response_head(&mut self, status: u16) -> Option<UpgradeVerdict> {
        if status == 101 {
            return Some(UpgradeVerdict::Accepted);
        }
        self.interims += 1;
        if self.interims > MAX_INTERIM_RESPONSES {
            return Some(UpgradeVerdict::Rejected);
        }
        self.bytes_in_phase = 0;
        self.state = ResponseScanState::StatusLine {
            prefix: [0; 13],
            len: 0,
            saw_cr: false,
        };
        None
    }
}

/// The client stream with the rewritten head replayed first, so sniffing,
/// the dial's early data and the relay all see exactly the bytes the origin
/// must receive, and with the message bounded at its framing (and gated on
/// `101 Switching Protocols` for `Upgrade` requests).
pub(super) struct ForwardedStream {
    head: Vec<u8>,
    replayed: usize,
    body: RequestBody,
    upgrade: UpgradeGate,
    read_waker: Option<Waker>,
    pending_upgrade_bytes: Vec<u8>,
    pending_upgrade_pos: usize,
    ended: bool,
    stray_cr: bool,
    stray_crlfs: u8,
    client: BoxedInboundStream,
}

impl AsyncRead for ForwardedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.replayed < this.head.len() {
            let count = (this.head.len() - this.replayed).min(buf.remaining());
            buf.put_slice(&this.head[this.replayed..this.replayed + count]);
            this.replayed += count;
            return Poll::Ready(Ok(()));
        }
        if this.ended {
            return Poll::Ready(Ok(()));
        }
        if matches!(this.upgrade, UpgradeGate::Accepted)
            && this.pending_upgrade_pos < this.pending_upgrade_bytes.len()
        {
            let available = this.pending_upgrade_bytes.len() - this.pending_upgrade_pos;
            let count = available.min(buf.remaining());
            buf.put_slice(
                &this.pending_upgrade_bytes
                    [this.pending_upgrade_pos..this.pending_upgrade_pos + count],
            );
            this.pending_upgrade_pos += count;
            if this.pending_upgrade_pos == this.pending_upgrade_bytes.len() {
                this.pending_upgrade_bytes = Vec::new();
                this.pending_upgrade_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.ended {
                return Poll::Ready(Ok(()));
            }
            if matches!(this.body, RequestBody::Complete)
                && matches!(this.upgrade, UpgradeGate::Pending(_))
            {
                match &mut this.read_waker {
                    Some(waker) if waker.will_wake(cx.waker()) => {}
                    slot => *slot = Some(cx.waker().clone()),
                }
                return Poll::Pending;
            }
            let start = buf.filled().len();
            ready!(Pin::new(&mut this.client).poll_read(cx, buf))?;
            let read = buf.filled().len() - start;
            if read == 0 {
                if this.stray_cr {
                    this.ended = true;
                }
                return Poll::Ready(Ok(()));
            }
            let message = this.body.advance(&buf.filled()[start..start + read])?;
            if message < read {
                let after = &buf.filled()[start + message..start + read];
                match this.upgrade {
                    UpgradeGate::Pending(_) => {
                        this.pending_upgrade_bytes.extend_from_slice(after);
                    }
                    UpgradeGate::NotUpgrade => {
                        for &byte in after {
                            if this.stray_cr {
                                if byte == b'\n' {
                                    this.stray_cr = false;
                                    this.stray_crlfs += 1;
                                } else {
                                    this.ended = true;
                                    break;
                                }
                            } else if byte == b'\r' && this.stray_crlfs < MAX_STRAY_CRLFS {
                                this.stray_cr = true;
                            } else {
                                this.ended = true;
                                break;
                            }
                        }
                    }
                    UpgradeGate::Accepted => unreachable!("Unbounded body consumes all bytes"),
                    UpgradeGate::Rejected => {
                        this.ended = true;
                    }
                }
                buf.set_filled(start + message);
            }
            if message > 0 {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl AsyncWrite for ForwardedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let written = ready!(Pin::new(&mut this.client).poll_write(cx, buf))?;
        if written > 0 {
            if let UpgradeGate::Pending(scanner) = &mut this.upgrade {
                match scanner.advance(&buf[..written]) {
                    UpgradeVerdict::Pending => {}
                    UpgradeVerdict::Accepted => {
                        this.upgrade = UpgradeGate::Accepted;
                        this.body = RequestBody::Unbounded;
                        if let Some(waker) = this.read_waker.take() {
                            waker.wake();
                        }
                    }
                    UpgradeVerdict::Rejected => {
                        this.upgrade = UpgradeGate::Rejected;
                        this.pending_upgrade_bytes = Vec::new();
                        this.pending_upgrade_pos = 0;
                        this.ended = true;
                        if let Some(waker) = this.read_waker.take() {
                            waker.wake();
                        }
                    }
                }
            }
        }
        Poll::Ready(Ok(written))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.client).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if matches!(this.upgrade, UpgradeGate::Pending(_)) {
            this.upgrade = UpgradeGate::Rejected;
            this.pending_upgrade_bytes = Vec::new();
            this.pending_upgrade_pos = 0;
            this.ended = true;
            if let Some(waker) = this.read_waker.take() {
                waker.wake();
            }
        }
        Pin::new(&mut this.client).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunked_message_length(bytes: &[u8]) -> io::Result<(usize, bool)> {
        let mut chunked = Chunked::default();
        let consumed = chunked.advance(bytes)?;
        Ok((consumed, chunked.is_done()))
    }

    #[test]
    fn a_chunked_body_ends_after_its_last_chunk_and_trailers() {
        let body = b"5;name=value\r\nhello\r\nA\r\n0123456789\r\n0\r\nX-Sum: 1\r\n\r\n";
        let mut message = body.to_vec();
        message.extend_from_slice(b"GET http://other/ HTTP/1.1\r\n\r\n");
        assert_eq!(
            chunked_message_length(&message).unwrap(),
            (body.len(), true)
        );
        assert_eq!(
            chunked_message_length(b"0\r\n\r\n").unwrap(),
            (5, true),
            "an empty body is just the last chunk"
        );
    }

    #[test]
    fn a_chunked_body_split_across_reads_ends_at_the_same_byte() {
        let body = b"3\r\nabc\r\n0\r\n\r\n";
        let mut chunked = Chunked::default();
        let mut consumed = 0;
        for byte in body {
            consumed += chunked.advance(std::slice::from_ref(byte)).unwrap();
        }
        assert_eq!(consumed, body.len());
        assert!(chunked.is_done());
    }

    #[test]
    fn malformed_chunked_bodies_are_refused() {
        let oversized_ext = {
            let mut v = b"1;".to_vec();
            v.resize(v.len() + MAX_CHUNK_EXT_BYTES + 1, b'a');
            v.extend_from_slice(b"\r\nx\r\n0\r\n\r\n");
            v
        };
        for body in [
            &b"z\r\n"[..],
            b"5\r\nhelloX",
            b"\r\n",
            b"5\rx",
            b"10000000000000000\r\n",
            b"00000000000000000\r\n",
            b"5 \r\nhello\r\n0\r\n\r\n",
            b"5;ext\nhello\r\n0\r\n\r\n",
            b"5;ext\0\r\nhello\r\n0\r\n\r\n",
            b"0\r\n\n",
            b"0\r\n\rx",
            b"0\r\nX-Sum: 1\n\r\n",
            b"0\r\nX-Sum: 1\rx\r\n\r\n",
            b"0\r\n X-Fold: 1\r\n\r\n",
            b"0\r\nX-Bad : 1\r\n\r\n",
            oversized_ext.as_slice(),
        ] {
            assert!(chunked_message_length(body).is_err(), "{body:?}");
        }
    }

    #[test]
    fn framing_follows_rfc_9112_and_refuses_ambiguity() {
        let framing = |fields: &[(&str, &str)]| RequestBody::from_fields(fields);
        assert!(matches!(framing(&[]), Ok((RequestBody::Complete, None))));
        assert!(matches!(
            framing(&[("Content-Length", "5")]),
            Ok((RequestBody::Length(5), Some(5)))
        ));
        assert!(matches!(
            framing(&[("Content-Length", "5, 5")]),
            Ok((RequestBody::Length(5), Some(5)))
        ));
        assert!(matches!(
            framing(&[("Content-Length", "05"), ("Content-Length", "5")]),
            Ok((RequestBody::Length(5), Some(5)))
        ));
        assert!(matches!(
            framing(&[("Content-Length", "0")]),
            Ok((RequestBody::Complete, Some(0)))
        ));
        assert!(matches!(
            framing(&[("Transfer-Encoding", "gzip, chunked")]),
            Ok((RequestBody::Chunked(_), None))
        ));
        for fields in [
            &[("Content-Length", "5"), ("Transfer-Encoding", "chunked")][..],
            &[("Content-Length", "5"), ("Transfer-Encoding", "")],
            &[("Transfer-Encoding", "")],
            &[("Transfer-Encoding", ", chunked")],
            &[("Transfer-Encoding", "chunked, chunked")],
            &[("Transfer-Encoding", "chunked;ext=1")],
            &[("Transfer-Encoding", "chunked, gzip")],
            &[("Content-Length", "5"), ("Content-Length", "6")],
            &[("Content-Length", "-1")],
            &[("Content-Length", "+5")],
            &[("Content-Length", "")],
            &[("Content-Length", "5, ")],
        ] {
            assert!(framing(fields).is_err(), "{fields:?}");
        }
    }

    #[test]
    fn upgrade_cannot_bypass_conflicting_body_framing_and_normalizes_cl_and_host() {
        assert!(ForwardRequest::parse(
            "GET",
            "http://example.com/ws",
            "HTTP/1.1",
            &[
                ("Connection", "Upgrade"),
                ("Upgrade", "websocket"),
                ("Content-Length", "4"),
                ("Transfer-Encoding", "chunked"),
            ],
        )
        .is_err());

        let req = ForwardRequest::parse(
            "POST",
            "http://[2001:0db8:0:0::1]:0080/submit",
            "HTTP/1.1",
            &[("Content-Length", "05"), ("Content-Length", "5, 5")],
        )
        .expect("normalized duplicate CL and IPv6 host");
        assert_eq!(req.target.host, "2001:db8::1");
        assert_eq!(req.target.port, 80);
        assert_eq!(
            String::from_utf8(req.head).unwrap(),
            concat!(
                "POST /submit HTTP/1.1\r\n",
                "Host: [2001:db8::1]:80\r\n",
                "Content-Length: 5\r\n",
                "Connection: close\r\n",
                "\r\n",
            )
        );
    }

    #[test]
    fn response_scanner_skips_interim_1xx_and_decides_on_101_vs_non_101() {
        let scan_byte_by_byte = |wire: &[u8]| {
            let mut scanner = ResponseScanner::default();
            let mut last = UpgradeVerdict::Pending;
            for &b in wire {
                last = scanner.advance(&[b]);
                if last != UpgradeVerdict::Pending {
                    break;
                }
            }
            last
        };

        assert_eq!(
            scan_byte_by_byte(
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n"
            ),
            UpgradeVerdict::Accepted
        );
        assert_eq!(
            scan_byte_by_byte(
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
            ),
            UpgradeVerdict::Rejected
        );
        assert_eq!(
            scan_byte_by_byte(b"HTTP/1.1 1019 Invalid\r\n\r\n"),
            UpgradeVerdict::Rejected
        );
        assert_eq!(
            scan_byte_by_byte(b"NOT_HTTP\r\n\r\n"),
            UpgradeVerdict::Rejected
        );
    }
}
