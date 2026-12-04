//! AnyTLS packet-length padding and splitting scheme (`paddingScheme`).
//!
//! Parsed and bounded once at the configuration or `cmdUpdatePaddingScheme`
//! boundary: runtime packet sizing indexes pre-parsed rules in `O(1)` with no
//! string parsing or unbounded allocations.

use md5::{Digest, Md5};
use rand::{Rng, RngExt};

/// Maximum wire size accepted for a `paddingScheme` text (configuration or
/// server-pushed `cmdUpdatePaddingScheme`).
pub(crate) const MAX_PADDING_SCHEME_BYTES: usize = 8 * 1024;

/// Upper bound on `stop` (packets `0..stop` subject to padding/splitting).
pub(crate) const MAX_PADDING_STOP: u32 = 64;

/// Upper bound on comma-separated actions for any single packet index.
pub(crate) const MAX_SEGMENTS_PER_PACKET: usize = 32;

/// Upstream reference default scheme (`anytls/padding/padding.go`).
pub(crate) const DEFAULT_PADDING_SCHEME: &[u8] = b"stop=8\n\
0=30-30\n\
1=100-400\n\
2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n\
3=9-9,500-1000\n\
4=500-1000\n\
5=500-1000\n\
6=500-1000\n\
7=500-1000";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PaddingSegment {
    /// Emit one chunk of length sampled uniformly in `min..=max` (note:
    /// upstream `rand.Int(max - min) + min` samples `[min, max)` when
    /// `max > min`, and `min` when `min == max`; matched identically here).
    Range { min: u16, max: u16 },
    /// `c`: stop processing remaining segments of this packet if all payload
    /// bytes have already been emitted.
    CheckMark,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PaddingScheme {
    stop: u32,
    md5: String,
    #[cfg(feature = "server")]
    raw: Box<[u8]>,
    packets: Box<[Box<[PaddingSegment]>]>,
}

impl Default for PaddingScheme {
    fn default() -> Self {
        Self::parse(DEFAULT_PADDING_SCHEME).expect("default AnyTLS padding scheme is valid")
    }
}

impl PaddingScheme {
    pub(crate) fn parse(raw: &[u8]) -> Result<Self, String> {
        if raw.is_empty() {
            return Err("AnyTLS padding-scheme must not be empty".into());
        }
        if raw.len() > MAX_PADDING_SCHEME_BYTES {
            return Err(format!(
                "AnyTLS padding-scheme exceeds {MAX_PADDING_SCHEME_BYTES} bytes"
            ));
        }
        let text = std::str::from_utf8(raw)
            .map_err(|_| "AnyTLS padding-scheme must be valid UTF-8".to_string())?;

        let mut stop: Option<u32> = None;
        let mut raw_entries: Vec<(u32, &str)> = Vec::new();
        let mut any_kv = false;

        for line in text.split('\n') {
            let line = line.strip_suffix('\r').unwrap_or(line);
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            any_kv = true;
            let key = key.trim();
            let value = value.trim();
            if key == "stop" {
                let parsed = value
                    .parse::<u32>()
                    .map_err(|_| format!("invalid AnyTLS padding-scheme stop '{value}'"))?;
                if parsed > MAX_PADDING_STOP {
                    return Err(format!(
                        "AnyTLS padding-scheme stop {parsed} exceeds maximum {MAX_PADDING_STOP}"
                    ));
                }
                stop = Some(parsed);
            } else if let Ok(pkt) = key.parse::<u32>() {
                raw_entries.push((pkt, value));
            }
        }

        if !any_kv {
            return Err("AnyTLS padding-scheme contains no key=value rules".into());
        }
        let stop = stop.ok_or_else(|| "AnyTLS padding-scheme is missing 'stop=<N>'".to_string())?;

        let mut packets: Vec<Box<[PaddingSegment]>> = vec![Box::new([]); stop as usize];
        for (pkt, spec) in raw_entries {
            let Some(slot) = packets.get_mut(pkt as usize) else {
                continue;
            };
            let mut segments = Vec::new();
            for token in spec.split(',') {
                let token = token.trim();
                if token.is_empty() {
                    continue;
                }
                if segments.len() >= MAX_SEGMENTS_PER_PACKET {
                    return Err(format!(
                        "AnyTLS padding-scheme packet {pkt} exceeds {MAX_SEGMENTS_PER_PACKET} segments"
                    ));
                }
                if token == "c" {
                    segments.push(PaddingSegment::CheckMark);
                    continue;
                }
                let Some((left, right)) = token.split_once('-') else {
                    return Err(format!(
                        "invalid AnyTLS padding-scheme segment '{token}' on packet {pkt}"
                    ));
                };
                let a = left.trim().parse::<u16>().map_err(|_| {
                    format!("invalid AnyTLS padding-scheme size '{left}' on packet {pkt}")
                })?;
                let b = right.trim().parse::<u16>().map_err(|_| {
                    format!("invalid AnyTLS padding-scheme size '{right}' on packet {pkt}")
                })?;
                let (min, max) = (a.min(b), a.max(b));
                if min == 0 {
                    return Err(format!(
                        "AnyTLS padding-scheme size must be >= 1 on packet {pkt}"
                    ));
                }
                segments.push(PaddingSegment::Range { min, max });
            }
            if pkt == 0
                && segments
                    .iter()
                    .any(|seg| matches!(seg, PaddingSegment::CheckMark))
            {
                return Err("AnyTLS padding-scheme packet 0 cannot use check mark 'c'".into());
            }
            *slot = segments.into_boxed_slice();
        }

        Ok(Self {
            stop,
            md5: format!("{:032x}", u128::from_be_bytes(Md5::digest(raw).into())),
            #[cfg(feature = "server")]
            raw: raw.into(),
            packets: packets.into_boxed_slice(),
        })
    }

    pub(crate) fn stop(&self) -> u32 {
        self.stop
    }

    pub(crate) fn md5_str(&self) -> &str {
        &self.md5
    }

    #[cfg(feature = "server")]
    pub(crate) fn raw_bytes(&self) -> &[u8] {
        &self.raw
    }

    /// Samples `padding0` length for the initial authentication packet (`pkt == 0`).
    pub(crate) fn sample_padding0(&self) -> u16 {
        let Some(segments) = self.packets.first() else {
            return 0;
        };
        let mut rng = rand::rng();
        for seg in segments.iter() {
            if let PaddingSegment::Range { min, max } = *seg {
                return sample_range(&mut rng, min, max);
            }
        }
        0
    }

    /// Appends sampled actions for `pkt` (`1..stop`) into `out`.
    pub(crate) fn sample_packet_plan(&self, pkt: u32, out: &mut Vec<PlannedAction>) {
        out.clear();
        let Some(segments) = self.packets.get(pkt as usize) else {
            return;
        };
        if segments.is_empty() {
            return;
        }
        let mut rng = rand::rng();
        out.reserve(segments.len());
        for &seg in segments.iter() {
            match seg {
                PaddingSegment::CheckMark => out.push(PlannedAction::CheckMark),
                PaddingSegment::Range { min, max } => {
                    out.push(PlannedAction::Chunk(usize::from(sample_range(
                        &mut rng, min, max,
                    ))));
                }
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PlannedAction {
    Chunk(usize),
    CheckMark,
}

fn sample_range(rng: &mut impl Rng, min: u16, max: u16) -> u16 {
    if min >= max {
        min
    } else {
        // Matches upstream `rand.Int(max - min) + min` (`[min, max)`).
        rng.random_range(min..max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_scheme_md5_and_rules_match_upstream_reference() {
        let scheme = PaddingScheme::default();
        // Verified against `md5.Sum(defaultPaddingScheme)` in `anytls-go/proxy/padding/padding.go`.
        assert_eq!(scheme.md5_str(), "75cff2ad89aadf5e257059ee571ebe11");
        assert_eq!(scheme.stop(), 8);
        assert_eq!(scheme.sample_padding0(), 30);

        let mut plan = Vec::new();
        scheme.sample_packet_plan(2, &mut plan);
        assert_eq!(plan.len(), 9);
        assert!(matches!(plan[0], PlannedAction::Chunk(n) if (400..500).contains(&n)));
        assert_eq!(plan[1], PlannedAction::CheckMark);
        assert!(matches!(plan[2], PlannedAction::Chunk(n) if (500..1000).contains(&n)));
    }

    #[test]
    fn rejects_unbounded_or_malformed_server_pushed_schemes() {
        assert!(PaddingScheme::parse(b"").is_err());
        assert!(PaddingScheme::parse(b"0=30-30").is_err(), "missing stop");
        assert!(
            PaddingScheme::parse(b"stop=65\n0=30-30").is_err(),
            "stop > 64"
        );
        assert!(
            PaddingScheme::parse(b"stop=2\n0=0-10").is_err(),
            "zero min size"
        );
        assert!(
            PaddingScheme::parse(b"stop=2\n1=100-70000").is_err(),
            "exceeds u16::MAX"
        );
        assert!(
            PaddingScheme::parse(b"stop=2\n0=c").is_err(),
            "packet 0 check mark"
        );
        let too_many_segments = format!("stop=2\n1={}", vec!["10-20"; 33].join(","));
        assert!(PaddingScheme::parse(too_many_segments.as_bytes()).is_err());
    }
}
