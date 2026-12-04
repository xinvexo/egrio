//! `cargo xtask bench-compare <baseline.json> <candidate.json>`: the
//! same-host gate for the Core's throughput benchmarks. Every candidate
//! scenario keeps at
//! least 90 % of its baseline, and the packet benchmark's aggregate
//! download and upload stay at or above the single-flow rows. The result
//! is printed as JSON; the exit status is 0 when it passes, 1 for a
//! regression and 2 for reports that cannot be compared.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const MINIMUM_RATIO: f64 = 0.9;
const PACKET_HARNESS: &str = "egrio-core e2e_packet_throughput";

pub fn run(args: &[String]) -> ExitCode {
    let [baseline, candidate] = args else {
        eprintln!("usage: cargo xtask bench-compare <baseline.json> <candidate.json>");
        return ExitCode::from(2);
    };
    let read =
        |path: &String| super::read_text(Path::new(path)).and_then(|text| parse(&text, path));
    let (baseline, candidate) = match (read(baseline), read(candidate)) {
        (Ok(baseline), Ok(candidate)) => (baseline, candidate),
        (Err(error), _) | (_, Err(error)) => {
            eprintln!("{error}");
            return ExitCode::from(2);
        }
    };
    let result = compare(&baseline, &candidate, MINIMUM_RATIO);
    println!(
        "{}",
        serde_json::to_string_pretty(&result).unwrap_or_default()
    );
    ExitCode::from(match (result.comparable, result.passed) {
        (false, _) => 2,
        (true, false) => 1,
        (true, true) => 0,
    })
}

/// A throughput report: what produced it and its scenarios by name.
#[derive(Debug)]
pub struct Report {
    harness: String,
    os: String,
    arch: String,
    data_plane: Option<String>,
    packet: Option<PacketSettings>,
    scenarios: BTreeMap<String, Scenario>,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
struct PacketSettings {
    measurement_version: Option<u64>,
    queues: Option<u64>,
    core_workers: Option<u64>,
}

#[derive(Debug, Clone)]
struct Scenario {
    bytes: f64,
    flows: Option<f64>,
    mib_per_s: f64,
}

#[derive(Debug, Serialize)]
pub struct Comparison {
    comparable: bool,
    passed: bool,
    minimum_ratio: f64,
    errors: Vec<String>,
    scenarios: Vec<Row>,
    regressions: Vec<Regression>,
}

#[derive(Debug, Clone, Serialize)]
struct Row {
    scenario: String,
    baseline_mib_per_s: f64,
    candidate_mib_per_s: f64,
    ratio: f64,
    minimum_ratio: f64,
}

#[derive(Debug, Serialize)]
struct Regression {
    kind: &'static str,
    #[serde(flatten)]
    row: Row,
}

fn text(value: &Value, label: &str) -> Result<String, String> {
    value
        .as_str()
        .filter(|text| !text.trim().is_empty())
        .map(String::from)
        .ok_or_else(|| format!("{label} must be a non-empty string"))
}

fn positive(value: &Value, label: &str) -> Result<f64, String> {
    value
        .as_f64()
        .filter(|number| number.is_finite() && *number > 0.0)
        .ok_or_else(|| format!("{label} must be a positive finite number"))
}

pub fn parse(source: &str, label: &str) -> Result<Report, String> {
    let source = source.strip_prefix('\u{feff}').unwrap_or(source);
    let report: Value = serde_json::from_str(source)
        .map_err(|error| format!("{label} is not valid JSON: {error}"))?;
    if !report.is_object() {
        return Err(format!("{label} must be a JSON object"));
    }
    let data_plane = match &report["data_plane"] {
        Value::Null => None,
        value => Some(text(value, &format!("{label}.data_plane"))?),
    };
    let rows = report["scenarios"]
        .as_array()
        .filter(|rows| !rows.is_empty())
        .ok_or_else(|| format!("{label}.scenarios must be a non-empty array"))?;
    let mut seen = std::collections::HashSet::new();
    let mut scenarios = BTreeMap::new();
    for (index, row) in rows.iter().enumerate() {
        if !row.is_object() {
            return Err(format!("{label}.scenarios[{index}] must be an object"));
        }
        let name = text(
            &row["scenario"],
            &format!("{label}.scenarios[{index}].scenario"),
        )?;
        if !seen.insert(name.clone()) {
            return Err(format!("{label} contains duplicate scenario '{name}'"));
        }
        // `e2e_throughput` also emits burst-exchange and connection-setup
        // latency rows alongside its byte-throughput rows; validate their
        // required fields while keeping `scenarios` in MiB/s units.
        if row["bytes"].is_null() && row["mib_per_s"].is_null() {
            if !row["exchanges_per_s"].is_null() {
                positive(&row["sessions"], &format!("{label}.{name}.sessions"))?;
                positive(&row["rounds"], &format!("{label}.{name}.rounds"))?;
                positive(&row["seconds"], &format!("{label}.{name}.seconds"))?;
                positive(
                    &row["exchanges_per_s"],
                    &format!("{label}.{name}.exchanges_per_s"),
                )?;
                continue;
            }
            if !row["handshake_p50_micros"].is_null() {
                positive(&row["connections"], &format!("{label}.{name}.connections"))?;
                positive(&row["at_once"], &format!("{label}.{name}.at_once"))?;
                positive(
                    &row["handshake_p50_micros"],
                    &format!("{label}.{name}.handshake_p50_micros"),
                )?;
                positive(
                    &row["first_byte_p50_micros"],
                    &format!("{label}.{name}.first_byte_p50_micros"),
                )?;
                continue;
            }
        }
        positive(&row["seconds"], &format!("{label}.{name}.seconds"))?;
        let scenario = Scenario {
            bytes: positive(&row["bytes"], &format!("{label}.{name}.bytes"))?,
            flows: match &row["flows"] {
                Value::Null => None,
                value => Some(positive(value, &format!("{label}.{name}.flows"))?),
            },
            mib_per_s: positive(&row["mib_per_s"], &format!("{label}.{name}.mib_per_s"))?,
        };
        scenarios.insert(name, scenario);
    }
    if scenarios.is_empty() {
        return Err(format!(
            "{label}.scenarios must contain at least one byte-throughput scenario"
        ));
    }
    let harness = text(&report["harness"], &format!("{label}.harness"))?;
    let packet = if harness == PACKET_HARNESS {
        Some(PacketSettings::deserialize(&report).map_err(|error| format!("{label}: {error}"))?)
    } else {
        None
    };
    Ok(Report {
        harness,
        os: text(&report["os"], &format!("{label}.os"))?,
        arch: text(&report["arch"], &format!("{label}.arch"))?,
        data_plane,
        packet,
        scenarios,
    })
}

fn incomparable(minimum_ratio: f64, errors: Vec<String>) -> Comparison {
    Comparison {
        comparable: false,
        passed: false,
        minimum_ratio,
        errors,
        scenarios: Vec::new(),
        regressions: Vec::new(),
    }
}

fn shown<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_default()
}

pub fn compare(baseline: &Report, candidate: &Report, minimum_ratio: f64) -> Comparison {
    let mut errors = Vec::new();
    for (field, before, after) in [
        ("harness", Some(&baseline.harness), Some(&candidate.harness)),
        ("os", Some(&baseline.os), Some(&candidate.os)),
        ("arch", Some(&baseline.arch), Some(&candidate.arch)),
        (
            "data_plane",
            baseline.data_plane.as_ref(),
            candidate.data_plane.as_ref(),
        ),
    ] {
        if before != after {
            errors.push(format!(
                "{field} differs: baseline={}, candidate={}",
                shown(&before),
                shown(&after)
            ));
        }
    }
    if baseline.packet != candidate.packet {
        errors.push(format!(
            "packet measurement settings differ: baseline={}, candidate={}",
            shown(&baseline.packet),
            shown(&candidate.packet)
        ));
    }
    let names: Vec<&String> = baseline.scenarios.keys().collect();
    let candidate_names: Vec<&String> = candidate.scenarios.keys().collect();
    if names != candidate_names {
        errors.push(format!(
            "scenario sets differ: baseline={}, candidate={}",
            names
                .iter()
                .map(|name| name.as_str())
                .collect::<Vec<_>>()
                .join(","),
            candidate_names
                .iter()
                .map(|name| name.as_str())
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    if !errors.is_empty() {
        return incomparable(minimum_ratio, errors);
    }
    let mut scenarios = Vec::new();
    let mut regressions = Vec::new();
    for name in names {
        let (before, after) = (&baseline.scenarios[name], &candidate.scenarios[name]);
        if before.bytes != after.bytes {
            errors.push(format!(
                "{name}.bytes differs: baseline={}, candidate={}",
                before.bytes, after.bytes
            ));
        }
        if before.flows != after.flows {
            errors.push(format!(
                "{name}.flows differs: baseline={}, candidate={}",
                shown(&before.flows),
                shown(&after.flows)
            ));
        }
        let row = Row {
            scenario: name.clone(),
            baseline_mib_per_s: before.mib_per_s,
            candidate_mib_per_s: after.mib_per_s,
            ratio: after.mib_per_s / before.mib_per_s,
            minimum_ratio,
        };
        if row.ratio < minimum_ratio {
            regressions.push(Regression {
                kind: "throughput",
                row: row.clone(),
            });
        }
        scenarios.push(row);
    }
    if !errors.is_empty() {
        return incomparable(minimum_ratio, errors);
    }
    regressions.extend(packet_scaling(candidate));
    Comparison {
        comparable: true,
        passed: regressions.is_empty(),
        minimum_ratio,
        errors,
        scenarios,
        regressions,
    }
}

/// The packet benchmark's aggregate rows that move less than its single
/// flow does.
fn packet_scaling(candidate: &Report) -> Vec<Regression> {
    if candidate.harness != PACKET_HARNESS {
        return Vec::new();
    }
    let mut regressions = Vec::new();
    for direction in ["download", "upload"] {
        let mut rows: Vec<(&String, &Scenario)> = candidate
            .scenarios
            .iter()
            .filter(|(name, _)| name.starts_with(&format!("{direction}-")))
            .collect();
        rows.sort_by(|left, right| {
            left.1
                .flows
                .unwrap_or(0.0)
                .total_cmp(&right.1.flows.unwrap_or(0.0))
        });
        let single = rows
            .iter()
            .find(|(_, scenario)| scenario.flows == Some(1.0));
        if let Some((_, single)) = single {
            for (name, aggregate) in &rows {
                if aggregate.flows.unwrap_or(0.0) > 1.0 && aggregate.mib_per_s < single.mib_per_s {
                    regressions.push(Regression {
                        kind: "packet-scaling",
                        row: Row {
                            scenario: (*name).clone(),
                            baseline_mib_per_s: single.mib_per_s,
                            candidate_mib_per_s: aggregate.mib_per_s,
                            ratio: aggregate.mib_per_s / single.mib_per_s,
                            minimum_ratio: 1.0,
                        },
                    });
                }
            }
        }
    }
    regressions
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn report(scenarios: Vec<Value>, os: &str, harness: &str, data_plane: Option<&str>) -> String {
        let mut report =
            json!({ "harness": harness, "os": os, "arch": "x86_64", "scenarios": scenarios });
        if let Some(data_plane) = data_plane {
            report["data_plane"] = json!(data_plane);
        }
        report.to_string()
    }

    fn plain(scenarios: Vec<Value>) -> Report {
        parse(
            &report(scenarios, "windows", "egrio-core e2e_throughput", None),
            "report",
        )
        .unwrap()
    }

    fn scenario(name: &str, mib_per_s: f64, bytes: f64, flows: Option<f64>) -> Value {
        let mut row =
            json!({ "scenario": name, "bytes": bytes, "seconds": 1, "mib_per_s": mib_per_s });
        if let Some(flows) = flows {
            row["flows"] = json!(flows);
        }
        row
    }

    #[test]
    fn the_ninety_percent_boundary_passes_and_below_it_regresses() {
        let baseline = plain(vec![scenario("http-upload", 100.0, 1024.0, None)]);
        let at = plain(vec![scenario("http-upload", 90.0, 1024.0, None)]);
        assert!(compare(&baseline, &at, MINIMUM_RATIO).passed);
        let below = plain(vec![scenario("http-upload", 89.9, 1024.0, None)]);
        let result = compare(&baseline, &below, MINIMUM_RATIO);
        assert!(!result.passed);
        assert_eq!(result.regressions[0].kind, "throughput");
    }

    #[test]
    fn scenarios_compare_by_name_whatever_their_order() {
        let baseline = plain(vec![
            scenario("a", 100.0, 1024.0, None),
            scenario("b", 200.0, 1024.0, None),
        ]);
        let candidate = plain(vec![
            scenario("b", 200.0, 1024.0, None),
            scenario("a", 100.0, 1024.0, None),
        ]);
        assert!(compare(&baseline, &candidate, MINIMUM_RATIO).passed);
    }

    #[test]
    fn other_metadata_or_workloads_are_incomparable() {
        let baseline = plain(vec![scenario("a", 100.0, 1024.0, None)]);
        let other_os = parse(
            &report(
                vec![scenario("a", 100.0, 1024.0, None)],
                "linux",
                "egrio-core e2e_throughput",
                None,
            ),
            "report",
        )
        .unwrap();
        assert!(!compare(&baseline, &other_os, MINIMUM_RATIO).comparable);
        let other_bytes = plain(vec![scenario("a", 100.0, 2048.0, None)]);
        assert!(!compare(&baseline, &other_bytes, MINIMUM_RATIO).comparable);
    }

    #[test]
    fn packet_reports_require_the_same_measurement_and_executor_settings() {
        let source = json!({
            "harness": PACKET_HARNESS, "os": "macos", "arch": "aarch64",
            "measurement_version": 2, "queues": 4, "core_workers": 1,
            "scenarios": [scenario("upload-1flow", 100.0, 1024.0, Some(1.0))]
        });
        let baseline = parse(&source.to_string(), "base").unwrap();
        assert!(compare(&baseline, &baseline, MINIMUM_RATIO).passed);
        for field in ["measurement_version", "queues", "core_workers"] {
            let mut other = source.clone();
            other[field] = json!(0);
            let changed = parse(&other.to_string(), "changed").unwrap();
            assert!(!compare(&baseline, &changed, MINIMUM_RATIO).comparable);
            other.as_object_mut().unwrap().remove(field);
            let missing = parse(&other.to_string(), "missing").unwrap();
            assert!(!compare(&baseline, &missing, MINIMUM_RATIO).comparable);
        }
    }

    #[test]
    fn duplicate_and_missing_scenarios_are_refused() {
        let duplicate = report(
            vec![
                scenario("a", 100.0, 1024.0, None),
                scenario("a", 100.0, 1024.0, None),
            ],
            "windows",
            "egrio-core e2e_throughput",
            None,
        );
        assert!(parse(&duplicate, "report")
            .unwrap_err()
            .contains("duplicate scenario"));
        let baseline = plain(vec![
            scenario("a", 100.0, 1024.0, None),
            scenario("b", 100.0, 1024.0, None),
        ]);
        let candidate = plain(vec![scenario("a", 100.0, 1024.0, None)]);
        assert!(!compare(&baseline, &candidate, MINIMUM_RATIO).comparable);
    }

    #[test]
    fn a_packet_aggregate_below_its_single_flow_regresses() {
        let rows = vec![
            scenario("download-1flow", 100.0, 1024.0, Some(1.0)),
            scenario("download-4flow", 85.0, 4096.0, Some(4.0)),
            scenario("download-8flow", 120.0, 8192.0, Some(8.0)),
            scenario("upload-1flow", 80.0, 1024.0, Some(1.0)),
            scenario("upload-8flow", 160.0, 8192.0, Some(8.0)),
        ];
        let text = report(rows, "windows", PACKET_HARNESS, Some("netstack"));
        let (baseline, candidate) = (parse(&text, "a").unwrap(), parse(&text, "b").unwrap());
        let result = compare(&baseline, &candidate, MINIMUM_RATIO);
        assert!(!result.passed);
        assert_eq!(result.regressions.len(), 1);
        assert_eq!(result.regressions[0].kind, "packet-scaling");
        assert_eq!(result.regressions[0].row.scenario, "download-4flow");
    }

    #[test]
    fn a_byte_order_mark_is_skipped() {
        let text = format!(
            "\u{feff}{}",
            report(
                vec![scenario("a", 100.0, 1024.0, None)],
                "windows",
                "egrio-core e2e_throughput",
                None
            )
        );
        assert_eq!(
            parse(&text, "report").unwrap().harness,
            "egrio-core e2e_throughput"
        );
    }

    #[test]
    fn e2e_throughput_burst_and_setup_rows_parse_alongside_byte_scenarios() {
        let rows = vec![
            scenario("socks5-download", 4200.0, 268_435_456.0, None),
            json!({
                "scenario": "socks5-bursts",
                "sessions": 64,
                "rounds": 64,
                "seconds": 0.088,
                "exchanges_per_s": 46500
            }),
            json!({
                "scenario": "socks5-setup-one-at-a-time",
                "connections": 400,
                "at_once": 1,
                "handshake_p50_micros": 135,
                "handshake_p99_micros": 250,
                "first_byte_p50_micros": 180,
                "first_byte_p99_micros": 340,
                "first_byte_max_micros": 550
            }),
        ];
        let parsed = plain(rows);
        assert_eq!(parsed.scenarios.len(), 1);
        assert!(compare(&parsed, &parsed, MINIMUM_RATIO).passed);
    }
}
