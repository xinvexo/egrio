use super::*;
use std::mem::MaybeUninit;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6};

const CONTEXT: u64 = 7;
const SUCCESS: u32 = 0;
const ERROR: u32 = 1;
const DESCRIPTION: u32 = 10003;
const CONTINUATION: u16 = 2;
const TCP_KERNEL: u32 = 2;
const TCP_USERLAND: u32 = 3;
const UDP_KERNEL: u32 = 4;
const UDP_USERLAND: u32 = 5;

// Sanitized shape of the messages on the statistics control socket. The
// offsets are the private ones recorded beside statistics_scan.c, independent
// of Rust's bridge structures.
fn message(context: u64, kind: u32, flags: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(context.to_ne_bytes());
    bytes.extend(kind.to_ne_bytes());
    bytes.extend(((16 + body.len()) as u16).to_ne_bytes());
    bytes.extend(flags.to_ne_bytes());
    bytes.extend(body);
    bytes
}
fn success(context: u64, more: bool) -> Vec<u8> {
    message(context, SUCCESS, if more { CONTINUATION } else { 0 }, &[])
}

/// The address as the kernel writes it: a `sockaddr_in` or `sockaddr_in6`,
/// or nothing while the socket has none.
fn address(endpoint: Option<SocketAddr>) -> [u8; 28] {
    let mut bytes = [0; 28];
    match endpoint {
        Some(SocketAddr::V4(v4)) => {
            bytes[..2].copy_from_slice(&[16, 2]);
            bytes[2..4].copy_from_slice(&v4.port().to_be_bytes());
            bytes[4..8].copy_from_slice(&v4.ip().octets());
        }
        Some(SocketAddr::V6(v6)) => {
            bytes[..2].copy_from_slice(&[28, 30]);
            bytes[2..4].copy_from_slice(&v6.port().to_be_bytes());
            bytes[8..24].copy_from_slice(&v6.ip().octets());
            bytes[24..].copy_from_slice(&v6.scope_id().to_ne_bytes());
        }
        None => {}
    }
    bytes
}

#[derive(Clone)]
struct Flow {
    provider: u32,
    /// PID and unique identifier.
    owner: (u32, u64),
    effective: (u32, u64),
    local: Option<SocketAddr>,
    remote: Option<SocketAddr>,
}

/// A flow that 1003 owns and that works for 993, from port 54123.
fn flow(provider: u32, v6: bool) -> Flow {
    let (local, remote) = if v6 {
        (
            "[fd00:6572:6769:6f00::2]:54123",
            "[fd11:5ca1:ab1e:1::c612:2d8c]:443",
        )
    } else {
        ("10.255.255.1:54123", "198.18.55.239:443")
    };
    Flow {
        provider,
        owner: (1003, 91003),
        effective: (993, 90993),
        local: Some(local.parse().unwrap()),
        remote: Some(remote.parse().unwrap()),
    }
}

fn description(flow: &Flow) -> Vec<u8> {
    let tcp = matches!(flow.provider, TCP_KERNEL | TCP_USERLAND);
    // The descriptors of macOS 14: longer than the part that is read.
    let mut data = vec![0; if tcp { 344 } else { 280 }];
    let (owner_pid, effective_pid, local) = if tcp { (116, 120, 124) } else { (128, 196, 56) };
    data[..8].copy_from_slice(&flow.owner.1.to_ne_bytes());
    data[8..16].copy_from_slice(&flow.effective.1.to_ne_bytes());
    data[owner_pid..owner_pid + 4].copy_from_slice(&flow.owner.0.to_ne_bytes());
    data[effective_pid..effective_pid + 4].copy_from_slice(&flow.effective.0.to_ne_bytes());
    data[local..local + 28].copy_from_slice(&address(flow.local));
    data[local + 28..local + 56].copy_from_slice(&address(flow.remote));
    let mut body = vec![0; 16]; // Source reference and event flags.
    body.extend(flow.provider.to_ne_bytes());
    body.extend([0; 4]);
    body.extend(data);
    message(0, DESCRIPTION, 0, &body)
}

struct Parsed {
    /// 1 at the reply that ends the request, 0 before it, -1 on a failure.
    result: i32,
    more: bool,
    report: ffi::RawReport,
    rows: Vec<ffi::RawFlowRow>,
}

fn parse(bytes: &[u8], capacity: usize) -> Parsed {
    let queries = [6, 17].map(|protocol| ffi::RawQuery {
        protocol,
        local_port: 54123,
        reserved: 0,
    });
    let mut rows = Vec::<MaybeUninit<ffi::RawFlowRow>>::with_capacity(capacity);
    let mut count = 0;
    let mut more = 0;
    let mut report = ffi::RawReport::default();
    let result = unsafe {
        let result = ffi::egrio_parse_statistics(
            bytes.as_ptr(),
            bytes.len(),
            CONTEXT,
            queries.as_ptr(),
            queries.len() as u32,
            rows.as_mut_ptr().cast(),
            capacity as u32,
            &mut count,
            &mut more,
            &mut report,
        );
        assert!(count as usize <= capacity);
        rows.set_len(count as usize);
        result
    };
    Parsed {
        result,
        more: more != 0,
        report,
        rows: rows
            .into_iter()
            .map(|row| unsafe { row.assume_init() })
            .collect(),
    }
}

fn endpoint(raw: &ffi::RawEndpoint) -> SocketAddr {
    match raw.family {
        4 => SocketAddr::new(
            IpAddr::V4(Ipv4Addr::from(
                <[u8; 4]>::try_from(&raw.address[..4]).unwrap(),
            )),
            raw.port,
        ),
        6 => SocketAddr::V6(SocketAddrV6::new(
            raw.address.into(),
            raw.port,
            0,
            raw.scope_id,
        )),
        family => panic!("address family {family}"),
    }
}

#[test]
fn a_flow_names_its_owner_and_the_process_it_works_for() {
    for provider in [TCP_KERNEL, TCP_USERLAND, UDP_KERNEL, UDP_USERLAND] {
        for v6 in [false, true] {
            let flow = flow(provider, v6);
            let parsed = parse(&description(&flow), 2);
            assert_eq!((parsed.result, parsed.report.flags), (0, 0));
            let [row] = &parsed.rows[..] else {
                panic!("{} rows", parsed.rows.len())
            };
            let tcp = matches!(provider, TCP_KERNEL | TCP_USERLAND);
            assert_eq!(row.protocol, if tcp { 6 } else { 17 });
            assert_eq!(
                row.userland != 0,
                matches!(provider, TCP_USERLAND | UDP_USERLAND)
            );
            assert_eq!((row.owner_pid, row.owner_unique_id), flow.owner);
            assert_eq!((row.effective_pid, row.effective_unique_id), flow.effective);
            assert_eq!(Some(endpoint(&row.local)), flow.local);
            assert_eq!(Some(endpoint(&row.remote)), flow.remote);
        }
    }
}

#[test]
fn a_flow_that_works_for_its_owner_names_it_again_or_nobody() {
    for effective in [(1003, 91003), (0, 0)] {
        let flow = Flow {
            effective,
            ..flow(TCP_KERNEL, false)
        };
        let parsed = parse(&description(&flow), 1);
        let [row] = &parsed.rows[..] else {
            panic!("{} rows", parsed.rows.len())
        };
        assert_eq!((row.effective_pid, row.effective_unique_id), flow.owner);
    }
}

#[test]
fn only_flows_of_the_requested_ports_with_the_endpoints_they_need_are_read() {
    let other_port = Flow {
        local: Some("10.255.255.1:54124".parse().unwrap()),
        ..flow(TCP_KERNEL, false)
    };
    let unbound = Flow {
        local: None,
        ..flow(UDP_KERNEL, false)
    };
    let userland_without_remote = Flow {
        remote: None,
        ..flow(UDP_USERLAND, false)
    };
    let kernel_owner = Flow {
        owner: (0, 0),
        ..flow(TCP_KERNEL, false)
    };
    for skipped in [other_port, unbound, userland_without_remote, kernel_owner] {
        let parsed = parse(&description(&skipped), 1);
        assert_eq!((parsed.result, parsed.report.flags), (0, 0));
        assert!(parsed.rows.is_empty());
    }
    // An unconnected socket has only its own end.
    let unconnected = Flow {
        remote: None,
        ..flow(UDP_KERNEL, false)
    };
    let parsed = parse(&description(&unconnected), 1);
    assert_eq!(parsed.rows.len(), 1);
    assert_eq!(parsed.rows[0].remote.port, 0);
}

#[test]
fn a_request_ends_at_its_own_reply_and_says_whether_flows_are_left() {
    let flows = [flow(TCP_KERNEL, false), flow(UDP_USERLAND, true)].map(|flow| description(&flow));
    // Descriptions arrive several to a datagram; the reply to another
    // request, a removed source and a provider that is not read are passed.
    let mut datagram = flows.concat();
    datagram.extend(success(CONTEXT + 1, true));
    datagram.extend(message(0, 10002, 0, &[0; 8]));
    datagram.extend(description(&flow(9, false)));
    let parsed = parse(&datagram, 4);
    assert_eq!((parsed.result, parsed.report.flags), (0, 0));
    assert_eq!(parsed.rows.len(), 2);
    for more in [false, true] {
        let mut ended = datagram.clone();
        ended.extend(success(CONTEXT, more));
        let parsed = parse(&ended, 4);
        assert_eq!((parsed.result, parsed.more), (1, more));
        assert_eq!(parsed.rows.len(), 2);
    }
}

#[test]
fn truncated_messages_and_the_kernels_errors_are_rejected() {
    let good = description(&flow(TCP_KERNEL, false));
    let mut short_header = success(CONTEXT, false);
    short_header.truncate(15);
    let mut length_below_header = success(CONTEXT, false);
    length_below_header[12..14].copy_from_slice(&15_u16.to_ne_bytes());
    let mut length_past_datagram = good.clone();
    length_past_datagram.pop();
    let description_prefix = message(0, DESCRIPTION, 0, &[0; 23]);
    // A descriptor that ends before the endpoints of its flow.
    let short_tcp = message(0, DESCRIPTION, 0, &good[16..16 + 24 + 179]);
    let mut short_udp = description(&flow(UDP_KERNEL, false));
    short_udp.truncate(16 + 24 + 199);
    short_udp[12..14].copy_from_slice(&((16 + 24 + 199) as u16).to_ne_bytes());
    let mut error = message(CONTEXT, ERROR, 0, &1_u32.to_ne_bytes());
    error.extend([0; 4]);
    for bytes in [
        short_header,
        length_below_header,
        length_past_datagram,
        description_prefix,
        short_tcp,
        short_udp,
        error,
    ] {
        let parsed = parse(&bytes, 2);
        assert_eq!(parsed.result, -1);
        assert_ne!(parsed.report.flags & ffi::SYSCALL_ERROR, 0);
    }
}

#[test]
fn row_capacity_is_a_hard_bound() {
    let one = description(&flow(TCP_KERNEL, false));
    let parsed = parse(&[one.clone(), one].concat(), 1);
    assert_eq!(parsed.rows.len(), 1);
    assert_eq!(parsed.result, -1);
    assert_ne!(parsed.report.flags & ffi::LIMIT_CANDIDATES, 0);
}

/// One poll of the running kernel for the flows of `ports`.
fn poll(ports: &[(FlowProtocol, u16)]) -> Vec<ffi::RawFlowRow> {
    let mut queries = ports
        .iter()
        .map(|&(protocol, local_port)| ffi::RawQuery {
            protocol: match protocol {
                FlowProtocol::Tcp => 6,
                FlowProtocol::Udp => 17,
            },
            local_port,
            reserved: 0,
        })
        .collect::<Vec<_>>();
    queries.sort_unstable_by_key(|query| (query.protocol, query.local_port));
    let mut rows = Vec::<MaybeUninit<ffi::RawFlowRow>>::with_capacity(ffi::MAX_CANDIDATES);
    let mut bytes = vec![0_u8; ffi::STATISTICS_DATAGRAM];
    let mut count = 0;
    let mut report = ffi::RawReport::default();
    unsafe {
        let result = ffi::egrio_macos_poll_statistics(
            queries.as_ptr(),
            queries.len() as u32,
            rows.as_mut_ptr().cast(),
            bytes.as_mut_ptr(),
            &mut count,
            &mut report,
            u64::MAX,
            None,
            std::ptr::null_mut(),
        );
        assert_eq!((result, report.flags), (0, 0));
        rows.set_len(count as usize);
    }
    rows.into_iter()
        .map(|row| unsafe { row.assume_init() })
        .collect()
}

/// A listener in another process of this user, and a connection to it.
fn connection_to_another_process() -> (std::process::Child, std::net::TcpStream) {
    for _ in 0..20 {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut listener = std::process::Command::new("/usr/bin/nc")
            .args(["-l", "127.0.0.1", &port.to_string()])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        for _ in 0..200 {
            if let Ok(stream) = std::net::TcpStream::connect(("127.0.0.1", port)) {
                return (listener, stream);
            }
            if listener.try_wait().unwrap().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let _ = listener.kill();
        let _ = listener.wait();
    }
    panic!("no listener in another process");
}

#[test]
fn live_statistics_show_this_and_another_process_what_their_descriptors_show() {
    let (mut other, to_other) = connection_to_another_process();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_server, _) = listener.accept().unwrap();
    let peer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    udp.connect(peer.local_addr().unwrap()).unwrap();
    let own = std::process::id();
    // The other process's end of the connection is the remote one here.
    let expected = [
        (
            FlowProtocol::Tcp,
            tcp.local_addr().unwrap(),
            tcp.peer_addr().unwrap(),
            own,
        ),
        (
            FlowProtocol::Udp,
            udp.local_addr().unwrap(),
            udp.peer_addr().unwrap(),
            own,
        ),
        (
            FlowProtocol::Tcp,
            to_other.peer_addr().unwrap(),
            to_other.local_addr().unwrap(),
            other.id(),
        ),
    ];
    let ports = expected.map(|(protocol, local, ..)| (protocol, local.port()));
    // The accepted end exists in the other process only once it took it.
    let mut rows = Vec::new();
    for _ in 0..200 {
        rows = poll(&ports);
        if rows
            .iter()
            .any(|row| row.owner_pid == other.id() && endpoint(&row.remote) == expected[2].2)
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    let requests = expected.map(|(protocol, local, remote, _)| FlowKey {
        protocol,
        source_ip: local.ip(),
        source_port: local.port(),
        destination_ip: remote.ip(),
        destination_port: remote.port(),
    });
    let sockets = scan(
        Source::Sockets,
        &requests,
        std::time::Duration::from_millis(100),
        &std::sync::atomic::AtomicBool::new(false),
    );
    for (protocol, local, remote, pid) in expected {
        let number = match protocol {
            FlowProtocol::Tcp => 6,
            FlowProtocol::Udp => 17,
        };
        // The private layout holds on the running kernel, for a process that
        // is not the caller too, and a flow that works for its owner says so.
        let row = rows
            .iter()
            .find(|row| {
                row.protocol == number
                    && endpoint(&row.local) == local
                    && row.remote.port != 0
                    && endpoint(&row.remote) == remote
            })
            .unwrap_or_else(|| panic!("no flow {local} -> {remote} in the statistics"));
        assert_eq!(
            (row.userland, row.owner_pid, row.effective_pid),
            (0, pid, pid)
        );
        assert_ne!(row.owner_unique_id, 0);
        assert_eq!(row.owner_unique_id, row.effective_unique_id);
        // A delegation is tied to its socket by the endpoints: the holder's
        // descriptor must report the ones the statistics do.
        assert!(
            sockets.candidates.iter().any(|candidate| {
                candidate.pid == pid
                    && candidate.protocol == protocol
                    && candidate.local_endpoint == local
                    && candidate.remote_endpoint == Some(remote)
            }),
            "no descriptor {local} -> {remote} of {pid}: {sockets:?}"
        );
    }
    // None of them is a userland flow or held for another process.
    let statistics = scan(
        Source::Statistics,
        &requests,
        std::time::Duration::from_millis(100),
        &std::sync::atomic::AtomicBool::new(false),
    );
    assert!(statistics.complete, "{statistics:?}");
    assert!(statistics.candidates.is_empty(), "{statistics:?}");
    assert!(statistics.delegations.is_empty(), "{statistics:?}");
    let _ = other.kill();
    let _ = other.wait();
}
