//! Linux socket ownership from procfs, implementing Core's `FlowScanner`.
//!
//! Sources: proc(5) (`proc_pid_net`, `proc_pid_fd`, `proc_pid_exe`), the
//! kernel's Documentation/networking/proc_net_tcp.txt, and the seq_printf
//! formats in net/ipv4/tcp_ipv4.c, net/ipv4/udp.c, net/ipv6/tcp_ipv6.c and
//! net/ipv6/datagram.c: each endpoint is `%08X:%04X` (IPv4, the raw
//! network-order word) or `%08X%08X%08X%08X:%04X` (IPv6, four raw
//! `s6_addr32` words), ports are host-order, and the socket inode is the
//! tenth column. `/proc/[pid]/fd/*` links read `socket:[inode]`.
//!
//! The view is the reader's network namespace and the processes it may
//! ptrace-read (`PTRACE_MODE_READ_FSCREDS`). Matching follows the macOS
//! scanner: ambiguous, shared or incomplete observations stay unknown.

use egrio_core::{FlowKey, FlowProtocol, FlowScanner, ProcessInfo};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// One socket row of `/proc/net/{tcp,tcp6,udp,udp6}` or `NETLINK_SOCK_DIAG`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct SocketRow {
    pub protocol: FlowProtocol,
    pub local: SocketAddr,
    /// `None` for an unconnected socket (remote port 0).
    pub remote: Option<SocketAddr>,
    pub uid: Option<u32>,
    pub inode: u64,
}

/// Decodes one `%08X…:%04X` endpoint. The address words are the kernel's
/// in-memory network-order words printed as native integers, so the
/// octets are each word's native-endian bytes.
fn endpoint(text: &str) -> Option<SocketAddr> {
    let (address, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |index: usize| -> Option<[u8; 4]> {
        let hex = address.get(index * 8..index * 8 + 8)?;
        Some(u32::from_str_radix(hex, 16).ok()?.to_ne_bytes())
    };
    let ip = match address.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(0)?)),
        32 => {
            let mut octets = [0_u8; 16];
            for index in 0..4 {
                octets[index * 4..index * 4 + 4].copy_from_slice(&word(index)?);
            }
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// Parses one table; malformed rows are skipped. TIME_WAIT and request
/// sockets report inode 0 and own no descriptor.
#[cfg(test)]
pub(crate) fn parse_table(text: &str, protocol: FlowProtocol) -> Vec<SocketRow> {
    parse_table_filtered(text, protocol, None)
}

fn parse_table_filtered(
    text: &str,
    protocol: FlowProtocol,
    wanted_ports: Option<&[u16]>,
) -> Vec<SocketRow> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_ascii_whitespace();
            let local_text = fields.nth(1)?;
            if let Some(ports) = wanted_ports {
                let (_, port_hex) = local_text.split_once(':')?;
                let local_port = u16::from_str_radix(port_hex, 16).ok()?;
                if ports.binary_search(&local_port).is_err() {
                    return None;
                }
            }
            let remote_text = fields.next()?;
            let uid = fields.nth(4)?.parse::<u32>().ok();
            let inode = fields.nth(1)?.parse::<u64>().ok()?;
            if inode == 0 {
                return None;
            }
            let local = endpoint(local_text)?;
            let remote = endpoint(remote_text)?;
            let (local, remote) = unmap(local, remote);
            Some(SocketRow {
                protocol,
                local,
                remote: (remote.port() != 0).then_some(remote),
                uid,
                inode,
            })
        })
        .collect()
}

/// An IPv6 socket talking IPv4 reports IPv4-mapped endpoints. Convert the
/// pair together so a single mapped side never invents a cross-family tuple.
fn unmap(local: SocketAddr, remote: SocketAddr) -> (SocketAddr, SocketAddr) {
    let mapped = |address: SocketAddr| match address.ip() {
        IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(|ip| SocketAddr::new(IpAddr::V4(ip), address.port())),
        IpAddr::V4(_) => None,
    };
    let remote_unconnected = remote.port() == 0 && remote.ip().is_unspecified();
    match (mapped(local), mapped(remote)) {
        (Some(local), Some(remote)) => (local, remote),
        (Some(local), None) if remote_unconnected => {
            (local, SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0))
        }
        _ => (local, remote),
    }
}

fn row_matches(row: &SocketRow, flow: &FlowKey) -> bool {
    if row.protocol != flow.protocol || row.local.port() != flow.source_port {
        return false;
    }
    let local = row.local.ip();
    let local_matches = match (local, flow.source_ip) {
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
            local.is_unspecified() || local == flow.source_ip
        }
        // A wildcard IPv6 socket may also receive IPv4 (dual stack); it
        // matches so that the flow stays unknown rather than misattributed.
        (IpAddr::V6(_), IpAddr::V4(_)) => local.is_unspecified() && row.remote.is_none(),
        _ => false,
    };
    if !local_matches {
        return false;
    }
    match row.remote {
        Some(remote) => remote == SocketAddr::new(flow.destination_ip, flow.destination_port),
        None => flow.protocol == FlowProtocol::Udp,
    }
}

/// The descriptor holders of the requested inodes, visible to this process.
#[derive(Debug, Default)]
struct Holders {
    by_inode: HashMap<u64, Vec<u32>>,
    #[cfg(target_os = "linux")]
    first_fd: HashMap<(u32, u64), u32>,
    complete: bool,
}

#[cfg(target_os = "linux")]
fn scan_holders(inodes: &HashSet<u64>, deadline: Instant, stop: &AtomicBool) -> Holders {
    let mut holders = Holders::default();
    let Ok(processes) = std::fs::read_dir("/proc") else {
        return holders;
    };
    let mut path_buf = [0u8; 64];
    let mut link_buf = [0u8; 64];
    for process in processes.flatten() {
        if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
            return holders;
        }
        let Some(pid) = process
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let mut cursor = std::io::Cursor::new(&mut path_buf[..]);
        if std::io::Write::write_fmt(&mut cursor, format_args!("/proc/{pid}/fd\0")).is_err() {
            continue;
        }
        // SAFETY: NUL-terminated `/proc/<pid>/fd` path; `closedir` closes `dir` below.
        let dir = unsafe { libc::opendir(path_buf.as_ptr().cast()) };
        if dir.is_null() {
            continue;
        }
        let dir_fd = unsafe { libc::dirfd(dir) };
        let mut scanned_in_proc = 0u32;
        while dir_fd >= 0 {
            if scanned_in_proc & 63 == 0
                && (stop.load(Ordering::Acquire) || Instant::now() >= deadline)
            {
                unsafe {
                    libc::closedir(dir);
                }
                return holders;
            }
            scanned_in_proc = scanned_in_proc.wrapping_add(1);
            let entry = unsafe { libc::readdir(dir) };
            if entry.is_null() {
                break;
            }
            let name_ptr = unsafe { (*entry).d_name.as_ptr() };
            let first = unsafe { *name_ptr as u8 };
            if !first.is_ascii_digit() {
                continue;
            }
            let len = unsafe {
                libc::readlinkat(
                    dir_fd,
                    name_ptr,
                    link_buf.as_mut_ptr().cast(),
                    link_buf.len(),
                )
            };
            if len <= 8 || len as usize >= link_buf.len() {
                continue;
            }
            let Some(inode) = parse_socket_link_bytes(&link_buf[..len as usize]) else {
                continue;
            };
            if inodes.contains(&inode) {
                let pids = holders.by_inode.entry(inode).or_default();
                if !pids.contains(&pid) {
                    pids.push(pid);
                }
                if let Some(fd_num) = unsafe { std::ffi::CStr::from_ptr(name_ptr) }
                    .to_str()
                    .ok()
                    .and_then(|s| s.parse::<u32>().ok())
                {
                    holders.first_fd.entry((pid, inode)).or_insert(fd_num);
                }
            }
        }
        unsafe {
            libc::closedir(dir);
        }
    }
    holders.complete = true;
    holders
}

#[cfg(not(target_os = "linux"))]
fn scan_holders(inodes: &HashSet<u64>, deadline: Instant, stop: &AtomicBool) -> Holders {
    let mut holders = Holders::default();
    let Ok(processes) = std::fs::read_dir("/proc") else {
        return holders;
    };
    for process in processes.flatten() {
        if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
            return holders;
        }
        let Some(pid) = process
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(descriptors) = std::fs::read_dir(process.path().join("fd")) else {
            continue;
        };
        for (idx, descriptor) in descriptors.flatten().enumerate() {
            if idx & 63 == 0 && (stop.load(Ordering::Acquire) || Instant::now() >= deadline) {
                return holders;
            }
            if let Some(inode) = socket_inode(&descriptor.path()) {
                if inodes.contains(&inode) {
                    let pids = holders.by_inode.entry(inode).or_default();
                    if !pids.contains(&pid) {
                        pids.push(pid);
                    }
                }
            }
        }
    }
    holders.complete = true;
    holders
}

#[cfg(target_os = "linux")]
fn parse_socket_link_bytes(bytes: &[u8]) -> Option<u64> {
    let digits = bytes.strip_prefix(b"socket:[")?.strip_suffix(b"]")?;
    if digits.is_empty() {
        return None;
    }
    let mut value = 0u64;
    for &byte in digits {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(byte - b'0'))?;
    }
    Some(value)
}

fn socket_inode(link: &Path) -> Option<u64> {
    let target = std::fs::read_link(link).ok()?;
    target
        .to_str()?
        .strip_prefix("socket:[")?
        .strip_suffix(']')?
        .parse()
        .ok()
}

/// The executable of `pid`, revalidated against the descriptor scan so a
/// reused PID cannot lend its identity to the socket.
fn executable(
    pid: u32,
    inode: u64,
    fd_hint: Option<u32>,
    deadline: Instant,
    stop: &AtomicBool,
) -> Option<PathBuf> {
    if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
        return None;
    }
    let root = PathBuf::from(format!("/proc/{pid}"));
    let path = std::fs::read_link(root.join("exe")).ok()?;
    let still_held = fd_hint
        .and_then(|fd| socket_inode(&root.join(format!("fd/{fd}"))))
        .is_some_and(|found| found == inode)
        || {
            let mut matched = false;
            for (idx, descriptor) in std::fs::read_dir(root.join("fd"))
                .ok()?
                .flatten()
                .enumerate()
            {
                if idx & 63 == 0 && (stop.load(Ordering::Acquire) || Instant::now() >= deadline) {
                    return None;
                }
                if socket_inode(&descriptor.path()) == Some(inode) {
                    matched = true;
                    break;
                }
            }
            matched
        };
    if !still_held {
        return None;
    }
    let path = path.to_str()?;
    // proc_pid_exe(5): an unlinked executable reads with " (deleted)".
    let path = PathBuf::from(path.strip_suffix(" (deleted)").unwrap_or(path));
    path.is_absolute().then_some(path)
}

/// Returns the subset of matched socket inodes whose `/proc/<pid>/fd` holders
/// are readable by this process, while keeping all `SocketRow`s in `rows` so
/// cross-UID port reuse or dual-stack wildcards still resolve as ambiguous.
fn holder_search_inodes(rows: &[SocketRow], euid: u32, can_read_any_uid: bool) -> HashSet<u64> {
    rows.iter()
        .filter(|row| can_read_any_uid || row.uid.is_none_or(|uid| uid == euid))
        .map(|row| row.inode)
        .collect()
}

#[cfg(target_os = "linux")]
fn process_privileges() -> (u32, bool) {
    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        return (euid, true);
    }
    // CAP_DAC_READ_SEARCH (bit 2) or CAP_SYS_PTRACE (bit 19) in linux/capability.h.
    let cap_mask = (1u64 << 2) | (1u64 << 19);
    let can_read_any = std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|text| {
            text.lines().find_map(|line| {
                line.strip_prefix("CapEff:\t")
                    .and_then(|val| u64::from_str_radix(val.trim(), 16).ok())
            })
        })
        .is_some_and(|eff| eff & cap_mask != 0);
    (euid, can_read_any)
}

#[cfg(not(target_os = "linux"))]
fn process_privileges() -> (u32, bool) {
    (0, true)
}

/// Resolves each flow from the rows of one table snapshot and their holders.
fn resolve(
    flow: &FlowKey,
    rows: &[SocketRow],
    holders: &Holders,
    executable: &mut impl FnMut(u32, u64, Option<u32>) -> Option<PathBuf>,
) -> Option<ProcessInfo> {
    if !holders.complete {
        return None;
    }
    let mut matching = rows.iter().filter(|row| row_matches(row, flow));
    let row = matching.next()?;
    // Two sockets on the tuple (reuse, or a v4 and dual-stack v6 socket),
    // or a dual-stack wildcard answering IPv4, cannot be told apart.
    if matching.next().is_some() || (row.local.is_ipv6() && flow.source_ip.is_ipv4()) {
        return None;
    }
    let [pid] = holders.by_inode.get(&row.inode)?.as_slice() else {
        return None;
    };
    #[cfg(target_os = "linux")]
    let fd_hint = holders.first_fd.get(&(*pid, row.inode)).copied();
    #[cfg(not(target_os = "linux"))]
    let fd_hint = None;
    let path = executable(*pid, row.inode, fd_hint)?;
    Some(ProcessInfo {
        name: Some(path.file_name()?.to_str()?.to_owned()),
        path: Some(path.to_str()?.to_owned()),
    })
}

#[cfg(target_os = "linux")]
mod netlink_diag {
    use super::{unmap, FlowProtocol, SocketRow};
    use std::cell::RefCell;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    thread_local! {
        static DIAG_SOCKET: RefCell<Option<(OwnedFd, u32)>> = const { RefCell::new(None) };
    }

    pub(super) enum QueryOutcome {
        Complete,
        Unavailable,
        Aborted,
    }

    const NETLINK_SOCK_DIAG: libc::c_int = 4;
    const SOCK_DIAG_BY_FAMILY: u16 = 20;
    const NLMSG_ERROR: u16 = 2;
    const NLMSG_DONE: u16 = 3;
    const NLM_F_REQUEST: u16 = 1;
    const NLM_F_DUMP: u16 = 0x300;
    /// All TCP/UDP states except descriptorless TCP_TIME_WAIT (6) and TCP_NEW_SYN_RECV (12).
    const ACTIVE_STATES: u32 = 0xfff & !(1 << 6);

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct InetDiagSockId {
        sport: u16,
        dport: u16,
        src: [u32; 4],
        dst: [u32; 4],
        ifindex: u32,
        cookie: [u32; 2],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct InetDiagReqV2 {
        family: u8,
        protocol: u8,
        ext: u8,
        pad: u8,
        states: u32,
        id: InetDiagSockId,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct InetDiagMsg {
        family: u8,
        state: u8,
        timer: u8,
        retrans: u8,
        id: InetDiagSockId,
        expires: u32,
        rqueue: u32,
        wqueue: u32,
        uid: u32,
        inode: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NlMsgHdr {
        len: u32,
        msg_type: u16,
        flags: u16,
        seq: u32,
        pid: u32,
    }

    #[repr(C)]
    struct DiagRequest {
        hdr: NlMsgHdr,
        req: InetDiagReqV2,
    }

    const _: () = assert!(std::mem::size_of::<InetDiagSockId>() == 48);
    const _: () = assert!(std::mem::size_of::<InetDiagReqV2>() == 56);
    const _: () = assert!(std::mem::size_of::<InetDiagMsg>() == 72);
    const _: () = assert!(std::mem::size_of::<DiagRequest>() == 72);

    fn open_nonblocking_diag() -> Option<OwnedFd> {
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                NETLINK_SOCK_DIAG,
            )
        };
        (raw >= 0).then(|| unsafe { OwnedFd::from_raw_fd(raw) })
    }

    fn wait_readable(fd: libc::c_int, deadline: Instant, stop: &AtomicBool) -> QueryOutcome {
        loop {
            if stop.load(Ordering::Acquire) {
                return QueryOutcome::Aborted;
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                return QueryOutcome::Aborted;
            };
            let timeout_ms = remaining.as_millis().clamp(1, 20) as libc::c_int;
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let ready = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
            if ready > 0 {
                return QueryOutcome::Complete;
            }
            if ready < 0
                && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted
            {
                return QueryOutcome::Unavailable;
            }
        }
    }

    pub(super) fn query_protocol(
        protocol: FlowProtocol,
        wanted_ports: &[u16],
        deadline: Instant,
        stop: &AtomicBool,
        out: &mut Vec<SocketRow>,
    ) -> QueryOutcome {
        if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
            return QueryOutcome::Aborted;
        }
        let Some((sock, mut next_seq)) = DIAG_SOCKET
            .with(|slot| slot.borrow_mut().take())
            .or_else(|| open_nonblocking_diag().map(|fd| (fd, 1)))
        else {
            return QueryOutcome::Unavailable;
        };
        let ipproto = match protocol {
            FlowProtocol::Tcp => libc::IPPROTO_TCP as u8,
            FlowProtocol::Udp => libc::IPPROTO_UDP as u8,
        };
        let mut buf = [0u8; 32 * 1024];
        for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
            if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
                return QueryOutcome::Aborted;
            }
            let seq = next_seq;
            next_seq = next_seq.wrapping_add(1).max(1);
            let req = DiagRequest {
                hdr: NlMsgHdr {
                    len: std::mem::size_of::<DiagRequest>() as u32,
                    msg_type: SOCK_DIAG_BY_FAMILY,
                    flags: NLM_F_REQUEST | NLM_F_DUMP,
                    seq,
                    pid: 0,
                },
                req: InetDiagReqV2 {
                    family,
                    protocol: ipproto,
                    ext: 0,
                    pad: 0,
                    states: ACTIVE_STATES,
                    id: InetDiagSockId {
                        sport: 0,
                        dport: 0,
                        src: [0; 4],
                        dst: [0; 4],
                        ifindex: 0,
                        cookie: [0; 2],
                    },
                },
            };
            let sent = unsafe {
                libc::send(
                    sock.as_raw_fd(),
                    std::ptr::from_ref(&req).cast(),
                    std::mem::size_of::<DiagRequest>(),
                    0,
                )
            };
            if sent != std::mem::size_of::<DiagRequest>() as isize {
                return QueryOutcome::Unavailable;
            }
            loop {
                if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
                    // Drop `sock` rather than returning it to TLS so unread
                    // kernel dump frames never leak into the next scan.
                    return QueryOutcome::Aborted;
                }
                let n =
                    unsafe { libc::recv(sock.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
                if n < 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::Interrupted {
                        continue;
                    }
                    if err.kind() == std::io::ErrorKind::WouldBlock {
                        match wait_readable(sock.as_raw_fd(), deadline, stop) {
                            QueryOutcome::Complete => continue,
                            other => return other,
                        }
                    }
                    return QueryOutcome::Unavailable;
                }
                if n == 0 {
                    return QueryOutcome::Unavailable;
                }
                let used = n as usize;
                let mut offset = 0usize;
                let mut done = false;
                while offset + std::mem::size_of::<NlMsgHdr>() <= used {
                    let hdr = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(offset).cast::<NlMsgHdr>())
                    };
                    let msg_len = hdr.len as usize;
                    if msg_len < std::mem::size_of::<NlMsgHdr>() || offset + msg_len > used {
                        return QueryOutcome::Unavailable;
                    }
                    if hdr.seq != seq {
                        offset += (msg_len + 3) & !3;
                        continue;
                    }
                    if hdr.msg_type == NLMSG_DONE {
                        done = true;
                        break;
                    }
                    if hdr.msg_type == NLMSG_ERROR {
                        // Missing IPv6 support (-EAFNOSUPPORT / -ENOENT) on AF_INET6 is benign.
                        if offset + std::mem::size_of::<NlMsgHdr>() + 4 <= used {
                            let err = unsafe {
                                std::ptr::read_unaligned(
                                    buf.as_ptr()
                                        .add(offset + std::mem::size_of::<NlMsgHdr>())
                                        .cast::<i32>(),
                                )
                            };
                            if err == 0 {
                                done = true;
                                break;
                            }
                            if family == libc::AF_INET6 as u8
                                && (-err == libc::EAFNOSUPPORT || -err == libc::ENOENT)
                            {
                                done = true;
                                break;
                            }
                        }
                        return QueryOutcome::Unavailable;
                    }
                    if hdr.msg_type == SOCK_DIAG_BY_FAMILY
                        && msg_len
                            >= std::mem::size_of::<NlMsgHdr>() + std::mem::size_of::<InetDiagMsg>()
                    {
                        let msg = unsafe {
                            std::ptr::read_unaligned(
                                buf.as_ptr()
                                    .add(offset + std::mem::size_of::<NlMsgHdr>())
                                    .cast::<InetDiagMsg>(),
                            )
                        };
                        let local_port = u16::from_be(msg.id.sport);
                        if msg.inode != 0 && wanted_ports.binary_search(&local_port).is_ok() {
                            if let Some((local, remote)) = decode_endpoints(&msg) {
                                let (local, remote) = unmap(local, remote);
                                out.push(SocketRow {
                                    protocol,
                                    local,
                                    remote: (remote.port() != 0).then_some(remote),
                                    uid: Some(msg.uid),
                                    inode: u64::from(msg.inode),
                                });
                            }
                        }
                    }
                    offset += (msg_len + 3) & !3;
                }
                if done {
                    break;
                }
            }
        }
        DIAG_SOCKET.with(|slot| *slot.borrow_mut() = Some((sock, next_seq)));
        QueryOutcome::Complete
    }

    fn decode_endpoints(msg: &InetDiagMsg) -> Option<(SocketAddr, SocketAddr)> {
        let sport = u16::from_be(msg.id.sport);
        let dport = u16::from_be(msg.id.dport);
        match i32::from(msg.family) {
            libc::AF_INET => Some((
                SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(msg.id.src[0].to_ne_bytes())),
                    sport,
                ),
                SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::from(msg.id.dst[0].to_ne_bytes())),
                    dport,
                ),
            )),
            libc::AF_INET6 => {
                let mut src = [0u8; 16];
                let mut dst = [0u8; 16];
                for i in 0..4 {
                    src[i * 4..i * 4 + 4].copy_from_slice(&msg.id.src[i].to_ne_bytes());
                    dst[i * 4..i * 4 + 4].copy_from_slice(&msg.id.dst[i].to_ne_bytes());
                }
                Some((
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::from(src)), sport),
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::from(dst)), dport),
                ))
            }
            _ => None,
        }
    }
}

/// The host hands this to the Core with its start inputs; the Core's worker
/// calls it for TUN flows and loopback listener clients alike.
#[derive(Debug, Default)]
pub struct LinuxFlowScanner;

impl FlowScanner for LinuxFlowScanner {
    fn scan(
        &self,
        flows: &[FlowKey],
        budget: Duration,
        stop: &AtomicBool,
    ) -> Vec<Option<ProcessInfo>> {
        if flows.is_empty() {
            return Vec::new();
        }
        if stop.load(Ordering::Acquire) || budget.is_zero() {
            return vec![None; flows.len()];
        }
        let deadline = Instant::now() + budget;
        let mut rows = Vec::new();
        for (protocol, tables) in [
            (FlowProtocol::Tcp, ["/proc/net/tcp", "/proc/net/tcp6"]),
            (FlowProtocol::Udp, ["/proc/net/udp", "/proc/net/udp6"]),
        ] {
            if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
                return vec![None; flows.len()];
            }
            let mut ports: Vec<u16> = flows
                .iter()
                .filter(|flow| flow.protocol == protocol)
                .map(|flow| flow.source_port)
                .collect();
            if ports.is_empty() {
                continue;
            }
            ports.sort_unstable();
            ports.dedup();
            #[cfg(target_os = "linux")]
            {
                let checkpoint = rows.len();
                match netlink_diag::query_protocol(protocol, &ports, deadline, stop, &mut rows) {
                    netlink_diag::QueryOutcome::Complete => continue,
                    netlink_diag::QueryOutcome::Aborted => return vec![None; flows.len()],
                    netlink_diag::QueryOutcome::Unavailable => rows.truncate(checkpoint),
                }
            }
            for table in tables {
                if stop.load(Ordering::Acquire) || Instant::now() >= deadline {
                    return vec![None; flows.len()];
                }
                // A missing table (e.g. IPv6 disabled) holds no sockets.
                if let Ok(text) = std::fs::read_to_string(table) {
                    rows.extend(parse_table_filtered(&text, protocol, Some(&ports)));
                }
            }
        }
        rows.retain(|row| flows.iter().any(|flow| row_matches(row, flow)));
        let (euid, can_read_any_uid) = process_privileges();
        let inodes = holder_search_inodes(&rows, euid, can_read_any_uid);
        let holders = if inodes.is_empty() {
            Holders {
                complete: true,
                ..Default::default()
            }
        } else {
            scan_holders(&inodes, deadline, stop)
        };
        let mut cached_exe: HashMap<(u32, u64), Option<PathBuf>> = HashMap::new();
        let mut lookup_exe = |pid: u32, inode: u64, fd_hint: Option<u32>| {
            cached_exe
                .entry((pid, inode))
                .or_insert_with(|| executable(pid, inode, fd_hint, deadline, stop))
                .clone()
        };
        flows
            .iter()
            .map(|flow| resolve(flow, &rows, &holders, &mut lookup_exe))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex4(ip: Ipv4Addr) -> String {
        format!("{:08X}", u32::from_ne_bytes(ip.octets()))
    }

    fn hex6(ip: Ipv6Addr) -> String {
        ip.octets()
            .chunks(4)
            .map(|word| format!("{:08X}", u32::from_ne_bytes(word.try_into().unwrap())))
            .collect()
    }

    fn line(local: String, remote: String, inode: u64) -> String {
        format!("   0: {local} {remote} 01 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0000000000000000 20 4 30 10 -1")
    }

    fn table(lines: &[String]) -> String {
        let mut text = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n".to_owned();
        for line in lines {
            text.push_str(line);
            text.push('\n');
        }
        text
    }

    fn flow(protocol: FlowProtocol, source: &str, destination: &str) -> FlowKey {
        let source: SocketAddr = source.parse().unwrap();
        let destination: SocketAddr = destination.parse().unwrap();
        FlowKey {
            protocol,
            source_ip: source.ip(),
            source_port: source.port(),
            destination_ip: destination.ip(),
            destination_port: destination.port(),
        }
    }

    fn holders(entries: &[(u64, &[u32])]) -> Holders {
        Holders {
            by_inode: entries
                .iter()
                .map(|(inode, pids)| (*inode, pids.to_vec()))
                .collect(),
            complete: true,
            ..Default::default()
        }
    }

    fn exe(_: u32, _: u64, _: Option<u32>) -> Option<PathBuf> {
        Some(PathBuf::from("/usr/bin/curl"))
    }

    #[test]
    fn decodes_kernel_endpoint_words_and_skips_descriptorless_rows() {
        let tun = Ipv4Addr::new(10, 255, 255, 1);
        let remote = Ipv4Addr::new(93, 184, 216, 34);
        let text = table(&[
            line(
                format!("{}:A1B2", hex4(tun)),
                format!("{}:01BB", hex4(remote)),
                4242,
            ),
            line(
                format!("{}:0050", hex4(tun)),
                format!("{}:01BB", hex4(remote)),
                0,
            ),
            "garbage".into(),
        ]);
        assert_eq!(
            parse_table(&text, FlowProtocol::Tcp),
            vec![SocketRow {
                protocol: FlowProtocol::Tcp,
                local: SocketAddr::new(tun.into(), 0xA1B2),
                remote: Some(SocketAddr::new(remote.into(), 443)),
                uid: Some(1000),
                inode: 4242,
            }]
        );
        let v6: Ipv6Addr = "fd00:6572:6769:6f00::2".parse().unwrap();
        let mapped = Ipv4Addr::new(1, 1, 1, 1).to_ipv6_mapped();
        let rows = parse_table(
            &table(&[
                line(
                    format!("{}:1F90", hex6(v6)),
                    format!("{}:0000", hex6(Ipv6Addr::UNSPECIFIED)),
                    7,
                ),
                line(
                    format!("{}:1F91", hex6(tun.to_ipv6_mapped())),
                    format!("{}:0035", hex6(mapped)),
                    8,
                ),
            ]),
            FlowProtocol::Udp,
        );
        assert_eq!(rows[0].local, SocketAddr::new(v6.into(), 8080));
        assert_eq!(rows[0].remote, None);
        assert_eq!(rows[1].local, SocketAddr::new(tun.into(), 8081));
        assert_eq!(rows[1].remote, Some("1.1.1.1:53".parse().unwrap()));
    }

    #[test]
    fn single_visible_owner_is_attributed_and_ambiguity_stays_unknown() {
        let tcp = |local: &str, remote: &str, inode| SocketRow {
            protocol: FlowProtocol::Tcp,
            local: local.parse().unwrap(),
            remote: Some(remote.parse().unwrap()),
            uid: Some(1000),
            inode,
        };
        let request = flow(FlowProtocol::Tcp, "10.255.255.1:40000", "93.184.216.34:443");
        let rows = [tcp("10.255.255.1:40000", "93.184.216.34:443", 1)];
        let info = resolve(&request, &rows, &holders(&[(1, &[10])]), &mut exe).unwrap();
        assert_eq!(info.name.as_deref(), Some("curl"));
        assert_eq!(info.path.as_deref(), Some("/usr/bin/curl"));
        // Shared descriptor across processes, unknown holder, incomplete scan.
        assert!(resolve(&request, &rows, &holders(&[(1, &[10, 11])]), &mut exe).is_none());
        assert!(resolve(&request, &rows, &holders(&[]), &mut exe).is_none());
        assert!(resolve(&request, &rows, &Holders::default(), &mut exe).is_none());
        // TCP needs the exact remote; another connection on the port is not it.
        let other = [tcp("10.255.255.1:40000", "1.1.1.1:443", 1)];
        assert!(resolve(&request, &other, &holders(&[(1, &[10])]), &mut exe).is_none());
    }

    /// procfs names this test process as the owner of a loopback client
    /// socket, keyed as a listener client is: the client's own address to
    /// the address it dialed. The accepted end of the same connection,
    /// reversed, is not that socket.
    #[cfg(target_os = "linux")]
    #[test]
    fn native_scanner_names_the_owner_of_a_loopback_client() {
        use std::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (_accepted, _) = listener.accept().unwrap();
        let key = FlowKey {
            protocol: FlowProtocol::Tcp,
            source_ip: client.local_addr().unwrap().ip(),
            source_port: client.local_addr().unwrap().port(),
            destination_ip: client.peer_addr().unwrap().ip(),
            destination_port: client.peer_addr().unwrap().port(),
        };
        let owners = LinuxFlowScanner.scan(
            std::slice::from_ref(&key),
            Duration::from_secs(1),
            &AtomicBool::new(false),
        );
        let expected = std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(
            owners[0].as_ref().and_then(|owner| owner.path.as_deref()),
            expected.to_str()
        );
    }

    #[test]
    fn udp_wildcards_match_but_dual_stack_and_reuse_stay_unknown() {
        let udp = |local: &str, inode| SocketRow {
            protocol: FlowProtocol::Udp,
            local: local.parse().unwrap(),
            remote: None,
            uid: Some(1000),
            inode,
        };
        let v4 = flow(FlowProtocol::Udp, "10.255.255.1:5353", "8.8.8.8:53");
        let v6 = flow(
            FlowProtocol::Udp,
            "[fd00:6572:6769:6f00::2]:5353",
            "[2001:db8::1]:53",
        );
        let all = holders(&[(1, &[10]), (2, &[10])]);
        assert!(resolve(&v4, &[udp("0.0.0.0:5353", 1)], &all, &mut exe).is_some());
        assert!(resolve(&v6, &[udp("[::]:5353", 2)], &all, &mut exe).is_some());
        assert!(resolve(&v4, &[udp("[::]:5353", 2)], &all, &mut exe).is_none());
        assert!(resolve(
            &v4,
            &[udp("0.0.0.0:5353", 1), udp("10.255.255.1:5353", 2)],
            &all,
            &mut exe
        )
        .is_none());
    }

    #[test]
    fn unprivileged_holder_filter_skips_foreign_uid_inodes_while_keeping_conflict_rows() {
        let request = flow(FlowProtocol::Udp, "10.255.255.1:5353", "8.8.8.8:53");
        let own_row = SocketRow {
            protocol: FlowProtocol::Udp,
            local: "0.0.0.0:5353".parse().unwrap(),
            remote: None,
            uid: Some(1000),
            inode: 11,
        };
        let foreign_row = SocketRow {
            protocol: FlowProtocol::Udp,
            local: "10.255.255.1:5353".parse().unwrap(),
            remote: None,
            uid: Some(998),
            inode: 22,
        };
        // Foreign-UID socket alone produces zero `/proc/*/fd` search inodes when unprivileged.
        assert!(holder_search_inodes(std::slice::from_ref(&foreign_row), 1000, false).is_empty());
        assert_eq!(
            holder_search_inodes(std::slice::from_ref(&foreign_row), 0, true),
            HashSet::from([22])
        );
        // When both our UID and a foreign UID bind overlapping UDP tuples,
        // keeping `foreign_row` in `rows` still prevents misattribution!
        let rows = [own_row, foreign_row];
        assert_eq!(
            holder_search_inodes(&rows, 1000, false),
            HashSet::from([11])
        );
        assert!(resolve(&request, &rows, &holders(&[(11, &[42])]), &mut exe).is_none());

        // Cancelled or zero-budget scan returns immediately without touching `/proc`.
        let cancelled = AtomicBool::new(true);
        assert_eq!(
            LinuxFlowScanner.scan(
                std::slice::from_ref(&request),
                Duration::from_secs(1),
                &cancelled
            ),
            vec![None]
        );
        assert_eq!(
            LinuxFlowScanner.scan(
                std::slice::from_ref(&request),
                Duration::ZERO,
                &AtomicBool::new(false)
            ),
            vec![None]
        );
    }
}
