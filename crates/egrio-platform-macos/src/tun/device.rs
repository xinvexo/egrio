//! The desktop's end of the tunnel: the Core's packet device on the utun
//! socket the service handed over. The socket registers with the reactor of
//! the runtime that first uses it, the pump's.

use std::os::fd::OwnedFd;

use egrio_core::{PacketDevice, PacketInterest, PacketReady, PacketSend};

use super::utun_io::{UtunIo, FAMILY_HEADER, RECV_BATCH};

const MAX_PACKET_BYTES: usize = 65_535;
/// Room for the largest packet behind the longest utun header.
const READ_BUFFER: usize = MAX_PACKET_BYTES + 32;

#[derive(Debug)]
enum Io {
    Unregistered(Option<OwnedFd>),
    Registered(UtunIo),
}

pub struct MacosTunDevice {
    io: Io,
    incoming: Box<[[u8; READ_BUFFER]]>,
    recv_lens: [usize; RECV_BATCH],
    recv_pos: usize,
    recv_cap: usize,
}

impl std::fmt::Debug for MacosTunDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MacosTunDevice")
            .field("io", &self.io)
            .field("buffered_packets", &(self.recv_cap - self.recv_pos))
            .finish()
    }
}

impl MacosTunDevice {
    /// Takes over a utun socket.
    pub fn adopt(socket: OwnedFd) -> Self {
        Self {
            io: Io::Unregistered(Some(socket)),
            incoming: vec![[0_u8; READ_BUFFER]; RECV_BATCH].into_boxed_slice(),
            recv_lens: [0; RECV_BATCH],
            recv_pos: 0,
            recv_cap: 0,
        }
    }

    fn utun(&mut self) -> Result<&mut UtunIo, String> {
        if let Io::Unregistered(socket) = &mut self.io {
            let socket = socket.take().ok_or("the utun socket is gone")?;
            self.io = Io::Registered(UtunIo::adopt(socket)?);
        }
        match &mut self.io {
            Io::Registered(utun) => Ok(utun),
            Io::Unregistered(_) => unreachable!("registered above"),
        }
    }
}

impl PacketDevice for MacosTunDevice {
    fn name(&self) -> &str {
        "macos-utun"
    }

    fn try_recv(&mut self) -> Result<Option<egrio_core::ReceivedPacket>, String> {
        let mut out = None;
        self.try_recv_with(&mut |packet, udp_segment| {
            out = Some(egrio_core::ReceivedPacket {
                bytes: packet.to_vec(),
                udp_segment,
            });
        })?;
        Ok(out)
    }

    fn try_recv_with(
        &mut self,
        visit: &mut dyn FnMut(&[u8], Option<usize>),
    ) -> Result<bool, String> {
        self.utun()?;
        loop {
            while self.recv_pos < self.recv_cap {
                let idx = self.recv_pos;
                self.recv_pos += 1;
                let raw_len = self.recv_lens[idx];
                if raw_len <= FAMILY_HEADER {
                    continue;
                }
                let packet = &self.incoming[idx][FAMILY_HEADER..raw_len];
                // Drop any non-IPv4/IPv6 frame rather than aborting the tunnel.
                if matches!(packet.first().map(|byte| byte >> 4), Some(4 | 6)) {
                    visit(packet, None);
                    return Ok(true);
                }
            }
            self.recv_pos = 0;
            self.recv_cap = 0;

            let Io::Registered(utun) = &self.io else {
                unreachable!("registered above");
            };
            let count = utun.try_recv_batch(&mut self.incoming, &mut self.recv_lens)?;
            if count == 0 {
                return Ok(false);
            }
            self.recv_cap = count;
        }
    }

    fn try_send(&mut self, packet: &[u8]) -> Result<PacketSend, String> {
        self.try_send_parts(&[packet])
    }

    fn try_send_parts(&mut self, parts: &[&[u8]]) -> Result<PacketSend, String> {
        let length: usize = parts.iter().map(|part| part.len()).sum();
        let version = parts
            .iter()
            .find_map(|part| part.first())
            .map_or(0, |byte| byte >> 4);
        if length == 0 || length > MAX_PACKET_BYTES || !matches!(version, 4 | 6) {
            return Err("utun packet is not a bounded IPv4/IPv6 packet".into());
        }
        self.utun()?.try_send_parts(parts)
    }

    fn poll_ready(
        &mut self,
        interest: PacketInterest,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), String>> {
        if interest.read && self.recv_pos < self.recv_cap {
            return std::task::Poll::Ready(Ok(()));
        }
        match self.utun() {
            Ok(utun) => utun.poll_ready(interest, cx),
            Err(error) => std::task::Poll::Ready(Err(error)),
        }
    }

    fn ready(&mut self, interest: PacketInterest) -> PacketReady<'_> {
        PacketReady::poll_device(self, interest)
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsRawFd, FromRawFd};

    use super::*;

    fn socketpair_dgram() -> (OwnedFd, OwnedFd) {
        let mut fds = [0_i32; 2];
        let rc = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM, 0, fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "socketpair AF_UNIX SOCK_DGRAM");
        for &fd in &fds {
            let size: libc::c_int = 512 * 1024;
            for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
                unsafe {
                    let _ = libc::setsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        opt,
                        std::ptr::from_ref(&size).cast(),
                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                    );
                }
            }
        }
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    }

    #[tokio::test]
    async fn batched_recvmsg_x_drains_multi_packet_bursts_and_skips_non_ip_frames() {
        let (left_fd, right_fd) = socketpair_dgram();
        let raw_left = left_fd.as_raw_fd();
        let mut sender = MacosTunDevice::adopt(left_fd);
        let mut receiver = MacosTunDevice::adopt(right_fd);

        let mut payloads = Vec::new();
        for seq in 0..20_u8 {
            if seq == 5 {
                // Inject a non-IPv4/IPv6 frame directly onto the socket; `try_recv`
                // must skip it transparently without aborting the batch.
                let bogus = [0x00_u8, 0x00, 0x00, 0x02, 0x10, 0xaa, 0xbb];
                let n = unsafe { libc::send(raw_left, bogus.as_ptr().cast(), bogus.len(), 0) };
                assert_eq!(n as usize, bogus.len());
            }
            let mut ipv4_hdr = [0_u8; 20];
            ipv4_hdr[0] = 0x45;
            ipv4_hdr[19] = seq;
            let body = vec![seq; 120 + seq as usize];
            assert_eq!(
                sender.try_send_parts(&[&ipv4_hdr, &body]),
                Ok(PacketSend::Sent)
            );
            payloads.push(body);
        }

        receiver
            .ready(PacketInterest {
                read: true,
                write: false,
            })
            .await
            .unwrap();
        let mut received = Vec::new();
        while let Some(pkt) = receiver.try_recv().unwrap() {
            received.push(pkt.bytes);
        }
        assert_eq!(received.len(), 20);
        for (seq, bytes) in received.iter().enumerate() {
            assert_eq!(bytes[0], 0x45);
            assert_eq!(bytes[19], seq as u8);
            assert_eq!(&bytes[20..], &payloads[seq][..]);
        }
    }
}
