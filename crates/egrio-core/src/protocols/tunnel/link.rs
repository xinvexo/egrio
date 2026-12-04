//! The connection to an IP tunnel's server endpoint: UDP or TCP from this
//! host, or through the node's `dialer-proxy` — the hop's datagrams for UDP,
//! its stream for TCP. Over TCP every packet carries its 16-bit length.
//!
//! Two tasks hold the link, so that the tunnel task never waits for it: a
//! reader hands each packet to the tunnel task, and a writer writes what
//! the tunnel task queues for it ([`Link`]). Both end when the tunnel task
//! lets go of the link.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use bytes::{Buf, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore, SetOnce};
use tokio_util::sync::{CancellationToken, DropGuard};

use crate::egress::EgressRuntime;
use crate::outbound::{
    after_receive_error, dial_server, DatagramOperation, Dialer, OutboundDatagramReceiver,
    OutboundDatagramSender, OutboundError, ServerStream,
};
use crate::target::{literal_socket_addr, ConnectTarget};

/// Packets read ahead of the tunnel task, which takes them in batches of 48.
const READ_AHEAD: usize = 1024;
/// Bytes the read-ahead holds at once. The places alone do not bound it: a
/// packet's length is framed in 16 bits, so a thousand places are 64 MiB if
/// a server frames every packet at the maximum, where a tunnel carries
/// ~1400-byte packets in under two. The bytes are the budget, and a reader
/// that has spent them waits for the tunnel task to take what it already
/// has, which is backpressure on the server rather than loss.
const READ_AHEAD_BYTES: usize = 2 * 1024 * 1024;
/// The largest packet a link frames.
const MAX_FRAME: usize = u16::MAX as usize;
/// Data packets waiting for the writer. The tunnel task queues no more than
/// there are places free: what has none stays where it is bounded already,
/// TCP in the engine's send buffers and datagrams in the associations' queue.
const DATA_QUEUE: usize = 256;
/// How long an ending session waits for the writer to write what it was
/// left, such as an explicit exit frame: a link that takes packets takes
/// these at once, and one that has stalled is not waited for any longer.
const CLOSE_FLUSH: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transport {
    Udp,
    Tcp,
}

/// An endpoint [`connect`] opens a [`Link`] to.
pub(crate) struct Endpoint<'a> {
    pub(crate) host: &'a str,
    pub(crate) port: u16,
    pub(crate) transport: Transport,
    pub(crate) stream_label: &'static str,
    pub(crate) udp_label: &'static str,
    pub(crate) control_queue: usize,
}

/// A packet waiting for the tunnel task. It holds the share of
/// [`READ_AHEAD_BYTES`] its own bytes take for as long as it is the queue's
/// or the tunnel task's.
pub(crate) struct LinkPacket {
    pub(crate) bytes: Vec<u8>,
    pub(crate) from: Option<SocketAddr>,
    _budget: OwnedSemaphorePermit,
}

/// Takes `bytes` bytes of the read-ahead budget, waiting for the tunnel task
/// to free the room. A packet can never ask for more than the whole budget:
/// the framing cannot express it.
async fn held(budget: &Arc<Semaphore>, bytes: usize) -> Option<OwnedSemaphorePermit> {
    let want = u32::try_from(bytes.min(READ_AHEAD_BYTES)).expect("a frame fits u32");
    Arc::clone(budget).acquire_many_owned(want).await.ok()
}

/// Queues `bytes` for the tunnel task once the budget has room for it.
/// `false` once nothing is reading.
async fn queue(
    packets: &mpsc::Sender<LinkPacket>,
    budget: &Arc<Semaphore>,
    bytes: Vec<u8>,
    from: Option<SocketAddr>,
) -> bool {
    let Some(budget) = held(budget, bytes.len()).await else {
        return false;
    };
    packets
        .send(LinkPacket {
            bytes,
            from,
            _budget: budget,
        })
        .await
        .is_ok()
}

/// Where the writer writes.
enum LinkSender {
    Udp(Arc<UdpSocket>),
    Stream(WriteHalf<ServerStream>),
    Datagrams {
        sender: Box<dyn OutboundDatagramSender>,
        server: ConnectTarget,
    },
}

impl LinkSender {
    /// Writes `packets` in order. A stream takes them as one buffer of
    /// length-prefixed frames and is flushed after it, so that a stream
    /// with a buffer of its own (TLS, a cipher) keeps none of them for its
    /// next write; a frame is written whole or the link is given up. A
    /// datagram link takes them one by one, and one it does not take is
    /// one datagram lost, as on the path: the interface's queue was full,
    /// or the path had no route for a moment. The session's timers tell
    /// whether the server is still there. What fails such a link is the
    /// server's host saying that nothing listens ([`refused`]), or the
    /// carrier of a hop's datagrams
    /// ([`crate::outbound::DatagramError::is_packet_error`]).
    async fn send(&mut self, packets: Vec<Vec<u8>>) -> io::Result<()> {
        match self {
            Self::Udp(socket) => {
                for packet in &packets {
                    match socket.send(packet).await {
                        Err(error) if refused(&error) => return Err(error),
                        _ => {}
                    }
                }
                Ok(())
            }
            Self::Stream(stream) => {
                let length = packets.iter().map(|packet| 2 + packet.len()).sum();
                let mut frames = Vec::with_capacity(length);
                for packet in packets {
                    let length = u16::try_from(packet.len())
                        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
                    frames.extend_from_slice(&length.to_be_bytes());
                    frames.extend_from_slice(&packet);
                }
                stream.write_all(&frames).await?;
                stream.flush().await
            }
            Self::Datagrams { sender, server } => {
                for packet in &packets {
                    match sender.send(server, packet).await {
                        Ok(()) => {}
                        Err(error) if error.is_packet_error(DatagramOperation::Send) => {}
                        Err(error) => return Err(io::Error::other(error.to_string())),
                    }
                }
                Ok(())
            }
        }
    }

    fn is_stream(&self) -> bool {
        matches!(self, Self::Stream(_))
    }
}

/// The tunnel task's end of the link: the two queues the writer empties,
/// which the task fills without ever waiting for the link.
pub(crate) struct Link {
    control: mpsc::Sender<Vec<u8>>,
    data: mpsc::Sender<Vec<u8>>,
    /// The error the writer stopped on.
    failure: Arc<SetOnce<io::Error>>,
    /// Peer address lock shared with a chained UDP reader once the server's
    /// first authenticated packet identifies its socket address.
    peer_lock: Option<Arc<OnceLock<SocketAddr>>>,
    stream: bool,
    /// Ends the reader and the writer with this end of the link.
    _tasks: DropGuard,
}

impl Link {
    /// The link over `sender` and the writer to run for it; `tasks` ends
    /// the link's tasks.
    fn new(
        sender: LinkSender,
        peer_lock: Option<Arc<OnceLock<SocketAddr>>>,
        control_cap: usize,
        tasks: DropGuard,
    ) -> (Self, impl Future<Output = ()> + Send + 'static) {
        let (control, control_queue) = mpsc::channel(control_cap);
        let (data, data_queue) = mpsc::channel(DATA_QUEUE);
        let failure = Arc::new(SetOnce::new());
        let link = Self {
            control,
            data,
            failure: Arc::clone(&failure),
            peer_lock,
            stream: sender.is_stream(),
            _tasks: tasks,
        };
        (
            link,
            write(sender, control_queue, control_cap, data_queue, failure),
        )
    }

    /// Whether the link frames its packets on a stream.
    pub(crate) fn is_stream(&self) -> bool {
        self.stream
    }

    /// Pins a chained UDP link to `peer` once an authenticated packet from the
    /// server has been verified.
    pub(crate) fn lock_peer(&self, peer: SocketAddr) {
        if let Some(lock) = &self.peer_lock {
            let _ = lock.set(peer);
        }
    }

    /// Whether `from` matches the pinned peer of a chained UDP link (or no
    /// peer has been pinned yet).
    pub(crate) fn accepts_peer(&self, from: Option<SocketAddr>) -> bool {
        match self.peer_lock.as_ref().and_then(|lock| lock.get()) {
            Some(&expected) => from == Some(expected),
            None => true,
        }
    }

    /// Queues a control packet; one that finds its queue full is lost.
    pub(crate) fn queue_control(&self, packet: Vec<u8>) {
        let _ = self.control.try_send(packet);
    }

    /// Places free in the data queue. The tunnel task alone fills it, so
    /// the queue takes at least this many frames more.
    pub(crate) fn room(&self) -> usize {
        self.data.capacity()
    }

    /// Queues a data frame; `false` when the queue has no place for it.
    pub(crate) fn queue_data(&self, frame: Vec<u8>) -> bool {
        self.data.try_send(frame).is_ok()
    }

    /// Resolves once the data queue has a place free: at once, or when the
    /// writer has taken frames.
    pub(crate) async fn freed(&self) {
        // A queue whose writer is gone has no place to wait for; `failed`
        // tells why.
        let _ = self.data.reserve().await;
    }

    /// Resolves once the writer has stopped on an error of the link, which
    /// ends the session.
    pub(crate) async fn failed(&self) -> &io::Error {
        self.failure.wait().await
    }

    /// Ends the link. The writer writes what is queued and finishes, for
    /// at most [`CLOSE_FLUSH`]; then the link's tasks end.
    pub(crate) async fn close(self) {
        let Self { control, data, .. } = self;
        // The control queue closing tells the writer to finish; its end of
        // the data queue closes once it has.
        drop(control);
        let _ = tokio::time::timeout(CLOSE_FLUSH, data.closed()).await;
    }
}

/// The link's writer. Each time it wakes it takes everything queued, control
/// packets first and then the data frames in their order, and writes that
/// as one batch. A batch is at most the places of the two queues, and it is
/// what the writer holds beside them for as long as the link takes to take
/// it. The writer ends on an error of the link, or once the control queue
/// has closed and what was queued by then is written.
async fn write(
    mut sender: LinkSender,
    mut control: mpsc::Receiver<Vec<u8>>,
    control_cap: usize,
    mut data: mpsc::Receiver<Vec<u8>>,
    failure: Arc<SetOnce<io::Error>>,
) {
    loop {
        let mut batch = Vec::new();
        let mut frames = Vec::new();
        let last = tokio::select! {
            biased;
            taken = control.recv_many(&mut batch, control_cap) => taken == 0,
            _ = data.recv_many(&mut frames, DATA_QUEUE) => false,
        };
        // Whichever queue woke the writer, what the other holds by now
        // goes out in the same batch.
        while batch.len() < control_cap {
            let Ok(packet) = control.try_recv() else {
                break;
            };
            batch.push(packet);
        }
        while frames.len() < DATA_QUEUE {
            let Ok(frame) = data.try_recv() else {
                break;
            };
            frames.push(frame);
        }
        batch.append(&mut frames);
        if !batch.is_empty() {
            if let Err(error) = sender.send(batch).await {
                let _ = failure.set(error);
                return;
            }
        }
        if last {
            return;
        }
    }
}

/// Connects to `endpoint` and starts the link's reader and writer. Packets
/// arrive on the receiver until the link fails; both tasks end when the
/// [`Link`] is dropped.
pub(crate) async fn connect(
    egress: &EgressRuntime,
    dialer: &Dialer,
    endpoint: Endpoint<'_>,
) -> Result<(Link, mpsc::Receiver<LinkPacket>), OutboundError> {
    let (packets, receiver) = mpsc::channel(READ_AHEAD);
    let budget = Arc::new(Semaphore::new(READ_AHEAD_BYTES));
    let cancel = CancellationToken::new();
    let tasks = cancel.clone().drop_guard();
    let server = ConnectTarget {
        host: endpoint.host.into(),
        port: endpoint.port,
    };
    let mut peer_lock = None;
    let sender = match endpoint.transport {
        Transport::Tcp => {
            let stream = dial_server(
                egress,
                dialer,
                endpoint.host,
                endpoint.port,
                endpoint.stream_label,
                true,
            )
            .await?;
            let (read, write) = tokio::io::split(stream);
            spawn(egress, read_stream(read, packets, budget), cancel.clone())?;
            LinkSender::Stream(write)
        }
        Transport::Udp => match dialer.hop(egress, &server)? {
            Some(hop) => {
                let transport = hop.datagrams(&server).await?;
                let locked = Arc::new(OnceLock::new());
                spawn(
                    egress,
                    read_datagrams(transport.receiver, packets, budget, Arc::clone(&locked)),
                    cancel.clone(),
                )?;
                peer_lock = Some(locked);
                LinkSender::Datagrams {
                    sender: transport.sender,
                    server,
                }
            }
            None => {
                let socket = Arc::new(
                    egress
                        .connect_multiplexed_udp_host(
                            endpoint.host,
                            endpoint.port,
                            endpoint.udp_label,
                        )
                        .await
                        .map_err(OutboundError::hop_dial)?,
                );
                spawn(
                    egress,
                    read_udp(Arc::clone(&socket), packets, budget),
                    cancel.clone(),
                )?;
                LinkSender::Udp(socket)
            }
        },
    };
    let (link, writer) = Link::new(sender, peer_lock, endpoint.control_queue, tasks);
    spawn(egress, writer, cancel)?;
    Ok((link, receiver))
}

/// Runs one of the link's tasks until it finishes or `cancel` fires.
fn spawn(
    egress: &EgressRuntime,
    task: impl Future<Output = ()> + Send + 'static,
    cancel: CancellationToken,
) -> Result<(), OutboundError> {
    egress
        .spawn_policy_task(async move {
            tokio::select! {
                () = cancel.cancelled() => {}
                () = task => {}
            }
        })
        .map(drop)
        .map_err(|error| OutboundError::new(crate::outbound::OutboundStage::Local, error))
}

fn peer_socket_addr(remote: &ConnectTarget) -> Option<SocketAddr> {
    literal_socket_addr(&remote.host, remote.port)
        .or_else(|| remote.ip().map(|ip| SocketAddr::new(ip, remote.port)))
}

/// Reads a hop's datagrams until its transport ends or its carrier fails.
/// An error about one datagram or its path leaves the transport as it is;
/// once the tunnel verifies and locks the server's `SocketAddr`, datagrams
/// from any other peer on the endpoint-independent association are ignored.
async fn read_datagrams(
    mut receiver: Box<dyn OutboundDatagramReceiver>,
    packets: mpsc::Sender<LinkPacket>,
    budget: Arc<Semaphore>,
    locked_peer: Arc<OnceLock<SocketAddr>>,
) {
    loop {
        match receiver.recv().await {
            Ok(Some((remote, packet))) => {
                let from = peer_socket_addr(&remote);
                if let Some(&expected) = locked_peer.get() {
                    if from != Some(expected) {
                        continue;
                    }
                }
                if !queue(&packets, &budget, packet, from).await {
                    return;
                }
            }
            Ok(None) => return,
            Err(error) if error.is_packet_error(DatagramOperation::Receive) => {}
            Err(_) => return,
        }
    }
}

/// Reads the link's socket until the server's host says that nothing
/// listens ([`refused`]). No other error ends it: the socket is the link's
/// own and stays valid, and what it reports is the path's answer to an
/// earlier datagram, or a host short of buffers, which is waited out.
async fn read_udp(
    socket: Arc<UdpSocket>,
    packets: mpsc::Sender<LinkPacket>,
    budget: Arc<Semaphore>,
) {
    let mut buffer = vec![0_u8; MAX_FRAME];
    loop {
        match socket.recv(&mut buffer).await {
            Ok(read) => {
                if !queue(&packets, &budget, buffer[..read].to_vec(), None).await {
                    return;
                }
            }
            Err(error) if refused(&error) => return,
            Err(error) => after_receive_error(&error).await,
        }
    }
}

/// Whether an error of the link's own UDP socket is the server's host
/// answering that nothing listens on the port: the ICMP port unreachable a
/// connected socket reports on its next call, which Windows reports as a
/// reset (`WSAECONNRESET`,
/// <https://learn.microsoft.com/windows/win32/api/winsock/nf-winsock-recvfrom>).
/// The session there is gone, or never began. Ending the link at once lets
/// the next remote, or a new session, be tried now instead of after the
/// handshake window.
pub(crate) fn refused(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
    )
}

async fn read_stream(
    mut read: ReadHalf<ServerStream>,
    packets: mpsc::Sender<LinkPacket>,
    budget: Arc<Semaphore>,
) {
    let mut buffer = BytesMut::with_capacity(64 * 1024);
    loop {
        while buffer.len() >= 2 {
            let length = usize::from(u16::from_be_bytes([buffer[0], buffer[1]]));
            if buffer.len() < 2 + length {
                break;
            }
            buffer.advance(2);
            let packet = buffer.split_to(length).to_vec();
            if !queue(&packets, &budget, packet, None).await {
                return;
            }
        }
        if buffer.capacity() - buffer.len() < 16 * 1024 {
            buffer.reserve(64 * 1024);
        }
        match read.read_buf(&mut buffer).await {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::time::timeout;

    use super::*;
    use crate::outbound::DatagramError;

    const TEST_CONTROL_QUEUE: usize = 36;

    fn spawn_guarded(cancel: CancellationToken, task: impl Future<Output = ()> + Send + 'static) {
        tokio::spawn(async move {
            tokio::select! {
                () = cancel.cancelled() => {}
                () = task => {}
            }
        });
    }

    /// A thousand places are not a bound on a queue whose entries the wire
    /// sizes: what stops the reader is the bytes.
    #[tokio::test]
    async fn the_read_ahead_runs_out_of_bytes_before_it_runs_out_of_places() {
        let (packets, mut receiver) = mpsc::channel(READ_AHEAD);
        let budget = Arc::new(Semaphore::new(READ_AHEAD_BYTES));
        let frame = vec![0_u8; MAX_FRAME];

        let mut queued = 0;
        while timeout(
            Duration::from_millis(50),
            queue(&packets, &budget, frame.clone(), None),
        )
        .await
        .is_ok_and(|sent| sent)
        {
            queued += 1;
        }

        assert!(
            queued * MAX_FRAME <= READ_AHEAD_BYTES && (queued + 1) * MAX_FRAME > READ_AHEAD_BYTES,
            "the budget stopped the reader at {queued} frames of {MAX_FRAME} bytes"
        );
        assert!(
            queued < READ_AHEAD,
            "{queued} frames filled the budget, so the places were not what stopped it"
        );

        // The tunnel task taking one frame makes room for one more, and no
        // packet was lost to make it: the reader was waiting, not dropping.
        drop(receiver.recv().await.expect("a frame the reader queued"));
        assert!(
            timeout(
                Duration::from_millis(50),
                queue(&packets, &budget, frame.clone(), None)
            )
            .await
            .is_ok_and(|sent| sent),
            "the room one frame freed takes one frame"
        );
    }

    /// A TCP link to a peer that reads only what the test reads, through a
    /// pipe that holds less than one frame, and the peer's end of it.
    fn stream_link() -> (Link, tokio::io::DuplexStream) {
        let (near, far) = tokio::io::duplex(1024);
        let (_, write) = tokio::io::split(ServerStream::Chained(Box::new(near)));
        let cancel = CancellationToken::new();
        let (link, writer) = Link::new(
            LinkSender::Stream(write),
            None,
            TEST_CONTROL_QUEUE,
            cancel.clone().drop_guard(),
        );
        spawn_guarded(cancel, writer);
        (link, far)
    }

    /// A data frame of the size the tunnel's packets seal to, told apart by
    /// `number`.
    fn data_frame(number: usize) -> Vec<u8> {
        let mut frame = vec![0_u8; 1424];
        frame[..8].copy_from_slice(&(number as u64).to_be_bytes());
        frame
    }

    /// The next frame on the wire: its 16-bit length, then that many bytes.
    async fn next_frame(peer: &mut tokio::io::DuplexStream) -> Vec<u8> {
        let length = peer.read_u16().await.expect("a frame's length");
        let mut frame = vec![0_u8; usize::from(length)];
        peer.read_exact(&mut frame).await.expect("a whole frame");
        frame
    }

    /// The tunnel task never waits for the link: what it queues beyond the
    /// queue's places is refused at once, and what the queue holds reaches
    /// the wire whole and in order once the peer reads. Control packets
    /// overtake the data that waits.
    #[tokio::test]
    async fn the_writer_takes_what_its_queue_holds_and_puts_control_packets_ahead_of_waiting_data()
    {
        const STALLED: usize = 8;
        let (link, mut peer) = stream_link();

        // The writer takes the first frames and stops in the write: the
        // peer reads nothing yet.
        for number in 0..STALLED {
            assert!(link.queue_data(data_frame(number)));
        }
        timeout(Duration::from_secs(5), async {
            while link.room() < DATA_QUEUE {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the writer takes the frames queued for it");

        let mut queued = STALLED;
        while link.room() > 0 {
            assert!(link.queue_data(data_frame(queued)));
            queued += 1;
        }
        assert_eq!(queued, STALLED + DATA_QUEUE, "the queue's places");
        assert!(
            !link.queue_data(data_frame(queued)),
            "a full queue refuses the frame instead of waiting for the link"
        );
        assert!(
            timeout(Duration::from_millis(50), link.freed())
                .await
                .is_err(),
            "no room is freed while the link takes nothing"
        );
        link.queue_control(b"control".to_vec());

        for number in 0..STALLED {
            assert_eq!(next_frame(&mut peer).await, data_frame(number));
        }
        assert_eq!(
            next_frame(&mut peer).await,
            b"control",
            "ahead of the data that waited when it was queued"
        );
        for number in STALLED..queued {
            assert_eq!(next_frame(&mut peer).await, data_frame(number));
        }
        timeout(Duration::from_secs(5), link.freed())
            .await
            .expect("the writer took the queue, which has room again");
        assert_eq!(link.room(), DATA_QUEUE);
    }

    /// A UDP link over a socket of its own to `server`, and what it reads.
    async fn udp_link(server: SocketAddr) -> (Link, mpsc::Receiver<LinkPacket>) {
        let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        socket.connect(server).await.unwrap();
        let (packets, receiver) = mpsc::channel(READ_AHEAD);
        let budget = Arc::new(Semaphore::new(READ_AHEAD_BYTES));
        let cancel = CancellationToken::new();
        spawn_guarded(
            cancel.clone(),
            read_udp(Arc::clone(&socket), packets, budget),
        );
        let (link, writer) = Link::new(
            LinkSender::Udp(socket),
            None,
            TEST_CONTROL_QUEUE,
            cancel.clone().drop_guard(),
        );
        spawn_guarded(cancel, writer);
        (link, receiver)
    }

    /// A datagram the link's socket does not take is one datagram lost: the
    /// link goes on, and the next reaches the server. Here the socket
    /// refuses a datagram longer than UDP carries.
    #[tokio::test]
    async fn a_udp_link_loses_the_datagram_its_socket_does_not_take_and_no_more() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (link, mut receiver) = udp_link(server.local_addr().unwrap()).await;

        assert!(link.queue_data(vec![0_u8; 70_000]));
        assert!(link.queue_data(b"to the server".to_vec()));
        let mut buffer = [0_u8; 64];
        let (read, client) = timeout(Duration::from_secs(5), server.recv_from(&mut buffer))
            .await
            .expect("the link still sends")
            .unwrap();
        assert_eq!(&buffer[..read], b"to the server");
        assert!(
            timeout(Duration::from_millis(50), link.failed())
                .await
                .is_err(),
            "a datagram that was not sent is not the link's failure"
        );
        server.send_to(b"its answer", client).await.unwrap();
        let answer = timeout(Duration::from_secs(5), receiver.recv())
            .await
            .expect("the link still receives")
            .expect("the reader goes on");
        assert_eq!(answer.bytes, b"its answer");
    }

    /// The server's host answering that nothing listens on the port ends
    /// the link at once, so the next remote is tried without waiting out
    /// the handshake window.
    #[tokio::test]
    async fn a_udp_link_ends_when_nothing_listens_on_the_servers_port() {
        let unbound = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = unbound.local_addr().unwrap();
        drop(unbound);
        let (link, mut receiver) = udp_link(server).await;

        timeout(Duration::from_secs(5), async {
            loop {
                link.queue_data(b"unanswered".to_vec());
                tokio::select! {
                    _ = link.failed() => break,
                    packet = receiver.recv() => {
                        assert!(packet.is_none(), "nothing answers");
                        break;
                    }
                    () = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
            }
        })
        .await
        .expect("the refusal ends the link");
    }

    /// A hop's sender that fails its first datagrams as told, and keeps the
    /// rest.
    struct HopSender {
        failures: std::sync::Mutex<Vec<DatagramError>>,
        sent: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    }

    impl OutboundDatagramSender for HopSender {
        fn send_cancellation(&self) -> crate::outbound::DatagramSendCancellation {
            crate::outbound::DatagramSendCancellation::AtomicDatagram
        }

        fn send<'a>(
            &'a self,
            _: &'a ConnectTarget,
            payload: &'a [u8],
        ) -> crate::outbound::DatagramFuture<'a, ()> {
            Box::pin(async move {
                if let Some(failure) = self.failures.lock().unwrap().pop() {
                    return Err(failure);
                }
                self.sent.lock().unwrap().push(payload.to_vec());
                Ok(())
            })
        }
    }

    /// A hop's receiver that yields what it was given and then waits.
    struct HopReceiver(Vec<Result<Option<(ConnectTarget, Vec<u8>)>, DatagramError>>);

    impl OutboundDatagramReceiver for HopReceiver {
        fn recv(
            &mut self,
        ) -> crate::outbound::DatagramFuture<'_, Option<(ConnectTarget, Vec<u8>)>> {
            Box::pin(async move {
                match self.0.pop() {
                    Some(next) => next,
                    None => std::future::pending().await,
                }
            })
        }
    }

    fn refused() -> DatagramError {
        DatagramError::NativeSocket(io::ErrorKind::ConnectionRefused.into())
    }

    fn broken() -> DatagramError {
        DatagramError::Carrier(io::ErrorKind::BrokenPipe.into())
    }

    fn hop_link(
        failures: Vec<DatagramError>,
    ) -> (
        Link,
        Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
        Arc<OnceLock<SocketAddr>>,
    ) {
        let sent = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sender = HopSender {
            failures: std::sync::Mutex::new(failures),
            sent: Arc::clone(&sent),
        };
        let cancel = CancellationToken::new();
        let peer_lock = Arc::new(OnceLock::new());
        let (link, writer) = Link::new(
            LinkSender::Datagrams {
                sender: Box::new(sender),
                server: ConnectTarget {
                    host: "192.0.2.1".into(),
                    port: 1194,
                },
            },
            Some(Arc::clone(&peer_lock)),
            TEST_CONTROL_QUEUE,
            cancel.clone().drop_guard(),
        );
        spawn_guarded(cancel, writer);
        (link, sent, peer_lock)
    }

    /// Through a hop the link's datagrams are the hop's: an error about one
    /// datagram or its path loses that one, only an error of the hop's
    /// carrier ends the link, and once locked to the server's `SocketAddr`,
    /// spoofed peers are dropped.
    #[tokio::test]
    async fn a_link_through_a_hop_loses_a_refused_datagram_locks_its_peer_and_ends_with_the_hops_carrier(
    ) {
        let (link, sent, peer_lock) = hop_link(vec![refused()]);
        assert!(link.queue_data(b"refused".to_vec()));
        assert!(link.queue_data(b"taken".to_vec()));
        timeout(Duration::from_secs(5), async {
            while sent.lock().unwrap().is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the datagram after the refused one goes out");
        assert_eq!(*sent.lock().unwrap(), [b"taken".to_vec()]);
        assert!(
            timeout(Duration::from_millis(50), link.failed())
                .await
                .is_err(),
            "a refused datagram is not the link's failure"
        );

        let real_addr: SocketAddr = "192.0.2.1:1194".parse().unwrap();
        let spoof_addr: SocketAddr = "198.51.100.9:9999".parse().unwrap();
        assert!(link.accepts_peer(Some(spoof_addr)));
        link.lock_peer(real_addr);
        assert!(link.accepts_peer(Some(real_addr)));
        assert!(!link.accepts_peer(Some(spoof_addr)));

        let (link, _, _) = hop_link(vec![broken()]);
        assert!(link.queue_data(b"lost with the carrier".to_vec()));
        timeout(Duration::from_secs(5), link.failed())
            .await
            .expect("the carrier's error ends the link");

        let (packets, mut receiver) = mpsc::channel(READ_AHEAD);
        let budget = Arc::new(Semaphore::new(READ_AHEAD_BYTES));
        let server = ConnectTarget::from_socket_addr(real_addr);
        let spoof = ConnectTarget::from_socket_addr(spoof_addr);
        // Taken from the end: a datagram error, a valid server packet (after
        // peer_lock was set above), a spoofed packet that must be dropped,
        // another valid server packet, then the carrier's error.
        let incoming = HopReceiver(vec![
            Err(broken()),
            Ok(Some((server.clone(), b"second from server".to_vec()))),
            Ok(Some((spoof, b"spoofed peer".to_vec()))),
            Ok(Some((server, b"after the refusal".to_vec()))),
            Err(refused()),
        ]);
        tokio::spawn(read_datagrams(
            Box::new(incoming),
            packets,
            budget,
            peer_lock,
        ));
        let first = timeout(Duration::from_secs(5), receiver.recv())
            .await
            .expect("the reader goes on after an error about one datagram")
            .expect("first packet");
        assert_eq!(first.bytes, b"after the refusal");
        assert_eq!(first.from, Some(real_addr));
        let second = timeout(Duration::from_secs(5), receiver.recv())
            .await
            .expect("second server packet arrives while spoofed peer is skipped")
            .expect("second packet");
        assert_eq!(second.bytes, b"second from server");
        assert!(timeout(Duration::from_secs(5), receiver.recv())
            .await
            .expect("the carrier's error ends the reader")
            .is_none());
    }

    /// A session that ends leaves the link what it queued last. The writer
    /// writes it out when the link takes it, and a link that takes nothing
    /// holds the tunnel task no longer than [`CLOSE_FLUSH`].
    #[tokio::test(start_paused = true)]
    async fn closing_writes_what_is_queued_and_waits_no_longer_than_the_flush_for_a_stalled_link() {
        let (link, mut peer) = stream_link();
        link.queue_control(b"exit".to_vec());
        let reading = tokio::spawn(async move {
            let last = next_frame(&mut peer).await;
            // The writer is gone, and its end of the link with it.
            assert!(peer.read_u16().await.is_err());
            last
        });
        let started = tokio::time::Instant::now();
        link.close().await;
        assert!(started.elapsed() < CLOSE_FLUSH);
        assert_eq!(reading.await.unwrap(), b"exit");

        let (link, _unread) = stream_link();
        assert!(link.queue_data(data_frame(0)));
        let started = tokio::time::Instant::now();
        link.close().await;
        assert_eq!(started.elapsed(), CLOSE_FLUSH);
    }
}
