use std::net::SocketAddr;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, ReadHalf, WriteHalf};

use super::super::codec::{
    append_uot_connect_datagram, append_uot_datagram, UotConnectDatagramReader, UotDatagramReader,
    UOT_V1_MAGIC_HOST, UOT_V2_MAGIC_HOST,
};
use super::stream::AnyTlsServerStream;
use crate::inbound::acceptor::{
    AcceptedDatagramFace, InboundDatagram, InboundDatagramReceiver, InboundDatagramResponder,
    InboundFuture,
};
use crate::protocols::framed_udp::FramedWriteBuf;
use crate::target::{read_socks_address, ConnectTarget};

pub(super) enum StreamOpenRequest {
    Tcp(ConnectTarget),
    Uot(UotStreamMode),
}

pub(super) enum UotStreamMode {
    Eim(UotDatagramReader),
    Connect((ConnectTarget, UotConnectDatagramReader)),
}

impl UotStreamMode {
    pub(super) fn face(self, stream: AnyTlsServerStream, user: Arc<str>) -> AcceptedDatagramFace {
        let (read, write) = tokio::io::split(stream);
        let is_connect = matches!(self, Self::Connect(_));
        AcceptedDatagramFace {
            inbound: "anytls",
            user: Some(user),
            receiver: Box::new(AnyTlsUdpReceiver { read, mode: self }),
            responder: Box::new(AnyTlsUdpResponder {
                writer: FramedWriteBuf::new(write),
                is_connect,
            }),
            idle: Some(crate::relay::RELAY_IDLE_TIMEOUT),
        }
    }
}

pub(super) async fn read_stream_request(
    stream: &mut AnyTlsServerStream,
) -> Result<StreamOpenRequest, String> {
    let target = read_socks_address(stream).await?;
    if target.host.as_str() == UOT_V2_MAGIC_HOST {
        let mut is_connect = [0_u8; 1];
        stream
            .read_exact(&mut is_connect)
            .await
            .map_err(|error| format!("AnyTLS UoT v2 request header read failed: {error}"))?;
        let destination = read_socks_address(stream).await?;
        let mode = if is_connect[0] != 0 {
            UotStreamMode::Connect((destination, UotConnectDatagramReader::default()))
        } else {
            UotStreamMode::Eim(UotDatagramReader::default())
        };
        Ok(StreamOpenRequest::Uot(mode))
    } else if target.host.as_str() == UOT_V1_MAGIC_HOST {
        Ok(StreamOpenRequest::Uot(UotStreamMode::Eim(
            UotDatagramReader::default(),
        )))
    } else {
        Ok(StreamOpenRequest::Tcp(target))
    }
}

struct AnyTlsUdpReceiver {
    read: ReadHalf<AnyTlsServerStream>,
    mode: UotStreamMode,
}

impl InboundDatagramReceiver for AnyTlsUdpReceiver {
    fn next(&mut self) -> InboundFuture<'_, Option<InboundDatagram>> {
        Box::pin(async move {
            match &mut self.mode {
                UotStreamMode::Eim(reader) => Ok(reader
                    .read_frame(&mut self.read)
                    .await
                    .map_err(|error| error.to_string())?
                    .map(|(target, payload)| InboundDatagram {
                        source: None,
                        sub_session: Some(0),
                        target,
                        payload,
                    })),
                UotStreamMode::Connect((destination, reader)) => Ok(reader
                    .read_frame(&mut self.read)
                    .await
                    .map_err(|error| error.to_string())?
                    .map(|payload| InboundDatagram {
                        source: None,
                        sub_session: Some(0),
                        target: destination.clone(),
                        payload,
                    })),
            }
        })
    }
}

struct AnyTlsUdpResponder {
    writer: FramedWriteBuf<WriteHalf<AnyTlsServerStream>>,
    is_connect: bool,
}

impl InboundDatagramResponder for AnyTlsUdpResponder {
    fn respond<'a>(
        &'a self,
        _source: SocketAddr,
        _sub_session: Option<u32>,
        from: &'a ConnectTarget,
        payload: &'a [u8],
    ) -> InboundFuture<'a, ()> {
        let is_connect = self.is_connect;
        Box::pin(async move {
            self.writer
                .respond_one(|(), buf| {
                    if is_connect {
                        append_uot_connect_datagram(buf, payload)
                    } else {
                        append_uot_datagram(buf, from, payload)
                    }
                })
                .await
        })
    }

    fn respond_batch<'a>(
        &'a self,
        responses: &'a [crate::udp::UdpFaceResponse],
    ) -> InboundFuture<'a, ()> {
        let is_connect = self.is_connect;
        Box::pin(async move {
            self.writer
                .respond_batch(responses, |(), response, buf| {
                    if is_connect {
                        append_uot_connect_datagram(buf, &response.payload)
                    } else {
                        append_uot_datagram(buf, &response.source_endpoint, &response.payload)
                    }
                })
                .await
        })
    }
}
