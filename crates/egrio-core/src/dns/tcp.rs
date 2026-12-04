use std::io;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::Semaphore;
use tokio::time::timeout;

use super::resolver::{resolve_dns_query_payload_for_transport, DnsQueryTransport};
use crate::attribution::ProcessInfo;
use crate::NativeCoreDevice;

const TCP_IDLE: Duration = Duration::from_secs(30);

/// Reads one RFC 1035 frame. Only EOF between frames is a clean close.
pub(crate) async fn read_frame(
    stream: &mut (impl AsyncRead + Unpin),
    request: &mut Vec<u8>,
) -> io::Result<bool> {
    let mut prefix = [0; 2];
    if stream.read(&mut prefix[..1]).await? == 0 {
        return Ok(false);
    }
    stream.read_exact(&mut prefix[1..]).await?;
    let len = usize::from(u16::from_be_bytes(prefix));
    if len == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "empty DNS frame",
        ));
    }
    request.resize(len, 0);
    stream.read_exact(request).await?;
    Ok(true)
}

pub(super) async fn write_frame(
    stream: &mut (impl AsyncWrite + Unpin),
    message: &[u8],
) -> io::Result<()> {
    let len = u16::try_from(message.len()).map_err(io::Error::other)?;
    let mut frame = Vec::with_capacity(message.len() + 2);
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(message);
    stream.write_all(&frame).await
}

/// Both DNS ingress paths pin policy only while a complete question is being answered.
pub(crate) async fn serve(
    device: &NativeCoreDevice,
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    process: Option<&ProcessInfo>,
    limit: Option<&Semaphore>,
) -> io::Result<()> {
    let mut query = Vec::new();
    let lifetime = device.session_cancellation();
    loop {
        tokio::select! {
            _ = lifetime.cancelled() => return Ok(()),
            result = timeout(TCP_IDLE, read_frame(stream, &mut query)) => {
                if !result?? { return Ok(()); }
            }
        }
        let _permit = match limit {
            Some(limit) => Some(limit.acquire().await.map_err(io::Error::other)?),
            None => None,
        };
        let query = &query;
        let client = &mut *stream;
        device
            .tracked_session(|runtime| async move {
                let cancel = runtime.connection_cancellation();
                let answer = async {
                    let reply = resolve_dns_query_payload_for_transport(
                        &runtime,
                        query,
                        process.and_then(|p| p.name.clone()),
                        process.and_then(|p| p.path.clone()),
                        DnsQueryTransport::Tcp,
                    )
                    .await
                    .map_err(io::Error::other)?;
                    write_frame(client, &reply).await
                };
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => Err(io::ErrorKind::Interrupted.into()),
                    result = timeout(TCP_IDLE, answer) => result?,
                }
            })
            .await?;
    }
}
