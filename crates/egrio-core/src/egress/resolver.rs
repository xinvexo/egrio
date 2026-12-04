//! Physical DNS resolution: staggered physical-server fallback, UDP truncation
//! recovery over TCP, and candidate scheduling when no `DnsService` is attached.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::{
    rdata::{A, AAAA},
    RData, Record, RecordType,
};
use tokio::net::lookup_host as system_lookup_host;
use tokio::time::{sleep_until, timeout, timeout_at, Duration, Instant};

use super::pending::Pending;
use super::EgressRuntime;
use crate::dns::{transport::exchange_physical_server, wire};
use crate::target::{literal_socket_addr, ConnectTarget};

const DNS_QUERY_BUDGET: Duration = Duration::from_secs(5);
const SERVER_STAGGER: Duration = Duration::from_millis(250);
const SERVER_BUDGET: Duration = Duration::from_secs(2);
const MAX_PARALLEL_SERVERS: usize = 4;
const MAX_REPORTED_ERRORS: usize = 16;

impl EgressRuntime {
    /// DNS families remain independently ready so the TCP scheduler can dial
    /// an early result while keeping the other family's resolution alive.
    pub(crate) fn resolve_candidates<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        purpose: crate::dns::service::QueryPurpose,
    ) -> Result<Pending<'a, Result<Vec<SocketAddr>, String>>, String> {
        let target = ConnectTarget {
            host: host.into(),
            port,
        };
        self.validate_outbound_target(&target, true)
            .map_err(|reason| format!("target {} rejected: {reason}", target.authority()))?;
        let mut pending = Pending::new();
        // An absolute name's trailing dot does not make an IP literal a name.
        if let Some(address) = literal_socket_addr(host.trim_end_matches('.'), port) {
            pending.push(async move { Ok(vec![address]) });
        } else if crate::dns::resolver::is_localhost_name(host) {
            // RFC 6761 section 6.3: the loopback address, asking no one.
            let ipv6 = self.ipv6_enabled();
            pending.push(async move {
                let mut addresses = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))];
                if ipv6 {
                    addresses.push(SocketAddr::from((Ipv6Addr::LOCALHOST, port)));
                }
                Ok(addresses)
            });
        } else if let Some(service) = self.dns_service()? {
            // RFC 8305 section 3: AAAA first, A right after it.
            for ipv6 in [true, false] {
                if ipv6 && !service.ipv6_enabled() {
                    continue;
                }
                let service = service.clone();
                let context = self.dns_context.clone();
                pending.push(async move {
                    service
                        .resolve_family(host, port, ipv6, purpose, context)
                        .await
                });
            }
        } else if self.dns_servers().is_empty() {
            pending.push(async move {
                let addresses = timeout(DNS_QUERY_BUDGET, system_lookup_host((host, port)))
                    .await
                    .map_err(|_| format!("system DNS resolution for {host} timed out after 5s"))?
                    .map_err(|error| format!("failed to resolve {host}: {error}"))?;
                Ok(addresses
                    .filter(|address| self.ipv6_enabled() || address.is_ipv4())
                    .collect())
            });
        } else {
            let normalized = crate::dns::resolver::normalize_domain(host);
            for qtype in [RecordType::AAAA, RecordType::A] {
                if qtype == RecordType::AAAA && !self.ipv6_enabled() {
                    continue;
                }
                let request = wire::query_edns(&normalized, qtype)?;
                pending.push(async move {
                    let message = query_servers(self, request).await?;
                    wire::addresses(&message).map(|ips| {
                        ips.into_iter()
                            .map(|ip| SocketAddr::new(ip, port))
                            .collect()
                    })
                });
            }
        }
        Ok(match self.lookup_clock.clone() {
            Some(clock) => pending.inspected(move |result: &Result<Vec<SocketAddr>, String>| {
                if result.as_ref().is_ok_and(|addresses| !addresses.is_empty()) {
                    clock.answered();
                }
            }),
            None => pending,
        })
    }

    /// The address a proxy is handed for a name the hosts map: its first
    /// IPv4 address, else its first IPv6 one.
    pub(crate) fn hosts_target(&self, target: &ConnectTarget) -> Option<ConnectTarget> {
        if target.ip().is_some() {
            return None;
        }
        let addresses = self.dns_service().ok().flatten()?.hosts(&target.host)?;
        let address = addresses
            .iter()
            .find(|address| address.is_ipv4())
            .or_else(|| addresses.first())?;
        Some(ConnectTarget::from_ip(*address, target.port))
    }

    /// Complete resolution for consumers that select a single UDP endpoint.
    /// Collect both families under one budget, retaining any successful family
    /// when the other fails. IPv4 stays first regardless of DNS arrival order;
    /// TCP uses resolve_candidates directly and does not wait for this batch.
    pub(crate) async fn lookup_host(
        &self,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, String> {
        let mut pending =
            self.resolve_candidates(host, port, crate::dns::service::QueryPurpose::ProxyEndpoint)?;
        let mut addresses = Vec::new();
        let mut errors = Vec::new();
        let deadline = Instant::now() + DNS_QUERY_BUDGET;
        loop {
            match timeout_at(deadline, pending.next()).await {
                Ok(Some(Ok(result))) => {
                    for address in result {
                        if !addresses.contains(&address) {
                            addresses.push(address);
                        }
                    }
                }
                Ok(Some(Err(error))) => errors.push(error),
                Ok(None) => break,
                Err(_) => {
                    errors.push("DNS resolution budget expired".into());
                    break;
                }
            }
        }
        if !addresses.is_empty() {
            // Stable sort preserves each family's resolver order.
            addresses.sort_by_key(SocketAddr::is_ipv6);
            Ok(addresses)
        } else {
            Err(format!("failed to resolve {host}: {}", errors.join("; ")))
        }
    }

    /// Resolves a single-question A/AAAA `request` against physical DNS
    /// servers (preserving wire TTL, CNAME chain, and NXDOMAIN) or the OS
    /// resolver when no physical DNS server list is configured.
    pub(crate) async fn query_physical_dns(&self, request: &Message) -> Result<Message, String> {
        let question = request.queries.first().ok_or("missing DNS question")?;
        let ipv6 = question.query_type() == RecordType::AAAA;
        if ipv6 && !self.ipv6_enabled() {
            return Ok(wire::response(request, ResponseCode::NoError));
        }
        let host = question.name().to_ascii();
        if !self.dns_servers().is_empty()
            && literal_socket_addr(host.trim_end_matches('.'), 0).is_none()
            && !crate::dns::resolver::is_localhost_name(&host)
        {
            return query_servers(self, request.clone()).await;
        }
        let mut reply = wire::response(request, ResponseCode::NoError);
        let addresses = self.lookup_host(&host, 0).await?;
        for address in addresses.into_iter().filter(|addr| addr.is_ipv6() == ipv6) {
            reply.add_answer(Record::from_rdata(
                question.name().clone(),
                0,
                match address.ip() {
                    IpAddr::V4(ip) => RData::A(A(ip)),
                    IpAddr::V6(ip) => RData::AAAA(AAAA(ip)),
                },
            ));
        }
        Ok(reply)
    }
}

async fn query_servers(egress: &EgressRuntime, request: Message) -> Result<Message, String> {
    let deadline = Instant::now() + DNS_QUERY_BUDGET;
    let mut servers = egress.dns_servers().into_iter();
    let mut pending = Pending::new();
    let mut next_server = Some(Instant::now());
    let mut errors = Vec::new();
    let mut server_failure = None;
    loop {
        if pending.len() < MAX_PARALLEL_SERVERS
            && next_server.is_some_and(|when| when <= Instant::now())
        {
            if let Some(server) = servers.next() {
                let server_deadline = deadline.min(Instant::now() + SERVER_BUDGET);
                let request = &request;
                pending.push(async move {
                    exchange_physical_server(egress, request, server, server_deadline)
                        .await
                        .map_err(|error| format!("{server}: {error}"))
                });
                next_server = Some(Instant::now() + SERVER_STAGGER);
            } else {
                next_server = None;
            }
        }
        if pending.is_empty() && next_server.is_none() {
            break;
        }
        tokio::select! {
            result = pending.next(), if !pending.is_empty() => {
                match result.expect("pending DNS query") {
                    Ok(answer)
                        if !matches!(
                            answer.response_code,
                            ResponseCode::NoError | ResponseCode::NXDomain
                        ) =>
                    {
                        server_failure = Some(answer);
                    }
                    Ok(answer) => return Ok(answer),
                    Err(error) => if errors.len() < MAX_REPORTED_ERRORS { errors.push(error); },
                }
                if pending.is_empty() && next_server.is_some() {
                    next_server = Some(Instant::now());
                }
            }
            _ = sleep_until(next_server.unwrap_or(deadline)), if next_server.is_some() && pending.len() < MAX_PARALLEL_SERVERS => {},
            _ = sleep_until(deadline) => {
                errors.push("DNS query budget expired".into());
                break;
            }
        }
    }
    server_failure.ok_or_else(|| errors.join("; "))
}

#[cfg(test)]
mod tests;
