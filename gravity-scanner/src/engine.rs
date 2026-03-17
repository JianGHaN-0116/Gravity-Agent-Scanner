use crate::models::*;
use crate::org_lookup::OrgLookup;
use dashmap::DashMap;
use futures::stream::{self, StreamExt};
use rand::seq::SliceRandom;
use reqwest::Client;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use sysinfo::System;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

use pnet::packet::icmp::echo_reply::EchoReplyPacket as EchoReplyPacketV4;
use pnet::packet::icmp::echo_request::MutableEchoRequestPacket as MutableEchoRequestPacketV4;
use pnet::packet::icmp::{IcmpCode, IcmpPacket, IcmpTypes};
use pnet::packet::icmpv6::echo_reply::EchoReplyPacket as EchoReplyPacketV6;
use pnet::packet::icmpv6::echo_request::MutableEchoRequestPacket as MutableEchoRequestPacketV6;
use pnet::packet::icmpv6::{Icmpv6Code, Icmpv6Packet, Icmpv6Types};
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::tcp::{MutableTcpPacket, TcpFlags};
use pnet::packet::udp::MutableUdpPacket;
use pnet::packet::{MutablePacket, Packet};
use pnet::transport::{self, TransportChannelType, TransportProtocol};

const BUFFER_SIZE_16MB: usize = 16 * 1024 * 1024;
const COOKIE_SALT: &str = "gravity-system-v1-salt";
const SCAN_TIMEOUT_MS: u64 = 3000;
const APP_CONNECT_TIMEOUT_MS: u64 = 2000;
const SSH_BANNER_TIMEOUT_MS: u64 = 1200;
const RESULT_SETTLE_IDLE_MS: u64 = 600;
const PREFERRED_PORTS: [u16; 3] = [22, 80, 443];

struct StatelessVerifier;

impl StatelessVerifier {
    #[inline]
    fn generate_cookie<T: Hash>(ip: &T, nonce: u64) -> u32 {
        let mut hasher = DefaultHasher::new();
        COOKIE_SALT.hash(&mut hasher);
        nonce.hash(&mut hasher);
        ip.hash(&mut hasher);
        (hasher.finish() & 0xFFFF_FFFF) as u32
    }

    #[inline]
    fn verify_tcp_ack(cookie: u32, received_ack: u32) -> bool {
        received_ack == cookie.wrapping_add(1)
    }
}

#[derive(Debug, Clone)]
struct ProbeTicket {
    tcp_cookie: u32,
    icmp_id: u16,
    icmp_seq: u16,
    udp53_src: u16,
    udp443_src: u16,
}

#[derive(Debug, Clone, Copy)]
enum ProbeKind {
    Tcp22,
    Tcp80,
    Tcp443,
    IcmpEcho,
    Udp53,
    Udp443,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AliveReason {
    SshBanner,
    TcpSyn,
    Icmp,
    Udp,
}

impl AliveReason {
    #[inline]
    fn as_str(self) -> &'static str {
        match self {
            AliveReason::SshBanner => "ssh_banner",
            AliveReason::TcpSyn => "tcp_syn",
            AliveReason::Icmp => "icmp",
            AliveReason::Udp => "udp",
        }
    }

    #[inline]
    fn priority(self) -> u8 {
        match self {
            AliveReason::SshBanner => 4,
            AliveReason::TcpSyn => 3,
            AliveReason::Icmp => 2,
            AliveReason::Udp => 1,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct FoundObservation {
    latency_ms: i64,
    reason: AliveReason,
}

#[derive(Debug, Clone, Default)]
struct OrgProbeStats {
    tcp22_attempts: u64,
    tcp22_hits: u64,
    tcp80_attempts: u64,
    tcp80_hits: u64,
    tcp443_attempts: u64,
    tcp443_hits: u64,
    icmp_attempts: u64,
    icmp_hits: u64,
    udp53_attempts: u64,
    udp53_hits: u64,
    udp443_attempts: u64,
    udp443_hits: u64,
}

impl OrgProbeStats {
    fn mark_attempt(&mut self, kind: ProbeKind) {
        match kind {
            ProbeKind::Tcp22 => self.tcp22_attempts += 1,
            ProbeKind::Tcp80 => self.tcp80_attempts += 1,
            ProbeKind::Tcp443 => self.tcp443_attempts += 1,
            ProbeKind::IcmpEcho => self.icmp_attempts += 1,
            ProbeKind::Udp53 => self.udp53_attempts += 1,
            ProbeKind::Udp443 => self.udp443_attempts += 1,
        }
    }

    fn mark_hit(&mut self, kind: ProbeKind) {
        match kind {
            ProbeKind::Tcp22 => self.tcp22_hits += 1,
            ProbeKind::Tcp80 => self.tcp80_hits += 1,
            ProbeKind::Tcp443 => self.tcp443_hits += 1,
            ProbeKind::IcmpEcho => self.icmp_hits += 1,
            ProbeKind::Udp53 => self.udp53_hits += 1,
            ProbeKind::Udp443 => self.udp443_hits += 1,
        }
    }

    fn score(&self, port: u16) -> f64 {
        let (hits, attempts) = match port {
            22 => (self.tcp22_hits, self.tcp22_attempts),
            80 => (self.tcp80_hits, self.tcp80_attempts),
            443 => (self.tcp443_hits, self.tcp443_attempts),
            _ => (0, 0),
        };
        (hits as f64 + 1.0) / (attempts as f64 + 3.0)
    }
}

#[derive(Debug)]
struct PendingTargetV4 {
    ip: Ipv4Addr,
    ip_text: Arc<str>,
    org: Arc<str>,
    ticket: ProbeTicket,
}

#[derive(Debug)]
struct PendingTargetV6 {
    ip: Ipv6Addr,
    ip_text: Arc<str>,
    org: Arc<str>,
    ticket: ProbeTicket,
}

#[derive(Clone)]
struct AppConnectTarget {
    socket_ip: IpAddr,
    ip_text: Arc<str>,
    org: Arc<str>,
}

struct PacketFactory;

impl PacketFactory {
    #[inline(always)]
    fn build_icmpv4_echo(buf: &mut [u8], identifier: u16, sequence: u16) -> usize {
        let mut packet = MutableEchoRequestPacketV4::new(&mut buf[..16]).unwrap();
        packet.set_icmp_type(IcmpTypes::EchoRequest);
        packet.set_icmp_code(IcmpCode::new(0));
        packet.set_identifier(identifier);
        packet.set_sequence_number(sequence);
        16
    }

    #[inline(always)]
    fn build_icmpv6_echo(buf: &mut [u8], identifier: u16, sequence: u16) -> usize {
        let mut packet = MutableEchoRequestPacketV6::new(&mut buf[..16]).unwrap();
        packet.set_icmpv6_type(Icmpv6Types::EchoRequest);
        packet.set_icmpv6_code(Icmpv6Code::new(0));
        packet.set_identifier(identifier);
        packet.set_sequence_number(sequence);
        16
    }

    #[inline(always)]
    fn build_tcp_syn(buf: &mut [u8], dst_port: u16, seq: u32) -> usize {
        let mut packet = MutableTcpPacket::new(buf).unwrap();
        packet.set_source(40000 + (rand::random::<u16>() % 20000));
        packet.set_destination(dst_port);
        packet.set_sequence(seq);
        packet.set_acknowledgement(0);
        packet.set_data_offset(8);
        packet.set_flags(TcpFlags::SYN);
        packet.set_window(64240);
        packet.set_urgent_ptr(0);

        let payload = packet.packet_mut();
        payload[20] = 2;
        payload[21] = 4;
        payload[22] = 0x05;
        payload[23] = 0xA0;
        payload[24] = 4;
        payload[25] = 2;
        payload[26] = 1;
        payload[27] = 3;
        payload[28] = 3;
        payload[29] = 7;
        payload[30] = 1;
        payload[31] = 1;

        32
    }

    #[inline(always)]
    fn build_udp(buf: &mut [u8], src_port: u16, dst_port: u16, payload: &[u8]) -> usize {
        let total_len = 8 + payload.len();
        let mut packet = MutableUdpPacket::new(&mut buf[..total_len]).unwrap();
        packet.set_source(src_port);
        packet.set_destination(dst_port);
        packet.set_length(total_len as u16);
        packet.set_payload(payload);
        total_len
    }

    fn dns_query_payload_google_com() -> Vec<u8> {
        vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x67,
            0x6f, 0x6f, 0x67, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00, 0x00, 0x1c, 0x00, 0x01,
        ]
    }
}

fn detect_outbound_ipv4() -> Option<Ipv4Addr> {
    use pnet::datalink;

    let mut best_private: Option<Ipv4Addr> = None;
    for iface in datalink::interfaces() {
        if iface.is_loopback() || !iface.is_up() {
            continue;
        }
        for ip in iface.ips {
            if let IpAddr::V4(v4) = ip.ip() {
                if v4.is_loopback() || v4.is_link_local() || v4.is_broadcast() {
                    continue;
                }
                if !v4.is_private() {
                    println!("   ✅ Selected IPv4 Interface: {} | IP: {}", iface.name, v4);
                    return Some(v4);
                }
                if best_private.is_none() {
                    best_private = Some(v4);
                }
            }
        }
    }
    if let Some(addr) = best_private {
        println!(
            "   ⚠️ Warning: Falling back to private IPv4 Address: {}",
            addr
        );
        return Some(addr);
    }
    None
}

fn detect_outbound_ipv6() -> Option<Ipv6Addr> {
    use pnet::datalink;

    let mut best_ula: Option<Ipv6Addr> = None;
    for iface in datalink::interfaces() {
        if iface.is_loopback() || !iface.is_up() {
            continue;
        }
        for ip in iface.ips {
            if let IpAddr::V6(v6) = ip.ip() {
                let seg = v6.segments();
                if (seg[0] & 0xe000) == 0x2000 {
                    println!("   ✅ Selected IPv6 Interface: {} | IP: {}", iface.name, v6);
                    return Some(v6);
                }
                if (seg[0] & 0xfe00) == 0xfc00 && best_ula.is_none() {
                    best_ula = Some(v6);
                }
            }
        }
    }
    if let Some(addr) = best_ula {
        println!("   ⚠️ Warning: Falling back to ULA IPv6 Address: {}", addr);
        return Some(addr);
    }
    None
}

async fn detect_public_ip(client: &Client) -> String {
    match client
        .get("https://4.ipw.cn")
        .timeout(Duration::from_secs(5))
        .send()
        .await
    {
        Ok(resp) => resp.text().await.unwrap_or_else(|_| "Unknown".to_string()),
        Err(_) => "Unknown".to_string(),
    }
}

struct EngineContext {
    master_url: String,
    agent_id: String,
    local_ipv4: Option<Ipv4Addr>,
    local_ipv6: Option<Ipv6Addr>,
    concurrency: usize,
    client: Client,
    pending_v4: Arc<DashMap<Ipv4Addr, Arc<PendingTargetV4>>>,
    pending_v6: Arc<DashMap<Ipv6Addr, Arc<PendingTargetV6>>>,
    found_targets: Arc<DashMap<(String, u16), FoundObservation>>,
    stats_pps: Arc<AtomicU64>,
    senders: std::sync::Mutex<PacketSenders>,
    org_lookup: Arc<OrgLookup>,
    probe_stats: Arc<DashMap<String, OrgProbeStats>>,
}

struct PacketSenders {
    ipv4: Option<Ipv4PacketSenders>,
    ipv6: Option<Ipv6PacketSenders>,
}

struct Ipv4PacketSenders {
    tx_tcp: transport::TransportSender,
    tx_udp: transport::TransportSender,
    tx_icmp: transport::TransportSender,
}

struct Ipv6PacketSenders {
    tx_tcp: transport::TransportSender,
    tx_udp: transport::TransportSender,
    tx_icmp: transport::TransportSender,
}

impl EngineContext {
    fn org_of_ip(&self, ip: &str) -> String {
        self.org_lookup.lookup(ip)
    }

    fn mark_probe_attempt(&self, org: &str, kind: ProbeKind) {
        let mut entry = self.probe_stats.entry(org.to_string()).or_default();
        entry.mark_attempt(kind);
    }

    fn mark_probe_hit(&self, org: &str, kind: ProbeKind) {
        let mut entry = self.probe_stats.entry(org.to_string()).or_default();
        entry.mark_hit(kind);
    }

    fn preferred_ports_for_org(&self, org: &str) -> [u16; 3] {
        let mut ports = PREFERRED_PORTS;
        if let Some(stats) = self.probe_stats.get(org) {
            ports.sort_by(|a, b| {
                stats
                    .score(*b)
                    .partial_cmp(&stats.score(*a))
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
        }
        ports
    }

    fn record_hit(&self, ip: &str, port: u16, latency_ms: i64, reason: AliveReason) {
        self.found_targets
            .entry((ip.to_string(), port))
            .and_modify(|existing| {
                if latency_ms < existing.latency_ms
                    || (latency_ms == existing.latency_ms
                        && reason.priority() > existing.reason.priority())
                {
                    *existing = FoundObservation { latency_ms, reason };
                }
            })
            .or_insert(FoundObservation { latency_ms, reason });
    }
}

#[inline]
fn tcp_probe_kind(port: u16) -> Option<ProbeKind> {
    match port {
        22 => Some(ProbeKind::Tcp22),
        80 => Some(ProbeKind::Tcp80),
        443 => Some(ProbeKind::Tcp443),
        _ => None,
    }
}

#[inline]
fn default_syn_ports() -> &'static [u16] {
    &[80, 443]
}

fn seq_from_cookie(cookie: u32) -> u16 {
    (cookie & 0xFFFF) as u16
}

fn id_from_cookie(cookie: u32) -> u16 {
    ((cookie >> 16) & 0xFFFF) as u16
}

#[inline]
fn derive_udp_src_port(cookie: u32, high_band: bool) -> u16 {
    if high_band {
        40000 + (((cookie >> 14) & 0x3fff) as u16)
    } else {
        20000 + ((cookie & 0x3fff) as u16)
    }
}

fn parse_icmpv4_du_udp_quote(packet: &IcmpPacket<'_>) -> Option<(u16, u16)> {
    let payload = packet.payload();
    if payload.len() < 4 + 20 + 8 {
        return None;
    }
    let quoted = &payload[4..];
    let header_len = ((quoted[0] & 0x0f) as usize) * 4;
    if quoted.len() < header_len + 8 {
        return None;
    }
    if quoted[9] != IpNextHeaderProtocols::Udp.0 {
        return None;
    }
    let src = u16::from_be_bytes([quoted[header_len], quoted[header_len + 1]]);
    let dst = u16::from_be_bytes([quoted[header_len + 2], quoted[header_len + 3]]);
    Some((src, dst))
}

fn parse_icmpv6_du_udp_quote(packet: &Icmpv6Packet<'_>) -> Option<(u16, u16)> {
    let payload = packet.payload();
    if payload.len() < 4 + 40 + 8 {
        return None;
    }
    let quoted = &payload[4..];
    if quoted[6] != IpNextHeaderProtocols::Udp.0 {
        return None;
    }
    let udp_offset = 40;
    let src = u16::from_be_bytes([quoted[udp_offset], quoted[udp_offset + 1]]);
    let dst = u16::from_be_bytes([quoted[udp_offset + 2], quoted[udp_offset + 3]]);
    Some((src, dst))
}

fn contains_ssh_banner(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let text = String::from_utf8_lossy(data);
    text.lines()
        .map(|line| line.trim_start_matches('\r'))
        .any(|line| line.starts_with("SSH-"))
}

async fn probe_ssh_banner(stream: &mut TcpStream) -> bool {
    let mut buf = [0u8; 256];
    match tokio::time::timeout(
        Duration::from_millis(SSH_BANNER_TIMEOUT_MS),
        stream.read(&mut buf),
    )
    .await
    {
        Ok(Ok(n)) if n > 0 => contains_ssh_banner(&buf[..n]),
        _ => false,
    }
}

pub async fn run_agent(master_url: String, concurrency: usize, source_ip_arg: Option<String>) {
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    let agent_id = uuid::Uuid::new_v4().to_string();
    println!(
        "🚀 [System] Agent initialized (FULL SPEED MODE). ID: {}",
        agent_id
    );
    println!("🔍 [System] Initializing Network Interface Discovery...");

    let source_ip = source_ip_arg
        .as_deref()
        .and_then(|value| IpAddr::from_str(value).ok());
    let local_ipv4 = match source_ip {
        Some(IpAddr::V4(v4)) => Some(v4),
        _ => detect_outbound_ipv4(),
    };
    let local_ipv6 = match source_ip {
        Some(IpAddr::V6(v6)) => Some(v6),
        _ => detect_outbound_ipv6(),
    };

    if local_ipv4.is_none() {
        println!("   ⚠️ Warning: No usable IPv4 interface detected. IPv4 raw scanning disabled.");
    }
    if local_ipv6.is_none() {
        println!("   ⚠️ Warning: No usable IPv6 interface detected. IPv6 raw scanning disabled.");
    }

    let public_ip = detect_public_ip(&client).await;
    println!("🌍 [System] Public IP: {}", public_ip);
    let org_lookup = Arc::new(OrgLookup::load());

    let ipv4_senders = init_ipv4_senders();
    let ipv6_senders = init_ipv6_senders();

    let ctx = Arc::new(EngineContext {
        master_url: master_url.clone(),
        agent_id: agent_id.clone(),
        local_ipv4,
        local_ipv6,
        concurrency,
        client: client.clone(),
        pending_v4: Arc::new(DashMap::with_capacity(20000)),
        pending_v6: Arc::new(DashMap::with_capacity(20000)),
        found_targets: Arc::new(DashMap::with_capacity(5000)),
        stats_pps: Arc::new(AtomicU64::new(0)),
        senders: std::sync::Mutex::new(PacketSenders {
            ipv4: ipv4_senders,
            ipv6: ipv6_senders,
        }),
        org_lookup,
        probe_stats: Arc::new(DashMap::new()),
    });

    spawn_receiver_service(ctx.clone());
    spawn_heartbeat_service(ctx.clone(), public_ip);

    run_task_loop(ctx).await;
}

fn init_ipv4_senders() -> Option<Ipv4PacketSenders> {
    let (tx_tcp, _) = match transport::transport_channel(
        BUFFER_SIZE_16MB,
        TransportChannelType::Layer4(TransportProtocol::Ipv4(IpNextHeaderProtocols::Tcp)),
    ) {
        Ok(ch) => ch,
        Err(err) => {
            eprintln!("⚠️ [Engine] IPv4 TCP sender init failed: {}", err);
            return None;
        }
    };
    let (tx_udp, _) = match transport::transport_channel(
        BUFFER_SIZE_16MB,
        TransportChannelType::Layer4(TransportProtocol::Ipv4(IpNextHeaderProtocols::Udp)),
    ) {
        Ok(ch) => ch,
        Err(err) => {
            eprintln!("⚠️ [Engine] IPv4 UDP sender init failed: {}", err);
            return None;
        }
    };
    let (tx_icmp, _) = match transport::transport_channel(
        BUFFER_SIZE_16MB,
        TransportChannelType::Layer4(TransportProtocol::Ipv4(IpNextHeaderProtocols::Icmp)),
    ) {
        Ok(ch) => ch,
        Err(err) => {
            eprintln!("⚠️ [Engine] IPv4 ICMP sender init failed: {}", err);
            return None;
        }
    };
    Some(Ipv4PacketSenders {
        tx_tcp,
        tx_udp,
        tx_icmp,
    })
}

fn init_ipv6_senders() -> Option<Ipv6PacketSenders> {
    let (tx_tcp, _) = match transport::transport_channel(
        BUFFER_SIZE_16MB,
        TransportChannelType::Layer4(TransportProtocol::Ipv6(IpNextHeaderProtocols::Tcp)),
    ) {
        Ok(ch) => ch,
        Err(err) => {
            eprintln!("⚠️ [Engine] IPv6 TCP sender init failed: {}", err);
            return None;
        }
    };
    let (tx_udp, _) = match transport::transport_channel(
        BUFFER_SIZE_16MB,
        TransportChannelType::Layer4(TransportProtocol::Ipv6(IpNextHeaderProtocols::Udp)),
    ) {
        Ok(ch) => ch,
        Err(err) => {
            eprintln!("⚠️ [Engine] IPv6 UDP sender init failed: {}", err);
            return None;
        }
    };
    let (tx_icmp, _) = match transport::transport_channel(
        BUFFER_SIZE_16MB,
        TransportChannelType::Layer4(TransportProtocol::Ipv6(IpNextHeaderProtocols::Icmpv6)),
    ) {
        Ok(ch) => ch,
        Err(err) => {
            eprintln!("⚠️ [Engine] IPv6 ICMP sender init failed: {}", err);
            return None;
        }
    };
    Some(Ipv6PacketSenders {
        tx_tcp,
        tx_udp,
        tx_icmp,
    })
}

fn spawn_receiver_service(ctx: Arc<EngineContext>) {
    spawn_ipv4_receivers(ctx.clone());
    spawn_ipv6_receivers(ctx);
}

fn spawn_ipv4_receivers(ctx: Arc<EngineContext>) {
    let rx_icmp = transport::transport_channel(
        BUFFER_SIZE_16MB,
        TransportChannelType::Layer4(TransportProtocol::Ipv4(IpNextHeaderProtocols::Icmp)),
    );
    if let Ok((_, mut rx_icmp)) = rx_icmp {
        let ctx_icmp = ctx.clone();
        std::thread::spawn(move || {
            let mut iter = pnet::transport::icmp_packet_iter(&mut rx_icmp);
            while let Ok((packet, addr)) = iter.next() {
                let IpAddr::V4(src_ip) = addr else {
                    continue;
                };
                let Some(target) = ctx_icmp.pending_v4.get(&src_ip) else {
                    continue;
                };
                if packet.get_icmp_type() == IcmpTypes::EchoReply {
                    if let Some(echo) = EchoReplyPacketV4::new(packet.packet()) {
                        if echo.get_identifier() == target.ticket.icmp_id
                            && echo.get_sequence_number() == target.ticket.icmp_seq
                        {
                            ctx_icmp.record_hit(target.ip_text.as_ref(), 0, 10, AliveReason::Icmp);
                            ctx_icmp.mark_probe_hit(target.org.as_ref(), ProbeKind::IcmpEcho);
                        }
                    }
                } else if packet.get_icmp_type() == IcmpTypes::DestinationUnreachable {
                    if let Some((src_port, dst_port)) = parse_icmpv4_du_udp_quote(&packet) {
                        let matched = (dst_port == 53 && src_port == target.ticket.udp53_src)
                            || (dst_port == 443 && src_port == target.ticket.udp443_src);
                        if matched {
                            ctx_icmp.record_hit(
                                target.ip_text.as_ref(),
                                dst_port,
                                10,
                                AliveReason::Udp,
                            );
                            match dst_port {
                                53 => {
                                    ctx_icmp.mark_probe_hit(target.org.as_ref(), ProbeKind::Udp53)
                                }
                                443 => {
                                    ctx_icmp.mark_probe_hit(target.org.as_ref(), ProbeKind::Udp443)
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        });
    } else if !ctx.pending_v4.is_empty() {
        eprintln!("⚠️ [Engine] Failed to init IPv4 ICMP receiver.");
    }

    let rx_udp = transport::transport_channel(
        BUFFER_SIZE_16MB,
        TransportChannelType::Layer4(TransportProtocol::Ipv4(IpNextHeaderProtocols::Udp)),
    );
    if let Ok((_, mut rx_udp)) = rx_udp {
        let ctx_udp = ctx.clone();
        std::thread::spawn(move || {
            let mut iter = pnet::transport::udp_packet_iter(&mut rx_udp);
            while let Ok((packet, addr)) = iter.next() {
                let IpAddr::V4(src_ip) = addr else {
                    continue;
                };
                let Some(target) = ctx_udp.pending_v4.get(&src_ip) else {
                    continue;
                };
                let src_port = packet.get_source();
                let dst_port = packet.get_destination();
                let matched = (src_port == 53 && dst_port == target.ticket.udp53_src)
                    || (src_port == 443 && dst_port == target.ticket.udp443_src);
                if matched {
                    ctx_udp.record_hit(target.ip_text.as_ref(), src_port, 10, AliveReason::Udp);
                    match src_port {
                        53 => ctx_udp.mark_probe_hit(target.org.as_ref(), ProbeKind::Udp53),
                        443 => ctx_udp.mark_probe_hit(target.org.as_ref(), ProbeKind::Udp443),
                        _ => {}
                    }
                }
            }
        });
    }

    let rx_tcp = transport::transport_channel(
        BUFFER_SIZE_16MB,
        TransportChannelType::Layer4(TransportProtocol::Ipv4(IpNextHeaderProtocols::Tcp)),
    );
    if let Ok((_, mut rx_tcp)) = rx_tcp {
        std::thread::spawn(move || {
            let mut iter = pnet::transport::tcp_packet_iter(&mut rx_tcp);
            while let Ok((packet, addr)) = iter.next() {
                let IpAddr::V4(src_ip) = addr else {
                    continue;
                };
                let Some(target) = ctx.pending_v4.get(&src_ip) else {
                    continue;
                };
                if StatelessVerifier::verify_tcp_ack(
                    target.ticket.tcp_cookie,
                    packet.get_acknowledgement(),
                ) {
                    let flags = packet.get_flags();
                    if flags & TcpFlags::ACK != 0 || flags & TcpFlags::RST != 0 {
                        let port = packet.get_source();
                        ctx.record_hit(target.ip_text.as_ref(), port, 10, AliveReason::TcpSyn);
                        if let Some(kind) = tcp_probe_kind(port) {
                            ctx.mark_probe_hit(target.org.as_ref(), kind);
                        }
                    }
                }
            }
        });
    }
}

fn spawn_ipv6_receivers(ctx: Arc<EngineContext>) {
    let rx_icmp = transport::transport_channel(
        BUFFER_SIZE_16MB,
        TransportChannelType::Layer4(TransportProtocol::Ipv6(IpNextHeaderProtocols::Icmpv6)),
    );
    if let Ok((_, mut rx_icmp)) = rx_icmp {
        let ctx_icmp = ctx.clone();
        std::thread::spawn(move || {
            let mut iter = pnet::transport::icmpv6_packet_iter(&mut rx_icmp);
            while let Ok((packet, addr)) = iter.next() {
                let IpAddr::V6(src_ip) = addr else {
                    continue;
                };
                let Some(target) = ctx_icmp.pending_v6.get(&src_ip) else {
                    continue;
                };
                if packet.get_icmpv6_type() == Icmpv6Types::EchoReply {
                    if let Some(echo) = EchoReplyPacketV6::new(packet.packet()) {
                        if echo.get_identifier() == target.ticket.icmp_id
                            && echo.get_sequence_number() == target.ticket.icmp_seq
                        {
                            ctx_icmp.record_hit(target.ip_text.as_ref(), 0, 10, AliveReason::Icmp);
                            ctx_icmp.mark_probe_hit(target.org.as_ref(), ProbeKind::IcmpEcho);
                        }
                    }
                } else if packet.get_icmpv6_type() == Icmpv6Types::DestinationUnreachable {
                    if let Some((src_port, dst_port)) = parse_icmpv6_du_udp_quote(&packet) {
                        let matched = (dst_port == 53 && src_port == target.ticket.udp53_src)
                            || (dst_port == 443 && src_port == target.ticket.udp443_src);
                        if matched {
                            ctx_icmp.record_hit(
                                target.ip_text.as_ref(),
                                dst_port,
                                10,
                                AliveReason::Udp,
                            );
                            match dst_port {
                                53 => {
                                    ctx_icmp.mark_probe_hit(target.org.as_ref(), ProbeKind::Udp53)
                                }
                                443 => {
                                    ctx_icmp.mark_probe_hit(target.org.as_ref(), ProbeKind::Udp443)
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        });
    } else if !ctx.pending_v6.is_empty() {
        eprintln!("⚠️ [Engine] Failed to init IPv6 ICMP receiver.");
    }

    let rx_udp = transport::transport_channel(
        BUFFER_SIZE_16MB,
        TransportChannelType::Layer4(TransportProtocol::Ipv6(IpNextHeaderProtocols::Udp)),
    );
    if let Ok((_, mut rx_udp)) = rx_udp {
        let ctx_udp = ctx.clone();
        std::thread::spawn(move || {
            let mut iter = pnet::transport::udp_packet_iter(&mut rx_udp);
            while let Ok((packet, addr)) = iter.next() {
                let IpAddr::V6(src_ip) = addr else {
                    continue;
                };
                let Some(target) = ctx_udp.pending_v6.get(&src_ip) else {
                    continue;
                };
                let src_port = packet.get_source();
                let dst_port = packet.get_destination();
                let matched = (src_port == 53 && dst_port == target.ticket.udp53_src)
                    || (src_port == 443 && dst_port == target.ticket.udp443_src);
                if matched {
                    ctx_udp.record_hit(target.ip_text.as_ref(), src_port, 10, AliveReason::Udp);
                    match src_port {
                        53 => ctx_udp.mark_probe_hit(target.org.as_ref(), ProbeKind::Udp53),
                        443 => ctx_udp.mark_probe_hit(target.org.as_ref(), ProbeKind::Udp443),
                        _ => {}
                    }
                }
            }
        });
    }

    let rx_tcp = transport::transport_channel(
        BUFFER_SIZE_16MB,
        TransportChannelType::Layer4(TransportProtocol::Ipv6(IpNextHeaderProtocols::Tcp)),
    );
    if let Ok((_, mut rx_tcp)) = rx_tcp {
        std::thread::spawn(move || {
            let mut iter = pnet::transport::tcp_packet_iter(&mut rx_tcp);
            while let Ok((packet, addr)) = iter.next() {
                let IpAddr::V6(src_ip) = addr else {
                    continue;
                };
                let Some(target) = ctx.pending_v6.get(&src_ip) else {
                    continue;
                };
                if StatelessVerifier::verify_tcp_ack(
                    target.ticket.tcp_cookie,
                    packet.get_acknowledgement(),
                ) {
                    let flags = packet.get_flags();
                    if flags & TcpFlags::ACK != 0 || flags & TcpFlags::RST != 0 {
                        let port = packet.get_source();
                        ctx.record_hit(target.ip_text.as_ref(), port, 10, AliveReason::TcpSyn);
                        if let Some(kind) = tcp_probe_kind(port) {
                            ctx.mark_probe_hit(target.org.as_ref(), kind);
                        }
                    }
                }
            }
        });
    }
}

fn spawn_heartbeat_service(ctx: Arc<EngineContext>, public_ip: String) {
    tokio::spawn(async move {
        let mut sys = System::new_all();
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;

            sys.refresh_cpu();
            sys.refresh_memory();
            let ram_usage = if sys.total_memory() > 0 {
                (sys.used_memory() as f32 / sys.total_memory() as f32) * 100.0
            } else {
                0.0
            };

            let pps = ctx.stats_pps.swap(0, Ordering::Relaxed);

            let hb = AgentHeartbeat {
                agent_id: ctx.agent_id.clone(),
                hostname: hostname::get()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or("unknown".into()),
                public_ip: public_ip.clone(),
                os: std::env::consts::OS.into(),
                cpu_usage: sys.global_cpu_info().cpu_usage(),
                ram_usage,
                pps: pps as u64,
                last_seen: 0,
            };

            let _ = ctx
                .client
                .post(format!("{}/api/agent/heartbeat", ctx.master_url))
                .json(&hb)
                .send()
                .await;
        }
    });
}

async fn run_task_loop(ctx: Arc<EngineContext>) {
    loop {
        let req = ctx
            .client
            .get(format!("{}/api/agent/task", ctx.master_url))
            .query(&[
                ("agent_id", ctx.agent_id.as_str()),
                ("wait_ms", "20000"),
                ("max_targets", "10000"),
            ]);
        let resp = match req.send().await {
            Ok(r) => r.json::<TaskResponse>().await.unwrap_or(TaskResponse {
                task_id: None,
                batch_id: None,
                targets: vec![],
                ports: vec![],
            }),
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(500)).await;
                continue;
            }
        };

        if resp.targets.is_empty() {
            continue;
        }

        let batch_size = resp.targets.len();
        let task_ports = resp.ports.clone();
        let lease_id = resp.task_id.clone();
        let Some(batch_id) = resp.batch_id.clone() else {
            continue;
        };
        let batch_nonce = lease_id
            .as_ref()
            .map(|s| {
                let mut hasher = DefaultHasher::new();
                s.hash(&mut hasher);
                hasher.finish()
            })
            .unwrap_or_else(|| chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0) as u64);

        ctx.pending_v4.clear();
        ctx.pending_v6.clear();
        ctx.found_targets.clear();

        let (mut prepared_v4, mut prepared_v6, app_targets) =
            prepare_targets(&ctx, &resp.targets, batch_nonce);

        prepared_v4.shuffle(&mut rand::thread_rng());
        prepared_v6.shuffle(&mut rand::thread_rng());

        let ctx_clone = ctx.clone();
        let burst_ports = task_ports.clone();
        if let Err(e) = tokio::task::spawn_blocking(move || {
            send_multi_protocol_burst(&ctx_clone, &prepared_v4, &prepared_v6, &burst_ports)
        })
        .await
        .unwrap()
        {
            eprintln!("❌ [Engine] Burst Error: {}", e);
        }

        run_app_connect_fallback(ctx.clone(), app_targets, task_ports).await;

        let settle_start = std::time::Instant::now();
        let mut last_change = settle_start;
        let mut last_alive = ctx.found_targets.len();
        loop {
            tokio::time::sleep(Duration::from_millis(120)).await;
            let now_alive = ctx.found_targets.len();
            if now_alive != last_alive {
                last_alive = now_alive;
                last_change = std::time::Instant::now();
            }
            if last_change.elapsed() >= Duration::from_millis(RESULT_SETTLE_IDLE_MS)
                || settle_start.elapsed() >= Duration::from_millis(SCAN_TIMEOUT_MS)
            {
                break;
            }
        }

        submit_results(&ctx, batch_id, lease_id, batch_size).await;
    }
}

fn prepare_targets(
    ctx: &Arc<EngineContext>,
    targets: &[String],
    batch_nonce: u64,
) -> (
    Vec<Arc<PendingTargetV4>>,
    Vec<Arc<PendingTargetV6>>,
    Vec<AppConnectTarget>,
) {
    let mut prepared_v4 = Vec::with_capacity(targets.len());
    let mut prepared_v6 = Vec::with_capacity(targets.len());
    let mut app_targets = Vec::with_capacity(targets.len());

    for ip_text in targets {
        let ip_arc: Arc<str> = Arc::from(ip_text.as_str());
        let org: Arc<str> = Arc::from(ctx.org_of_ip(ip_text));
        match IpAddr::from_str(ip_text) {
            Ok(IpAddr::V4(v4)) => {
                let cookie = StatelessVerifier::generate_cookie(&v4, batch_nonce);
                let target = Arc::new(PendingTargetV4 {
                    ip: v4,
                    ip_text: ip_arc.clone(),
                    org: org.clone(),
                    ticket: ProbeTicket {
                        tcp_cookie: cookie,
                        icmp_id: id_from_cookie(cookie),
                        icmp_seq: seq_from_cookie(cookie),
                        udp53_src: derive_udp_src_port(cookie, false),
                        udp443_src: derive_udp_src_port(cookie, true),
                    },
                });
                ctx.pending_v4.insert(v4, target.clone());
                prepared_v4.push(target);
                app_targets.push(AppConnectTarget {
                    socket_ip: IpAddr::V4(v4),
                    ip_text: ip_arc,
                    org,
                });
            }
            Ok(IpAddr::V6(v6)) => {
                let cookie = StatelessVerifier::generate_cookie(&v6, batch_nonce);
                let target = Arc::new(PendingTargetV6 {
                    ip: v6,
                    ip_text: ip_arc.clone(),
                    org: org.clone(),
                    ticket: ProbeTicket {
                        tcp_cookie: cookie,
                        icmp_id: id_from_cookie(cookie),
                        icmp_seq: seq_from_cookie(cookie),
                        udp53_src: derive_udp_src_port(cookie, false),
                        udp443_src: derive_udp_src_port(cookie, true),
                    },
                });
                ctx.pending_v6.insert(v6, target.clone());
                prepared_v6.push(target);
                app_targets.push(AppConnectTarget {
                    socket_ip: IpAddr::V6(v6),
                    ip_text: ip_arc,
                    org,
                });
            }
            Err(_) => {}
        }
    }

    (prepared_v4, prepared_v6, app_targets)
}

async fn run_app_connect_fallback(
    ctx: Arc<EngineContext>,
    targets: Vec<AppConnectTarget>,
    task_ports: Vec<u16>,
) {
    let permits = if ctx.concurrency == 0 {
        std::thread::available_parallelism()
            .map(|n| n.get().saturating_mul(256))
            .unwrap_or(1024)
            .clamp(64, 8192)
    } else {
        (ctx.concurrency * 2).clamp(1, 8192)
    };
    let ssh_banner_probe_enabled = task_ports.contains(&22);
    let task_ports = Arc::new(task_ports);

    stream::iter(targets.into_iter())
        .for_each_concurrent(Some(permits), |target| {
            let ctx_ref = ctx.clone();
            let task_ports = task_ports.clone();
            async move {
                let custom_ports = (!task_ports.is_empty()).then_some(task_ports.as_ref());
                let default_ports;
                let ports: &[u16] = if let Some(custom) = custom_ports {
                    custom
                } else {
                    default_ports = ctx_ref.preferred_ports_for_org(target.org.as_ref());
                    &default_ports
                };
                for &port in ports {
                    if let Some(kind) = tcp_probe_kind(port) {
                        ctx_ref.mark_probe_attempt(target.org.as_ref(), kind);
                    }
                    let socket = SocketAddr::new(target.socket_ip, port);
                    if let Ok(Ok(mut stream)) = tokio::time::timeout(
                        Duration::from_millis(APP_CONNECT_TIMEOUT_MS),
                        TcpStream::connect(socket),
                    )
                    .await
                    {
                        let reason = if ssh_banner_probe_enabled
                            && port == 22
                            && probe_ssh_banner(&mut stream).await
                        {
                            AliveReason::SshBanner
                        } else {
                            AliveReason::TcpSyn
                        };
                        ctx_ref.record_hit(target.ip_text.as_ref(), port, 10, reason);
                        if let Some(kind) = tcp_probe_kind(port) {
                            ctx_ref.mark_probe_hit(target.org.as_ref(), kind);
                        }
                        break;
                    }
                }
            }
        })
        .await;
}

fn send_multi_protocol_burst(
    ctx: &Arc<EngineContext>,
    targets_v4: &[Arc<PendingTargetV4>],
    targets_v6: &[Arc<PendingTargetV6>],
    task_ports: &[u16],
) -> Result<(), String> {
    let mut senders = ctx
        .senders
        .lock()
        .map_err(|_| "sender mutex poisoned".to_string())?;

    let dns_payload = PacketFactory::dns_query_payload_google_com();

    if let (Some(local_ipv4), Some(ipv4_senders)) = (ctx.local_ipv4, senders.ipv4.as_mut()) {
        send_ipv4_burst(
            ctx,
            ipv4_senders,
            local_ipv4,
            targets_v4,
            &dns_payload,
            task_ports,
        );
    } else if !targets_v4.is_empty() {
        eprintln!(
            "⚠️ [Engine] IPv4 raw probe path unavailable; falling back to async connect only."
        );
    }

    if let (Some(local_ipv6), Some(ipv6_senders)) = (ctx.local_ipv6, senders.ipv6.as_mut()) {
        send_ipv6_burst(
            ctx,
            ipv6_senders,
            local_ipv6,
            targets_v6,
            &dns_payload,
            task_ports,
        );
    } else if !targets_v6.is_empty() {
        eprintln!(
            "⚠️ [Engine] IPv6 raw probe path unavailable; falling back to async connect only."
        );
    }

    Ok(())
}

fn send_ipv4_burst(
    ctx: &Arc<EngineContext>,
    senders: &mut Ipv4PacketSenders,
    local_ip: Ipv4Addr,
    targets: &[Arc<PendingTargetV4>],
    dns_payload: &[u8],
    task_ports: &[u16],
) {
    let mut tcp_buf = [0u8; 64];
    let mut udp_buf = [0u8; 128];
    let mut icmp_buf = [0u8; 32];
    let custom_tcp_only = !task_ports.is_empty();
    let tcp_ports = if custom_tcp_only {
        task_ports
    } else {
        default_syn_ports()
    };

    for target in targets {
        let ip_addr = IpAddr::V4(target.ip);

        if !custom_tcp_only {
            ctx.mark_probe_attempt(target.org.as_ref(), ProbeKind::IcmpEcho);
            let icmp_len = PacketFactory::build_icmpv4_echo(
                &mut icmp_buf,
                target.ticket.icmp_id,
                target.ticket.icmp_seq,
            );
            if let Some(mut packet) = MutableEchoRequestPacketV4::new(&mut icmp_buf[..icmp_len]) {
                let checksum =
                    pnet::packet::icmp::checksum(&IcmpPacket::new(packet.packet()).unwrap());
                packet.set_checksum(checksum);
            }
            let _ = senders.tx_icmp.send_to(
                MutableEchoRequestPacketV4::new(&mut icmp_buf[..icmp_len]).unwrap(),
                ip_addr,
            );
        }

        for &port in tcp_ports {
            let len = PacketFactory::build_tcp_syn(&mut tcp_buf, port, target.ticket.tcp_cookie);
            let mut tcp_pkt = MutableTcpPacket::new(&mut tcp_buf[..len]).unwrap();
            let chk =
                pnet::packet::tcp::ipv4_checksum(&tcp_pkt.to_immutable(), &local_ip, &target.ip);
            tcp_pkt.set_checksum(chk);
            let _ = senders.tx_tcp.send_to(tcp_pkt, ip_addr);
        }

        if !custom_tcp_only {
            ctx.mark_probe_attempt(target.org.as_ref(), ProbeKind::Udp53);
            let len =
                PacketFactory::build_udp(&mut udp_buf, target.ticket.udp53_src, 53, dns_payload);
            let mut udp_pkt = MutableUdpPacket::new(&mut udp_buf[..len]).unwrap();
            let chk =
                pnet::packet::udp::ipv4_checksum(&udp_pkt.to_immutable(), &local_ip, &target.ip);
            udp_pkt.set_checksum(chk);
            let _ = senders.tx_udp.send_to(udp_pkt, ip_addr);

            ctx.mark_probe_attempt(target.org.as_ref(), ProbeKind::Udp443);
            let len = PacketFactory::build_udp(&mut udp_buf, target.ticket.udp443_src, 443, &[]);
            let mut udp_pkt = MutableUdpPacket::new(&mut udp_buf[..len]).unwrap();
            let chk =
                pnet::packet::udp::ipv4_checksum(&udp_pkt.to_immutable(), &local_ip, &target.ip);
            udp_pkt.set_checksum(chk);
            let _ = senders.tx_udp.send_to(udp_pkt, ip_addr);
        }

        let probes_sent = tcp_ports.len() + if custom_tcp_only { 0 } else { 3 };
        ctx.stats_pps
            .fetch_add(probes_sent as u64, Ordering::Relaxed);
    }
}

fn send_ipv6_burst(
    ctx: &Arc<EngineContext>,
    senders: &mut Ipv6PacketSenders,
    local_ip: Ipv6Addr,
    targets: &[Arc<PendingTargetV6>],
    dns_payload: &[u8],
    task_ports: &[u16],
) {
    let mut tcp_buf = [0u8; 64];
    let mut udp_buf = [0u8; 128];
    let mut icmp_buf = [0u8; 32];
    let custom_tcp_only = !task_ports.is_empty();
    let tcp_ports = if custom_tcp_only {
        task_ports
    } else {
        default_syn_ports()
    };

    for target in targets {
        let ip_addr = IpAddr::V6(target.ip);

        if !custom_tcp_only {
            ctx.mark_probe_attempt(target.org.as_ref(), ProbeKind::IcmpEcho);
            let icmp_len = PacketFactory::build_icmpv6_echo(
                &mut icmp_buf,
                target.ticket.icmp_id,
                target.ticket.icmp_seq,
            );
            if let Some(mut packet) = MutableEchoRequestPacketV6::new(&mut icmp_buf[..icmp_len]) {
                let chk = pnet::packet::icmpv6::checksum(
                    &Icmpv6Packet::new(packet.packet()).unwrap(),
                    &local_ip,
                    &target.ip,
                );
                packet.set_checksum(chk);
            }
            let _ = senders.tx_icmp.send_to(
                MutableEchoRequestPacketV6::new(&mut icmp_buf[..icmp_len]).unwrap(),
                ip_addr,
            );
        }

        for &port in tcp_ports {
            let len = PacketFactory::build_tcp_syn(&mut tcp_buf, port, target.ticket.tcp_cookie);
            let mut tcp_pkt = MutableTcpPacket::new(&mut tcp_buf[..len]).unwrap();
            let chk =
                pnet::packet::tcp::ipv6_checksum(&tcp_pkt.to_immutable(), &local_ip, &target.ip);
            tcp_pkt.set_checksum(chk);
            let _ = senders.tx_tcp.send_to(tcp_pkt, ip_addr);
        }

        if !custom_tcp_only {
            ctx.mark_probe_attempt(target.org.as_ref(), ProbeKind::Udp53);
            let len =
                PacketFactory::build_udp(&mut udp_buf, target.ticket.udp53_src, 53, dns_payload);
            let mut udp_pkt = MutableUdpPacket::new(&mut udp_buf[..len]).unwrap();
            let chk =
                pnet::packet::udp::ipv6_checksum(&udp_pkt.to_immutable(), &local_ip, &target.ip);
            udp_pkt.set_checksum(chk);
            let _ = senders.tx_udp.send_to(udp_pkt, ip_addr);

            ctx.mark_probe_attempt(target.org.as_ref(), ProbeKind::Udp443);
            let len = PacketFactory::build_udp(&mut udp_buf, target.ticket.udp443_src, 443, &[]);
            let mut udp_pkt = MutableUdpPacket::new(&mut udp_buf[..len]).unwrap();
            let chk =
                pnet::packet::udp::ipv6_checksum(&udp_pkt.to_immutable(), &local_ip, &target.ip);
            udp_pkt.set_checksum(chk);
            let _ = senders.tx_udp.send_to(udp_pkt, ip_addr);
        }

        let probes_sent = tcp_ports.len() + if custom_tcp_only { 0 } else { 3 };
        ctx.stats_pps
            .fetch_add(probes_sent as u64, Ordering::Relaxed);
    }
}

async fn submit_results(
    ctx: &Arc<EngineContext>,
    batch_id: String,
    task_id: Option<String>,
    total_scanned: usize,
) {
    let mut final_results = Vec::new();
    let mut unique_alive_ips = std::collections::HashSet::new();

    for item in ctx.found_targets.iter() {
        let (ip, port) = item.key();
        let observation = item.value();
        final_results.push(ScanResultPayload {
            ip: ip.clone(),
            port: *port,
            latency_ms: observation.latency_ms,
            alive_reason: observation.reason.as_str().to_string(),
        });
        unique_alive_ips.insert(ip.clone());
    }

    let req = SubmitResultRequest {
        batch_id,
        agent_id: ctx.agent_id.clone(),
        task_id,
        scanned_count: total_scanned as i64,
        results: final_results,
    };

    let mut attempts = 0;
    while attempts < 3 {
        let res = ctx
            .client
            .post(format!("{}/api/agent/result", ctx.master_url))
            .json(&req)
            .send()
            .await;
        if let Ok(r) = res {
            if r.status().is_success() {
                println!(
                    "✅ [Engine] Batch Completed. Targets: {}, Alive: {}",
                    total_scanned,
                    unique_alive_ips.len()
                );
                return;
            }
        }
        attempts += 1;
        tokio::time::sleep(Duration::from_millis(200 * attempts)).await;
    }
    eprintln!("⚠️ [Engine] Failed to submit results after retries.");
}
