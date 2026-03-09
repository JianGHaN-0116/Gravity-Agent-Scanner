use crate::models::*;
use crate::org_lookup::OrgLookup;
use dashmap::DashMap;
use dashmap::DashSet;
use futures::stream::{self, StreamExt};
use rand::seq::SliceRandom;
use reqwest::Client;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use sysinfo::System;
use tokio::net::TcpStream;
// ⚠️ 移除 use rand::Rng;

use pnet::packet::icmpv6::echo_reply::EchoReplyPacket;
use pnet::packet::icmpv6::echo_request::MutableEchoRequestPacket;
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
const RESULT_SETTLE_IDLE_MS: u64 = 600;
const PREFERRED_PORTS: [u16; 3] = [22, 80, 443];

struct StatelessVerifier;

impl StatelessVerifier {
    #[inline]
    fn generate_cookie(ip: &Ipv6Addr, nonce: u64) -> u32 {
        let mut hasher = DefaultHasher::new();
        COOKIE_SALT.hash(&mut hasher);
        nonce.hash(&mut hasher);
        ip.hash(&mut hasher);
        (hasher.finish() & 0xFFFFFFFF) as u32
    }

    #[inline]
    fn verify_tcp_ack(cookie: u32, received_ack: u32) -> bool {
        let expected = cookie.wrapping_add(1);
        received_ack == expected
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
        // 拉普拉斯平滑，防止冷启动被噪声主导
        (hits as f64 + 1.0) / (attempts as f64 + 3.0)
    }
}

struct PacketFactory;

impl PacketFactory {
    #[inline(always)]
    fn build_icmpv6_echo(buf: &mut [u8], identifier: u16, sequence: u16) -> usize {
        let mut packet = MutableEchoRequestPacket::new(buf).unwrap();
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
        tcp_packet_set_window(&mut packet, 64240);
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

fn tcp_packet_set_window(packet: &mut MutableTcpPacket, win: u16) {
    packet.set_window(win);
}

fn detect_outbound_interface() -> Ipv6Addr {
    use pnet::datalink;
    let mut best_candidate: Option<Ipv6Addr> = None;
    println!("🔍 [System] Initializing Network Interface Discovery...");
    for iface in datalink::interfaces() {
        if !iface.is_loopback() && !iface.ips.is_empty() && iface.is_up() {
            for ip in iface.ips {
                if let IpAddr::V6(v6) = ip.ip() {
                    let seg = v6.segments();
                    if (seg[0] & 0xe000) == 0x2000 {
                        println!("   ✅ Selected Interface: {} | IP: {}", iface.name, v6);
                        return v6;
                    }
                    if (seg[0] & 0xfe00) == 0xfc00 && best_candidate.is_none() {
                        best_candidate = Some(v6);
                    }
                }
            }
        }
    }
    if let Some(addr) = best_candidate {
        println!("   ⚠️ Warning: Falling back to ULA Address: {}", addr);
        return addr;
    }
    panic!("❌ [System Critical] No valid IPv6 interface found. Cannot proceed.");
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
    local_ip: Ipv6Addr,
    concurrency: usize,
    client: Client,
    pending_targets: Arc<DashMap<String, ProbeTicket>>,
    found_targets: Arc<DashSet<(String, u16, i64)>>,
    stats_pps: Arc<AtomicU64>,
    senders: std::sync::Mutex<PacketSenders>,
    org_lookup: Arc<OrgLookup>,
    probe_stats: Arc<DashMap<String, OrgProbeStats>>,
}

struct PacketSenders {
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

fn parse_icmpv6_du_udp_quote(packet: &Icmpv6Packet<'_>) -> Option<(u16, u16)> {
    // ICMPv6 Destination Unreachable:
    // [type|code|checksum|unused(4)] + invoking packet(IPv6 header + transport header...)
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

    let local_ip = match source_ip_arg {
        Some(ip) => Ipv6Addr::from_str(&ip).expect("Invalid Source IP"),
        None => detect_outbound_interface(),
    };

    let public_ip = detect_public_ip(&client).await;
    println!("🌍 [System] Public IP: {}", public_ip);
    let org_lookup = Arc::new(OrgLookup::load());

    let (tx_tcp, _) = transport::transport_channel(
        BUFFER_SIZE_16MB,
        TransportChannelType::Layer4(TransportProtocol::Ipv6(IpNextHeaderProtocols::Tcp)),
    )
    .expect("Failed to init TCP sender");
    let (tx_udp, _) = transport::transport_channel(
        BUFFER_SIZE_16MB,
        TransportChannelType::Layer4(TransportProtocol::Ipv6(IpNextHeaderProtocols::Udp)),
    )
    .expect("Failed to init UDP sender");
    let (tx_icmp, _) = transport::transport_channel(
        BUFFER_SIZE_16MB,
        TransportChannelType::Layer4(TransportProtocol::Ipv6(IpNextHeaderProtocols::Icmpv6)),
    )
    .expect("Failed to init ICMP sender");

    let ctx = Arc::new(EngineContext {
        master_url: master_url.clone(),
        agent_id: agent_id.clone(),
        local_ip,
        concurrency,
        client: client.clone(),
        pending_targets: Arc::new(DashMap::with_capacity(20000)),
        found_targets: Arc::new(DashSet::with_capacity(5000)),
        stats_pps: Arc::new(AtomicU64::new(0)),
        senders: std::sync::Mutex::new(PacketSenders {
            tx_tcp,
            tx_udp,
            tx_icmp,
        }),
        org_lookup,
        probe_stats: Arc::new(DashMap::new()),
    });

    spawn_receiver_service(ctx.clone());
    spawn_heartbeat_service(ctx.clone(), public_ip);

    run_task_loop(ctx).await;
}

fn spawn_receiver_service(ctx: Arc<EngineContext>) {
    std::thread::spawn(move || {
        let rx_icmp = transport::transport_channel(
            BUFFER_SIZE_16MB,
            TransportChannelType::Layer4(TransportProtocol::Ipv6(IpNextHeaderProtocols::Icmpv6)),
        );
        let rx_tcp = transport::transport_channel(
            BUFFER_SIZE_16MB,
            TransportChannelType::Layer4(TransportProtocol::Ipv6(IpNextHeaderProtocols::Tcp)),
        );
        let rx_udp = transport::transport_channel(
            BUFFER_SIZE_16MB,
            TransportChannelType::Layer4(TransportProtocol::Ipv6(IpNextHeaderProtocols::Udp)),
        );

        let (_, mut rx_icmp) = rx_icmp.expect("Failed to init ICMP Receiver");
        let (_, mut rx_tcp) = rx_tcp.expect("Failed to init TCP Receiver");
        let (_, mut rx_udp) = rx_udp.expect("Failed to init UDP Receiver");

        let ctx_icmp = ctx.clone();
        std::thread::spawn(move || {
            let mut iter = pnet::transport::icmpv6_packet_iter(&mut rx_icmp);
            while let Ok((packet, addr)) = iter.next() {
                let icmp_type = packet.get_icmpv6_type();
                let ip_str = addr.to_string();
                let Some(ticket) = ctx_icmp.pending_targets.get(&ip_str) else {
                    continue;
                };
                if icmp_type == Icmpv6Types::EchoReply {
                    // 回显应答需校验 identifier/sequence，避免跨批次污染
                    if let Some(echo) = EchoReplyPacket::new(packet.packet()) {
                        if echo.get_identifier() == ticket.icmp_id
                            && echo.get_sequence_number() == ticket.icmp_seq
                        {
                            ctx_icmp.found_targets.insert((ip_str.clone(), 0, 10));
                            let org = ctx_icmp.org_of_ip(&ip_str);
                            ctx_icmp.mark_probe_hit(&org, ProbeKind::IcmpEcho);
                        }
                    }
                } else if icmp_type == Icmpv6Types::DestinationUnreachable {
                    // 校验 ICMPv6 引用的原始 UDP 头，确认属于本批次探针后再记命中
                    if let Some((src_port, dst_port)) = parse_icmpv6_du_udp_quote(&packet) {
                        let matched = (dst_port == 53 && src_port == ticket.udp53_src)
                            || (dst_port == 443 && src_port == ticket.udp443_src);
                        if matched {
                            ctx_icmp
                                .found_targets
                                .insert((ip_str.clone(), dst_port, 10));
                            let org = ctx_icmp.org_of_ip(&ip_str);
                            match dst_port {
                                53 => ctx_icmp.mark_probe_hit(&org, ProbeKind::Udp53),
                                443 => ctx_icmp.mark_probe_hit(&org, ProbeKind::Udp443),
                                _ => {}
                            }
                        }
                    }
                }
            }
        });

        let ctx_udp = ctx.clone();
        std::thread::spawn(move || {
            let mut iter = pnet::transport::udp_packet_iter(&mut rx_udp);
            while let Ok((packet, addr)) = iter.next() {
                let ip_str = addr.to_string();
                if let Some(ticket) = ctx_udp.pending_targets.get(&ip_str) {
                    let src_port = packet.get_source();
                    let dst_port = packet.get_destination();
                    let matched = (src_port == 53 && dst_port == ticket.udp53_src)
                        || (src_port == 443 && dst_port == ticket.udp443_src);
                    if matched {
                        ctx_udp.found_targets.insert((ip_str.clone(), src_port, 10));
                        let org = ctx_udp.org_of_ip(&ip_str);
                        match src_port {
                            53 => ctx_udp.mark_probe_hit(&org, ProbeKind::Udp53),
                            443 => ctx_udp.mark_probe_hit(&org, ProbeKind::Udp443),
                            _ => {}
                        }
                    }
                }
            }
        });

        let mut iter = pnet::transport::tcp_packet_iter(&mut rx_tcp);
        while let Ok((packet, addr)) = iter.next() {
            let ip_str = addr.to_string();
            if let Some(ticket) = ctx.pending_targets.get(&ip_str) {
                let flags = packet.get_flags();
                if StatelessVerifier::verify_tcp_ack(
                    ticket.tcp_cookie,
                    packet.get_acknowledgement(),
                ) {
                    if flags & TcpFlags::ACK != 0 || flags & TcpFlags::RST != 0 {
                        let port = packet.get_source();
                        ctx.found_targets.insert((ip_str.clone(), port, 10));
                        let org = ctx.org_of_ip(&ip_str);
                        match port {
                            22 => ctx.mark_probe_hit(&org, ProbeKind::Tcp22),
                            80 => ctx.mark_probe_hit(&org, ProbeKind::Tcp80),
                            443 => ctx.mark_probe_hit(&org, ProbeKind::Tcp443),
                            _ => {}
                        }
                    }
                }
            }
        }
    });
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

        ctx.pending_targets.clear();
        for ip in &resp.targets {
            if let Ok(v6) = Ipv6Addr::from_str(ip) {
                let cookie = StatelessVerifier::generate_cookie(&v6, batch_nonce);
                let ticket = ProbeTicket {
                    tcp_cookie: cookie,
                    icmp_id: id_from_cookie(cookie),
                    icmp_seq: seq_from_cookie(cookie),
                    udp53_src: derive_udp_src_port(cookie, false),
                    udp443_src: derive_udp_src_port(cookie, true),
                };
                ctx.pending_targets.insert(ip.clone(), ticket);
            }
        }
        ctx.found_targets.clear();

        let mut shuffled_targets = resp.targets.clone();
        shuffled_targets.shuffle(&mut rand::thread_rng());

        let ctx_clone = ctx.clone();
        let targets_clone = shuffled_targets.clone();

        if let Err(e) = tokio::task::spawn_blocking(move || {
            send_multi_protocol_burst(&ctx_clone, &targets_clone)
        })
        .await
        .unwrap()
        {
            eprintln!("❌ [Engine] Burst Error: {}", e);
        }

        let permits = if ctx.concurrency == 0 {
            std::thread::available_parallelism()
                .map(|n| n.get().saturating_mul(256))
                .unwrap_or(1024)
                .clamp(64, 8192)
        } else {
            (ctx.concurrency * 2).clamp(1, 8192)
        };

        // 使用有界并发流，避免“每 IP 一个 tokio::spawn”导致的调度风暴
        stream::iter(shuffled_targets.iter().cloned())
            .for_each_concurrent(Some(permits), |ip_str| {
                let found_ref = ctx.found_targets.clone();
                let ctx_ref = ctx.clone();
                async move {
                    let org = ctx_ref.org_of_ip(&ip_str);
                    let ports = ctx_ref.preferred_ports_for_org(&org);
                    for port in ports {
                        match port {
                            22 => ctx_ref.mark_probe_attempt(&org, ProbeKind::Tcp22),
                            80 => ctx_ref.mark_probe_attempt(&org, ProbeKind::Tcp80),
                            443 => ctx_ref.mark_probe_attempt(&org, ProbeKind::Tcp443),
                            _ => {}
                        }
                        let target = format!("[{}]:{}", ip_str, port);
                        if let Ok(Ok(_)) = tokio::time::timeout(
                            Duration::from_millis(APP_CONNECT_TIMEOUT_MS),
                            TcpStream::connect(&target),
                        )
                        .await
                        {
                            found_ref.insert((ip_str.clone(), port, 10));
                            break;
                        }
                    }
                }
            })
            .await;

        // 动态收敛：若短时间内无新增命中则提前结束；否则不超过 SCAN_TIMEOUT_MS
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

fn send_multi_protocol_burst(
    ctx: &Arc<EngineContext>,
    targets: &Vec<String>,
) -> Result<(), String> {
    let mut senders = ctx
        .senders
        .lock()
        .map_err(|_| "sender mutex poisoned".to_string())?;

    let mut tcp_buf = [0u8; 64];
    let mut udp_buf = [0u8; 128];
    let mut icmp_buf = [0u8; 32];

    let dns_payload = PacketFactory::dns_query_payload_google_com();

    for target_ip_str in targets {
        if let Ok(dst_ip) = Ipv6Addr::from_str(target_ip_str) {
            let Some(ticket) = ctx.pending_targets.get(target_ip_str) else {
                continue;
            };
            let ip_addr = IpAddr::V6(dst_ip);
            let org = ctx.org_of_ip(target_ip_str);
            let cookie = ticket.tcp_cookie;

            // 1. ICMPv6
            ctx.mark_probe_attempt(&org, ProbeKind::IcmpEcho);
            PacketFactory::build_icmpv6_echo(&mut icmp_buf, ticket.icmp_id, ticket.icmp_seq);
            if let Some(mut view) = MutableEchoRequestPacket::new(&mut icmp_buf) {
                let chk = pnet::packet::icmpv6::checksum(
                    &Icmpv6Packet::new(view.packet()).unwrap(),
                    &ctx.local_ip,
                    &dst_ip,
                );
                view.set_checksum(chk);
            }
            let _ = senders.tx_icmp.send_to(
                MutableEchoRequestPacket::new(&mut icmp_buf).unwrap(),
                ip_addr,
            );

            // 2. TCP 80
            let len = PacketFactory::build_tcp_syn(&mut tcp_buf, 80, cookie);
            let mut tcp_pkt = MutableTcpPacket::new(&mut tcp_buf[..len]).unwrap();
            let chk =
                pnet::packet::tcp::ipv6_checksum(&tcp_pkt.to_immutable(), &ctx.local_ip, &dst_ip);
            tcp_pkt.set_checksum(chk);
            let _ = senders.tx_tcp.send_to(tcp_pkt, ip_addr);

            // 3. TCP 443
            let len = PacketFactory::build_tcp_syn(&mut tcp_buf, 443, cookie);
            let mut tcp_pkt = MutableTcpPacket::new(&mut tcp_buf[..len]).unwrap();
            let chk =
                pnet::packet::tcp::ipv6_checksum(&tcp_pkt.to_immutable(), &ctx.local_ip, &dst_ip);
            tcp_pkt.set_checksum(chk);
            let _ = senders.tx_tcp.send_to(tcp_pkt, ip_addr);

            // 4. UDP DNS
            ctx.mark_probe_attempt(&org, ProbeKind::Udp53);
            let len = PacketFactory::build_udp(&mut udp_buf, ticket.udp53_src, 53, &dns_payload);
            let mut udp_pkt = MutableUdpPacket::new(&mut udp_buf[..len]).unwrap();
            let chk =
                pnet::packet::udp::ipv6_checksum(&udp_pkt.to_immutable(), &ctx.local_ip, &dst_ip);
            udp_pkt.set_checksum(chk);
            let _ = senders.tx_udp.send_to(udp_pkt, ip_addr);

            // 5. UDP HTTP3
            ctx.mark_probe_attempt(&org, ProbeKind::Udp443);
            let len = PacketFactory::build_udp(&mut udp_buf, ticket.udp443_src, 443, &[]);
            let mut udp_pkt = MutableUdpPacket::new(&mut udp_buf[..len]).unwrap();
            let chk =
                pnet::packet::udp::ipv6_checksum(&udp_pkt.to_immutable(), &ctx.local_ip, &dst_ip);
            udp_pkt.set_checksum(chk);
            let _ = senders.tx_udp.send_to(udp_pkt, ip_addr);

            ctx.stats_pps.fetch_add(5, Ordering::Relaxed);
        }
    }
    Ok(())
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
        let (ip, port, latency) = item.key();
        final_results.push(ScanResultPayload {
            ip: ip.clone(),
            port: *port,
            latency_ms: *latency,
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
