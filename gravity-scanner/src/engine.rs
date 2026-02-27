use crate::models::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;
use reqwest::Client;
use tokio::net::TcpStream;
use sysinfo::System;
use dashmap::DashSet;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use rand::seq::SliceRandom;
// ⚠️ 移除 use rand::Rng;

use pnet::packet::icmpv6::echo_request::MutableEchoRequestPacket;
use pnet::packet::icmpv6::{Icmpv6Types, Icmpv6Code, Icmpv6Packet};
use pnet::packet::tcp::{MutableTcpPacket, TcpFlags};
use pnet::packet::udp::MutableUdpPacket;
use pnet::packet::ip::IpNextHeaderProtocols;
use pnet::packet::{Packet, MutablePacket};
use pnet::transport::{self, TransportChannelType, TransportProtocol};

const BUFFER_SIZE_16MB: usize = 16 * 1024 * 1024;
const COOKIE_SALT: &str = "gravity-system-v1-salt";
const SCAN_TIMEOUT_MS: u64 = 3000;
const APP_CONNECT_TIMEOUT_MS: u64 = 2000;

struct StatelessVerifier;

impl StatelessVerifier {
    #[inline]
    fn generate_cookie(ip: &Ipv6Addr) -> u32 {
        let mut hasher = DefaultHasher::new();
        COOKIE_SALT.hash(&mut hasher);
        ip.hash(&mut hasher);
        (hasher.finish() & 0xFFFFFFFF) as u32
    }

    #[inline]
    fn verify_tcp_ack(ip: &Ipv6Addr, received_ack: u32) -> bool {
        let expected = Self::generate_cookie(ip).wrapping_add(1);
        received_ack == expected
    }
}

struct PacketFactory;

impl PacketFactory {
    #[inline(always)]
    fn build_icmpv6_echo(buf: &mut [u8]) -> usize {
        let mut packet = MutableEchoRequestPacket::new(buf).unwrap();
        packet.set_icmpv6_type(Icmpv6Types::EchoRequest);
        packet.set_icmpv6_code(Icmpv6Code::new(0));
        packet.set_identifier(0x1234);
        packet.set_sequence_number(1);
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
        payload[20] = 2; payload[21] = 4; payload[22] = 0x05; payload[23] = 0xA0; 
        payload[24] = 4; payload[25] = 2;
        payload[26] = 1;
        payload[27] = 3; payload[28] = 3; payload[29] = 7;
        payload[30] = 1; payload[31] = 1;

        32
    }

    #[inline(always)]
    fn build_udp(buf: &mut [u8], dst_port: u16, payload: &[u8]) -> usize {
        let total_len = 8 + payload.len();
        let mut packet = MutableUdpPacket::new(&mut buf[..total_len]).unwrap();
        packet.set_source(50000 + (rand::random::<u16>() % 10000));
        packet.set_destination(dst_port);
        packet.set_length(total_len as u16);
        packet.set_payload(payload);
        total_len
    }

    fn dns_query_payload_google_com() -> Vec<u8> {
        vec![
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x06, 0x67, 0x6f, 0x6f, 0x67, 0x6c, 0x65, 0x03, 0x63, 0x6f, 0x6d, 0x00,
            0x00, 0x1c, 0x00, 0x01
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
    match client.get("https://4.ipw.cn").timeout(Duration::from_secs(5)).send().await {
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
    pending_targets: Arc<DashSet<String>>,
    found_targets: Arc<DashSet<(String, u16, i64)>>,
    stats_pps: Arc<AtomicU64>,
}

pub async fn run_agent(master_url: String, concurrency: usize, source_ip_arg: Option<String>) {
    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    
    let agent_id = uuid::Uuid::new_v4().to_string();
    println!("🚀 [System] Agent initialized (FULL SPEED MODE). ID: {}", agent_id);

    let local_ip = match source_ip_arg {
        Some(ip) => Ipv6Addr::from_str(&ip).expect("Invalid Source IP"),
        None => detect_outbound_interface(),
    };
    
    let public_ip = detect_public_ip(&client).await;
    println!("🌍 [System] Public IP: {}", public_ip);

    let ctx = Arc::new(EngineContext {
        master_url: master_url.clone(),
        agent_id: agent_id.clone(),
        local_ip,
        concurrency,
        client: client.clone(),
        pending_targets: Arc::new(DashSet::with_capacity(20000)),
        found_targets: Arc::new(DashSet::with_capacity(5000)),
        stats_pps: Arc::new(AtomicU64::new(0)),
    });

    spawn_receiver_service(ctx.clone());
    spawn_heartbeat_service(ctx.clone(), public_ip);

    run_task_loop(ctx).await;
}

fn spawn_receiver_service(ctx: Arc<EngineContext>) {
    std::thread::spawn(move || {
        let rx_icmp = transport::transport_channel(BUFFER_SIZE_16MB, TransportChannelType::Layer4(TransportProtocol::Ipv6(IpNextHeaderProtocols::Icmpv6)));
        let rx_tcp = transport::transport_channel(BUFFER_SIZE_16MB, TransportChannelType::Layer4(TransportProtocol::Ipv6(IpNextHeaderProtocols::Tcp)));

        let (_, mut rx_icmp) = rx_icmp.expect("Failed to init ICMP Receiver");
        let (_, mut rx_tcp) = rx_tcp.expect("Failed to init TCP Receiver");

        let ctx_icmp = ctx.clone();
        std::thread::spawn(move || {
            let mut iter = pnet::transport::icmpv6_packet_iter(&mut rx_icmp);
            while let Ok((packet, addr)) = iter.next() {
                if packet.get_icmpv6_type() == Icmpv6Types::EchoReply {
                    let ip_str = addr.to_string();
                    if ctx_icmp.pending_targets.contains(&ip_str) {
                        ctx_icmp.found_targets.insert((ip_str, 0, 10));
                    }
                }
            }
        });

        let mut iter = pnet::transport::tcp_packet_iter(&mut rx_tcp);
        while let Ok((packet, addr)) = iter.next() {
            let ip_str = addr.to_string();
            if ctx.pending_targets.contains(&ip_str) {
                if let Ok(ipv6_addr) = Ipv6Addr::from_str(&ip_str) {
                    let flags = packet.get_flags();
                    if StatelessVerifier::verify_tcp_ack(&ipv6_addr, packet.get_acknowledgement()) {
                        if flags & TcpFlags::ACK != 0 || flags & TcpFlags::RST != 0 {
                            ctx.found_targets.insert((ip_str, packet.get_source(), 10));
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
            } else { 0.0 };
            
            let pps = ctx.stats_pps.swap(0, Ordering::Relaxed);

            let hb = AgentHeartbeat {
                agent_id: ctx.agent_id.clone(),
                hostname: hostname::get().map(|s| s.to_string_lossy().into_owned()).unwrap_or("unknown".into()),
                public_ip: public_ip.clone(),
                os: std::env::consts::OS.into(),
                cpu_usage: sys.global_cpu_info().cpu_usage(),
                ram_usage,
                pps: pps as u64,
                last_seen: 0,
            };
            
            let _ = ctx.client.post(format!("{}/api/agent/heartbeat", ctx.master_url))
                .json(&hb).send().await;
        }
    });
}

async fn run_task_loop(ctx: Arc<EngineContext>) {
    loop {
        let resp = match ctx.client.get(format!("{}/api/agent/task", ctx.master_url)).send().await {
            Ok(r) => r.json::<TaskResponse>().await.unwrap_or(TaskResponse{task_id:None, batch_id:None, targets:vec![]}),
            Err(_) => { tokio::time::sleep(Duration::from_millis(500)).await; continue; }
        };

        if resp.targets.is_empty() {
            tokio::time::sleep(Duration::from_millis(500)).await;
            continue;
        }

        let batch_size = resp.targets.len();
        
        ctx.pending_targets.clear();
        for ip in &resp.targets { ctx.pending_targets.insert(ip.clone()); }
        ctx.found_targets.clear();

        let mut shuffled_targets = resp.targets.clone();
        shuffled_targets.shuffle(&mut rand::thread_rng());

        let ctx_clone = ctx.clone();
        let targets_clone = shuffled_targets.clone();
        
        if let Err(e) = tokio::task::spawn_blocking(move || {
            send_multi_protocol_burst(&ctx_clone, &targets_clone)
        }).await.unwrap() {
             eprintln!("❌ [Engine] Burst Error: {}", e);
        }

        let permits = if ctx.concurrency == 0 { tokio::sync::Semaphore::MAX_PERMITS } else { ctx.concurrency * 2 };
        let semaphore = Arc::new(tokio::sync::Semaphore::new(permits));
        let mut handles = vec![];
        
        for ip in &shuffled_targets {
            let ip_str = ip.clone();
            let sem = semaphore.clone();
            let found_ref = ctx.found_targets.clone();
            handles.push(tokio::spawn(async move {
                let _permit = sem.acquire().await.unwrap();
                for port in [22, 80, 443] {
                    let target = format!("[{}]:{}", ip_str, port);
                    if let Ok(Ok(_)) = tokio::time::timeout(Duration::from_millis(APP_CONNECT_TIMEOUT_MS), TcpStream::connect(&target)).await {
                        found_ref.insert((ip_str.clone(), port, 10));
                        break; 
                    }
                }
            }));
        }
        
        for h in handles { let _ = h.await; }

        tokio::time::sleep(Duration::from_millis(SCAN_TIMEOUT_MS)).await;

        submit_results(&ctx, resp.batch_id.unwrap(), batch_size).await;
    }
}

fn send_multi_protocol_burst(ctx: &Arc<EngineContext>, targets: &Vec<String>) -> Result<(), String> {
    let (mut tx_tcp, _) = transport::transport_channel(BUFFER_SIZE_16MB, TransportChannelType::Layer4(TransportProtocol::Ipv6(IpNextHeaderProtocols::Tcp))).map_err(|e| e.to_string())?;
    let (mut tx_udp, _) = transport::transport_channel(BUFFER_SIZE_16MB, TransportChannelType::Layer4(TransportProtocol::Ipv6(IpNextHeaderProtocols::Udp))).map_err(|e| e.to_string())?;
    let (mut tx_icmp, _) = transport::transport_channel(BUFFER_SIZE_16MB, TransportChannelType::Layer4(TransportProtocol::Ipv6(IpNextHeaderProtocols::Icmpv6))).map_err(|e| e.to_string())?;

    let mut tcp_buf = [0u8; 64];
    let mut udp_buf = [0u8; 128];
    let mut icmp_buf = [0u8; 32];
    
    let dns_payload = PacketFactory::dns_query_payload_google_com();

    for target_ip_str in targets {
        if let Ok(dst_ip) = Ipv6Addr::from_str(target_ip_str) {
            let ip_addr = IpAddr::V6(dst_ip);
            let cookie = StatelessVerifier::generate_cookie(&dst_ip);

            // 1. ICMPv6
            PacketFactory::build_icmpv6_echo(&mut icmp_buf);
            if let Some(mut view) = MutableEchoRequestPacket::new(&mut icmp_buf) {
                 let chk = pnet::packet::icmpv6::checksum(&Icmpv6Packet::new(view.packet()).unwrap(), &ctx.local_ip, &dst_ip);
                 view.set_checksum(chk);
            }
            let _ = tx_icmp.send_to(MutableEchoRequestPacket::new(&mut icmp_buf).unwrap(), ip_addr);

            // 2. TCP 80
            let len = PacketFactory::build_tcp_syn(&mut tcp_buf, 80, cookie);
            let mut tcp_pkt = MutableTcpPacket::new(&mut tcp_buf[..len]).unwrap();
            let chk = pnet::packet::tcp::ipv6_checksum(&tcp_pkt.to_immutable(), &ctx.local_ip, &dst_ip);
            tcp_pkt.set_checksum(chk);
            let _ = tx_tcp.send_to(tcp_pkt, ip_addr);

            // 3. TCP 443
            let len = PacketFactory::build_tcp_syn(&mut tcp_buf, 443, cookie); 
            let mut tcp_pkt = MutableTcpPacket::new(&mut tcp_buf[..len]).unwrap();
            let chk = pnet::packet::tcp::ipv6_checksum(&tcp_pkt.to_immutable(), &ctx.local_ip, &dst_ip);
            tcp_pkt.set_checksum(chk);
            let _ = tx_tcp.send_to(tcp_pkt, ip_addr);

            // 4. UDP DNS
            let len = PacketFactory::build_udp(&mut udp_buf, 53, &dns_payload);
            let mut udp_pkt = MutableUdpPacket::new(&mut udp_buf[..len]).unwrap();
            let chk = pnet::packet::udp::ipv6_checksum(&udp_pkt.to_immutable(), &ctx.local_ip, &dst_ip);
            udp_pkt.set_checksum(chk);
            let _ = tx_udp.send_to(udp_pkt, ip_addr);

            // 5. UDP HTTP3
            let len = PacketFactory::build_udp(&mut udp_buf, 443, &[]);
            let mut udp_pkt = MutableUdpPacket::new(&mut udp_buf[..len]).unwrap();
            let chk = pnet::packet::udp::ipv6_checksum(&udp_pkt.to_immutable(), &ctx.local_ip, &dst_ip);
            udp_pkt.set_checksum(chk);
            let _ = tx_udp.send_to(udp_pkt, ip_addr);

            ctx.stats_pps.fetch_add(5, Ordering::Relaxed);
        }
    }
    Ok(())
}

async fn submit_results(ctx: &Arc<EngineContext>, batch_id: String, total_scanned: usize) {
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
        scanned_count: total_scanned as i64,
        results: final_results,
    };

    let mut attempts = 0;
    while attempts < 3 {
        let res = ctx.client.post(format!("{}/api/agent/result", ctx.master_url)).json(&req).send().await;
        if let Ok(r) = res {
            if r.status().is_success() {
                println!("✅ [Engine] Batch Completed. Targets: {}, Alive: {}", total_scanned, unique_alive_ips.len());
                return;
            }
        }
        attempts += 1;
        tokio::time::sleep(Duration::from_millis(200 * attempts)).await;
    }
    eprintln!("⚠️ [Engine] Failed to submit results after retries.");
}