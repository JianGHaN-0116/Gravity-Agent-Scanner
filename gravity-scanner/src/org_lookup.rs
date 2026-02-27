use std::net::Ipv6Addr;
use std::str::FromStr;
use std::collections::HashMap;

const ORG_MAPPING_PATH: &str = "/home/mlnba4090/final/agent/org_ipv6_mapping.json";

/// 最小回退粒度（/16），精确匹配失败时以此为单位进行模糊匹配
const FALLBACK_PREFIX_LEN: u8 = 16;

struct PrefixRecord {
    network: u128,
    mask: u128,
    prefix_len: u8,
    org: String,
}

/// 基于 org_ipv6_mapping.json 的 IPv6 组织归属查询器
pub struct OrgLookup {
    /// 精确记录，按 prefix_len 降序（最长前缀优先）
    records: Vec<PrefixRecord>,
    /// /16 粒度模糊回退表：/16 网络号 → org（原始前缀最长的 org 胜出）
    fallback_16: HashMap<u128, String>,
}

impl OrgLookup {
    /// 从默认路径加载映射文件
    pub fn load() -> Self {
        Self::load_from(ORG_MAPPING_PATH)
    }

    /// 从指定路径加载映射文件
    pub fn load_from(path: &str) -> Self {
        let content = match std::fs::read_to_string(path) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("⚠️  [OrgLookup] 无法读取映射文件 {}: {}. 组织归属将全部标记为 Unknown", path, e);
                return Self { records: Vec::new(), fallback_16: HashMap::new() };
            }
        };

        let map: HashMap<String, serde_json::Value> = match serde_json::from_str(&content) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("⚠️  [OrgLookup] JSON 解析失败: {}. 组织归属将全部标记为 Unknown", e);
                return Self { records: Vec::new(), fallback_16: HashMap::new() };
            }
        };

        let mut records: Vec<PrefixRecord> = Vec::new();

        for (org_name, entry) in &map {
            // 跳过注释字段
            if org_name.starts_with('_') {
                continue;
            }
            let prefixes = match entry.get("prefixes").and_then(|p| p.as_array()) {
                Some(p) => p,
                None => continue,
            };
            for prefix_entry in prefixes {
                let prefix_str = match prefix_entry.get("prefix").and_then(|p| p.as_str()) {
                    Some(s) => s,
                    None => continue,
                };
                // 解析 CIDR: addr/prefix_len
                let (addr_str, len_str) = match prefix_str.split_once('/') {
                    Some(pair) => pair,
                    None => continue,
                };
                let addr = match Ipv6Addr::from_str(addr_str) {
                    Ok(a) => a,
                    Err(_) => continue,
                };
                let prefix_len: u8 = match len_str.parse() {
                    Ok(l) => l,
                    Err(_) => continue,
                };
                let mask: u128 = if prefix_len == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix_len)
                };
                let network = u128::from(addr) & mask;
                records.push(PrefixRecord {
                    network,
                    mask,
                    prefix_len,
                    org: org_name.clone(),
                });
            }
        }

        // 按前缀长度从大到小排序，优先匹配最精确的前缀
        records.sort_by(|a, b| b.prefix_len.cmp(&a.prefix_len));

        // ── 构建 /16 模糊回退表 ──────────────────────────────────────
        // 对每个 /16 块：若多个 org 的前缀落在同一 /16，原始前缀最长的 org 胜出
        // （fallback_best_len 仅用于建表时的竞争判断，不存入最终结构）
        let mask16 = !0u128 << (128 - FALLBACK_PREFIX_LEN);
        let mut fallback_best: HashMap<u128, (u8, String)> = HashMap::new();
        for rec in &records {
            let net16 = rec.network & mask16;
            let entry = fallback_best.entry(net16).or_insert((0, String::new()));
            if rec.prefix_len > entry.0 {
                *entry = (rec.prefix_len, rec.org.clone());
            }
        }
        let fallback_16: HashMap<u128, String> = fallback_best
            .into_iter()
            .map(|(net16, (_, org))| (net16, org))
            .collect();

        println!(
            "✅ [OrgLookup] 已加载 {} 条精确前缀记录 + {} 条 /{} 模糊回退记录，来源: {}",
            records.len(),
            fallback_16.len(),
            FALLBACK_PREFIX_LEN,
            path
        );

        Self { records, fallback_16 }
    }

    /// 查询 IPv6 地址所属组织。
    /// 优先最长前缀精确匹配；若完全无匹配，回退到 /16 模糊匹配；仍无则返回 "Unknown"。
    pub fn lookup(&self, ip_str: &str) -> String {
        let addr = match Ipv6Addr::from_str(ip_str) {
            Ok(a) => a,
            Err(_) => return "Unknown".to_string(),
        };
        let ip_num = u128::from(addr);

        // 第一阶段：精确最长前缀匹配
        for record in &self.records {
            if ip_num & record.mask == record.network {
                return record.org.clone();
            }
        }

        // 第二阶段：/16 模糊回退
        let mask16 = !0u128 << (128 - FALLBACK_PREFIX_LEN);
        let net16 = ip_num & mask16;
        if let Some(org) = self.fallback_16.get(&net16) {
            return org.clone();
        }

        "Unknown".to_string()
    }
}
