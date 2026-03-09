use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::str::FromStr;

const ORG_MAPPING_PATH: &str = "/home/mlnba4090/final/agent/org_ipv6_mapping.json";

struct PrefixBucket {
    prefix_len: u8,
    mask: u128,
    table: HashMap<u128, String>,
}

/// 基于 org_ipv6_mapping.json 的 IPv6 组织归属查询器
pub struct OrgLookup {
    /// 精确前缀索引（按 prefix_len 降序），lookup 时复杂度约为 O(前缀长度种类)
    prefix_buckets: Vec<PrefixBucket>,
}

#[inline]
fn mask_from_prefix_len(prefix_len: u8) -> u128 {
    if prefix_len == 0 {
        0
    } else {
        !0u128 << (128 - prefix_len)
    }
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
                eprintln!(
                    "⚠️  [OrgLookup] 无法读取映射文件 {}: {}. 组织归属将全部标记为 Unknown",
                    path, e
                );
                return Self {
                    prefix_buckets: Vec::new(),
                };
            }
        };

        let map: HashMap<String, serde_json::Value> = match serde_json::from_str(&content) {
            Ok(m) => m,
            Err(e) => {
                eprintln!(
                    "⚠️  [OrgLookup] JSON 解析失败: {}. 组织归属将全部标记为 Unknown",
                    e
                );
                return Self {
                    prefix_buckets: Vec::new(),
                };
            }
        };

        let mut exact_table_by_len: HashMap<u8, HashMap<u128, String>> = HashMap::new();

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
                let mask = mask_from_prefix_len(prefix_len);
                let network = u128::from(addr) & mask;
                // 同一 (prefix_len, network) 若有冲突，保持首个组织，避免频繁覆盖抖动。
                exact_table_by_len
                    .entry(prefix_len)
                    .or_default()
                    .entry(network)
                    .or_insert_with(|| org_name.clone());
            }
        }

        let mut prefix_buckets: Vec<PrefixBucket> = exact_table_by_len
            .into_iter()
            .map(|(prefix_len, table)| PrefixBucket {
                prefix_len,
                mask: mask_from_prefix_len(prefix_len),
                table,
            })
            .collect();
        prefix_buckets.sort_by(|a, b| b.prefix_len.cmp(&a.prefix_len));

        let exact_entries: usize = prefix_buckets.iter().map(|b| b.table.len()).sum();

        println!(
            "✅ [OrgLookup] 已加载 {} 条精确前缀索引（{} 个长度桶），来源: {}",
            exact_entries,
            prefix_buckets.len(),
            path
        );

        Self { prefix_buckets }
    }

    /// 查询 IPv6 地址所属组织。
    /// 优先最长前缀精确匹配；若无匹配则返回 "Unknown"。
    pub fn lookup(&self, ip_str: &str) -> String {
        let addr = match Ipv6Addr::from_str(ip_str) {
            Ok(a) => a,
            Err(_) => return "Unknown".to_string(),
        };
        let ip_num = u128::from(addr);

        // 第一阶段：按 prefix_len 降序做哈希索引匹配
        for bucket in &self.prefix_buckets {
            let network = ip_num & bucket.mask;
            if let Some(org) = bucket.table.get(&network) {
                return org.clone();
            }
        }

        "Unknown".to_string()
    }
}
