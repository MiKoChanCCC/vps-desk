use crate::models::{IpIntelligence, LocaleRecommendation};
use serde_json::Value;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetCoffeeGeo {
    pub country_code: String,
    pub country: String,
    pub city: String,
    pub trust_score: Option<i32>,
    pub geo_source: String,
    pub is_subnet_score: bool,
    pub has_source_conflict: bool,
    pub is_tie: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimezoneGeo {
    pub country_code: String,
    pub country: String,
    pub city: String,
    pub timezone: String,
    pub source: String,
}

pub fn is_public_ipv4(ip: &str) -> bool {
    let Ok(addr) = ip.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let [a, b, c, _] = addr.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 100 && (64..=127).contains(&b))
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
        || (a == 203 && b == 0 && c == 113))
}

pub async fn detect_local_public_ip() -> Result<String, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .user_agent("VPSDesk/0.1")
        .build()
        .map_err(|e| format!("初始化 HTTP 客户端失败：{e}"))?;

    let endpoints = [
        "https://api.ipify.org",
        "https://ipv4.icanhazip.com",
        "https://ifconfig.me/ip",
    ];
    let mut last_err = String::new();
    for url in endpoints {
        match client.get(url).send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(body) = resp.text().await {
                    let cand = body.trim();
                    if is_public_ipv4(cand) {
                        return Ok(cand.to_string());
                    }
                    last_err = format!("{url} 返回了无效的公网 IPv4：{cand}");
                }
            }
            Ok(resp) => {
                last_err = format!("{url} 返回状态码 {}", resp.status());
            }
            Err(e) => {
                last_err = format!("{url} 请求失败：{e}");
            }
        }
    }
    Err(format!("未能自动获取本机公网 IP：{last_err}"))
}

fn json_str(v: &Value, key: &str) -> String {
    v.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("")
        .to_string()
}

pub fn parse_net_coffee(_ip: &str, body: &str) -> Result<NetCoffeeGeo, String> {
    let data: Value = serde_json::from_str(body).map_err(|e| format!("解析 Net.Coffee 响应失败：{e}"))?;
    let mut country = json_str(&data, "country");
    let raw_code = json_str(&data, "countryCode");
    let mut code = if !raw_code.is_empty() {
        raw_code
    } else {
        json_str(&data, "country_code")
    }
    .to_ascii_uppercase();
    let mut city = json_str(&data, "city");
    let mut conflict = false;
    let mut is_tie = false;
    let mut source = "简表".to_string();

    if let Some(sources) = data.get("geo_sources").and_then(Value::as_array) {
        let mut groups: HashMap<String, Vec<&Value>> = HashMap::new();
        for item in sources {
            let cc = json_str(item, "country_code").to_ascii_uppercase();
            if !cc.is_empty() {
                groups.entry(cc).or_default().push(item);
            }
        }
        let mut sorted: Vec<(String, Vec<&Value>)> = groups.into_iter().collect();
        sorted.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
        conflict = sorted.len() > 1;
        if let Some((top_cc, items)) = sorted.first() {
            let tied = sorted.len() > 1 && sorted[0].1.len() == sorted[1].1.len();
            if tied {
                is_tie = true;
                source = "来源有分歧".to_string();
                code.clear();
                city.clear();
                country = "定位待确认".to_string();
            } else {
                code = top_cc.clone();
                country = json_str(items[0], "country");
                let mut city_counts: HashMap<String, usize> = HashMap::new();
                for item in items {
                    let c = json_str(item, "city");
                    if !c.is_empty() {
                        *city_counts.entry(c).or_insert(0) += 1;
                    }
                }
                let mut cities: Vec<(String, usize)> = city_counts.into_iter().collect();
                cities.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.len().cmp(&b.0.len())));
                city = cities
                    .first()
                    .map(|x| x.0.clone())
                    .unwrap_or_else(|| json_str(items[0], "region"));
                source = "多源综合".to_string();
            }
        }
    }

    let trust_score = data
        .get("trust_score")
        .and_then(Value::as_i64)
        .and_then(|n| (0..=100).contains(&n).then_some(n as i32));
    let cidr = json_str(&data, "cidr");
    let is_subnet_score = cidr.contains('/') && !cidr.ends_with("/32");

    Ok(NetCoffeeGeo {
        country_code: code,
        country,
        city,
        trust_score,
        geo_source: source,
        is_subnet_score,
        has_source_conflict: conflict,
        is_tie,
    })
}

pub fn parse_ipwho(body: &str) -> Result<TimezoneGeo, String> {
    let data: Value = serde_json::from_str(body).map_err(|e| format!("解析 ipwho.is 响应失败：{e}"))?;
    if data.get("success").and_then(Value::as_bool) == Some(false) {
        return Err("ipwho.is 查询失败".into());
    }
    let country_code = json_str(&data, "country_code").to_ascii_uppercase();
    let timezone = data
        .get("timezone")
        .and_then(|t| t.get("id").and_then(Value::as_str).or_else(|| t.as_str()))
        .map(str::trim)
        .unwrap_or("")
        .to_string();
    if country_code.is_empty() || timezone.is_empty() {
        return Err("ipwho.is 缺少国家码或时区".into());
    }
    Ok(TimezoneGeo {
        country_code,
        country: json_str(&data, "country"),
        city: json_str(&data, "city"),
        timezone,
        source: "ipwho.is".into(),
    })
}

pub fn parse_ipinfo(body: &str) -> Result<TimezoneGeo, String> {
    let data: Value = serde_json::from_str(body).map_err(|e| format!("解析 ipinfo.io 响应失败：{e}"))?;
    let country_code = json_str(&data, "country").to_ascii_uppercase();
    let timezone = json_str(&data, "timezone");
    if country_code.is_empty() || timezone.is_empty() {
        return Err("ipinfo.io 缺少国家码或时区".into());
    }
    Ok(TimezoneGeo {
        country_code: country_code.clone(),
        country: country_display(&country_code, &country_code),
        city: json_str(&data, "city"),
        timezone,
        source: "ipinfo.io".into(),
    })
}

pub fn locale_for_country(country_code: &str) -> (&'static str, &'static str, &'static str) {
    match country_code.to_ascii_uppercase().as_str() {
        "US" => ("en_US.UTF-8", "en", "英语（美国）"),
        "JP" => ("ja_JP.UTF-8", "ja", "日语"),
        "SG" => ("en_SG.UTF-8", "en", "英语（新加坡）"),
        "GB" => ("en_GB.UTF-8", "en", "英语（英国）"),
        "DE" => ("de_DE.UTF-8", "de", "德语"),
        "KR" => ("ko_KR.UTF-8", "ko", "韩语"),
        "CA" => ("en_CA.UTF-8", "en", "英语（加拿大）"),
        "AU" => ("en_AU.UTF-8", "en", "英语（澳大利亚）"),
        "FR" => ("fr_FR.UTF-8", "fr", "法语"),
        "NL" => ("nl_NL.UTF-8", "nl", "荷兰语"),
        _ => ("en_US.UTF-8", "en", "英语（通用）"),
    }
}

fn country_display(code: &str, fallback: &str) -> String {
    match code.to_ascii_uppercase().as_str() {
        "US" => "美国".into(),
        "JP" => "日本".into(),
        "SG" => "新加坡".into(),
        "GB" => "英国".into(),
        "DE" => "德国".into(),
        "KR" => "韩国".into(),
        "CA" => "加拿大".into(),
        "AU" => "澳大利亚".into(),
        "FR" => "法国".into(),
        "NL" => "荷兰".into(),
        "HK" => "香港".into(),
        "TW" => "台湾".into(),
        _ if !fallback.is_empty() => fallback.to_string(),
        _ => "未知地区".into(),
    }
}

fn city_display(city: &str) -> String {
    match city {
        "Tokyo" => "东京".into(),
        "Osaka" => "大阪".into(),
        "New York" => "纽约".into(),
        "Los Angeles" => "洛杉矶".into(),
        "San Jose" => "圣何塞".into(),
        "Seattle" => "西雅图".into(),
        "Singapore" => "新加坡".into(),
        "London" => "伦敦".into(),
        "Frankfurt" | "Frankfurt am Main" => "法兰克福".into(),
        "Seoul" => "首尔".into(),
        other => other.to_string(),
    }
}

fn default_timezone_for_country(country_code: &str) -> Option<&'static str> {
    match country_code.to_ascii_uppercase().as_str() {
        "US" => Some("America/Los_Angeles"),
        "JP" => Some("Asia/Tokyo"),
        "SG" => Some("Asia/Singapore"),
        "GB" => Some("Europe/London"),
        "DE" => Some("Europe/Berlin"),
        "KR" => Some("Asia/Seoul"),
        "CA" => Some("America/Toronto"),
        "AU" => Some("Australia/Sydney"),
        "FR" => Some("Europe/Paris"),
        "NL" => Some("Europe/Amsterdam"),
        _ => None,
    }
}

pub fn reconcile_geo(
    ip: &str,
    primary: Option<NetCoffeeGeo>,
    secondary: Option<TimezoneGeo>,
) -> IpIntelligence {
    match (primary, secondary) {
        (Some(p), Some(s)) => {
            let primary_tied = p.is_tie;
            let mismatch = !p.country_code.is_empty() && p.country_code != s.country_code;
            let cc = s.country_code.clone();
            let c_label = country_display(
                &cc,
                if !mismatch && !p.country.is_empty() {
                    &p.country
                } else {
                    &s.country
                },
            );
            let raw_city = if !mismatch && !p.city.is_empty() { &p.city } else { &s.city };
            let city_zh = city_display(raw_city);
            let (locale, _, lang_label) = locale_for_country(&cc);
            let conflict_detail = if primary_tied {
                Some(format!(
                    "已自动采用 {} 定位：{} ({})",
                    s.source, c_label, s.timezone
                ))
            } else if mismatch {
                Some(format!(
                    "已自动采用 {} 定位：{} ({})",
                    s.source, c_label, s.timezone
                ))
            } else {
                None
            };
            let geo_source = if p.country_code.is_empty() || mismatch {
                s.source
            } else {
                format!("{} + {}", p.geo_source, s.source)
            };
            IpIntelligence {
                ip: ip.to_string(),
                location: c_label.clone(),
                country_code: cc.clone(),
                city: city_zh,
                trust_score: p.trust_score,
                is_subnet_score: p.is_subnet_score,
                geo_source,
                has_conflict: primary_tied || mismatch,
                conflict_detail,
                recommendation: Some(LocaleRecommendation {
                    country_code: cc,
                    region_label: c_label,
                    timezone: s.timezone,
                    locale: locale.to_string(),
                    language_label: lang_label.to_string(),
                    auto_matched: true,
                }),
            }
        }
        (None, Some(s)) => {
            let cc = s.country_code.clone();
            let c_label = country_display(&cc, &s.country);
            let city_zh = city_display(&s.city);
            let (locale, _, lang_label) = locale_for_country(&cc);
            IpIntelligence {
                ip: ip.to_string(),
                location: c_label.clone(),
                country_code: cc.clone(),
                city: city_zh,
                trust_score: None,
                is_subnet_score: false,
                geo_source: s.source,
                has_conflict: false,
                conflict_detail: None,
                recommendation: Some(LocaleRecommendation {
                    country_code: cc,
                    region_label: c_label,
                    timezone: s.timezone,
                    locale: locale.to_string(),
                    language_label: lang_label.to_string(),
                    auto_matched: true,
                }),
            }
        }
        (Some(p), None) => {
            let cc = p.country_code.clone();
            if cc.is_empty() {
                return IpIntelligence {
                    ip: ip.to_string(),
                    location: "暂不可用".into(),
                    country_code: String::new(),
                    city: String::new(),
                    trust_score: p.trust_score,
                    is_subnet_score: p.is_subnet_score,
                    geo_source: "查询失败".into(),
                    has_conflict: true,
                    conflict_detail: Some("未能获取该 IP 的推荐时区，请点击左侧「刷新」重试。".into()),
                    recommendation: None,
                };
            }
            let c_label = country_display(&cc, &p.country);
            let city_zh = city_display(&p.city);
            let rec = default_timezone_for_country(&cc).map(|tz| {
                let (locale, _, lang_label) = locale_for_country(&cc);
                LocaleRecommendation {
                    country_code: cc.clone(),
                    region_label: c_label.clone(),
                    timezone: tz.to_string(),
                    locale: locale.to_string(),
                    language_label: lang_label.to_string(),
                    auto_matched: true,
                }
            });
            IpIntelligence {
                ip: ip.to_string(),
                location: c_label,
                country_code: cc,
                city: city_zh,
                trust_score: p.trust_score,
                is_subnet_score: p.is_subnet_score,
                geo_source: p.geo_source,
                has_conflict: rec.is_none(),
                conflict_detail: if rec.is_none() {
                    Some("暂未匹配到该国家的默认时区，请点击左侧「刷新」重试。".into())
                } else {
                    None
                },
                recommendation: rec,
            }
        }
        (None, None) => IpIntelligence {
            ip: ip.to_string(),
            location: "暂不可用".into(),
            country_code: String::new(),
            city: String::new(),
            trust_score: None,
            is_subnet_score: false,
            geo_source: "查询失败".into(),
            has_conflict: true,
            conflict_detail: Some("无法连接 IP 归属地查询接口，请点击左侧「刷新」重试。".into()),
            recommendation: None,
        },
    }
}

pub async fn lookup_ip(ip: &str) -> Result<IpIntelligence, String> {
    let trimmed = ip.trim();
    if !is_public_ipv4(trimmed) {
        return Err("仅支持查询公网 IPv4 地址。".into());
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent("VPSDesk/0.1")
        .build()
        .map_err(|e| format!("初始化 HTTP 客户端失败：{e}"))?;

    let net_coffee_fut = async {
        let url = format!("https://ip.net.coffee/api/ip/lookup/{trimmed}");
        let resp = client.get(url).timeout(Duration::from_secs(15)).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let text = resp.text().await.ok()?;
        parse_net_coffee(trimmed, &text).ok()
    };

    let tz_fut = async {
        let ipwho_url = format!("https://ipwho.is/{trimmed}");
        if let Ok(resp) = client.get(ipwho_url).timeout(Duration::from_secs(10)).send().await {
            if resp.status().is_success() {
                if let Ok(text) = resp.text().await {
                    if let Ok(parsed) = parse_ipwho(&text) {
                        return Some(parsed);
                    }
                }
            }
        }
        let ipinfo_url = format!("https://ipinfo.io/{trimmed}/json");
        let resp = client.get(ipinfo_url).timeout(Duration::from_secs(10)).send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let text = resp.text().await.ok()?;
        parse_ipinfo(&text).ok()
    };

    let (primary, secondary) = tokio::join!(net_coffee_fut, tz_fut);
    Ok(reconcile_geo(trimmed, primary, secondary))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_private_loopback_cgnat_and_ipv6() {
        for bad in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.5.1",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "198.18.0.1",
            "203.0.113.10",
            "::1",
            "not-an-ip",
        ] {
            assert!(!is_public_ipv4(bad), "expected {bad} rejected");
        }
        assert!(is_public_ipv4("8.8.8.8"));
        assert!(is_public_ipv4("1.1.1.1"));
    }

    #[test]
    fn net_coffee_uses_country_majority_then_city_majority() {
        let json = r#"{"trust_score":88,"cidr":"1.2.3.0/24","geo_sources":[
          {"country_code":"JP","country":"Japan","city":"Tokyo"},
          {"country_code":"JP","country":"Japan","city":"Tokyo"},
          {"country_code":"US","country":"United States","city":"Los Angeles"}
        ]}"#;
        let geo = parse_net_coffee("1.2.3.4", json).unwrap();
        assert_eq!(geo.country_code, "JP");
        assert_eq!(geo.city, "Tokyo");
        assert_eq!(geo.trust_score, Some(88));
        assert!(geo.has_source_conflict);
    }

    #[test]
    fn cross_source_country_mismatch_still_recommends_from_timezone_source_and_shows_country_only() {
        let p = NetCoffeeGeo {
            country_code: "US".into(),
            country: "United States".into(),
            city: "Los Angeles".into(),
            trust_score: Some(90),
            geo_source: "多源综合".into(),
            is_subnet_score: true,
            has_source_conflict: false,
            is_tie: false,
        };
        let s = TimezoneGeo {
            country_code: "JP".into(),
            country: "Japan".into(),
            city: "Tokyo".into(),
            timezone: "Asia/Tokyo".into(),
            source: "ipwho.is".into(),
        };
        let intel = reconcile_geo("1.2.3.4", Some(p), Some(s));
        assert!(intel.has_conflict);
        assert_eq!(intel.location, "日本");
        let rec = intel.recommendation.unwrap();
        assert_eq!(rec.timezone, "Asia/Tokyo");
        assert_eq!(rec.locale, "ja_JP.UTF-8");
    }

    #[test]
    fn matching_sources_produce_auto_matched_locale_recommendation_with_country_only_location() {
        let p = NetCoffeeGeo {
            country_code: "US".into(),
            country: "United States".into(),
            city: "Los Angeles".into(),
            trust_score: Some(92),
            geo_source: "多源综合".into(),
            is_subnet_score: false,
            has_source_conflict: false,
            is_tie: false,
        };
        let s = TimezoneGeo {
            country_code: "US".into(),
            country: "United States".into(),
            city: "Los Angeles".into(),
            timezone: "America/Los_Angeles".into(),
            source: "ipwho.is".into(),
        };
        let intel = reconcile_geo("1.2.3.4", Some(p), Some(s));
        assert!(!intel.has_conflict);
        assert_eq!(intel.location, "美国");
        let rec = intel.recommendation.unwrap();
        assert_eq!(rec.timezone, "America/Los_Angeles");
        assert_eq!(rec.locale, "en_US.UTF-8");
        assert!(rec.auto_matched);
    }

    #[test]
    fn fallback_secondary_only_still_recommends_when_primary_unavailable() {
        let s = TimezoneGeo {
            country_code: "DE".into(),
            country: "Germany".into(),
            city: "Frankfurt".into(),
            timezone: "Europe/Berlin".into(),
            source: "ipinfo.io".into(),
        };
        let intel = reconcile_geo("1.2.3.4", None, Some(s));
        assert!(!intel.has_conflict);
        assert_eq!(intel.recommendation.unwrap().locale, "de_DE.UTF-8");
    }

    #[test]
    fn parse_ipwho_and_ipinfo_extract_timezone_and_country() {
        let who = r#"{"success":true,"country":"Japan","country_code":"JP","city":"Tokyo","timezone":{"id":"Asia/Tokyo"}}"#;
        let g1 = parse_ipwho(who).unwrap();
        assert_eq!(g1.country_code, "JP");
        assert_eq!(g1.timezone, "Asia/Tokyo");

        let info = r#"{"country":"SG","city":"Singapore","timezone":"Asia/Singapore"}"#;
        let g2 = parse_ipinfo(info).unwrap();
        assert_eq!(g2.country_code, "SG");
        assert_eq!(g2.timezone, "Asia/Singapore");
    }

    #[test]
    fn empty_net_coffee_country_without_tie_defers_to_secondary_source() {
        let p = parse_net_coffee("1.2.3.4", r#"{"trust_score":91}"#).unwrap();
        let s = TimezoneGeo {
            country_code: "US".into(),
            country: "United States".into(),
            city: "New York".into(),
            timezone: "America/New_York".into(),
            source: "ipwho.is".into(),
        };
        let intel = reconcile_geo("1.2.3.4", Some(p), Some(s));
        assert!(!intel.has_conflict);
        assert_eq!(intel.trust_score, Some(91));
        assert_eq!(intel.recommendation.unwrap().timezone, "America/New_York");
    }

    #[test]
    fn parse_net_coffee_accepts_snake_case_country_code() {
        let p = parse_net_coffee("1.2.3.4", r#"{"country_code":"jp","country":"Japan","city":"Tokyo"}"#).unwrap();
        assert_eq!(p.country_code, "JP");
    }
}
