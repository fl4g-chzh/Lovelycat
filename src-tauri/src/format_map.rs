// 中间层：john 哈希行 -> { hash_type, hashcat_mode, cleaned_hash }
// 规则来源：hashcat 官方示例哈希签名（docs/hashcat-example-hashes.md 自动生成）+ 人工清洗规则
use std::sync::LazyLock;

pub struct SigEntry {
    pub sig: String,         // 形如 "$RAR3$"
    pub default_mode: String,// 首选 hashcat 模式号
    pub modes: Vec<String>,  // 全部可选模式号
    pub name: String,        // 模式名
}

static SIGMAP_JSON: &str = include_str!("../res/sigmap.json");

static SIGMAP: LazyLock<Vec<SigEntry>> = LazyLock::new(|| {
    let raw: serde_json::Value = serde_json::from_str(SIGMAP_JSON).unwrap();
    let arr = raw.as_array().unwrap();
    arr.iter()
        .map(|v| SigEntry {
            sig: v["sig"].as_str().unwrap_or("").to_string(),
            default_mode: v["default_mode"].as_str().unwrap_or("").to_string(),
            modes: v["modes"]
                .as_array()
                .map(|a| a.iter().filter_map(|x| x.as_str()).map(|s| s.to_string()).collect())
                .unwrap_or_default(),
            name: v["names"].as_str().unwrap_or("").to_string(),
        })
        .collect()
});

/// 大小写不敏感前缀匹配（表已按签名长度降序排序 = 最长优先）
pub fn match_sig(line: &str) -> Option<&'static SigEntry> {
    let lower = line.to_ascii_lowercase();
    SIGMAP.iter().find(|e| lower.starts_with(&e.sig.to_ascii_lowercase()))
}

#[derive(Clone, Debug)]
pub struct Conversion {
    pub hash_type: String,
    pub hash_type_id: u32,
    pub hashcat_mode: String,
    pub cleaned_hash: String,
}

/// 通用剥离：$HEX[..] 包装与行尾空白
fn strip_hex(s: String) -> String {
    if let Some(p) = s.find("$HEX[") {
        let inner = &s[p + 5..];
        if let Some(q) = inner.find(']') {
            let hexpart = &inner[..q];
            if hexpart.len() % 2 == 0 && hexpart.chars().all(|c| c.is_ascii_hexdigit()) {
                return s[..p].to_string();
            }
        }
    }
    s
}

/// 剥离 john 行首的 "文件名:" 前缀（实测剥离后 17200 稳定解析）
fn strip_file_prefix(s: &str) -> &str {
    if let Some(p) = s.find(':') {
        if s[p + 1..].starts_with('$') { return &s[p + 1..]; }
    }
    s
}

/// 针对特定签名的字段清洗/裁剪（规则全部经本机 hashcat 7.1.2 实测）
fn clean_line(sig: &str, line: &str) -> String {
    let s = strip_hex(line.trim().to_string());
    match sig {
        // rar2john 会追加 :type::filename；这部分是 John 的账户元数据，不属于 Hashcat 哈希。
        "$RAR3$" => s.split_once(':').map(|(hash, _)| hash.to_string()).unwrap_or(s),
        // zip：剥离文件名前缀后透传（实测 17200 解析成功）
        "$pkzip$" | "$PKZIP$" | "$zip2$" | "$zip$" => strip_file_prefix(&s).to_string(),
        // 其余签名 john 与 hashcat 同构，直接透传
        _ => s,
    }
}

/// RAR3 形态分流：hp → 12500；-p 存储方法 30 → 23700；压缩方法 31..35 → 23800。
fn rar3_mode(line: &str) -> &'static str {
    let f: Vec<&str> = line.split('*').collect();
    let ok_hp = f.len() == 4
        && f[2].len() == 16 && f[2].chars().all(|c| c.is_ascii_hexdigit())
        && f[3].len() == 32 && f[3].chars().all(|c| c.is_ascii_hexdigit());
    if ok_hp {
        "12500"
    } else if f.len() >= 9 && f[1] == "1" && f[8].eq_ignore_ascii_case("30") {
        "23700"
    } else {
        "23800"
    }
}

fn rar3_name(mode: &str) -> &'static str {
    match mode {
        "12500" => "RAR3-hp",
        "23700" => "RAR3-p (Uncompressed)",
        _ => "RAR3-p (Compressed)",
    }
}

fn axcrypt_mode(line: &str) -> &'static str {
    // $axcrypt$*1*... = AxCrypt 1；*2*... = AxCrypt 2。
    // AxCrypt 2 仍需按文件算法在 23500/23600 间核对，先选更常见的 AES-128。
    if line.starts_with("$axcrypt$*2*") { "23500" } else { "13200" }
}

/// hash_type_id：与原版兼容 (2=7Z 3=其他 4=RAR/RAR5 7=Unknown)
fn type_id_for(mode: &str) -> u32 {
    match mode {
        "11600" => 2,
        "12500" | "13000" | "23700" | "23800" => 4,
        _ => 3,
    }
}

/// 主入口：john 格式哈希行 -> hashcat 可用形式
pub fn convert(line: &str) -> Option<Conversion> {
    let s = line.trim();
    if s.is_empty() { return None; }
    // john 2john 输出行首常带 "用户名:/文件名:" 前缀（如 keepass:$keepass$*…），剥到首个 $ 签名再匹配
    let s: &str = if !s.starts_with('$') {
        match s.find('$') { Some(p) => &s[p..], None => s }
    } else { s };
    if s.is_empty() { return None; }
    let sig = match_sig(s)?;
    let cleaned = clean_line(&sig.sig, s);
    let mode = if sig.sig.eq_ignore_ascii_case("$RAR3$") {
        rar3_mode(&cleaned).to_string()
    } else if sig.sig.eq_ignore_ascii_case("$axcrypt$") {
        axcrypt_mode(&cleaned).to_string()
    } else {
        sig.default_mode.clone()
    };
    Some(Conversion {
        hash_type: if sig.sig.eq_ignore_ascii_case("$RAR3$") {
            rar3_name(&mode).to_string()
        } else {
            sig.name.clone()
        },
        hash_type_id: type_id_for(&mode),
        hashcat_mode: mode,
        cleaned_hash: cleaned,
    })
}

/// 为运行时桥接层生成候选。第一个是静态规则规范化结果，后续候选逐步移除
/// John 的账户/文件元数据；最终由 Hashcat 自己的解析器确认，避免仅凭字符串猜测。
pub fn hashcat_candidates(line: &str) -> Vec<Conversion> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let payload = if trimmed.starts_with('$') {
        trimmed
    } else if let Some(pos) = trimmed.find('$') {
        &trimmed[pos..]
    } else {
        trimmed
    };

    let mut variants = Vec::new();
    let push_candidate = |items: &mut Vec<Conversion>, converted: Conversion| {
        let is_dynamic = converted.cleaned_hash.to_ascii_lowercase().starts_with("$rar3$")
            || converted.cleaned_hash.to_ascii_lowercase().starts_with("$axcrypt$");
        let modes = if is_dynamic {
            vec![converted.hashcat_mode.clone()]
        } else {
            match_sig(&converted.cleaned_hash)
                .map(|entry| entry.modes.clone())
                .filter(|modes| !modes.is_empty())
                .unwrap_or_else(|| vec![converted.hashcat_mode.clone()])
        };
        for mode in modes {
            if mode.is_empty() {
                continue;
            }
            let mut item = converted.clone();
            item.hashcat_mode = mode;
            if !items.iter().any(|existing| {
                existing.cleaned_hash == item.cleaned_hash && existing.hashcat_mode == item.hashcat_mode
            }) {
                items.push(item);
            }
        }
    };
    if let Some(converted) = convert(payload).or_else(|| guess_bare(payload)) {
        push_candidate(&mut variants, converted);
    }

    // John 的通用输入行允许 hash 后继续跟 :uid:gid:GECOS 等字段。保留最长候选优先，
    // 只有通过 Hashcat 模块解析器的候选才会被桥接层采用。
    let mut colon_positions = payload.match_indices(':').map(|(i, _)| i).collect::<Vec<_>>();
    colon_positions.reverse();
    for pos in colon_positions.into_iter().take(8) {
        let prefix = payload[..pos].trim_end();
        if let Some(converted) = convert(prefix).or_else(|| guess_bare(prefix)) {
            push_candidate(&mut variants, converted);
        }
    }
    variants
}

/// 无签名时按纯 hex 长度猜测（MD5/SHA1/SHA256/SHA512）
pub fn guess_bare(line: &str) -> Option<Conversion> {
    let s = line.trim();
    if let Some(nt) = ntlm_value(s) {
        return Some(Conversion {
            hash_type: "NTLM (Windows)".into(),
            hash_type_id: 3,
            hashcat_mode: "1000".into(),
            cleaned_hash: nt.to_string(),
        });
    }
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_hexdigit()) { return None; }
    if s.len() % 2 != 0 { return None; }
    let (mode, name) = match s.len() {
        32 => ("0", "MD5"),
        40 => ("100", "SHA1"),
        56 => ("1400", "SHA2-256"),
        64 => ("1700", "SHA2-512"),
        _ => return None,
    };
    Some(Conversion {
        hash_type: name.to_string(),
        hash_type_id: 3,
        hashcat_mode: mode.to_string(),
        cleaned_hash: s.to_string(),
    })
}

fn is_hex32(value: &str) -> bool {
    value.len() == 32 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

// pwdump: user:RID:LM:NT:::; also accept a copied LM:NT pair.
fn ntlm_value(line: &str) -> Option<&str> {
    let fields: Vec<&str> = line.split(':').collect();
    match fields.as_slice() {
        [lm, nt] if is_hex32(lm) && is_hex32(nt) => Some(nt),
        [user, rid, lm, nt, "", "", ""]
            if !user.is_empty() && rid.parse::<u32>().is_ok()
                && is_hex32(lm) && is_hex32(nt) => Some(nt),
        _ => None,
    }
}

pub fn ntlm_file(contents: &str) -> Option<Conversion> {
    let lines: Vec<&str> = contents.lines().map(str::trim).filter(|s| !s.is_empty()).collect();
    if lines.is_empty() { return None; }
    let hashes: Option<Vec<&str>> = lines.iter().map(|line| ntlm_value(line)).collect();
    Some(Conversion {
        hash_type: "NTLM (Windows)".into(),
        hash_type_id: 3,
        hashcat_mode: "1000".into(),
        cleaned_hash: hashes?.join("\n"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rar3_compressed_john_metadata_is_removed() {
        let line = "$RAR3$*1*c51b2e5510050609*dfd0f62b*64*52*1*868509b05083a749c219141ddc8ca8e2b2b9971cea3112a0306ae119aa6932ae12842644ed74684439e460afeb7e4ad0620b981a3ad6bce21f6f6f1c293211f5*33:1::flag.txt";
        let c = convert(line).expect("should match $RAR3$");
        assert_eq!(c.hashcat_mode, "23800");
        assert_eq!(c.hash_type, "RAR3-p (Compressed)");
        assert!(c.cleaned_hash.ends_with("*33"));
        assert!(!c.cleaned_hash.contains("flag.txt"));
    }
    #[test]
    fn rar3_uncompressed_uses_23700() {
        let line = "$RAR3$*1*e54a73729887cb53*49b0a846*16*14*1*34620bcca8176642a210b1051901921e*30";
        let c = convert(line).unwrap();
        assert_eq!(c.hashcat_mode, "23700");
        assert_eq!(c.hash_type, "RAR3-p (Uncompressed)");
    }
    #[test]
    fn rar3_hp_form() {
        // hp 形态（官方样例）：4 字段、盐16hex、数据32hex → 12500
        let c = convert("$RAR3$*0*45109af8ab5f297a*adbf6c5385d7a40373e8f77d7b89d317").unwrap();
        assert_eq!(c.hashcat_mode, "12500");
    }
    #[test]
    fn rar5_native() {
        let c = convert("$rar5$16$38466361001011015181344360681307$15$00000000000000000000000000000000$8$cc7a30583e62676a").unwrap();
        assert_eq!(c.hashcat_mode, "13000");
    }
    #[test]
    fn bare_md5() {
        let c = guess_bare("8743b52063cd84097a65d1633f5c74f5").unwrap();
        assert_eq!(c.hashcat_mode, "0");
    }
    #[test]
    fn pwdump_and_lm_nt_use_nt_hash() {
        let lm = "06af9108f2e1fecf144e2e8adef09efd";
        let nt = "a7fcb22a88038f35a8f39d503e7f0062";
        assert_eq!(guess_bare(&format!("{lm}:{nt}")).unwrap().cleaned_hash, nt);
        let line = format!("ctf:1002:{lm}:{nt}:::");
        let converted = guess_bare(&line).unwrap();
        assert_eq!(converted.hashcat_mode, "1000");
        assert_eq!(converted.cleaned_hash, nt);
        assert!(guess_bare("name:bad:aa:bb:::").is_none());
        assert_eq!(ntlm_file(&format!("{line}\n{line}\n")).unwrap().cleaned_hash, format!("{nt}\n{nt}"));
    }
    #[test]
    fn john_only_composite_formats_are_recognized_without_fake_hashcat_mode() {
        for (hash, name) in [
            ("$enpass$0$24000$00", "Enpass"),
            ("$agilekeychain$1*1000*8*0011223344556677*16*00", "1Password"),
            ("$cloudkeychain$8$0011223344556677$1000$16$00", "1Password"),
        ] {
            let c = convert(hash).expect("John-only signature should be recognized");
            assert!(c.hashcat_mode.is_empty());
            assert!(c.hash_type.contains(name));
        }
    }
    #[test]
    fn axcrypt_version_selects_generation_specific_mode() {
        assert_eq!(convert("$axcrypt$*1*10000*00*00").unwrap().hashcat_mode, "13200");
        assert_eq!(convert("$axcrypt$*2*10000*00*00*1000*00").unwrap().hashcat_mode, "23500");
    }
}
