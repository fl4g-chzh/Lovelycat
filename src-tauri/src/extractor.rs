// 全量 2john 提取器：magic bytes + 扩展名路由，覆盖 john Jumbo 所有转换工具
// 运行时形态三类：
//   exe 原生 (直接调用)、py 脚本 (python 调用)、pl 脚本 (perl 调用)
use serde::Serialize;

#[cfg(bundled_7z_extractor)]
const SEVEN_Z_EXTRACTOR: &[u8] = include_bytes!("../res/7z2hashcat/7z2hashcat64-2.0.exe");

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
#[derive(Debug, Serialize)]
pub struct ExtractResult {
    pub success: bool,
    #[serde(rename = "fileType")]
    pub file_type: String,      // "rar" | "zip" | "7z" | 扩展名 | "unknown"
    pub hash: String,           // 提取并清洗后的 hashcat 可用哈希行
    #[serde(rename = "hashType")]
    pub hash_type: String,
    #[serde(rename = "hashTypeId")]
    pub hash_type_id: u32,
    #[serde(rename = "hashcatMode")]
    pub hashcat_mode: String,
    #[serde(rename = "johnHash")]
    pub john_hash: String,      // 原始 john 输出（未裁剪，供 --show/排查）
    #[serde(rename = "methodUsed")]
    pub method_used: String,
    pub error: String,
    #[serde(rename = "debugInfo")]
    pub debug_info: String,
}

impl ExtractResult {
    pub fn fail(err: impl Into<String>, debug: impl Into<String>) -> Self {
        Self {
            success: false, file_type: "unknown".into(), hash: String::new(),
            hash_type: "Unknown".into(), hash_type_id: 7, hashcat_mode: String::new(),
            john_hash: String::new(), method_used: "failed".into(),
            error: err.into(), debug_info: debug.into(),
        }
    }
}

struct Route {
    exts: &'static [&'static str],
    tools: &'static [Tool],
    label: &'static str,       // fileType 标记
}

enum Tool { Exe(&'static str), Py(&'static str), Pl(&'static str), Lua(&'static str), Js(&'static str) }

impl Tool {
    fn name(&self) -> &'static str {
        match self { Tool::Exe(n)|Tool::Py(n)|Tool::Pl(n)|Tool::Lua(n)|Tool::Js(n) => n }
    }
}

/// 多轮路由：同一路由内按顺序尝试所有工具（原生 exe 优先，失败回落脚本）
static ROUTES: &[Route] = &[
    Route { exts: &["rar"],  tools: &[Tool::Exe("rar2john.exe")], label: "rar" },
    Route { exts: &["zip", "ipa", "apk", "epub", "jar", "whl", "xpi"], tools: &[Tool::Exe("zip2john.exe")], label: "zip" },
    Route { exts: &["7z"],   tools: &[Tool::Exe("7z2hashcat64-2.0.exe"), Tool::Exe("7z2john.exe"), Tool::Pl("7z2john.pl")], label: "7z" },
    Route { exts: &["pdf"],  tools: &[Tool::Py("pdf2john.py"), Tool::Pl("pdf2john.pl")], label: "pdf" },
    Route { exts: &["doc", "xls", "ppt", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "docb", "xlt", "xla"], tools: &[Tool::Py("office2john.py")], label: "office" },
    Route { exts: &["kdbx"], tools: &[Tool::Exe("keepass2john.exe")], label: "kdbx" },
    Route { exts: &["agilekeychain", "opvault"], tools: &[Tool::Py("1password2john.py")], label: "1password" },
    Route { exts: &["walletx"], tools: &[Tool::Py("enpass2john.py")], label: "enpass" },
    Route { exts: &["luks"], tools: &[Tool::Py("luks2john.py")], label: "luks" },
    Route { exts: &["dmg"],  tools: &[Tool::Exe("dmg2john.exe"), Tool::Py("dmg2john.py")], label: "dmg" },
    Route { exts: &["bitlocker", "bde"], tools: &[Tool::Exe("bitlocker2john.exe")], label: "bitlocker" },
    Route { exts: &["vhd", "avhd"], tools: &[Tool::Py("bitlocker2john.py")], label: "bitlocker" },
    Route { exts: &["gpg", "pgp", "asc", "gpg-key"], tools: &[Tool::Exe("gpg2john.exe")], label: "gpg" },
    Route { exts: &["pem", "key", "p12", "pfx", "crt", "cer"], tools: &[Tool::Py("pem2john.py"), Tool::Py("pfx2john.py")], label: "pem" },
    Route { exts: &["keystore", "jks", "bks"], tools: &[Tool::Py("keystore2john.py"), Tool::Py("bks2john.py")], label: "jks" },
    Route { exts: &["hccapx"], tools: &[Tool::Py("hccapx2john.py")], label: "hccapx" },
    Route { exts: &["hccap", "cap", "pcap", "pcapng"], tools: &[Tool::Exe("wpapcap2john.exe"), Tool::Py("pcap2john.py")], label: "pcap" },
    Route { exts: &["tc", "truecrypt"], tools: &[Tool::Py("truecrypt2john.py")], label: "truecrypt" },
    Route { exts: &["vdi"], tools: &[Tool::Pl("vdi2john.pl")], label: "vdi" },
    Route { exts: &["wallet", "wallet.dat", "dat"], tools: &[Tool::Py("bitcoin2john.py"), Tool::Py("blockchain2john.py"), Tool::Py("multibit2john.py"), Tool::Py("electrum2john.py")], label: "wallet" },
    Route { exts: &["itunes", "masholding"], tools: &[Tool::Pl("itunes_backup2john.pl")], label: "itunes" },
    Route { exts: &["axx"], tools: &[Tool::Py("axcrypt2john.py")], label: "axcrypt" },
    Route { exts: &["tc", "vbox", "ova"], tools: &[Tool::Py("vmx2john.py")], label: "vmx" },
    Route { exts: &["ssh"], tools: &[Tool::Py("ssh2john.py")], label: "ssh" },
    Route { exts: &["odt", "ods", "odp", "sxc"], tools: &[Tool::Py("libreoffice2john.py")], label: "odf" },
    Route { exts: &["keychain", "keychain-db"], tools: &[Tool::Py("keychain2john.py")], label: "keychain" },
    Route { exts: &["plist", "itl"], tools: &[Tool::Py("mac2john.py")], label: "mac" },
    Route { exts: &["dpapi", "mk"], tools: &[Tool::Py("DPAPImk2john.py")], label: "dpapi" },
    Route { exts: &["crx", "ldb"], tools: &[Tool::Py("mozilla2john.py")], label: "mozilla" },
    Route { exts: &["lastpass", "lp"], tools: &[Tool::Py("lastpass2john.py")], label: "lastpass" },
    Route { exts: &["encryptedmessage", "em"], tools: &[Tool::Py("telegram2john.py")], label: "telegram" },
    Route { exts: &["kwallet", "kwl"], tools: &[Tool::Py("kwallet2john.py")], label: "kwallet" },
    Route { exts: &["kirbi"], tools: &[Tool::Py("kirbi2john.py")], label: "kirbi" },
    Route { exts: &["signal"], tools: &[Tool::Py("signal2john.py")], label: "signal" },
    Route { exts: &["putty", "ppk"], tools: &[Tool::Exe("putty2john.exe")], label: "putty" },
    Route { exts: &["uaf"], tools: &[Tool::Exe("uaf2john.exe")], label: "uaf" },
    Route { exts: &["oracle"], tools: &[Tool::Py("oracle2john.py")], label: "oracle" },
    Route { exts: &["ssh2", "dsa", "rsa", "ec", "priv"], tools: &[Tool::Py("ssh2john.py")], label: "ssh" },
];

static ONEPASSWORD_SQLITE_ROUTE: Route = Route {
    exts: &[],
    tools: &[Tool::Py("1password2john.py")],
    label: "1password",
};

fn file_ext(p: &std::path::Path) -> String {
    p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default()
}

/// 查找可执行文件本体：优先 john run 目录
fn resolve_tool(run_dir: &std::path::Path, name: &str) -> Option<std::path::PathBuf> {
    let p = run_dir.join(name);
    if p.exists() {
        return Some(p);
    }
    #[cfg(bundled_7z_extractor)]
    if name == "7z2hashcat64-2.0.exe" {
        let target = std::env::temp_dir().join("hashcat-gui").join("tools").join(name);
        if target.metadata().map(|m| m.len()).ok() != Some(SEVEN_Z_EXTRACTOR.len() as u64) {
            std::fs::create_dir_all(target.parent()?).ok()?;
            std::fs::write(&target, SEVEN_Z_EXTRACTOR).ok()?;
        }
        return Some(target);
    }
    None
}

fn quiet_ok(program: &str, arg: &str) -> bool {
    let mut c = std::process::Command::new(program);
    c.arg(arg);
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut c, CREATE_NO_WINDOW);
    c.output().map(|o| o.status.success()).unwrap_or(false)
}

fn find_python() -> Option<String> {
    for candidate in super::python_candidates() {
        let value = candidate.display().to_string();
        if quiet_ok(&value, "-V") { return Some(value); }
    }
    None
}

fn find_perl() -> Option<String> {
    if quiet_ok("perl", "-v") { return Some("perl".into()); }
    for cand in [
        r"C:\Strawberry\perl\bin\perl.exe",
        r"C:\Perl64\bin\perl.exe",
    ] {
        if std::path::Path::new(cand).exists() && quiet_ok(cand, "-v") { return Some(cand.into()); }
    }
    None
}


fn run_capture(cmd: &[&str], cwd: Option<&std::path::Path>) -> (i32, String, String) {
    let mut c = std::process::Command::new(cmd[0]);
    for a in &cmd[1..] { c.arg(a); }
    if let Some(d) = cwd { c.current_dir(d); }
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut c, CREATE_NO_WINDOW);   // 不闪黑框
    let out = c.output();
    match out {
        Ok(o) => (
            o.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&o.stdout).into_owned(),
            String::from_utf8_lossy(&o.stderr).into_owned(),
        ),
        Err(e) => (-1, String::new(), format!("spawn failed: {e}")),
    }
}

/// 从 john 2john 工具的 stdout 提取哈希行（可能多行）
fn pick_hash_lines(stdout: &str) -> Vec<String> {
    stdout.lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && l.contains('$'))
        .map(|l| l.to_string())
        .collect()
}

pub fn extract(
    file_path: &std::path::Path,
    run_dir: &std::path::Path,
    keyfile_path: Option<&std::path::Path>,
) -> ExtractResult {
    use super::format_map;
    if !file_path.exists() { return ExtractResult::fail(format!("文件不存在: {}", file_path.display()), ""); }

    let ext = file_ext(file_path);
    if ext == "hash" || ext == "pwdump" || ext == "ntds" {
        if let Ok(contents) = std::fs::read_to_string(file_path) {
            if let Some(c) = format_map::ntlm_file(&contents) {
                return ExtractResult {
                    success: true,
                    file_type: "ntlm".into(),
                    hash: c.cleaned_hash,
                    hash_type: c.hash_type,
                    hash_type_id: c.hash_type_id,
                    hashcat_mode: c.hashcat_mode,
                    john_hash: contents.trim().to_string(),
                    method_used: "纯文本 NTLM 哈希文件".into(),
                    error: String::new(),
                    debug_info: String::new(),
                };
            }
        }
    }
    // 按扩展名路由（无路由则通用 zip2john 兜底，与原版行为兼容并保留）
    let onepassword_sqlite = file_path.file_name()
        .map(|n| n.to_string_lossy().eq_ignore_ascii_case("OnePassword.sqlite"))
        .unwrap_or(false);
    let route = if onepassword_sqlite {
        Some(&ONEPASSWORD_SQLITE_ROUTE)
    } else {
        ROUTES.iter().find(|r| r.exts.contains(&ext.as_str()))
    };
    let tools: &[Tool] = match route {
        Some(r) => r.tools,
        None => &[Tool::Exe("zip2john.exe")],
    };
    let label = route.map(|r| r.label).unwrap_or("unknown");

    // 只在路由真正需要脚本运行时时探测，避免 EXE 提取路径额外启动 Python/Perl。
    let mut python: Option<Option<String>> = None;
    let mut perl: Option<Option<String>> = None;

    let mut debug = String::new();
    for tool in tools {
        let path = match resolve_tool(run_dir, tool.name()) {
            Some(p) => p,
            None => { debug.push_str(&format!("tool not found: {}\n", tool.name())); continue; }
        };
        let (cmd0, mut args): (String, Vec<String>) = match tool {
            Tool::Exe(_) => (path.display().to_string(), vec![file_path.display().to_string()]),
            Tool::Py(_) => match python.get_or_insert_with(find_python) {
                Some(py) => (
                    py.clone(),
                    vec![
                        "-c".into(),
                        // John 工具包中的部分旧脚本仍调用 Python 3.9 删除的
                        // ElementTree.getiterator。通过启动 shim 兼容，不修改外部工具文件。
                        "import runpy,sys,xml.etree.ElementTree as E; E.ElementTree.getiterator=E.ElementTree.iter; p=sys.argv[1]; sys.argv=sys.argv[1:]; runpy.run_path(p,run_name='__main__')".into(),
                        path.display().to_string(),
                        file_path.display().to_string(),
                    ],
                ),
                None => { debug.push_str("python not available\n"); continue; }
            },
            Tool::Pl(_) => match perl.get_or_insert_with(find_perl) {
                Some(pl) => (pl.clone(), vec![path.display().to_string(), file_path.display().to_string()]),
                None => { debug.push_str("perl not available\n"); continue; }
            },
            Tool::Lua(_) | Tool::Js(_) => { debug.push_str(&format!("{} unsupported runtime\n", tool.name())); continue; }
        };
        if let Some(kf) = keyfile_path {
            let keyfile = kf.display().to_string();
            match tool.name() {
                // keepass2john 的 keyfile 参数必须放在数据库文件之前。
                "keepass2john.exe" => {
                    args.splice(0..0, ["-k".into(), keyfile]);
                }
                // axcrypt2john 的可选 keyfile 是最后一个位置参数。
                "axcrypt2john.py" => args.push(keyfile),
                _ => {}
            }
        }
        let mut argv: Vec<&str> = vec![cmd0.as_str()];
        argv.extend(args.iter().map(|s| s.as_str()));
        let (code, out, err) = run_capture(&argv, file_path.parent());
        debug.push_str(&format!("exit={} tool={} out_len={} err_len={}\n", code, tool.name(), out.len(), err.len()));
        let lines = pick_hash_lines(&out);
        if !lines.is_empty() {
            let john = lines[0].clone();
            // 优先中间层转换，失败回落裸哈希猜测
            if let Some(c) = format_map::convert(&john).or_else(|| format_map::guess_bare(&john)) {
                return ExtractResult {
                    success: true,
                    file_type: label.into(),
                    hash: c.cleaned_hash,
                    hash_type: c.hash_type,
                    hash_type_id: c.hash_type_id,
                    hashcat_mode: c.hashcat_mode,
                    john_hash: john,
                    method_used: tool.name().into(),
                    error: String::new(),
                    debug_info: debug,
                };
            }
            debug.push_str("format convert failed for first line\n");
        }
    }

    // 兜底：john.exe --show（原版备用方法）
    if let Ok(cfg) = super::config::load_app_config() {
        if let Ok(john) = super::config::john_exe(&cfg) {
            let john_s = john.display().to_string();
            let (code, out, err) = run_capture(&[john_s.as_str(), "--show", file_path.to_str().unwrap_or("")], None);
            debug.push_str(&format!("john --show exit={code}\n"));
            let lines = pick_hash_lines(&out);
            if !lines.is_empty() {
                let john_hash = lines[0].clone();
                if let Some(c) = format_map::convert(&john_hash).or_else(|| format_map::guess_bare(&john_hash)) {
                    return ExtractResult {
                        success: true, file_type: label.into(),
                        hash: c.cleaned_hash, hash_type: c.hash_type, hash_type_id: c.hash_type_id,
                        hashcat_mode: c.hashcat_mode, john_hash,
                        method_used: "john.exe --show".into(), error: String::new(), debug_info: debug,
                    };
                }
            }
        }
    }

    ExtractResult::fail("所有提取方法都失败了", debug)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::path::{Path, PathBuf};
    #[test]
    fn plaintext_pwdump_file_skips_john_extractors() {
        let file = std::env::temp_dir().join(format!("hashcat-gui-ntlm-{}.hash", std::process::id()));
        let contents = "Administrator:500:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::\nctf:1002:06af9108f2e1fecf144e2e8adef09efd:a7fcb22a88038f35a8f39d503e7f0062:::\n";
        std::fs::write(&file, contents).unwrap();
        let result = extract(&file, std::path::Path::new("missing-john-run"), None);
        let _ = std::fs::remove_file(&file);
        assert!(result.success, "{}", result.error);
        assert_eq!(result.hashcat_mode, "1000");
        assert_eq!(result.hash, "31d6cfe0d16ae931b73c59d7e0c089c0\na7fcb22a88038f35a8f39d503e7f0062");
    }
    #[test]
    fn kdbx_extract_e2e() {
        let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("../.test-fixtures/keepass.kdbx");
        if !fixture.is_file() { return; }
        let Some(run_dir) = std::env::var_os("HASHCAT_GUI_TEST_JOHN_DIR").map(PathBuf::from) else { return };
        let r = extract(&fixture, &run_dir, None);
        assert!(r.success, "extract failed: {} | debug: {}", r.error, r.debug_info);
        assert_eq!(r.hashcat_mode, "13400");
    }
}
