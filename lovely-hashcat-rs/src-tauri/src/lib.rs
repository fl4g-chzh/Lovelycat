mod config;
mod disk_forensics;
mod file_guide;
mod portable_worker;
mod extractor;
mod format_map;
mod hash_bridge;
mod postprocess;
mod runner;
mod engine;
mod rule_words;
mod rule_export;
#[cfg(windows)]
mod terminal;
#[cfg(windows)]
mod window_corners;
#[cfg(windows)]
mod path_drop;

use extractor::ExtractResult;
use std::path::PathBuf;

#[tauri::command]
fn copy_file_paths(window: tauri::Window, paths: Vec<String>) -> Result<(), String> {
    if paths.is_empty() || paths.iter().any(|path| {
        !std::path::Path::new(path).is_absolute() || path.contains(['\r', '\n', '\0'])
    }) {
        return Err("请选择完整的文件或文件夹路径".into());
    }
    #[cfg(windows)]
    {
        let owner = window.hwnd().map_err(|error| error.to_string())?;
        let _clipboard = clipboard_win::Clipboard::new_attempts_for(owner.0 as _, 10)
            .map_err(|error| format!("剪贴板正忙：{error}"))?;
        clipboard_win::set(clipboard_win::formats::Unicode, paths.join("\r\n").as_str())
            .map_err(|error| format!("剪贴板写入失败：{error}"))
    }
    #[cfg(not(windows))]
    Err("当前平台不支持复制文件路径".into())
}

#[tauri::command]
async fn extract_hash_from_file(
    file_path: String,
    john_path: Option<String>,
    keyfile_path: Option<String>,
) -> Result<ExtractResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let mut cfg = config::load_app_config()?;
        if let Some(path) = john_path.filter(|path| !path.trim().is_empty()) {
            cfg.john_path = path;
        }
        let run_dir = config::john_run_dir(&cfg)?;
        let keyfile = keyfile_path
            .as_deref()
            .filter(|p| !p.trim().is_empty())
            .map(PathBuf::from);
        Ok(extractor::extract(&PathBuf::from(&file_path), &run_dir, keyfile.as_deref()))
    })
    .await
    .map_err(|e| format!("后台提取任务失败: {e}"))?
}

#[tauri::command]
fn auto_detect_hashcat() -> Result<String, String> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let bundled = dir.join("engines").join("hashcat-8.0.0");
            if bundled.join("hashcat.exe").is_file() { return Ok(bundled.display().to_string()); }
        }
    }
    for path in [
        r"C:\Program Files\hashcat",
        r"C:\Program Files (x86)\hashcat",
    ] {
        let p = PathBuf::from(path);
        if p.join("hashcat.exe").exists() { return Ok(p.display().to_string()); }
    }
    let mut where_cmd = std::process::Command::new("where.exe");
    where_cmd.arg("hashcat.exe");
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut where_cmd, 0x0800_0000);
    if let Ok(out) = where_cmd.output() {
        let s = String::from_utf8_lossy(&out.stdout);
        if let Some(line) = s.lines().next() {
            let p = PathBuf::from(line.trim());
            if let Some(parent) = p.parent() { return Ok(parent.display().to_string()); }
        }
    }
    Err("未找到 hashcat，请手动设置路径或使用自动安装".into())
}

#[tauri::command]
fn auto_detect_john() -> Result<String, String> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for candidate in [dir.join("engines/john/run"), dir.join("../john/run")] {
                if candidate.join("john.exe").is_file() {
                    return Ok(candidate.display().to_string());
                }
            }
        }
    }
    for path in [
        r"C:\Program Files\john\run",
        r"C:\Program Files (x86)\john\run",
    ] {
        let p = PathBuf::from(path);
        if p.join("john.exe").exists() { return Ok(p.display().to_string()); }
    }
    let mut where_cmd = std::process::Command::new("where.exe");
    where_cmd.arg("john.exe");
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut where_cmd, 0x0800_0000);
    if let Ok(out) = where_cmd.output() {
        let s = String::from_utf8_lossy(&out.stdout);
        if let Some(line) = s.lines().next() {
            let p = PathBuf::from(line.trim());
            if let Some(parent) = p.parent() { return Ok(parent.display().to_string()); }
        }
    }
    Err("未找到 John the Ripper，请手动设置路径或使用自动安装".into())
}

#[tauri::command]
fn check_hashcat_exists(cfg: config::AppConfig) -> Result<bool, String> {
    config::hashcat_exe(&cfg).map(|_| true)
}

#[tauri::command]
fn check_john_exists(cfg: config::AppConfig) -> Result<bool, String> {
    config::john_exe(&cfg).map(|_| true)
}

const KEEPASS_MATRIX_SCRIPT: &str = include_str!("../res/keepass_matrix.py");
const VAULT_EXPORT_SCRIPT: &str = include_str!("../res/vault_export.py");

fn materialize_keepass_script() -> Result<std::path::PathBuf, String> {
    let dir = std::env::temp_dir().join("hashcat-gui");
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建脚本目录失败: {e}"))?;
    let path = dir.join("keepass_matrix.py");
    let needs_write = std::fs::read_to_string(&path)
        .map(|current| current != KEEPASS_MATRIX_SCRIPT)
        .unwrap_or(true);
    if needs_write {
        std::fs::write(&path, KEEPASS_MATRIX_SCRIPT)
            .map_err(|e| format!("释放 KeePass 验证脚本失败: {e}"))?;
    }
    Ok(path)
}

fn materialize_vault_export_script() -> Result<std::path::PathBuf, String> {
    let dir = std::env::temp_dir().join("hashcat-gui");
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建临时目录失败: {e}"))?;
    let path = dir.join("vault_export.py");
    let changed = std::fs::read_to_string(&path)
        .map(|current| current != VAULT_EXPORT_SCRIPT)
        .unwrap_or(true);
    if changed {
        std::fs::write(&path, VAULT_EXPORT_SCRIPT)
            .map_err(|e| format!("释放密码库导出脚本失败: {e}"))?;
    }
    Ok(path)
}

fn unique_vault_output(vault: &std::path::Path, base: Option<&str>) -> Result<PathBuf, String> {
    let root = match base.map(str::trim).filter(|s| !s.is_empty()) {
        Some(path) => PathBuf::from(path),
        None => vault.parent().ok_or("无法确定密码库所在目录")?.to_path_buf(),
    };
    std::fs::create_dir_all(&root)
        .map_err(|e| format!("创建导出根目录失败 {}: {e}", root.display()))?;
    let stem = vault.file_stem().and_then(|s| s.to_str()).filter(|s| !s.is_empty()).unwrap_or("vault");
    for n in 1..10_000 {
        let name = if n == 1 { format!("{stem}_vault_export") } else { format!("{stem}_vault_export_{n}") };
        let candidate = root.join(name);
        if !candidate.exists() { return Ok(candidate); }
    }
    Err("无法生成唯一的密码库导出目录".into())
}

fn export_password_vault_sync(
    vault_path: String,
    password: Option<String>,
    keyfile_path: Option<String>,
    output_dir: Option<String>,
    profile: String,
) -> Result<serde_json::Value, String> {
    if !matches!(profile.as_str(), "keepass" | "onepassword") {
        return Err("当前离线导出器支持 KeePass 和 1Password OPVault".into());
    }
    let vault = PathBuf::from(&vault_path);
    if !vault.exists() { return Err(format!("密码库不存在: {}", vault.display())); }
    let destination = unique_vault_output(&vault, output_dir.as_deref())?;
    let script = materialize_vault_export_script()?;
    let python = find_python_with_pykeepass()?;
    let request = serde_json::json!({
        "vaultPath": vault_path,
        "password": password,
        "keyfilePath": keyfile_path,
        "outputDir": destination.display().to_string(),
        "profile": profile,
    });
    let mut cmd = std::process::Command::new(&python);
    cmd.arg(&script)
        .env("PYTHONUTF8", "1")
        .env("PYTHONIOENCODING", "utf-8")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
    let mut child = cmd.spawn().map_err(|e| format!("启动密码库导出器失败: {e}"))?;
    {
        use std::io::Write;
        let stdin = child.stdin.as_mut().ok_or("无法连接密码库导出器 stdin")?;
        serde_json::to_writer(&mut *stdin, &request).map_err(|e| format!("发送导出参数失败: {e}"))?;
        stdin.flush().map_err(|e| format!("发送导出参数失败: {e}"))?;
    }
    let output = child.wait_with_output().map_err(|e| format!("等待密码库导出器失败: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let parsed: serde_json::Value = serde_json::from_str(&stdout)
        .map_err(|e| format!("密码库导出器输出异常: {e} | stdout: {}", &stdout[..stdout.len().min(300)]))?;
    if !output.status.success() || parsed.get("error").is_some() {
        let message = parsed.get("error").and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| String::from_utf8_lossy(&output.stderr).trim().to_string());
        return Err(format!("密码库导出失败: {message}"));
    }
    Ok(parsed)
}

#[tauri::command]
async fn export_password_vault(
    vault_path: String,
    password: Option<String>,
    keyfile_path: Option<String>,
    output_dir: Option<String>,
    profile: String,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        export_password_vault_sync(vault_path, password, keyfile_path, output_dir, profile)
    })
    .await
    .map_err(|e| format!("密码箱后台导出任务异常: {e}"))?
}

pub(crate) fn python_candidates() -> Vec<std::path::PathBuf> {
    let mut candidates = Vec::new();
    for name in ["HASHCAT_GUI_PYTHON", "PYTHON"] {
        if let Ok(value) = std::env::var(name) {
            candidates.push(std::path::PathBuf::from(value));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("python").join("python.exe"));
            candidates.push(dir.join("python.exe"));
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let versions = std::path::Path::new(&profile)
            .join(".pyenv")
            .join("pyenv-win")
            .join("versions");
        if let Ok(entries) = std::fs::read_dir(versions) {
            let mut found = entries
                .filter_map(Result::ok)
                .map(|entry| entry.path().join("python.exe"))
                .filter(|path| path.is_file())
                .collect::<Vec<_>>();
            found.sort_by(|a, b| b.cmp(a));
            candidates.extend(found);
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let programs = std::path::Path::new(&local).join("Programs").join("Python");
        if let Ok(entries) = std::fs::read_dir(programs) {
            candidates.extend(
                entries
                    .filter_map(Result::ok)
                    .map(|entry| entry.path().join("python.exe"))
                    .filter(|path| path.is_file()),
            );
        }
    }
    let mut where_cmd = std::process::Command::new("where.exe");
    where_cmd.arg("python.exe");
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut where_cmd, 0x0800_0000);
    if let Ok(output) = where_cmd.output() {
        candidates.extend(
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(std::path::PathBuf::from),
        );
    }
    candidates.extend(["python.exe", "python3.exe"].into_iter().map(std::path::PathBuf::from));

    let mut seen = std::collections::HashSet::new();
    candidates
        .into_iter()
        .filter(|path| seen.insert(path.to_string_lossy().to_ascii_lowercase()))
        .collect()
}

fn find_python_with_pykeepass() -> Result<std::path::PathBuf, String> {
    let mut found_python = Vec::new();
    for candidate in python_candidates() {
        let mut probe = std::process::Command::new(&candidate);
        probe.args(["-c", "import sys, pykeepass; print(sys.executable)"]);
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut probe, 0x0800_0000);
        if let Ok(output) = probe.output() {
            found_python.push(candidate.display().to_string());
            if output.status.success() {
                return Ok(candidate);
            }
        }
    }
    if found_python.is_empty() {
        Err("未找到 Python；可设置 HASHCAT_GUI_PYTHON 指向 python.exe".into())
    } else {
        Err(format!(
            "找到 Python 但无法导入 pykeepass：{}；请在对应解释器安装 pykeepass，或设置 HASHCAT_GUI_PYTHON",
            found_python.join(", ")
        ))
    }
}

fn keepass_matrix_crack_sync(
    kdbx_path: String,
    dict_path: Option<String>,
    keyfile_path: Option<String>,
    credential_mode: Option<String>,
) -> Result<serde_json::Value, String> {
    // 组合凭据直接交给 KeePass 兼容库验证；不要把 keyfile 当作普通 hashcat 字典。
    let script = materialize_keepass_script()?;
    let py = find_python_with_pykeepass()?;
    let mut cmd = std::process::Command::new(&py);
    cmd.arg(&script).arg(&kdbx_path);
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);   // 不闪黑框
    if let Some(d) = &dict_path { cmd.arg(d); } else { cmd.arg("--nodict"); }
    if let Some(k) = &keyfile_path { cmd.arg(k); }
    cmd.arg("--mode").arg(credential_mode.as_deref().unwrap_or("auto"));
    let out = cmd.output().map_err(|e| format!("启动 {} 失败: {e}", py.display()))?;
    if !out.status.success() && out.stdout.is_empty() {
        return Err(format!(
            "KeePass 验证器执行失败: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    serde_json::from_str(&text).map_err(|e| format!("组合凭据脚本输出异常: {e} | stdout: {}", &text[..text.len().min(200)]))
}

#[tauri::command]
async fn keepass_matrix_crack(
    kdbx_path: String,
    dict_path: Option<String>,
    keyfile_path: Option<String>,
    credential_mode: Option<String>,
) -> Result<serde_json::Value, String> {
    tauri::async_runtime::spawn_blocking(move || {
        keepass_matrix_crack_sync(kdbx_path, dict_path, keyfile_path, credential_mode)
    })
    .await
    .map_err(|e| format!("KeePass 后台验证任务异常: {e}"))?
}

#[tauri::command]
async fn identify_hash(hash: String) -> Result<hash_bridge::PreparedHash, String> {
    tauri::async_runtime::spawn_blocking(move || hash_bridge::prepare(hash))
        .await
        .map_err(|e| format!("格式桥接后台任务异常: {e}"))?
}

#[tauri::command]
fn read_text_hash_file(file_path: String) -> Result<String, String> {
    use std::io::Read;
    const MAX_BYTES: u64 = 2 * 1024 * 1024;
    let file = std::fs::File::open(file_path).map_err(|error| format!("打开哈希文件失败: {error}"))?;
    let metadata = file.metadata().map_err(|error| format!("读取文件信息失败: {error}"))?;
    if !metadata.is_file() { return Err("请选择普通文本文件".into()); }
    if metadata.len() > MAX_BYTES { return Err("纯文本哈希文件不能超过 2 MiB".into()); }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes).map_err(|error| format!("读取纯文本哈希失败: {error}"))?;
    if bytes.len() as u64 > MAX_BYTES { return Err("纯文本哈希文件不能超过 2 MiB".into()); }
    let text = std::str::from_utf8(&bytes).map_err(|_| "请使用 UTF-8 编码的纯文本哈希文件")?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.chars().any(|ch| ch.is_control() && !matches!(ch, '\r' | '\n' | '\t')) {
        return Err("文件包含二进制控制字符，请选择纯文本哈希文件".into());
    }
    if text.trim().is_empty() { return Err("纯文本哈希文件为空".into()); }
    Ok(text.trim_end_matches(['\r', '\n']).to_owned())
}

#[tauri::command]
async fn validate_hashcat_hash(
    mode: String,
    hash: String,
    options: Option<Vec<String>>,
) -> Result<hash_bridge::ValidationResult, String> {
    tauri::async_runtime::spawn_blocking(move || hash_bridge::validate_options(mode, hash, options.unwrap_or_default()))
        .await
        .map_err(|e| format!("Hashcat 格式预检后台任务异常: {e}"))?
}

#[derive(serde::Serialize)]
struct ModeGuess {
    mode: String,
    name: String,
    detail: String,
}

#[tauri::command]
fn guess_modes_for_password(password: String) -> Result<Vec<ModeGuess>, String> {
    // 密码反查：给出明文密码样本，枚举"哪些 hashcat 模式最可能用于加密它所在的系统"
    // 依据：常见系统/容器的默认模式表（按经验优先级排序）
    let p = password.as_str();
    let mut out = Vec::new();
    // Windows 域/本机 (NTLM 家族)
    out.push(ModeGuess { mode: "1000".into(), name: "NTLM (Windows 登录)".into(), detail: "Windows SAM/AD 域哈希；4-6 位纯数字 PIN 常见场景".into() });
    // Linux shadow
    if p.len() <= 8 { out.push(ModeGuess { mode: "1800".into(), name: "sha512crypt $6$ (Linux)".into(), detail: "现代 Linux shadow 默认".into() }); }
    out.push(ModeGuess { mode: "500".into(), name: "md5crypt $1$ (Linux 旧)".into(), detail: "旧 Linux/嵌入式".into() });
    // Office/PDF/RAR/ZIP 文件密码
    out.push(ModeGuess { mode: "9600/9700/9800".into(), name: "MS Office 文档".into(), detail: "docx/xlsx/pptx 打开密码 (2013=9600)".into() });
    out.push(ModeGuess { mode: "10500/10600/10700".into(), name: "PDF".into(), detail: "PDF 1.4-1.7 (Acrobat 5-11)".into() });
    out.push(ModeGuess { mode: "23700/23800/12500".into(), name: "RAR3".into(), detail: "rar 头加密 23700/23800, hp 12500".into() });
    out.push(ModeGuess { mode: "13000".into(), name: "RAR5".into(), detail: "rar5 压缩包".into() });
    out.push(ModeGuess { mode: "13600/17200".into(), name: "ZIP/WinZip".into(), detail: "zip 传统加密 17200 系, WinZip AES 13600".into() });
    out.push(ModeGuess { mode: "11600".into(), name: "7-Zip".into(), detail: "7z 压缩包(AES-256)".into() });
    out.push(ModeGuess { mode: "13400".into(), name: "KeePass".into(), detail: "kdbx 数据库密码".into() });
    out.push(ModeGuess { mode: "22000".into(), name: "WPA/WPA2".into(), detail: "wifi 握手包 (纯数字 PIN 场景常见)".into() });
    // 位提示：纯数字/长度
    let digits = p.chars().all(|c| c.is_ascii_digit());
    if digits {
        out.insert(0, ModeGuess { mode: "(掩码建议)".into(), name: format!("纯数字 {} 位 → 掩码 ?d×{}", p.len(), p.len()), detail: "若为 PIN/数字密码，用 -a 3 ?d?d?d... 起手".into() });
    }
    Ok(out)
}

#[cfg(test)]
mod runtime_dependency_tests {
    use super::*;

    #[test]
    fn reads_multiline_hash_text_and_rejects_invalid_files() {
        let path = std::env::temp_dir().join(format!("lovely-hash-import-{}-{}.txt", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let read = || read_text_hash_file(path.to_string_lossy().into_owned());
        std::fs::write(&path, "\u{feff}first\r\nsecond\r\n").unwrap();
        assert_eq!(read().unwrap(), "first\r\nsecond");
        for invalid in [&b"\xef\xbb\xbf \r\n"[..], &b"with\0nul"[..], &b"\xff"[..]] {
            std::fs::write(&path, invalid).unwrap();
            assert!(read().is_err());
        }
        let limited = std::fs::File::create(&path).unwrap();
        limited.set_len(2 * 1024 * 1024 + 1).unwrap();
        drop(limited);
        assert!(read().unwrap_err().contains("2 MiB"));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn embedded_keepass_script_is_materialized() {
        let path = materialize_keepass_script().unwrap();
        assert_eq!(std::fs::read_to_string(path).unwrap(), KEEPASS_MATRIX_SCRIPT);
    }

    #[test]
    fn detects_python_that_can_import_pykeepass() {
        let Ok(python) = find_python_with_pykeepass() else { return };
        let output = std::process::Command::new(python)
            .args(["-c", "import pykeepass"])
            .output()
            .unwrap();
        assert!(output.status.success());
    }

    #[test]
    fn office_files_extract_and_bridge_to_hashcat() {
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join(".test-fixtures");
        if !fixtures.is_dir() { return; }
        let Some(run_dir) = std::env::var_os("HASHCAT_GUI_TEST_JOHN_DIR").map(PathBuf::from) else { return };
        for name in ["bridge.docx", "bridge.xlsx", "bridge.pptx"] {
            let path = fixtures.join(name);
            if !path.is_file() { continue; }
            let extracted = extractor::extract(&path, &run_dir, None);
            assert!(extracted.success, "{name}: {} | {}", extracted.error, extracted.debug_info);
            assert!(extracted.john_hash.contains("$office$"), "{name}: {}", extracted.john_hash);
            let prepared = hash_bridge::prepare(extracted.john_hash).unwrap();
            assert!(prepared.hashcat_compatible, "{name}: {}", prepared.validation_error);
            assert!(prepared.validated, "{name}: preflight did not run");
            assert_eq!(prepared.hashcat_mode, "9600", "{name}");
            assert_eq!(prepared.preferred_engine, "hashcat", "{name}");
        }
    }

    #[test]
    fn archive_files_extract_and_bridge_to_hashcat() {
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join(".test-fixtures");
        if !fixtures.is_dir() { return; }
        let Some(run_dir) = std::env::var_os("HASHCAT_GUI_TEST_JOHN_DIR").map(PathBuf::from) else { return };
        for (name, modes) in [
            ("bridge.zip", &["17200", "17210", "17220", "17225", "17230"] as &[&str]),
            ("bridge.7z", &["11600"] as &[&str]),
            ("bridge.rar", &["12500", "13000", "23700", "23800"] as &[&str]),
        ] {
            let path = fixtures.join(name);
            if !path.is_file() { continue; }
            let extracted = extractor::extract(&path, &run_dir, None);
            assert!(extracted.success, "{name}: {} | {}", extracted.error, extracted.debug_info);
            let prepared = hash_bridge::prepare(extracted.john_hash).unwrap();
            assert!(prepared.hashcat_compatible, "{name}: {}", prepared.validation_error);
            assert!(prepared.validated, "{name}: preflight did not run");
            assert!(modes.contains(&prepared.hashcat_mode.as_str()), "{name}: {}", prepared.hashcat_mode);
        }
    }
}

#[tauri::command]
async fn open_rule_manual(app: tauri::AppHandle) -> Result<(), String> {
    use tauri::{Manager, WindowBuilder, WindowUrl};
    if let Some(window) = app.get_window("rule-manual") {
        window.unminimize().map_err(|error| error.to_string())?;
        return window.set_focus().map_err(|error| error.to_string());
    }
    WindowBuilder::new(&app, "rule-manual", WindowUrl::App("rule-manual.html".into()))
        .title("Hashcat 规则手册")
        .decorations(false)
        .theme(Some(tauri::Theme::Light))
        .inner_size(860.0, 700.0)
        .min_inner_size(480.0, 360.0)
        .build().map(|_| ()).map_err(|error| error.to_string())
}

#[tauri::command]
fn open_rule_reference(app: tauri::AppHandle) -> Result<(), String> {
    use tauri::Manager;
    tauri::api::shell::open(&app.shell_scope(), "https://hashcat.net/wiki/doku.php?id=rule_based_attack", None)
        .map_err(|error| error.to_string())
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default();
    #[cfg(windows)]
    let builder = builder.plugin(
        tauri::plugin::Builder::<_, ()>::new("window-corners")
            .on_webview_ready(window_corners::install)
            .build(),
    );
    builder
        .manage(runner::ProcState::new())
        .on_window_event(|event| {
            #[cfg(windows)]
            path_drop::handle(event.window(), event.event());
        })
        .invoke_handler(tauri::generate_handler![
            copy_file_paths,
            file_guide::scan_guidance_file,
            config::load_app_config,
            config::save_app_config,
            config::set_tool_path_and_save,
            config::get_tools_dir,
            disk_forensics::inspect_disk_image,
            disk_forensics::export_disk_volume,
            runner::run_hashcat,
            runner::run_john,
            runner::show_john_passwords,
            runner::stop_command,
            runner::write_command_stdin,
            runner::stop_all,
            runner::get_hashcat_help,
            engine::inspect_hashcat,
            rule_words::preview_rule_words,
            rule_export::export_rule_words,
            open_rule_manual,
            open_rule_reference,
            engine::preview_hashcat_restore,
            engine::resume_hashcat,
            runner::get_hashcat_backend_info,
            runner::list_hashcat_sessions,
            runner::read_hashcat_potfile,
            runner::get_default_potfile_path,
            runner::write_hash_file,
            postprocess::show_cracked_passwords,
            postprocess::extract_archive,
            extract_hash_from_file,
            auto_detect_hashcat,
            auto_detect_john,
            check_john_exists,
            identify_hash,
            read_text_hash_file,
            validate_hashcat_hash,
            guess_modes_for_password,
            keepass_matrix_crack,
            export_password_vault,
            check_hashcat_exists,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
