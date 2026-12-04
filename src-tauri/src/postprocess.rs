use crate::config;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArchiveExtractResult {
    pub output_dir: String,
    pub tool: String,
    pub file_count: usize,
}

fn creation_flags(cmd: &mut Command) {
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(cmd, 0x0800_0000);
}

fn find_7z() -> Result<PathBuf, String> {
    if let Ok(value) = std::env::var("HASHCAT_GUI_7Z") {
        let path = PathBuf::from(value);
        if path.is_file() {
            return Ok(path);
        }
    }

    for name in ["7z.exe", "7zz.exe", "7z", "7zz"] {
        let mut probe = Command::new(name);
        probe.arg("i");
        creation_flags(&mut probe);
        if probe.output().map(|o| o.status.success()).unwrap_or(false) {
            return Ok(PathBuf::from(name));
        }
    }

    let candidates = [
        r"C:\Program Files\7-Zip\7z.exe",
        r"C:\Program Files (x86)\7-Zip\7z.exe",
    ];
    candidates
        .iter()
        .map(PathBuf::from)
        .find(|p| p.is_file())
        .ok_or_else(|| "未找到 7z.exe；可安装 7-Zip 或设置 HASHCAT_GUI_7Z".into())
}

fn find_unrar() -> Result<PathBuf, String> {
    if let Ok(value) = std::env::var("HASHCAT_GUI_UNRAR") {
        let path = PathBuf::from(value);
        if path.is_file() {
            return Ok(path);
        }
    }
    for name in ["UnRAR.exe", "unrar.exe", "unrar"] {
        let mut probe = Command::new(name);
        probe.arg("-?");
        creation_flags(&mut probe);
        if probe.output().is_ok() {
            return Ok(PathBuf::from(name));
        }
    }
    [
        r"C:\Program Files\WinRAR\UnRAR.exe",
        r"C:\Program Files (x86)\WinRAR\UnRAR.exe",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.is_file())
    .ok_or_else(|| "未找到 UnRAR.exe".into())
}

fn unique_default_output(archive: &Path) -> Result<PathBuf, String> {
    let parent = archive.parent().ok_or("无法确定压缩包所在目录")?;
    let stem = archive
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("archive");
    for n in 1..10_000 {
        let name = if n == 1 {
            format!("{stem}_extracted")
        } else {
            format!("{stem}_extracted_{n}")
        };
        let candidate = parent.join(name);
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    Err("无法生成唯一的解压目录".into())
}

fn count_files(path: &Path) -> usize {
    let Ok(entries) = std::fs::read_dir(path) else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .map(|entry| {
            let p = entry.path();
            if p.is_dir() { count_files(&p) } else { 1 }
        })
        .sum()
}

fn decode_hashcat_plain(value: &str) -> String {
    let Some(hex) = value.strip_prefix("$HEX[").and_then(|s| s.strip_suffix(']')) else {
        return value.to_string();
    };
    if hex.len() % 2 != 0 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return value.to_string();
    }
    let bytes = (0..hex.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(&hex[i..i + 2], 16).ok())
        .collect::<Vec<_>>();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[tauri::command]
pub fn show_cracked_passwords(hash_path: String, mode: String, options: Option<Vec<String>>) -> Result<Vec<String>, String> {
    let options = options.unwrap_or_default();
    crate::engine::validate_module_options(&options)?;
    if mode.is_empty() || !mode.chars().all(|c| c.is_ascii_digit()) {
        return Err("无效的 hashcat mode".into());
    }
    let hash = PathBuf::from(&hash_path);
    if !hash.is_file() {
        return Err(format!("哈希文件不存在: {}", hash.display()));
    }
    let cfg = config::load_app_config()?;
    let exe = config::hashcat_exe(&cfg)?;
    let mut cmd = Command::new(&exe);
    cmd.args(&options);
    cmd.args([
        "-m",
        &mode,
        "--show",
        "--outfile-format",
        "2",
        "--quiet",
        &hash_path,
    ]);
    if let Some(dir) = exe.parent() {
        cmd.current_dir(dir);
    }
    creation_flags(&mut cmd);
    let output = cmd.output().map_err(|e| format!("hashcat --show 启动失败: {e}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let passwords = stdout
        .lines()
        .map(|line| decode_hashcat_plain(line.trim_end_matches('\r')))
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>();
    if !output.status.success() && passwords.is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("hashcat --show 失败: {}", stderr.trim()));
    }
    Ok(passwords)
}

fn extract_archive_sync(
    archive_path: String,
    password: String,
    output_dir: Option<String>,
) -> Result<ArchiveExtractResult, String> {
    let archive = PathBuf::from(&archive_path);
    if !archive.is_file() {
        return Err(format!("压缩包不存在: {}", archive.display()));
    }
    let ext = archive
        .extension()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !matches!(ext.as_str(), "rar" | "zip" | "7z") {
        return Err(format!("自动解压暂不支持 .{ext}，当前支持 RAR/ZIP/7z"));
    }
    let destination = match output_dir.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(path) => PathBuf::from(path),
        None => unique_default_output(&archive)?,
    };
    std::fs::create_dir_all(&destination)
        .map_err(|e| format!("创建解压目录失败 {}: {e}", destination.display()))?;

    let (tool, mut cmd) = if ext == "rar" {
        match find_unrar() {
            Ok(tool) => {
                let mut cmd = Command::new(&tool);
                cmd.arg("x").arg("-or").arg("-y");
                if password.is_empty() { cmd.arg("-p-"); } else { cmd.arg(format!("-p{password}")); }
                cmd.arg(&archive).arg(&destination);
                (tool, cmd)
            }
            Err(_) => {
                let tool = find_7z()?;
                let mut cmd = Command::new(&tool);
                cmd.arg("x")
                    .arg(&archive)
                    .arg(format!("-o{}", destination.display()))
                    .arg("-y")
                    .arg("-aou");
                if !password.is_empty() { cmd.arg(format!("-p{password}")); }
                (tool, cmd)
            }
        }
    } else {
        let tool = find_7z()?;
        let mut cmd = Command::new(&tool);
        cmd.arg("x")
            .arg(&archive)
            .arg(format!("-o{}", destination.display()))
            .arg("-y")
            .arg("-aou");
        if !password.is_empty() { cmd.arg(format!("-p{password}")); }
        (tool, cmd)
    };
    creation_flags(&mut cmd);
    let output = cmd.output().map_err(|e| format!("7-Zip 启动失败: {e}"))?;
    if !output.status.success() {
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "解压失败（退出码 {:?}）: {}{}",
            output.status.code(),
            stdout.trim(),
            stderr.trim()
        ));
    }
    Ok(ArchiveExtractResult {
        output_dir: destination.display().to_string(),
        tool: tool.display().to_string(),
        file_count: count_files(&destination),
    })
}

#[tauri::command]
pub async fn extract_archive(
    archive_path: String,
    password: String,
    output_dir: Option<String>,
) -> Result<ArchiveExtractResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        extract_archive_sync(archive_path, password, output_dir)
    })
    .await
    .map_err(|e| format!("后台解压任务异常: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_hashcat_hex_plaintext() {
        assert_eq!(decode_hashcat_plain("$HEX[504073733a32303236]"), "P@ss:2026");
        assert_eq!(decode_hashcat_plain("plain-password"), "plain-password");
    }

    #[test]
    fn encrypted_7z_roundtrip() {
        let Ok(tool) = find_7z() else { return };
        let id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("hashcat-gui-extract-{id}"));
        let source = root.join("payload.txt");
        let archive = root.join("sample.7z");
        let output = root.join("out");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&source, b"archive extraction verified").unwrap();
        let status = Command::new(tool)
            .arg("a")
            .arg("-t7z")
            .arg("-pTest-Archive-2026!")
            .arg("-mhe=on")
            .arg(&archive)
            .arg(&source)
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::remove_file(&source).unwrap();
        let result = extract_archive_sync(
            archive.display().to_string(),
            "Test-Archive-2026!".into(),
            Some(output.display().to_string()),
        )
        .unwrap();
        assert_eq!(result.file_count, 1);
        assert_eq!(std::fs::read(output.join("payload.txt")).unwrap(), b"archive extraction verified");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn encrypted_rar_roundtrip() {
        let rar = std::env::var_os("HASHCAT_GUI_TEST_RAR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files\WinRAR\Rar.exe"));
        if !rar.is_file() || find_unrar().is_err() { return }
        let id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("hashcat-gui-rar-{id}"));
        let source = root.join("payload.txt");
        let archive = root.join("sample.rar");
        let output = root.join("out");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&source, b"rar extraction verified").unwrap();
        let status = Command::new(rar)
            .current_dir(&root)
            .arg("a")
            .arg("-hpTest-RAR-2026!")
            .arg(&archive)
            .arg("payload.txt")
            .status()
            .unwrap();
        assert!(status.success());
        std::fs::remove_file(&source).unwrap();
        let result = extract_archive_sync(
            archive.display().to_string(),
            "Test-RAR-2026!".into(),
            Some(output.display().to_string()),
        )
        .unwrap();
        assert_eq!(result.file_count, 1);
        assert_eq!(std::fs::read(output.join("payload.txt")).unwrap(), b"rar extraction verified");
        std::fs::remove_dir_all(root).unwrap();
    }
}
