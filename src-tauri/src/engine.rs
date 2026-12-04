//! Version discovery and explicit, shell-free v8 session restoration.
use crate::{config, runner};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::Command;

fn output(exe: &Path, args: &[&str]) -> Result<String, String> {
    let mut cmd = Command::new(exe);
    cmd.args(args);
    if let Some(dir) = exe.parent() { cmd.current_dir(dir); }
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
    let result = cmd.output().map_err(|e| format!("无法读取 Hashcat 信息: {e}"))?;
    if !result.status.success() {
        return Err(format!("Hashcat {} 失败: {} {}", args.join(" "), String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr)));
    }
    Ok(String::from_utf8_lossy(&result.stdout).trim().to_owned())
}

fn parse_major(version: &str) -> Result<u32, String> {
    version.trim().trim_start_matches('v').split('.').next().and_then(|n| n.parse().ok())
        .ok_or_else(|| format!("无法识别 Hashcat 版本: {version}"))
}

pub fn major_version(exe: &Path) -> Result<u32, String> { parse_major(&output(exe, &["--version"] )?) }

#[derive(Debug, Serialize)]
pub struct HashMode { m: String, n: String }

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineInfo { version: String, major: u32, modes: Vec<HashMode>, rule_files: Vec<RuleFile> }

#[derive(Debug, Serialize)]
struct RuleFile { name: String, path: PathBuf }

fn rule_entry_metadata(path: &Path) -> Option<std::fs::Metadata> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if metadata.file_type().is_symlink() { return None; }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 { return None; }
    }
    Some(metadata)
}

fn list_rule_files(exe: &Path) -> Vec<RuleFile> {
    let mut rules = Vec::new();
    let Some(parent) = exe.parent() else { return rules; };
    let root = if parent.is_absolute() { parent.join("rules") } else {
        let Ok(cwd) = std::env::current_dir() else { return rules; };
        cwd.join(parent).join("rules")
    };
    if !rule_entry_metadata(&root).is_some_and(|metadata| metadata.is_dir()) { return rules; }
    let mut directories = vec![root.clone()];
    while let Some(directory) = directories.pop() {
        let Ok(entries) = std::fs::read_dir(directory) else { continue; };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(metadata) = rule_entry_metadata(&path) else { continue; };
            if metadata.is_dir() {
                directories.push(path);
            } else if metadata.is_file() && path.extension().and_then(|extension| extension.to_str()).is_some_and(|extension| extension.eq_ignore_ascii_case("rule")) {
                let Some(relative) = path.strip_prefix(&root).ok().and_then(Path::to_str) else { continue; };
                rules.push(RuleFile { name: relative.replace(std::path::MAIN_SEPARATOR, "/"), path });
            }
        }
    }
    rules.sort_unstable_by(|left, right| left.name.cmp(&right.name));
    rules
}

fn parse_modes(help: &str) -> Vec<HashMode> {
    let mut in_modes = false;
    let mut modes = Vec::new();
    for line in help.lines() {
        let line = line.trim();
        if line.starts_with("- [") {
            in_modes = line.to_ascii_lowercase().contains("hash modes");
            continue;
        }
        if !in_modes { continue; }
        let cols: Vec<&str> = line.split('|').map(str::trim).collect();
        if cols.len() >= 3 && !cols[0].is_empty() && cols[0].bytes().all(|c| c.is_ascii_digit()) {
            modes.push(HashMode { m: cols[0].to_owned(), n: cols[1].to_owned() });
        }
    }
    modes
}

#[tauri::command]
pub async fn inspect_hashcat(cfg: config::AppConfig) -> Result<EngineInfo, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let exe = config::hashcat_exe(&cfg)?;
        let version = output(&exe, &["--version"])?;
        let major = parse_major(&version)?;
        // v8 short help omits the complete algorithm table; -hh includes it.
        let help = output(&exe, &[if major >= 8 { "-hh" } else { "--help" }])?;
        let modes = parse_modes(&help);
        if modes.is_empty() { return Err("Hashcat 未返回可用的算法列表".into()); }
        let rule_files = list_rule_files(&exe);
        Ok(EngineInfo { version, major, modes, rule_files })
    }).await.map_err(|e| e.to_string())?
}

#[derive(Debug, Serialize, PartialEq)]
pub struct RestorePreview { pub args: Vec<String>, pub cwd: String, pub version: u32 }

fn decode_text(bytes: &[u8]) -> Result<String, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "恢复文件不是有效的 UTF-8")?;
    if text.chars().any(|c| c.is_control()) { return Err("恢复文件包含控制字符，无法在界面中可靠展示".into()); }
    Ok(text.to_owned())
}

fn parse_restore(bytes: &[u8], path: &Path) -> Result<RestorePreview, String> {
    // Official 64-bit restore_data_t: version,cwd[256],dicts,masks,pad,u64,argc,pad,argv.
    // The serialized pointer is ignored; all arguments are bounded UTF-8 lines after byte 296.
    if bytes.len() < 296 || bytes.len() > 4 * 1024 * 1024 { return Err("恢复文件长度无效".into()); }
    let version = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    if version != 720 {
        return Err(format!("恢复格式版本 {version} 不兼容 v8（需要 720）。v7 会话请切回原内核恢复，不能直接迁移进度。"));
    }
    let cwd_end = bytes[4..260].iter().position(|&b| b == 0).ok_or("恢复文件 cwd 缺少结束符")?;
    let cwd = decode_text(&bytes[4..4 + cwd_end])?;
    let argc = u32::from_le_bytes(bytes[280..284].try_into().unwrap()) as usize;
    if argc < 2 || argc > 8192 { return Err("恢复文件参数数量无效".into()); }
    let mut lines: Vec<&[u8]> = bytes[296..].split(|&b| b == b'\n').collect();
    if lines.last() == Some(&&b""[..]) { lines.pop(); }
    if lines.len() != argc { return Err("恢复文件参数数量与头部不一致".into()); }
    let original = lines.iter().map(|line| decode_text(line.strip_suffix(b"\r").unwrap_or(line))).collect::<Result<Vec<_>, _>>()?;
    // Never trust argv[0] from the file; run only the configured hashcat executable.
    let mut args = vec!["--restore-position".into(), format!("--restore-file-path={}", path.display())];
    let mut index = 1;
    while index < original.len() {
        let arg = &original[index];
        if arg == "--restore-file-path" {
            if index + 1 >= original.len() { return Err("恢复文件路径参数缺少值".into()); }
            index += 2;
            continue;
        }
        if arg != "--restore" && arg != "--restore-position" && !arg.starts_with("--restore-file-path=") {
            args.push(arg.clone());
        }
        index += 1;
    }
    Ok(RestorePreview { args, cwd, version })
}

fn preview(path: &str) -> Result<RestorePreview, String> {
    let path = PathBuf::from(path);
    if !path.is_absolute() || path.extension().and_then(|p| p.to_str()) != Some("restore") {
        return Err("请选择 .restore 文件的绝对路径".into());
    }
    let size = std::fs::metadata(&path).map_err(|e| e.to_string())?.len();
    if size > 4 * 1024 * 1024 { return Err("恢复文件超过 4 MiB".into()); }
    parse_restore(&std::fs::read(&path).map_err(|e| e.to_string())?, &path)
}

#[tauri::command]
pub fn preview_hashcat_restore(path: String) -> Result<RestorePreview, String> { preview(&path) }

#[tauri::command]
pub fn resume_hashcat(app: tauri::AppHandle, path: String, args: Vec<String>, cwd: String) -> Result<String, String> {
    let cfg = config::load_app_config()?;
    if major_version(&config::hashcat_exe(&cfg)?)? < 8 { return Err("此恢复流程需要 Hashcat v8".into()); }
    let current = preview(&path)?;
    if current.args != args || current.cwd != cwd { return Err("恢复文件在预览后发生变化，请重新预览".into()); }
    if !Path::new(&cwd).is_absolute() || !Path::new(&cwd).is_dir() { return Err("恢复任务的工作目录不存在".into()); }
    runner::run_hashcat(app, runner::RunHashcatArgs { args, cwd: Some(cwd) })
}

// Keep parser/show queries limited to options that describe the hash format.
pub fn validate_module_options(options: &[String]) -> Result<(), String> {
    let mut index = 0;
    while index < options.len() {
        let option = options[index].as_str();
        if option == "--username" { index += 1; continue; }
        if !["--hash-recipe", "--bridge-parameter1", "--bridge-parameter2"].contains(&option) {
            return Err(format!("不支持的格式参数: {option}"));
        }
        if index + 1 >= options.len() || options[index + 1].is_empty() { return Err(format!("{option} 缺少值")); }
        index += 2;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_files_are_relative_labels_and_absolute_paths_for_one_engine() {
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let dir = std::env::temp_dir().join(format!("lovely-rule-list-{}-{stamp}", std::process::id()));
        let exe = dir.join("hashcat.exe");
        let rules = dir.join("rules");
        assert!(list_rule_files(&exe).is_empty());
        std::fs::create_dir_all(rules.join("hybrid")).unwrap();
        for file in ["local.rule", "hybrid/local.RULE", "ignore.md", "local.rule.bak"] {
            std::fs::write(rules.join(file), b"").unwrap();
        }
        std::fs::write(dir.join("outside.rule"), b"").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&dir, rules.join("cycle")).unwrap();
        #[cfg(windows)]
        let _ = std::os::windows::fs::symlink_dir(&dir, rules.join("cycle"));
        let files = list_rule_files(&exe);
        assert_eq!(files.iter().map(|file| file.name.as_str()).collect::<Vec<_>>(), ["hybrid/local.RULE", "local.rule"]);
        for file in files {
            assert!(file.path.is_absolute());
            assert_eq!(file.path, rules.join(file.name));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn mode_table_does_not_include_attack_modes() {
        let help = "- [ Hash modes ] -\n 0 | MD5 | Raw Hash\n 4000 | Hash recipe | Generic\n- [ Attack Modes ] -\n 4 | PCFG | Feed\n";
        let modes = parse_modes(help);
        assert_eq!(modes.len(), 2);
        assert_eq!(modes[1].m, "4000");
        assert_eq!(parse_major("v8.0.0-17-git").unwrap(), 8);
    }
    fn fixture() -> Vec<u8> {
        let mut bytes = vec![0u8; 296];
        bytes[..4].copy_from_slice(&720u32.to_le_bytes());
        bytes[4..11].copy_from_slice(b"E:\\test");
        bytes[280..284].copy_from_slice(&5u32.to_le_bytes());
        bytes.extend_from_slice("untrusted.exe\n-m\n4000\n--hash-recipe\nmd5(pass)\n".as_bytes());
        bytes
    }
    #[test]
    fn restore_discards_executable_and_keeps_argument_boundaries() {
        let parsed = parse_restore(&fixture(), Path::new("E:\\test\\task.restore")).unwrap();
        assert_eq!(parsed.cwd, "E:\\test");
        assert_eq!(&parsed.args[2..], ["-m", "4000", "--hash-recipe", "md5(pass)"]);
        assert!(!parsed.args.iter().any(|a| a == "untrusted.exe"));
    }
    #[test]
    fn rejects_truncated_old_or_deceptive_restore() {
        assert!(parse_restore(&fixture()[..290], Path::new("a.restore")).is_err());
        let mut old = fixture(); old[..4].copy_from_slice(&600u32.to_le_bytes());
        assert!(parse_restore(&old, Path::new("a.restore")).is_err());
        let mut invalid = fixture(); invalid.push(27);
        assert!(parse_restore(&invalid, Path::new("a.restore")).is_err());
    }
    #[test]
    fn format_queries_reject_execution_options() {
        assert!(validate_module_options(&["--hash-recipe".into(), "md5(pass)".into(), "--username".into()]).is_ok());
        assert!(validate_module_options(&["--outfile".into(), "result.txt".into()]).is_err());
    }
}
