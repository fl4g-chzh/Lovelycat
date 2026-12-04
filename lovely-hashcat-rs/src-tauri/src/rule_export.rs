use crate::config::{self, AppConfig};
use serde::Serialize;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Serialize)]
pub struct ExportSummary {
    lines: u64,
    bytes: u64,
}

fn stream_output(input: &mut impl Read, output: &mut impl Write) -> io::Result<ExportSummary> {
    let mut buffer = [0u8; 65536];
    let mut summary = ExportSummary { lines: 0, bytes: 0 };
    let mut last_byte = None;
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 { break; }
        output.write_all(&buffer[..count])?;
        summary.bytes += count as u64;
        summary.lines += buffer[..count].iter().filter(|&&byte| byte == b'\n').count() as u64;
        last_byte = Some(buffer[count - 1]);
    }
    if last_byte.is_some() && last_byte != Some(b'\n') { summary.lines += 1; }
    Ok(summary)
}

fn ensure_separate(destination: &Path, inputs: &[PathBuf]) -> Result<(), String> {
    match fs::symlink_metadata(destination) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.to_string()),
        Ok(metadata) if !metadata.is_file() => return Err("输出位置必须是普通文件。".into()),
        Ok(_) => {}
    }
    for input in inputs {
        if same_file::is_same_file(destination, input).map_err(|error| error.to_string())? {
            return Err("请选择新位置，输出不能覆盖输入字典、规则文件或引擎。".into());
        }
    }
    Ok(())
}

fn diagnostic(mut pipe: impl Read) -> io::Result<Vec<u8>> {
    let mut message = Vec::new();
    (&mut pipe).take(8192).read_to_end(&mut message)?;
    io::copy(&mut pipe, &mut io::sink())?;
    Ok(message)
}

fn export(cfg: AppConfig, rules: Vec<String>, concat: bool, dictionary: &Path, destination: &Path) -> Result<ExportSummary, String> {
    let io_error = |error: io::Error| error.to_string();
    let exe = config::hashcat_exe(&cfg)?;
    let exe = if exe.is_absolute() { exe } else { std::env::current_dir().map_err(io_error)?.join(exe) };
    let engine_dir = exe.parent().ok_or("无法确定引擎目录。")?;
    let dictionary = if dictionary.is_absolute() { dictionary.to_owned() } else { engine_dir.join(dictionary) };
    if !dictionary.is_file() { return Err("请选择可读取的输入字典文件。".into()); }
    let parent = destination.parent().filter(|_| destination.is_absolute()).ok_or("请选择输出文件的完整路径。")?;
    let mut protected = vec![exe.clone(), dictionary.clone()];
    for rule in rules {
        let path = engine_dir.join(rule);
        if !path.is_file() { return Err(format!("找不到规则文件：{}", path.display())); }
        protected.push(path);
    }
    ensure_separate(destination, &protected)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(io_error)?;
    let mut command = Command::new(&exe);
    command.current_dir(engine_dir).args(["--stdout", "--quiet", "-a", "0"]);
    for path in &protected[2..] { command.arg("-r").arg(path); }
    if concat && protected.len() > 3 { command.arg("--rules-concat"); }
    command.arg(&dictionary).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, 0x08000000);
    let mut child = command.spawn().map_err(io_error)?;
    let mut stdout = child.stdout.take().expect("configured stdout pipe");
    let stderr = child.stderr.take().expect("configured stderr pipe");
    let reader = std::thread::spawn(move || diagnostic(stderr));
    let result = stream_output(&mut stdout, temporary.as_file_mut());
    drop(stdout);
    if result.is_err() { let _ = child.kill(); }
    let status = child.wait().map_err(io_error)?;
    let message = reader.join().map_err(|_| "无法读取引擎诊断信息。")?.map_err(io_error)?;
    let summary = result.map_err(io_error)?;
    if !status.success() || !message.iter().all(u8::is_ascii_whitespace) {
        return Err(format!("Hashcat {}：{}", status, String::from_utf8_lossy(&message).trim()));
    }
    temporary.as_file().sync_all().map_err(io_error)?;
    ensure_separate(destination, &protected)?;
    temporary.persist(destination).map_err(|error| error.error.to_string())?;
    Ok(summary)
}

#[tauri::command]
pub async fn export_rule_words(cfg: AppConfig, rules: Vec<String>, concat: bool, dictionary: String, destination: String) -> Result<ExportSummary, String> {
    tauri::async_runtime::spawn_blocking(move || export(cfg, rules, concat, Path::new(&dictionary), Path::new(&destination)))
        .await.map_err(|error| error.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_preserves_bytes_and_counts_unterminated_lines() {
        let mut input = &b" \r\n\xff\nlast"[..];
        let mut output = Vec::new();
        let summary = stream_output(&mut input, &mut output).unwrap();
        assert_eq!(output, b" \r\n\xff\nlast");
        assert_eq!((summary.lines, summary.bytes), (3, 9));
    }

    #[test]
    fn export_rejects_input_aliases() {
        let dir = tempfile::tempdir().unwrap();
        let dict = dir.path().join("dict.txt");
        let alias = dir.path().join("alias.txt");
        fs::File::create(&dict).unwrap();
        fs::hard_link(&dict, &alias).unwrap();
        assert!(ensure_separate(&alias, &[dict]).is_err());
    }
}
