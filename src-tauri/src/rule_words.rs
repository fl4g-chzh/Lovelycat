use crate::config;
use serde::Serialize;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};

const PREVIEW_LIMIT: usize = 40;

#[derive(Debug, Serialize)]
pub struct RulePreview {
    words: Vec<String>,
    truncated: bool,
}

fn display_word(bytes: &[u8]) -> String {
    if let Ok(text) = std::str::from_utf8(bytes) {
        if !text.chars().any(char::is_control) {
            return text.to_owned();
        }
    }
    let mut hex = String::from("$HEX[");
    for byte in bytes {
        use std::fmt::Write;
        write!(hex, "{byte:02x}").unwrap();
    }
    hex.push(']');
    hex
}

fn read_preview(mut reader: impl BufRead) -> Result<RulePreview, String> {
    let mut words = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        let length = (&mut reader).take(8193).read_until(b'\n', &mut line).map_err(|error| error.to_string())?;
        if length == 0 { break; }
        if length > 8192 { return Err("预览输出行过长".into()); }
        if words.len() == PREVIEW_LIMIT { return Ok(RulePreview { words, truncated: true }); }
        if line.last() == Some(&b'\n') {
            line.pop();
            if cfg!(windows) && line.last() == Some(&b'\r') { line.pop(); }
        }
        words.push(display_word(&line));
    }
    Ok(RulePreview { words, truncated: false })
}

fn preview(cfg: config::AppConfig, rules: Vec<String>, concat: bool, sample: String) -> Result<RulePreview, String> {
    if sample.is_empty() || sample.len() > 255 || sample.contains(['\r', '\n', '\0']) {
        return Err("请输入一行样本（1 至 255 个 UTF-8 字节）".into());
    }
    let exe = config::hashcat_exe(&cfg)?.canonicalize().map_err(|error| error.to_string())?;
    let mut cmd = Command::new(&exe);
    cmd.current_dir(exe.parent().ok_or("无法确定 Hashcat 目录")?).args(["--stdout", "--quiet"]);
    for rule in &rules {
        let path = exe.parent().ok_or("无法确定 Hashcat 目录")?.join(Path::new(rule));
        if !path.is_file() { return Err(format!("找不到规则文件：{rule}")); }
        cmd.arg("-r").arg(path);
    }
    if concat && rules.len() > 1 { cmd.arg("--rules-concat"); }
    let mut input = tempfile::NamedTempFile::new().map_err(|error| format!("无法创建样本：{error}"))?;
    writeln!(input, "{sample}").and_then(|()| input.flush()).map_err(|error| format!("无法写入样本：{error}"))?;
    cmd.arg(input.path()).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
    let mut child = cmd.spawn().map_err(|error| format!("规则预览启动失败：{error}"))?;
    let mut stderr = child.stderr.take().expect("piped stderr");
    let errors = std::thread::spawn(move || {
        let mut diagnostic = Vec::new();
        let _ = (&mut stderr).take(2048).read_to_end(&mut diagnostic);
        let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        String::from_utf8_lossy(&diagnostic).trim().to_owned()
    });
    let result = read_preview(BufReader::new(child.stdout.take().expect("piped stdout")));
    let truncated = matches!(&result, Ok(preview) if preview.truncated);
    if result.is_err() || truncated { let _ = child.kill(); }
    let status = child.wait().map_err(|error| format!("等待规则预览失败：{error}"));
    let diagnostic = errors.join().unwrap_or_default();
    let preview = result?;
    let status = status?;
    if !diagnostic.is_empty() { return Err(format!("Hashcat 规则预览：{diagnostic}")); }
    if !truncated && !status.success() { return Err(format!("Hashcat 规则预览失败（{status}）")); }
    Ok(preview)
}

#[tauri::command]
pub async fn preview_rule_words(cfg: config::AppConfig, rules: Vec<String>, concat: bool, sample: String) -> Result<RulePreview, String> {
    tauri::async_runtime::spawn_blocking(move || preview(cfg, rules, concat, sample))
        .await.map_err(|error| error.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_sample_spaces_and_distinguishes_binary_bytes() {
        assert_eq!(display_word(b" "), " ");
        assert!(preview(config::AppConfig::default(), vec![], false, "two\nlines".into()).is_err());
        let result = read_preview(&" 中文 \n".as_bytes()[..]).unwrap();
        assert_eq!(result.words, [" 中文 "]);
        assert_eq!(display_word(&[0xff]), "$HEX[ff]");
        assert_eq!(display_word(b"$HEX[20]"), "$HEX[20]");
    }

    #[test]
    fn distinguishes_exactly_forty_from_truncation() {
        for (count, truncated) in [(0, false), (40, false), (41, true)] {
            let input = "x\n".repeat(count);
            let result = read_preview(input.as_bytes()).unwrap();
            assert_eq!(result.words.len(), count.min(40));
            assert_eq!(result.truncated, truncated);
        }
        assert!(read_preview(vec![b'a'; 8193].as_slice()).is_err());
    }
}
