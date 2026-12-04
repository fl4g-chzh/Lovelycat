use crate::{disk_forensics::filesystem_path, portable_worker};
use serde_json::{json, Value};
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::process::{Child, Output};
use std::thread;
use std::time::{Duration, Instant};

const WORKER: &[u8] = include_bytes!("guide_scan.py");
const XLS_READER: &[u8] = include_bytes!("../vendor/xlrd-2.0.2-py2.py3-none-any.whl");
const RESPONSE_LIMIT: u64 = 2 * 1024 * 1024;

fn collect(mut child: Child) -> Result<Value, String> {
    let stdout = child.stdout.take().expect("configured stdout");
    thread::scope(|scope| {
        let reader = scope.spawn(move || {
            let mut bytes = Vec::new();
            stdout.take(RESPONSE_LIMIT + 1).read_to_end(&mut bytes)?;
            Ok::<_, std::io::Error>(bytes)
        });
        let deadline = Instant::now() + Duration::from_secs(25);
        let status = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(40)),
                result => {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Err(error) = result {
                        return Err(error.to_string());
                    }
                    return Ok(json!({
                        "status": "partial", "format": null, "encoding": null,
                        "worksheetProtected": false, "matches": [], "scannedRows": 0,
                        "scannedCells": 0, "truncated": true,
                        "notes": ["扫描超时，未能获取完整结果。"]
                    }));
                }
            }
        };
        let stdout = reader
            .join()
            .map_err(|_| "读取扫描结果失败。")?
            .map_err(|error| error.to_string())?;
        if stdout.len() as u64 > RESPONSE_LIMIT {
            return Err("扫描结果过大，无法显示完整结果。".into());
        }
        portable_worker::decode(Output {
            status,
            stdout,
            stderr: Vec::new(),
        })
    })
}

fn valid_keywords(keywords: &[String]) -> bool {
    (1..=32).contains(&keywords.len())
        && keywords.iter().all(|term| {
            !term.trim().is_empty()
                && term.chars().count() <= 128
                && !term.contains(['\r', '\n', '\0'])
        })
}

#[tauri::command]
pub async fn scan_guidance_file(path: PathBuf, keywords: Vec<String>) -> Result<Value, String> {
    if !valid_keywords(&keywords) {
        return Err("请填写 1–32 个关键词，每项最多 128 个字符。".into());
    }
    tauri::async_runtime::spawn_blocking(move || {
        if !filesystem_path(&path) || !path.is_file() {
            return Err("文件不存在或不是普通文件，请重新选择。".into());
        }
        let temp = tempfile::tempdir().map_err(|error| error.to_string())?;
        let script = temp.path().join("guide_scan.py");
        let wheel = temp.path().join("xlrd.whl");
        fs::write(&script, WORKER)
            .and_then(|()| fs::write(&wheel, XLS_READER))
            .map_err(|error| format!("无法准备文件读取组件：{error}"))?;
        let child = portable_worker::start(
            &[script.as_os_str(), wheel.as_os_str()],
            json!({ "path": path, "keywords": keywords }),
        )?;
        collect(child)
    })
    .await
    .map_err(|error| error.to_string())?
}

#[cfg(test)]
mod tests {
    use super::valid_keywords;

    #[test]
    fn keyword_limits_count_characters_and_reject_controls() {
        assert!(valid_keywords(&["密".repeat(128)]));
        assert!(!valid_keywords(&["密".repeat(129)]));
        assert!(!valid_keywords(&[]));
        assert!(!valid_keywords(&vec!["hi".into(); 33]));
        for term in ["  ", "a\nb", "a\0b"] {
            assert!(!valid_keywords(&[term.into()]));
        }
    }
}
