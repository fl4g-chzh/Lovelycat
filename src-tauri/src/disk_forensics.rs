use crate::portable_worker;
#[cfg(test)]
use crate::portable_worker::{runtime_at, RUNTIME_DIR};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

const WORKER: &str = include_str!("disk_image_worker.py");

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Partition {
    index: u32,
    start_bytes: u64,
    size_bytes: u64,
    description: String,
    encryption: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskReport {
    path: String,
    size_bytes: u64,
    format: String,
    partitions: Vec<Partition>,
    notes: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExportReport {
    bytes_written: u64,
}

pub(crate) fn filesystem_path(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        if matches!(path.components().next(), Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::DeviceNS(_) | Prefix::Verbatim(_)))
        {
            return false;
        }
    }
    path.is_absolute()
}

fn check_image(path: &Path) -> Result<(), String> {
    if !filesystem_path(path) || !path.is_file() {
        return Err("镜像不存在或不是普通文件，请重新选择。".into());
    }
    Ok(())
}

fn run_worker<T: DeserializeOwned>(request: Value) -> Result<T, String> {
    let output = portable_worker::start(&[OsStr::new("-c"), OsStr::new(WORKER)], request)?
        .wait_with_output()
        .map_err(|error| error.to_string())?;
    portable_worker::decode(output)
}

#[tauri::command]
pub async fn inspect_disk_image(path: PathBuf) -> Result<DiskReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        check_image(&path)?;
        run_worker(json!({ "action": "inspect", "path": path }))
    })
    .await
    .map_err(|error| error.to_string())?
}

fn export_to_new_file(
    output: &Path,
    write_volume: impl FnOnce(&Path) -> Result<ExportReport, String>,
) -> Result<ExportReport, String> {
    let parent = output
        .parent()
        .filter(|_| filesystem_path(output))
        .ok_or("请选择完整的导出路径。")?;
    match fs::symlink_metadata(output) {
        Ok(_) => return Err("目标文件已存在，请为导出的卷选择新文件名。".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.to_string()),
    }
    let temp = tempfile::Builder::new()
        .prefix(".lovely-volume-")
        .tempfile_in(parent)
        .map_err(|error| format!("无法在目标目录创建临时文件：{error}"))?;
    let report = write_volume(temp.path())?;
    let length = temp
        .as_file()
        .metadata()
        .map_err(|error| error.to_string())?
        .len();
    if length == 0 || length != report.bytes_written {
        return Err("导出长度不符，未保存目标文件。".into());
    }
    temp.as_file()
        .sync_all()
        .map_err(|error| error.to_string())?;
    temp.persist_noclobber(output)
        .map_err(|error| format!("无法保存到所选位置：{}", error.error))?;
    Ok(report)
}

#[tauri::command]
pub async fn export_disk_volume(
    path: PathBuf,
    index: u32,
    credential_type: String,
    credential: String,
    output: PathBuf,
) -> Result<ExportReport, String> {
    tauri::async_runtime::spawn_blocking(move || {
        check_image(&path)?;
        if credential.is_empty() || !matches!(credential_type.as_str(), "passphrase" | "recovery") {
            return Err("请选择凭据类型并输入已知凭据。".into());
        }
        export_to_new_file(&output, |temporary| {
            run_worker(json!({
                "action": "export", "path": path, "index": index,
                "credentialType": credential_type, "credential": credential, "output": temporary
            }))
        })
    })
    .await
    .map_err(|error| error.to_string())?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portable_runtime_follows_the_executable() {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().join("工具箱 relocated");
        let executable = base.join("LovelyHashcat.exe");
        let directory = base.join(RUNTIME_DIR);
        assert!(runtime_at(&executable).is_err());
        fs::create_dir_all(directory.join("packages")).unwrap();
        fs::write(directory.join("python.exe"), []).unwrap();
        assert_eq!(
            runtime_at(&executable).unwrap(),
            directory.join("python.exe")
        );
    }

    #[test]
    fn failed_or_racing_exports_preserve_files() {
        let root = tempfile::tempdir().unwrap();
        let output = root.path().join("volume.img");
        let partial = export_to_new_file(&output, |temp| {
            fs::write(temp, b"partial").unwrap();
            Ok(ExportReport { bytes_written: 50 })
        });
        assert!(partial.is_err());
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 0);
        let race = export_to_new_file(&output, |temp| {
            fs::write(temp, b"new").unwrap();
            fs::write(&output, b"keep").unwrap();
            Ok(ExportReport { bytes_written: 3 })
        });
        assert!(race.is_err());
        assert_eq!(fs::read(&output).unwrap(), b"keep");
        assert!(
            export_to_new_file(&output, |_| panic!("existing target must not be opened")).is_err()
        );
    }
}
