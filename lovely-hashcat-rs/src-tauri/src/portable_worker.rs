use serde::de::DeserializeOwned;
use serde_json::Value;
use std::ffi::OsStr;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

pub(crate) const RUNTIME_DIR: &str = "Lovelycat/resources/forensics-v1";

pub(crate) fn runtime_at(executable: &Path) -> Result<PathBuf, String> {
    let base = executable.parent().ok_or("无法确定程序目录。")?;
    let directory = base.join(RUNTIME_DIR);
    let python = directory.join("python.exe");
    if !python.is_file() || !directory.join("packages").is_dir() {
        return Err(format!(
            "取证组件不完整，请在 LovelyHashcat.exe 同目录保留 {RUNTIME_DIR} 文件夹。"
        ));
    }
    Ok(python)
}

pub(crate) fn start(arguments: &[&OsStr], request: Value) -> Result<Child, String> {
    let executable = std::env::current_exe().map_err(|error| error.to_string())?;
    let python = runtime_at(&executable)?;
    let mut command = Command::new(&python);
    command
        .current_dir(python.parent().expect("runtime directory"))
        .args(["-I", "-B", "-X", "utf8"])
        .args(arguments)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut command, 0x08000000);
    let mut child = command
        .spawn()
        .map_err(|error| format!("取证组件启动失败：{error}"))?;
    let mut stdin = child.stdin.take().expect("configured stdin");
    let sent = serde_json::to_writer(&mut stdin, &request)
        .and_then(|()| stdin.write_all(b"\n").map_err(serde_json::Error::io));
    drop(stdin);
    if sent.is_err() {
        let _ = child.kill();
        let _ = child.wait();
        return Err("无法向取证组件发送请求。".into());
    }
    Ok(child)
}

pub(crate) fn decode<T: DeserializeOwned>(output: Output) -> Result<T, String> {
    let reply: Value = serde_json::from_slice(&output.stdout)
        .map_err(|_| "取证组件未返回有效结果，请检查随附组件是否完整。")?;
    if let Some(error) = reply.get("error").and_then(Value::as_str) {
        return Err(error.to_owned());
    }
    if !output.status.success() {
        return Err("取证组件异常退出。".into());
    }
    serde_json::from_value(reply).map_err(|_| "取证组件返回了无法识别的结果。".into())
}
