// 命令执行器：启动 hashcat/john，stdout/stderr 通过 Tauri event 实时推送，支持 kill
use crate::config;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::UNIX_EPOCH;
use tauri::Manager;

#[derive(Debug, Serialize, Clone)]
pub struct ProcEvent {
    pub id: u64,
    pub kind: String, // stdout | stderr | exit | spawn-error
    pub line: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionInfo {
    pub name: String,
    pub path: String,
    pub modified_ms: u64,
    pub size: u64,
}

struct Running {
    id: u64,
    child: Child,
}

#[cfg(windows)]
struct TerminalRunning { id: u64, child: crate::terminal::TerminalProcess }

#[derive(Default)]
pub struct ProcState {
    running: Mutex<Vec<Running>>,
    next_id: Mutex<u64>,
    #[cfg(windows)]
    terminals: Mutex<Vec<TerminalRunning>>,
}

impl ProcState {
    pub fn new() -> Self {
        Self { next_id: Mutex::new(1), ..Self::default() }
    }

    fn alloc(&self) -> u64 {
        let mut n = self.next_id.lock();
        let id = *n;
        *n += 1;
        id
    }

    fn kill_by(&self, id: u64) -> bool {
        #[cfg(windows)]
        if let Some(process) = self.terminals.lock().iter().find(|p| p.id == id) {
            return process.child.kill().is_ok();
        }
        let mut v = self.running.lock();
        if let Some(running) = v.iter_mut().find(|running| running.id == id) {
            let _ = running.child.kill();
            true
        } else {
            false
        }
    }

    fn push(&self, id: u64, child: Child) {
        self.running.lock().push(Running { id, child });
    }

    fn take(&self, id: u64) -> Option<Child> {
        let mut v = self.running.lock();
        let pos = v.iter().position(|r| r.id == id)?;
        Some(v.remove(pos).child)
    }

    fn write_stdin(&self, id: u64, input: &[u8]) -> Result<(), String> {
        #[cfg(windows)]
        if let Some(process) = self.terminals.lock().iter_mut().find(|p| p.id == id) {
            // Hashcat reads single keys in raw terminal mode; no synthetic Enter.
            let input = if input.len() == 2 { input.strip_suffix(b"\n").unwrap_or(input) } else { input };
            return process.child.input.write_all(input).and_then(|_| process.child.input.flush()).map_err(|e| e.to_string());
        }
        let mut running = self.running.lock();
        let process = running
            .iter_mut()
            .find(|process| process.id == id)
            .ok_or_else(|| format!("任务 {id} 不存在或已经结束"))?;
        let stdin = process
            .child
            .stdin
            .as_mut()
            .ok_or_else(|| format!("任务 {id} 的标准输入不可用"))?;
        stdin
            .write_all(input)
            .and_then(|_| stdin.flush())
            .map_err(|e| format!("写入任务 {id} 失败: {e}"))
    }
}

fn emit(app: &tauri::AppHandle, ev: ProcEvent) {
    use tauri::Manager;
    let _ = app.emit_all("proc_event", &ev);
}

fn stream_and_exit(app: tauri::AppHandle, id: u64, program: String, args: Vec<String>, cwd: Option<String>) -> Result<u64, String> {
    let state: tauri::State<ProcState> = app.state();
    let mut cmd = Command::new(program);
    cmd.args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(Stdio::piped());
    if let Some(d) = &cwd { cmd.current_dir(d); }   // hashcat/john 需在自家目录找 OpenCL/ 等
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);   // CREATE_NO_WINDOW
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("spawn failed: {e}"))?;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    state.push(id, child);

    let h_out = {
        let app = app.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                emit(&app, ProcEvent { id, kind: "stdout".into(), line });
            }
        })
    };
    let h_err = {
        let app = app.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                emit(&app, ProcEvent { id, kind: "stderr".into(), line });
            }
        })
    };
    let app = app.clone();
    std::thread::spawn(move || {
        let _ = h_out.join();
        let _ = h_err.join();
        // 先取回 child 拿退出码，再清理注册表
        let st: tauri::State<ProcState> = app.state();
        let code = st.take(id).map(|mut c| c.wait().ok().and_then(|s| s.code()).unwrap_or(-1)).unwrap_or(-1);
        emit(&app, ProcEvent { id, kind: "exit".into(), line: format!("退出码 {code}") });
    });
    Ok(id)
}

#[derive(Debug, Deserialize)]
pub struct RunHashcatArgs {
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<String>,
}

#[tauri::command]
pub fn run_hashcat(app: tauri::AppHandle, args: RunHashcatArgs) -> Result<String, String> {
    let cfg = config::load_app_config()?;
    let exe = config::hashcat_exe(&cfg)?;
    let cwd = args.cwd.or_else(|| exe.parent().map(|p| p.display().to_string()));
    let state: tauri::State<ProcState> = app.state();
    let id = state.alloc();
    #[cfg(windows)]
    if crate::engine::major_version(&exe)? >= 8 {
        use std::io::Read;
        let (child, mut output, console) = crate::terminal::spawn(&exe.to_string_lossy(), &args.args, std::path::Path::new(cwd.as_deref().unwrap_or(".")))
            .map_err(|e| format!("Windows 终端启动失败: {e}"))?;
        state.terminals.lock().push(TerminalRunning { id, child });
        let reader_app = app.clone();
        let reader = std::thread::spawn(move || {
            let mut parser = crate::terminal::Lines::default();
            let mut buf = [0u8; 8192];
            while let Ok(n) = output.read(&mut buf) {
                if n == 0 { break; }
                for line in parser.feed(&buf[..n]) { emit(&reader_app, ProcEvent { id, kind: "stdout".into(), line }); }
            }
            let line = parser.finish();
            if !line.is_empty() { emit(&reader_app, ProcEvent { id, kind: "stdout".into(), line }); }
        });
        std::thread::spawn(move || {
            let code = loop {
                let state: tauri::State<ProcState> = app.state();
                let code = state.terminals.lock().iter().find(|p| p.id == id).and_then(|p| p.child.try_wait());
                if let Some(code) = code { break code; }
                std::thread::sleep(std::time::Duration::from_millis(100));
            };
            // Close while the independent reader still drains the ConPTY pipe.
            drop(console);
            let _ = reader.join();
            let state: tauri::State<ProcState> = app.state();
            state.terminals.lock().retain(|p| p.id != id);
            emit(&app, ProcEvent { id, kind: "exit".into(), line: format!("退出码 {code}") });
        });
        return Ok(id.to_string());
    }
    let mut argv = vec![exe.display().to_string()];
    argv.extend(args.args.iter().cloned());
    let id = stream_and_exit(app, id, argv.remove(0), argv, cwd)?;
    Ok(id.to_string())
}

#[tauri::command]
pub fn run_john(app: tauri::AppHandle, args: RunHashcatArgs) -> Result<String, String> {
    let cfg = config::load_app_config()?;
    let exe = config::john_exe(&cfg)?;
    let cwd = exe.parent().map(|p| p.display().to_string());   // john 需在 run 目录找 chr/字典
    let state: tauri::State<ProcState> = app.state();
    let id = state.alloc();
    let mut argv = vec![exe.display().to_string()];
    let runtime_dir = std::env::temp_dir().join("hashcat-gui").join("john");
    std::fs::create_dir_all(&runtime_dir).map_err(|e| format!("创建 John 临时目录失败: {e}"))?;
    argv.push(format!("--pot={}", runtime_dir.join("john.pot").display()));
    argv.push(format!("--session={}", runtime_dir.join(format!("session-{id}")).display()));
    argv.extend(args.args.iter().cloned());
    let id = stream_and_exit(app, id, argv.remove(0), argv, cwd)?;
    Ok(id.to_string())
}

#[tauri::command]
pub fn show_john_passwords(hash_path: String, format: Option<String>) -> Result<Vec<String>, String> {
    let cfg = config::load_app_config()?;
    let exe = config::john_exe(&cfg)?;
    let mut cmd = Command::new(&exe);
    cmd.arg("--show");
    let pot = std::env::temp_dir().join("hashcat-gui").join("john").join("john.pot");
    cmd.arg(format!("--pot={}", pot.display()));
    if let Some(f) = format.as_deref().filter(|f| !f.is_empty()) {
        cmd.arg(format!("--format={f}"));
    }
    cmd.arg(hash_path).current_dir(exe.parent().unwrap_or_else(|| std::path::Path::new(".")));
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
    let out = cmd.output().map_err(|e| format!("john --show 启动失败: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut passwords = Vec::new();
    for line in stdout.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if line.contains("password hash") || line.starts_with("No password hashes") { continue; }
        let fields: Vec<&str> = line.splitn(3, ':').collect();
        if fields.len() >= 2 && !fields[1].is_empty() {
            passwords.push(fields[1].to_string());
        }
    }
    passwords.sort();
    passwords.dedup();
    Ok(passwords)
}

#[tauri::command]
pub fn stop_command(app: tauri::AppHandle, id: u64) -> Result<bool, String> {
    let state: tauri::State<ProcState> = app.state();
    Ok(state.kill_by(id))
}

#[tauri::command]
pub fn write_command_stdin(app: tauri::AppHandle, id: u64, input: String) -> Result<(), String> {
    if input.is_empty() {
        return Err("不能发送空命令".into());
    }
    let state: tauri::State<ProcState> = app.state();
    state.write_stdin(id, input.as_bytes())
}

#[tauri::command]
pub fn stop_all(app: tauri::AppHandle) -> Result<usize, String> {
    let state: tauri::State<ProcState> = app.state();
    let mut ids: Vec<u64> = state.running.lock().iter().map(|r| r.id).collect();
    #[cfg(windows)]
    ids.extend(state.terminals.lock().iter().map(|p| p.id));
    for id in &ids { state.kill_by(*id); }
    let n = ids.len();
    let _ = emit(&app, ProcEvent { id: 0, kind: "exit".into(), line: format!("已停止 {n} 个命令") });
    Ok(n)
}

#[tauri::command]
pub fn get_hashcat_help(cfg: config::AppConfig) -> Result<String, String> {
    let exe = config::hashcat_exe(&cfg)?;
    let mut hc = std::process::Command::new(&exe);
    if let Some(dir) = exe.parent() { hc.current_dir(dir); }
    hc.arg("--help");
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut hc, 0x0800_0000);
    let out = hc.output().map_err(|e| e.to_string())?;
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[tauri::command]
pub fn get_hashcat_backend_info() -> Result<String, String> {
    let cfg = config::load_app_config()?;
    let exe = config::hashcat_exe(&cfg)?;
    let mut cmd = Command::new(&exe);
    cmd.arg("--backend-info");
    if let Some(dir) = exe.parent() {
        cmd.current_dir(dir);
    }
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0800_0000);
    let output = cmd.output().map_err(|e| format!("hashcat -I 启动失败: {e}"))?;
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stderr.trim().is_empty() {
        if !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(&stderr);
    }
    if !output.status.success() {
        return Err(format!("hashcat -I 失败（退出码 {:?}）: {}", output.status.code(), text.trim()));
    }
    Ok(text)
}

#[tauri::command]
pub fn list_hashcat_sessions() -> Result<Vec<SessionInfo>, String> {
    let cfg = config::load_app_config()?;
    let exe = config::hashcat_exe(&cfg)?;
    let dir = exe.parent().ok_or("无法确定 Hashcat 目录")?;
    let mut directories = vec![dir.to_path_buf(), dir.join("sessions")];
    for profile in hashcat_profile_dirs() {
        directories.push(profile.join("sessions"));
        directories.push(profile);
    }
    let mut sessions = Vec::new();
    for directory in directories {
      let entries = match std::fs::read_dir(&directory) {
          Ok(entries) => entries,
          Err(_) if directory != dir => continue,
          Err(e) => return Err(format!("无法扫描 Hashcat 会话目录 {}: {e}", dir.display())),
      };
      for entry in entries.flatten() {
        let path = entry.path();
        let is_restore = path
            .extension()
            .and_then(|ext| ext.to_str())
            .map(|ext| ext.eq_ignore_ascii_case("restore"))
            .unwrap_or(false);
        if !is_restore || !path.is_file() {
            continue;
        }
        let metadata = match entry.metadata() {
            Ok(metadata) => metadata,
            Err(_) => continue,
        };
        let modified_ms = metadata
            .modified()
            .ok()
            .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0);
        let name = path
            .file_stem()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        if sessions.iter().any(|s: &SessionInfo| s.path == path.display().to_string()) { continue; }
        sessions.push(SessionInfo {
            name,
            path: path.display().to_string(),
            modified_ms,
            size: metadata.len(),
        });
      }
    }
    sessions.sort_by(|a, b| b.modified_ms.cmp(&a.modified_ms).then_with(|| a.name.cmp(&b.name)));
    Ok(sessions)
}

#[tauri::command]
pub fn read_hashcat_potfile() -> Result<String, String> {
    let candidates = hashcat_potfile_candidates();
    if let Some(path) = candidates.iter().find(|path| path.is_file()) {
        return std::fs::read_to_string(path)
            .map_err(|e| format!("读取 {} 失败: {e}", path.display()));
    }
    Err(format!(
        "未找到 hashcat.potfile，已检查: {}",
        candidates
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join("；")
    ))
}

#[tauri::command]
pub fn get_default_potfile_path() -> Result<String, String> {
    let candidates = hashcat_potfile_candidates();
    candidates
        .iter()
        .find(|path| path.is_file())
        .or_else(|| candidates.first())
        .map(|path| path.display().to_string())
        .ok_or_else(|| "无法确定 hashcat.potfile 路径".into())
}

fn hashcat_potfile_candidates() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    if let Ok(cfg) = config::load_app_config() {
        if !cfg.hashcat_path.trim().is_empty() {
            if let Ok(exe) = config::hashcat_exe(&cfg) {
                if let Some(dir) = exe.parent() { candidates.push(dir.join("hashcat.potfile")); }
            }
        }
    }
    if let Ok(appdata) = std::env::var("APPDATA") {
        candidates.push(PathBuf::from(appdata).join("hashcat.potfile"));
    }
    if let Some(local) = dirs::data_local_dir() {
        candidates.push(local.join("hashcat").join("hashcat.potfile"));
    }
    candidates.extend(hashcat_profile_dirs().into_iter().map(|p| p.join("hashcat.potfile")));
    let mut unique = Vec::new();
    for candidate in candidates {
        if !unique.contains(&candidate) {
            unique.push(candidate);
        }
    }
    unique
}

fn hashcat_profile_dirs() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(path) = std::env::var_os("XDG_DATA_HOME").filter(|p| !p.is_empty()) {
        paths.push(PathBuf::from(path).join("hashcat"));
    }
    if let Some(home) = dirs::home_dir() {
        paths.push(home.join(".local").join("share").join("hashcat"));
        paths.push(home.join(".hashcat"));
    }
    if let Some(data) = dirs::data_dir() { paths.push(data.join("hashcat")); }
    paths
}
#[tauri::command]
pub fn write_hash_file(hash: String) -> Result<String, String> {
    let dir = std::env::temp_dir().join("hashcat-gui");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let p = dir.join(format!("hash_{}.txt", std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).map_err(|e| e.to_string())?.as_millis()));
    std::fs::write(&p, hash).map_err(|e| e.to_string())?;
    Ok(p.display().to_string())
}
