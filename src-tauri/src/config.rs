use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(rename = "hashcatPath")]
    pub hashcat_path: String,
    #[serde(rename = "johnPath")]
    pub john_path: String,
    #[serde(rename = "workloadProfile", default = "default_workload")]
    pub workload_profile: String,
    #[serde(rename = "optimizationLevel", default = "default_true")]
    pub optimization_level: bool,
    #[serde(rename = "forceCPU", default)]
    pub force_cpu: bool,
}

fn default_workload() -> String { "3".into() }
fn default_true() -> bool { true }

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            hashcat_path: String::new(),
            john_path: String::new(),
            workload_profile: "3".into(),
            optimization_level: true,
            force_cpu: false,
        }
    }
}

fn config_path() -> Result<PathBuf, String> {
    // A portable deployment can keep its configuration next to the executable.
    // Existing installations without this file retain their original AppData settings.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let portable = dir.join("hashcat-gui-config.json");
            if portable.is_file() { return Ok(portable); }
        }
    }
    let dir = dirs::data_local_dir()
        .map(|d| d.join("com.hashcat.gui"))
        .ok_or("无法获取应用数据目录")?;
    Ok(dir.join("hashcat-gui-config.json"))
}

#[tauri::command]
pub fn load_app_config() -> Result<AppConfig, String> {
    let p = config_path()?;
    match fs::read_to_string(&p) {
        Ok(s) => serde_json::from_str(s.trim_start_matches('\u{feff}')).map_err(|e| format!("Failed to parse config: {e}")),
        Err(_) => Ok(AppConfig::default()),
    }
}

#[tauri::command]
pub fn save_app_config(config: AppConfig) -> Result<(), String> {
    let p = config_path()?;
    fs::create_dir_all(p.parent().unwrap()).map_err(|e| format!("Failed to create app data directory: {e}"))?;
    let s = serde_json::to_string_pretty(&config).map_err(|e| format!("Failed to serialize config: {e}"))?;
    fs::write(&p, s).map_err(|e| format!("Failed to write config file: {e}"))
}

#[tauri::command]
pub fn set_tool_path_and_save(tool_name: String, tool_path: String) -> Result<(), String> {
    let mut cfg = load_app_config()?;
    match tool_name.as_str() {
        "hashcat" => cfg.hashcat_path = tool_path,
        "john" => cfg.john_path = tool_path,
        _ => return Err(format!("未知工具名: {tool_name}")),
    }
    save_app_config(cfg)
}

pub fn hashcat_exe(cfg: &AppConfig) -> Result<PathBuf, String> {
    let base = if cfg.hashcat_path.is_empty() { return Err("hashcatPath 未配置".into()) } else { PathBuf::from(&cfg.hashcat_path) };
    let exe = if base.is_file() { base.clone() } else { base.join("hashcat.exe") };
    if exe.exists() { Ok(exe) } else { Err(format!("hashcat.exe 不存在于路径: {}", base.display())) }
}

pub fn john_exe(cfg: &AppConfig) -> Result<PathBuf, String> {
    let value = cfg.john_path.trim();
    if value.is_empty() { return Err("johnPath 未配置".into()); }
    let base = std::path::Path::new(value);
    let exe = if base.is_dir() {
        base.join("john.exe")
    } else if base.file_name().and_then(|name| name.to_str()).is_some_and(|name| name.eq_ignore_ascii_case("john.exe")) {
        base.to_path_buf()
    } else {
        return Err(format!("请选择 John 的 run 目录或 john.exe: {}", base.display()));
    };
    if exe.is_file() { Ok(exe) } else { Err(format!("未找到 john.exe: {}", exe.display())) }
}

pub fn john_run_dir(cfg: &AppConfig) -> Result<PathBuf, String> {
    john_exe(cfg).map(|p| p.parent().unwrap_or(&p).to_path_buf())
}

#[tauri::command]
pub fn get_tools_dir() -> Result<String, String> {
    dirs::data_local_dir()
        .map(|d| d.join("com.hashcat.gui").join("tools").display().to_string())
        .ok_or_else(|| "无法获取应用数据目录".into())
}
