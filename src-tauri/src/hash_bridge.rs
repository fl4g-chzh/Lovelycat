//! John -> Hashcat compatibility bridge.
//!
//! 2john output is a John input record, not necessarily a Hashcat hash.  This
//! layer keeps the original record for John, builds normalized Hashcat
//! candidates, and asks the selected Hashcat module to parse each candidate.
//! A candidate is never advertised as Hashcat-compatible until that parser
//! check succeeds.

use crate::{config, format_map};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PreparedHash {
    pub hash_type: String,
    pub hashcat_mode: String,
    pub cleaned_hash: String,
    pub john_hash: String,
    pub hashcat_compatible: bool,
    pub validated: bool,
    pub preferred_engine: String,
    pub normalization: String,
    pub validation_error: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidationResult {
    pub valid: bool,
    pub error: String,
}

fn temp_paths() -> Result<(PathBuf, PathBuf), String> {
    let root = std::env::temp_dir().join("hashcat-gui").join("bridge");
    std::fs::create_dir_all(&root).map_err(|e| format!("创建格式预检目录失败: {e}"))?;
    let id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_nanos();
    Ok((root.join(format!("candidate-{id}.hash")), root.join(format!("empty-{id}.pot"))))
}

fn creation_flags(cmd: &mut Command) {
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(cmd, 0x0800_0000);
}

fn parser_error(output: &str) -> Option<String> {
    const MARKERS: &[&str] = &[
        "No hashes loaded",
        "Token length exception",
        "Separator unmatched",
        "Signature unmatched",
        "Salt-length exception",
        "Hash-value exception",
        "Line-length exception",
    ];
    MARKERS.iter().find(|marker| output.contains(**marker)).map(|marker| (*marker).to_string())
}

fn validate_with_exe(exe: &Path, mode: &str, hash: &str) -> Result<ValidationResult, String> {
    validate_with_options(exe, mode, hash, &[])
}

fn validate_with_options(exe: &Path, mode: &str, hash: &str, options: &[String]) -> Result<ValidationResult, String> {
    crate::engine::validate_module_options(options)?;
    if mode.trim().is_empty() {
        return Ok(ValidationResult { valid: false, error: "没有对应的 Hashcat 模式".into() });
    }
    let (hash_path, pot_path) = temp_paths()?;
    std::fs::write(&hash_path, hash.as_bytes()).map_err(|e| format!("写入格式预检哈希失败: {e}"))?;
    std::fs::write(&pot_path, []).map_err(|e| format!("创建隔离 potfile 失败: {e}"))?;

    let mut cmd = Command::new(exe);
    cmd.args(options);
    cmd.args(["-m", mode, "--show", "--quiet", "--potfile-path"])
        .arg(&pot_path)
        .arg(&hash_path);
    if let Some(dir) = exe.parent() {
        cmd.current_dir(dir);
    }
    creation_flags(&mut cmd);
    let result = cmd.output().map_err(|e| format!("启动 Hashcat 格式预检失败: {e}"));
    let _ = std::fs::remove_file(&hash_path);
    let _ = std::fs::remove_file(&pot_path);
    let output = result?;
    let text = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if let Some(error) = parser_error(&text) {
        return Ok(ValidationResult { valid: false, error });
    }
    if !output.status.success() {
        return Err(text
            .lines()
            .find(|line| !line.trim().is_empty())
            .unwrap_or("Hashcat 格式预检进程异常退出")
            .trim()
            .to_string());
    }
    Ok(ValidationResult { valid: true, error: String::new() })
}

pub fn validate_options(mode: String, hash: String, options: Vec<String>) -> Result<ValidationResult, String> {
    let cfg = config::load_app_config()?;
    let exe = config::hashcat_exe(&cfg)?;
    validate_with_options(&exe, &mode, &hash, &options)
}

pub fn prepare(raw: String) -> Result<PreparedHash, String> {
    let original = raw.trim().to_string();
    if original.is_empty() {
        return Err("哈希为空".into());
    }
    // John 把冒号后的字段当 passwd 记录解析。2john 原始输出通常已有文件名作为
    // login；用户只粘贴从 `$` 开始的部分时补一个稳定占位 login，保证可直接切回 John。
    let john_hash = if original.starts_with('$') || !original.contains(':') {
        format!("hashcat-gui:{original}")
    } else {
        original.clone()
    };
    let fallback = format_map::convert(&original)
        .or_else(|| format_map::guess_bare(&original))
        .or_else(|| format_map::ntlm_file(&original));
    if fallback.is_none() {
        return Err(format!("无法识别的哈希格式: {}", &john_hash[..john_hash.len().min(80)]));
    }
    let fallback = fallback.unwrap();
    let candidates = if original.lines().count() > 1 && fallback.hashcat_mode == "1000" {
        vec![fallback.clone()]
    } else {
        format_map::hashcat_candidates(&original)
    };
    let hashcat = config::load_app_config().and_then(|cfg| config::hashcat_exe(&cfg));

    match hashcat {
        Ok(exe) => {
            let mut last_error = String::new();
            let mut parser_checks = 0usize;
            for candidate in candidates.into_iter().take(32) {
                match validate_with_exe(&exe, &candidate.hashcat_mode, &candidate.cleaned_hash) {
                    Ok(result) if result.valid => {
                        let changed = candidate.cleaned_hash != original;
                        return Ok(PreparedHash {
                            hash_type: candidate.hash_type,
                            hashcat_mode: candidate.hashcat_mode,
                            cleaned_hash: candidate.cleaned_hash,
                            john_hash,
                            hashcat_compatible: true,
                            validated: true,
                            preferred_engine: "hashcat".into(),
                            normalization: if changed {
                                "已移除 John 用户名/文件名等元数据，并通过 Hashcat 模块解析".into()
                            } else {
                                "John 与 Hashcat 格式一致，已通过 Hashcat 模块解析".into()
                            },
                            validation_error: String::new(),
                        });
                    }
                    Ok(result) => {
                        parser_checks += 1;
                        last_error = result.error;
                    }
                    Err(error) => last_error = error,
                }
            }
            if parser_checks == 0 {
                return Ok(PreparedHash {
                    hash_type: fallback.hash_type,
                    hashcat_mode: fallback.hashcat_mode.clone(),
                    cleaned_hash: fallback.cleaned_hash,
                    john_hash,
                    hashcat_compatible: !fallback.hashcat_mode.is_empty(),
                    validated: false,
                    preferred_engine: if fallback.hashcat_mode.is_empty() { "john".into() } else { "hashcat".into() },
                    normalization: "Hashcat 预检环境不可用，已使用静态转换规则；启动前仍会再次预检".into(),
                    validation_error: last_error,
                });
            }
            Ok(PreparedHash {
                hash_type: fallback.hash_type,
                hashcat_mode: String::new(),
                cleaned_hash: fallback.cleaned_hash,
                john_hash,
                hashcat_compatible: false,
                validated: true,
                preferred_engine: "john".into(),
                normalization: "Hashcat 未接受任何规范化候选，保留原始 John 记录".into(),
                validation_error: last_error,
            })
        }
        Err(error) => Ok(PreparedHash {
            hash_type: fallback.hash_type,
            hashcat_mode: fallback.hashcat_mode.clone(),
            cleaned_hash: fallback.cleaned_hash,
            john_hash,
            hashcat_compatible: !fallback.hashcat_mode.is_empty(),
            validated: false,
            preferred_engine: if fallback.hashcat_mode.is_empty() { "john".into() } else { "hashcat".into() },
            normalization: "Hashcat 当前不可用，已使用静态转换规则；启动前仍会再次预检".into(),
            validation_error: error,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_and_bridges_rar3_john_record() {
        let Ok(cfg) = config::load_app_config() else { return };
        if config::hashcat_exe(&cfg).is_err() { return; }
        let raw = "$RAR3$*1*c51b2e5510050609*dfd0f62b*64*52*1*868509b05083a749c219141ddc8ca8e2b2b9971cea3112a0306ae119aa6932ae12842644ed74684439e460afeb7e4ad0620b981a3ad6bce21f6f6f1c293211f5*33:1::flag.txt";
        let prepared = prepare(raw.into()).unwrap();
        if !prepared.validated { return; }
        assert!(prepared.validated);
        assert!(prepared.hashcat_compatible);
        assert_eq!(prepared.hashcat_mode, "23800");
        assert!(prepared.cleaned_hash.ends_with("*33"));
        assert_eq!(prepared.preferred_engine, "hashcat");
        assert!(prepared.john_hash.starts_with("hashcat-gui:$RAR3$"));
    }

    #[test]
    fn official_format_examples_choose_exact_hashcat_mode() {
        let Ok(cfg) = config::load_app_config() else { return };
        if config::hashcat_exe(&cfg).is_err() { return; }
        let cases = [
            ("9400", "$office$*2007*20*128*16*18410007331073848057180885845227*944c70a5ee6e5ab2a6a86ff54b5f621a*e6650f1f2630c27fd8fc0f5e56e2e01f99784b9f"),
            ("9500", "$office$*2010*100000*128*16*34170046140146368675746031258762*de5bc114991bb3a5679a6e24320bdb09*1b72a4ddffba3dcd5395f6a5ff75b126cb832b733c298e86162028ca47a235a9"),
            ("9600", "$office$*2013*100000*256*16*67805436882475302087847656644837*0c392d3b9ca889656d1e615c54f9f3c9*612b79e33b96322c3253fc8a0f314463cd76bc4efe1352f7efffca0f374f7e4b"),
            ("9700", "$oldoffice$0*55045061647456688860411218030058*e7e24d163fbd743992d4b8892bf3f2f7*493410dbc832557d3fe1870ace8397e2"),
            ("9800", "$oldoffice$3*83328705222323020515404251156288*2855956a165ff6511bc7f4cd77b9e101*941861655e73a09c40f7b1e9dfd0c256ed285acd"),
            ("10400", "$pdf$1*2*40*-1*0*16*01221086741440841668371056103222*32*27c3fecef6d46a78eb61b8b4dbc690f5f8a2912bbb9afc842c12d79481568b74*32*0000000000000000000000000000000000000000000000000000000000000000"),
            ("10500", "$pdf$2*3*128*-4*1*16*62888255846156252261477183186121*32*6879919b1afd520bd3b7dbcc0868a0a500000000000000000000000000000000*32*0000000000000000000000000000000000000000000000000000000000000000"),
            ("11600", "$7z$0$14$0$$11$33363437353138333138300000000000$2365089182$16$12$d00321533b483f54a523f624a5f63269"),
            ("13600", "$zip2$*0*1*0*0675369741458183*5dc5*0**36b85538918416712640*$/zip2$"),
            ("13000", "$rar5$16$38466361001011015181344360681307$15$00000000000000000000000000000000$8$cc7a30583e62676a"),
        ];
        for (expected, hash) in cases {
            let prepared = prepare(hash.into()).unwrap();
            if !prepared.validated { return; }
            assert!(prepared.hashcat_compatible, "{expected}: {}", prepared.validation_error);
            assert_eq!(prepared.hashcat_mode, expected, "{hash}");
        }
    }
}
