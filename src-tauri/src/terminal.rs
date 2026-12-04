//! A real Windows terminal is required for hashcat v8 keyboard controls.
use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::*;
use windows_sys::Win32::System::{Console::*, Pipes::*, Threading::*};

pub struct TerminalProcess {
    process: OwnedHandle,
    pub input: File,
}

/// Owns the pseudoconsole. Keep draining its output on another thread while
/// dropping it: ClosePseudoConsole may flush final output synchronously.
pub struct Console(isize);
impl Drop for Console {
    fn drop(&mut self) { unsafe { ClosePseudoConsole(self.0); } }
}

impl TerminalProcess {
    pub fn kill(&self) -> io::Result<()> {
        if unsafe { TerminateProcess(self.process.as_raw_handle() as isize, 2) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    pub fn try_wait(&self) -> Option<i32> {
        unsafe {
            match WaitForSingleObject(self.process.as_raw_handle() as isize, 0) {
                WAIT_TIMEOUT => return None,
                WAIT_OBJECT_0 => (),
                // A failed wait must not leave the runner polling forever.
                _ => return Some(-1),
            }
            let mut code = 0;
            if GetExitCodeProcess(self.process.as_raw_handle() as isize, &mut code) == 0 { return Some(-1); }
            Some(code as i32)
        }
    }
}

// Windows CRT quoting, passed directly to CreateProcessW (never a shell).
pub fn quote_arg(arg: &str) -> String {
    let mut out = String::from("\"");
    let mut slashes = 0;
    for c in arg.chars() {
        if c == '\\' { slashes += 1; continue; }
        out.extend(std::iter::repeat('\\').take(if c == '"' { slashes * 2 + 1 } else { slashes }));
        out.push(c);
        slashes = 0;
    }
    out.extend(std::iter::repeat('\\').take(slashes * 2));
    out.push('"');
    out
}

fn wide(value: &str) -> io::Result<Vec<u16>> {
    if value.contains('\0') { return Err(io::Error::new(io::ErrorKind::InvalidInput, "NUL in command")); }
    Ok(value.encode_utf16().chain(Some(0)).collect())
}

unsafe fn pipe() -> io::Result<(File, File)> {
    let (mut read, mut write) = (0, 0);
    if CreatePipe(&mut read, &mut write, null(), 0) == 0 { return Err(io::Error::last_os_error()); }
    Ok((File::from_raw_handle(read as _), File::from_raw_handle(write as _)))
}

pub fn spawn(program: &str, args: &[String], cwd: &Path) -> io::Result<(TerminalProcess, File, Console)> {
    let exe = wide(program)?;
    let mut command = wide(&std::iter::once(program).chain(args.iter().map(String::as_str)).map(quote_arg).collect::<Vec<_>>().join(" "))?;
    let directory = wide(&cwd.to_string_lossy())?;
    unsafe {
        let (input_read, input) = pipe()?;
        let (output, output_write) = pipe()?;
        let mut handle = 0;
        let hr = CreatePseudoConsole(COORD { X: 240, Y: 60 }, input_read.as_raw_handle() as _, output_write.as_raw_handle() as _, 0, &mut handle);
        if hr < 0 { return Err(io::Error::new(io::ErrorKind::Other, format!("CreatePseudoConsole HRESULT {hr:#x}"))); }
        let console = Console(handle);
        let mut bytes = 0;
        InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut bytes);
        if bytes == 0 { return Err(io::Error::last_os_error()); }
        // usize storage supplies the alignment required by the attribute list.
        let mut storage = vec![0usize; (bytes + std::mem::size_of::<usize>() - 1) / std::mem::size_of::<usize>()];
        let attributes = storage.as_mut_ptr() as _;
        if InitializeProcThreadAttributeList(attributes, 1, 0, &mut bytes) == 0 { return Err(io::Error::last_os_error()); }
        let result = (|| {
            // This attribute takes HPCON itself, unlike attributes taking a pointer
            // to their value. The handle remains alive until the caller drops Console.
            if UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE as usize, handle as _, std::mem::size_of::<isize>(), null_mut(), null()) == 0 { return Err(io::Error::last_os_error()); }
            let mut startup: STARTUPINFOEXW = std::mem::zeroed();
            startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
            // Explicit null standard handles prevent redirected handles from
            // the GUI/test host leaking into the child instead of the ConPTY.
            // ConPTY supplies its own console handles during child startup.
            startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            startup.lpAttributeList = attributes;
            let mut info: PROCESS_INFORMATION = std::mem::zeroed();
            if CreateProcessW(exe.as_ptr(), command.as_mut_ptr(), null(), null(), 0, EXTENDED_STARTUPINFO_PRESENT, null(), directory.as_ptr(), &startup.StartupInfo, &mut info) == 0 { return Err(io::Error::last_os_error()); }
            CloseHandle(info.hThread);
            Ok(TerminalProcess { process: OwnedHandle::from_raw_handle(info.hProcess as _), input })
        })();
        DeleteProcThreadAttributeList(attributes);
        let process = result?;
        drop(input_read);
        drop(output_write);
        Ok((process, output, console))
    }
}

/// Strip terminal control sequences across read boundaries; preserve UTF-8 until a line completes.
#[derive(Default)]
pub struct Lines { state: u8, line: Vec<u8> }
impl Lines {
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<String> {
        let mut lines = Vec::new();
        for &b in bytes {
            match self.state {
                1 => self.state = match b {
                    b'[' => 2,
                    b']' | b'P' | b'^' | b'_' => 3,
                    0x20..=0x2f => 5,
                    27 => 1,
                    _ => 0,
                },
                2 => if b == 27 { self.state = 1; } else if (0x40..=0x7e).contains(&b) { self.state = 0; },
                3 => if b == 7 { self.state = 0; } else if b == 27 { self.state = 4; },
                4 => self.state = if b == b'\\' { 0 } else { 3 },
                5 => if (0x30..=0x7e).contains(&b) { self.state = 0; },
                _ => match b {
                    27 => self.state = 1,
                    b'\r' | b'\n' => if !self.line.is_empty() { lines.push(self.finish()); },
                    8 => {
                        // ConPTY is UTF-8: erase a whole code point, not one byte.
                        while let Some(last) = self.line.pop() {
                            if last & 0xc0 != 0x80 { break; }
                        }
                    },
                    b'\t' | 0x20..=0xff => self.line.push(b),
                    _ => (),
                }
            }
            if self.line.len() >= 65536 {
                // Bound unbroken output without splitting a multibyte character
                // that straddles the read boundary or the size limit.
                let complete = std::str::from_utf8(&self.line)
                    .map(|_| true).unwrap_or_else(|e| e.error_len().is_some());
                if complete { lines.push(self.finish()); }
            }
        }
        lines
    }
    pub fn finish(&mut self) -> String { String::from_utf8_lossy(&std::mem::take(&mut self.line)).into_owned() }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quotes_windows_paths_and_literal_metacharacters() {
        assert_eq!(quote_arg("E:\\中文 路径\\"), "\"E:\\中文 路径\\\\\"");
        assert_eq!(quote_arg("a\"b & %PATH%"), "\"a\\\"b & %PATH%\"");
    }
    #[test]
    fn terminal_lines_survive_split_utf8_and_escapes() {
        let mut lines = Lines::default();
        assert!(lines.feed(b"\x1b[3").is_empty());
        assert!(lines.feed(&[b'2', b'm', 0xe4]).is_empty());
        assert_eq!(lines.feed(&[0xb8, 0xad, 27, b'[', b'0', b'm', b'\r', b'\n']), vec!["中"]);
    }

    #[test]
    fn terminal_backspace_and_long_lines_preserve_utf8() {
        let mut lines = Lines::default();
        assert_eq!(lines.feed("中\u{8}文\n".as_bytes()), vec!["文"]);
        assert!(lines.feed(&vec![b'a'; 65535]).is_empty());
        assert!(lines.feed(&[0xe4]).is_empty());
        let output = lines.feed(&[0xb8, 0xad]);
        assert_eq!(output, vec![format!("{}中", "a".repeat(65535))]);
    }

    #[test]
    fn terminal_strips_split_osc_and_charset_sequences() {
        let mut lines = Lines::default();
        assert!(lines.feed(b"\x1b]0;hashcat\x1b").is_empty());
        assert_eq!(lines.feed(b"\\\x1b(BStatus: Running\r\n"), vec!["Status: Running"]);
        assert_eq!(lines.feed(b"\x1bPignored\x1b\\next\n"), vec!["next"]);
    }

    /// Runs only on request against a locally installed engine, never in the
    /// normal unit suite. The synthetic hash, restore file and transcript live
    /// in TEMP; no user hashes, sessions or potfiles are read or modified.
    #[test]
    #[ignore = "set HASHCAT_TERMINAL_TEST_EXE to a local hashcat v8 executable"]
    fn hashcat_v8_terminal_controls_and_restore() {
        use std::io::{Read, Write};
        use std::sync::mpsc::{self, Receiver};
        use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

        struct Session {
            process: TerminalProcess,
            console: Option<Console>,
            reader: Option<std::thread::JoinHandle<()>>,
            output: Receiver<Vec<u8>>,
        }
        impl Session {
            fn start(exe: &Path, args: &[String], cwd: &Path, transcript: &Path) -> Self {
                let (process, mut output, console) = spawn(exe.to_str().unwrap(), args, cwd).unwrap();
                let (tx, rx) = mpsc::channel();
                let mut log = File::create(transcript).unwrap();
                let reader = std::thread::spawn(move || {
                    let mut parser = Lines::default();
                    let mut buffer = [0; 8192];
                    while let Ok(count) = output.read(&mut buffer) {
                        if count == 0 { break; }
                        for line in parser.feed(&buffer[..count]) { writeln!(log, "{line}").unwrap(); }
                        let _ = tx.send(buffer[..count].to_vec());
                    }
                    writeln!(log, "{}", parser.finish()).unwrap();
                });
                Self { process, console: Some(console), reader: Some(reader), output: rx }
            }

            fn wait_for(&mut self, needle: &str) {
                let deadline = Instant::now() + Duration::from_secs(120);
                let mut seen = Vec::new();
                while Instant::now() < deadline {
                    match self.output.recv_timeout(Duration::from_millis(200)) {
                        Ok(bytes) => seen.extend(bytes),
                        Err(mpsc::RecvTimeoutError::Timeout) => (),
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                    if seen.windows(needle.len()).any(|part| part == needle.as_bytes()) { return; }
                    if self.process.try_wait().is_some() { break; }
                }
                panic!("missing {needle:?}; output: {}", String::from_utf8_lossy(&seen));
            }

            fn key(&mut self, key: u8) {
                self.process.input.write_all(&[key]).unwrap();
                self.process.input.flush().unwrap();
            }

            fn wait_exit(&self) -> i32 {
                let deadline = Instant::now() + Duration::from_secs(30);
                while Instant::now() < deadline {
                    if let Some(code) = self.process.try_wait() { return code; }
                    std::thread::sleep(Duration::from_millis(50));
                }
                panic!("hashcat did not exit after q");
            }
        }
        impl Drop for Session {
            fn drop(&mut self) {
                let _ = self.process.kill();
                // The reader remains active while ClosePseudoConsole flushes.
                drop(self.console.take());
                if let Some(reader) = self.reader.take() { let _ = reader.join(); }
            }
        }

        // Keep a normal absolute Windows path. Hashcat combines its executable
        // directory with forward slashes, which rejects a verbatim \\?\ prefix.
        let exe = std::path::PathBuf::from(std::env::var("HASHCAT_TERMINAL_TEST_EXE").expect("HASHCAT_TERMINAL_TEST_EXE is required"));
        assert!(exe.is_absolute() && exe.is_file(), "HASHCAT_TERMINAL_TEST_EXE must name an absolute executable path");
        let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis();
        let directory = std::env::temp_dir().join("hashcat-gui").join(format!("terminal-v8-{}-{stamp}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        let hashfile = directory.join("synthetic-md5.txt");
        let restore = directory.join("terminal.restore");
        let cache = directory.join("cache");
        std::fs::create_dir_all(&cache).unwrap();
        std::fs::write(&hashfile, "d41d8cd98f00b204e9800998ecf8427e\n").unwrap();
        let args = vec![
            "-m".into(), "0".into(), "-a".into(), "3".into(), "-d".into(), "1".into(),
            "--backend-ignore-cuda".into(), "--cache-path".into(), cache.display().to_string(),
            "--session".into(), format!("terminal-v8-{}-{stamp}", std::process::id()),
            "--restore-file-path".into(), restore.display().to_string(),
            "--potfile-disable".into(), "--logfile-disable".into(),
            "--runtime=60".into(), hashfile.display().to_string(), "?d?d?d?d?d?d?d?d?d?d?d?d".into(),
        ];
        eprintln!("Terminal integration evidence: {}", directory.display());
        {
            let mut session = Session::start(&exe, &args, exe.parent().unwrap(), &directory.join("controls.txt"));
            session.wait_for("[s]tatus");
            session.key(b's');
            session.wait_for("Status");
            session.key(b'p');
            session.wait_for("Paused at");
            session.key(b'r');
            session.wait_for("Resumed at");
            // Allow some useful progress before q writes its final restore point.
            std::thread::sleep(Duration::from_millis(1500));
            session.key(b'q');
            assert_eq!(session.wait_exit(), 2, "q must abort normally");
        }
        assert!(std::fs::metadata(&restore).unwrap().len() > 0, "q must save a restore file");
        let saved = std::fs::read(&restore).unwrap();
        let position = u64::from_le_bytes(saved[272..280].try_into().unwrap());
        eprintln!("Saved restore position: {position}");
        {
            // v8 --restore only prints a command. Exercise the same preview and
            // --restore-position argv reconstruction used by the GUI instead.
            let preview = crate::engine::preview_hashcat_restore(restore.display().to_string()).unwrap();
            assert!(preview.args.iter().any(|arg| arg == "--restore-position"));
            let mut session = Session::start(&exe, &preview.args, Path::new(&preview.cwd), &directory.join("restore.txt"));
            session.wait_for("[s]tatus");
            session.key(b'q');
            assert_eq!(session.wait_exit(), 2, "restored session must accept q");
        }
    }
}
