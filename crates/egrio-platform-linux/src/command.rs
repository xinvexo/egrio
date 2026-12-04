use serde_json::Value;
use std::{
    io::Write,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OsCommand {
    pub program: String,
    pub args: Vec<String>,
    pub stdin: Option<String>,
}
impl OsCommand {
    pub(crate) fn new<I, S>(program: &str, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        Self {
            program: program.into(),
            args: args.into_iter().map(|s| s.as_ref().into()).collect(),
            stdin: None,
        }
    }
}
pub(crate) fn run(command: &OsCommand) -> Result<String, String> {
    let mut child = Command::new(&command.program)
        .args(&command.args)
        .stdin(if command.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("start {}: {e}", command.program))?;
    if let Some(input) = &command.stdin {
        child
            .stdin
            .take()
            .ok_or("command stdin missing")?
            .write_all(input.as_bytes())
            .map_err(|e| format!("write command input: {e}"))?;
    }
    // Drain concurrently: ip JSON output can exceed a pipe buffer.
    let stdout = child.stdout.take().ok_or("command stdout missing")?;
    let stderr = child.stderr.take().ok_or("command stderr missing")?;
    let deadline = Instant::now() + Duration::from_secs(5);
    let (status, output, error) = drain_and_wait(&mut child, stdout, stderr, deadline)?;
    let status = status.map_err(|e| format!("{} {:?}: {e}", command.program, command.args))?;
    if !status.success() {
        return Err(format!(
            "{} {:?}: {}",
            command.program,
            command.args,
            error.trim()
        ));
    }
    Ok(output)
}

#[cfg(target_os = "linux")]
fn drain_and_wait(
    child: &mut std::process::Child,
    stdout: std::process::ChildStdout,
    stderr: std::process::ChildStderr,
    deadline: Instant,
) -> Result<(Result<std::process::ExitStatus, String>, String, String), String> {
    use std::os::fd::AsRawFd;

    const MAX_STDOUT: usize = 4 * 1024 * 1024;
    const MAX_STDERR: usize = 64 * 1024;

    for fd in [stdout.as_raw_fd(), stderr.as_raw_fd()] {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags >= 0 {
            unsafe {
                libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
    }

    let mut out_bytes = Vec::new();
    let mut err_bytes = Vec::new();
    let mut out_open = true;
    let mut err_open = true;
    let mut scratch = [0u8; 8192];

    let read_nonblocking = |fd: i32, dst: &mut Vec<u8>, cap: usize, scratch: &mut [u8]| -> bool {
        loop {
            let n = unsafe { libc::read(fd, scratch.as_mut_ptr().cast(), scratch.len()) };
            if n == 0 {
                return false;
            }
            if n < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return err.kind() == std::io::ErrorKind::WouldBlock;
            }
            let n = n as usize;
            let room = cap.saturating_sub(dst.len());
            if room > 0 {
                dst.extend_from_slice(&scratch[..n.min(room)]);
            }
        }
    };

    let status = loop {
        if out_open {
            out_open =
                read_nonblocking(stdout.as_raw_fd(), &mut out_bytes, MAX_STDOUT, &mut scratch);
        }
        if err_open {
            err_open =
                read_nonblocking(stderr.as_raw_fd(), &mut err_bytes, MAX_STDERR, &mut scratch);
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                if out_open {
                    let _ = read_nonblocking(
                        stdout.as_raw_fd(),
                        &mut out_bytes,
                        MAX_STDOUT,
                        &mut scratch,
                    );
                }
                if err_open {
                    let _ = read_nonblocking(
                        stderr.as_raw_fd(),
                        &mut err_bytes,
                        MAX_STDERR,
                        &mut scratch,
                    );
                }
                break Ok(status);
            }
            Ok(None) => {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err("command exceeded 5 seconds".to_string());
                }
                if out_open || err_open {
                    let mut pfds = [
                        libc::pollfd {
                            fd: if out_open { stdout.as_raw_fd() } else { -1 },
                            events: libc::POLLIN,
                            revents: 0,
                        },
                        libc::pollfd {
                            fd: if err_open { stderr.as_raw_fd() } else { -1 },
                            events: libc::POLLIN,
                            revents: 0,
                        },
                    ];
                    let wait_ms = left.as_millis().clamp(1, 50) as libc::c_int;
                    let _ = unsafe { libc::poll(pfds.as_mut_ptr(), 2, wait_ms) };
                } else {
                    std::thread::sleep(left.min(Duration::from_millis(5)));
                }
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(error.to_string());
            }
        }
    };
    let output = String::from_utf8_lossy(&out_bytes).into_owned();
    let error = String::from_utf8_lossy(&err_bytes).into_owned();
    Ok((status, output, error))
}

#[cfg(not(target_os = "linux"))]
fn drain_and_wait(
    child: &mut std::process::Child,
    stdout: std::process::ChildStdout,
    stderr: std::process::ChildStderr,
    deadline: Instant,
) -> Result<(Result<std::process::ExitStatus, String>, String, String), String> {
    let out = std::thread::spawn(move || {
        use std::io::Read;
        let mut text = String::new();
        stdout
            .take(4 * 1024 * 1024)
            .read_to_string(&mut text)
            .map(|_| text)
    });
    let err = std::thread::spawn(move || {
        use std::io::Read;
        let mut text = String::new();
        stderr
            .take(64 * 1024)
            .read_to_string(&mut text)
            .map(|_| text)
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err("command exceeded 5 seconds".to_string());
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                break Err(error.to_string());
            }
        }
    };
    let output = out
        .join()
        .map_err(|_| "command stdout reader panicked")?
        .map_err(|e| e.to_string())?;
    let error = err
        .join()
        .map_err(|_| "command stderr reader panicked")?
        .map_err(|e| e.to_string())?;
    Ok((status, output, error))
}
pub(crate) fn program_available(program: &str) -> bool {
    std::env::var_os("PATH")
        .is_some_and(|paths| std::env::split_paths(&paths).any(|path| path.join(program).is_file()))
}
pub(crate) fn json(command: OsCommand) -> Result<Vec<Value>, String> {
    serde_json::from_str::<Vec<Value>>(&run(&command)?)
        .map_err(|e| format!("invalid {} JSON: {e}", command.program))
}
pub(crate) fn number(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|s| s.parse().ok()))
}
