#[cfg(windows)]
fn main() {
    egrio_host::raise_fd_soft_limit();
    egrio_host::init_stderr_logger(log::LevelFilter::Info);
    let exit_code = match egrio_service::windows::host::run_from_env() {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{error}");
            1
        }
    };
    std::process::exit(exit_code);
}

#[cfg(target_os = "linux")]
fn main() {
    egrio_host::raise_fd_soft_limit();
    egrio_host::start_memory_reclaim();
    egrio_host::init_stderr_logger(log::LevelFilter::Info);
    let exit_code = match egrio_service::linux::host::run_from_env() {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{error}");
            1
        }
    };
    std::process::exit(exit_code);
}

#[cfg(target_os = "macos")]
fn main() {
    egrio_host::raise_fd_soft_limit();
    egrio_host::init_stderr_logger(log::LevelFilter::Info);
    let exit_code = match egrio_service::macos::host::run_from_env() {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{error}");
            1
        }
    };
    std::process::exit(exit_code);
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
fn main() {
    let version = egrio_service::protocol_version();
    println!(
        "egrio-service protocol {}.{} (no service host on this OS)",
        version.major, version.minor
    );
}
