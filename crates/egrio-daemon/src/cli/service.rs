use std::io::{self, Write};

use crate::cli::{cli_arg, print_json, CliCommand, CliInvocation, USER_COMMANDS};

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
fn print_service_status() -> Result<(), String> {
    print_json(&egrio_sdk::privileged_service::privileged_service_status())
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
fn print_service_status() -> Result<(), String> {
    print_json(&serde_json::json!({
        "state": "not-installed",
        "endpoint": null,
        "detail": "this platform has no privileged service",
    }))
}

pub fn run_from_env() -> Result<(), String> {
    let invocation = CliInvocation::parse(std::env::args().skip(1))?;
    let args = invocation.args;

    if matches!(
        invocation.command,
        CliCommand::Run | CliCommand::LinuxTunRun
    ) {
        // Data-path commands hold hundreds of sockets (UDP session table alone
        // caps at 1024); the platform default soft fd limit (256 on macOS)
        // starves them under load.
        egrio_host::init_stderr_logger(log::LevelFilter::Info);
        egrio_host::raise_fd_soft_limit();
        egrio_host::start_memory_reclaim();
    }

    match invocation.command {
        CliCommand::Help => print_cli_help(),
        CliCommand::Status => print_service_status(),
        CliCommand::Check => super::core::check(args),
        CliCommand::Run => super::core::run(args),
        CliCommand::LinuxTunPreflight => super::commands::linux::print_tun_preflight(),
        CliCommand::LinuxTunRun => {
            super::commands::linux::run_tun(cli_arg(&args, 0), cli_arg(&args, 1))
        }
        CliCommand::LinuxTunRecover => super::commands::linux::recover_tun(cli_arg(&args, 0)),
    }
}

fn print_cli_help() -> Result<(), String> {
    println!("Usage: egrio-node <command> [options]");
    println!();
    println!("Commands:");
    println!("  status    Print service status");
    println!("  check     Validate a runtime config");
    println!("  run       Run the core listener in the foreground");
    println!("  linux-tun-run [profile.json] [checkpoint-dir]   Run Linux TUN capture");
    println!("  linux-tun-preflight   Read-only Linux TUN prerequisites");
    println!("  linux-tun-recover [checkpoint-dir]   Restore unresolved Linux TUN state");
    println!("  help      Show this help");
    println!();
    println!("Core options:");
    println!("  -c, --config <path>        Runtime config JSON/YAML");
    println!("  -D, --directory <path>     Working directory");
    println!("      --listen <addr>       Core SOCKS/HTTP listener, for example 127.0.0.1:7890");
    println!("      --dns-listen <addr>   Core DNS listener, for example 127.0.0.1:5353");
    println!();
    println!(
        "User commands: {}. Platform diagnostic commands keep explicit long names.",
        USER_COMMANDS.join(", ")
    );
    io::stdout().flush().map_err(|error| error.to_string())
}
