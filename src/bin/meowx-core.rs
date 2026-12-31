#[cfg(target_os = "linux")]
fn main() -> std::process::ExitCode {
    meow_rust_tunnel::gateway::main()
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("meowx-core gateway requires Linux");
    std::process::exit(1);
}
