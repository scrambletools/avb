#[cfg(target_os = "macos")]
fn main() -> std::process::ExitCode {
    avb_helper::server::run()
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("The AVB helper is for macOS.");
}
