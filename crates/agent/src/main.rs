//! The daemon binary: everything is in the library (`daemon::main`).

fn main() -> std::process::ExitCode {
    antimalware_agent::daemon::main(std::env::args_os().skip(1))
}
