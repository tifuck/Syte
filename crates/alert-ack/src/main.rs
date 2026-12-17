//! `antimalware-alert-ack`: the desktop-only system bus helper for one
//! authorized alert acknowledgement (proposed ADR-0022). Root, no
//! arguments, started only by its own system unit; never activated by
//! D-Bus or a client. See the crate README.

mod bus;

use std::process::ExitCode;

use rustix::process::geteuid;

fn main() -> ExitCode {
    if std::env::args_os().len() != 1 {
        eprintln!("antimalware-alert-ack: takes no arguments; started by its system unit");
        return ExitCode::from(2);
    }
    let euid = geteuid();
    if !euid.is_root() {
        eprintln!("antimalware-alert-ack: must run as root under its system unit");
        return ExitCode::FAILURE;
    }
    ExitCode::from(bus::run(euid.as_raw()))
}
