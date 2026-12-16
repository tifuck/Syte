//! One unprivileged window. Closing it never changes the agent's lifecycle.

mod bridge;
mod native;

use std::env;
use std::process::ExitCode;

use rustix::process::{getegid, geteuid, getgid, getuid};

fn run() -> Result<(), &'static str> {
    if geteuid().is_root() || getuid() != geteuid() || getgid() != getegid() {
        return Err("run the desktop as an ordinary user, without elevation");
    }
    for key in [
        "WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS",
        "WEBKIT_INSPECTOR_SERVER",
        "WEBKIT_INSPECTOR_HTTP_SERVER",
    ] {
        if env::var_os(key).is_some() {
            return Err("refusing a WebKit sandbox or remote inspector override");
        }
    }
    bridge::with_worker(native::run)
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("antimalware-desktop: {reason}");
            ExitCode::FAILURE
        }
    }
}
