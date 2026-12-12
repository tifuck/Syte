//! The daemon: command line, startup, the wait for a signal and shutdown.
//!
//! # Command line
//!
//! - `--config <path>`: the configuration file; default [`CONFIG_PATH`].
//! - `--check-config`: read and check the configuration, print the result
//!   and exit (for `ctl config check` and packaging).
//! - `--version`: print the version and exit.
//!
//! # Exit codes
//!
//! - [`EXIT_OK`] (0): stopped cleanly, or a check or `--version` succeeded.
//! - [`EXIT_UNCLEAN`] (1): stopped, but a sensor or the consumer did not
//!   finish within the shutdown deadline, or the consumer failed.
//! - [`EXIT_USAGE`] (2): unknown or incomplete arguments.
//! - [`EXIT_CONFIG`] (3): the configuration file was refused.
//! - [`EXIT_STARTUP`] (4): startup failed after the configuration was read
//!   (state directory, host id, signal handlers, threads).
//!
//! A systemd unit can exclude [`EXIT_USAGE`] and [`EXIT_CONFIG`] from
//! restarts (`RestartPreventExitStatus=`), since a restart cannot fix them
//! (P5.3.1).
//!
//! # Signals
//!
//! SIGTERM and SIGINT request a shutdown. SIGHUP is reserved for reload
//! (P1.4.6): for now it is logged and the agent keeps running. A dedicated
//! thread waits for the signals (`signal-hook`'s iterator: the handler
//! only writes to a pipe, the thread blocks reading it). A second SIGTERM
//! during shutdown changes nothing; the shutdown is bounded anyway.
//!
//! # Readiness
//!
//! When the pipeline runs, the agent logs [`READY`] at info level. Tests
//! wait for that line; the systemd notification (`READY=1`, watchdog)
//! comes with the unit (P5.3.1).
//!
//! The agent runs in the foreground: no fork, no pid file (systemd runs
//! it, ADR-0011). It runs unprivileged too (tests, development); it says
//! so once at warn level, and sensors that need root fail on their own.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc;
use std::thread;
use std::time::Instant;

use antimalware_common::{CONFIG_PATH, Config, EventStamper, LogLevel, Sensor};
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;

use crate::config_file::{self, Origin};
use crate::identity;
use crate::logger;
use crate::pipeline::{Pipeline, SHUTDOWN_DEADLINE};
use crate::stage::CountingConsumer;

/// Clean stop, or a successful check or `--version`.
pub const EXIT_OK: u8 = 0;
/// Stopped, but not everything finished in time, or the consumer failed.
pub const EXIT_UNCLEAN: u8 = 1;
/// Bad arguments.
pub const EXIT_USAGE: u8 = 2;
/// The configuration was refused.
pub const EXIT_CONFIG: u8 = 3;
/// Startup failed after the configuration was read.
pub const EXIT_STARTUP: u8 = 4;

/// The message logged once the agent runs.
pub const READY: &str = "agent ready";

const USAGE: &str = "usage: antimalware-agent [--config <path>] [--check-config] [--version]";

/// What the command line asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// The configuration file.
    pub config: PathBuf,
    /// Whether `--config` was given.
    pub explicit_config: bool,
    /// `--check-config`.
    pub check_config: bool,
    /// `--version`.
    pub version: bool,
}

/// Parses the arguments after the program name.
pub fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Options, String> {
    let mut options = Options {
        config: PathBuf::from(CONFIG_PATH),
        explicit_config: false,
        check_config: false,
        version: false,
    };
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--config") if !options.explicit_config => {
                let path = args.next().ok_or("--config needs a path")?;
                options.config = PathBuf::from(path);
                options.explicit_config = true;
            }
            Some("--config") => return Err("--config given twice".to_owned()),
            Some("--check-config") => options.check_config = true,
            Some("--version") => options.version = true,
            _ => {
                return Err(format!(
                    "unknown argument {}",
                    logger::escape(&arg.to_string_lossy())
                ));
            }
        }
    }
    Ok(options)
}

/// Why the main thread wakes up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Wake {
    /// SIGTERM or SIGINT.
    Signal(&'static str),
    /// The consumer panicked.
    ConsumerFailed,
}

/// The sensors this build runs, in start order. P1.3.1 adds the process
/// sensor here; the capability probe (P1.4.3) chooses each sensor's
/// backend and leaves out sensors the host cannot run.
fn sensors(_config: &Config) -> Vec<Box<dyn Sensor>> {
    Vec::new()
}

/// Runs the agent with the arguments after the program name.
pub fn main(args: impl IntoIterator<Item = OsString>) -> ExitCode {
    ExitCode::from(run(args))
}

fn run(args: impl IntoIterator<Item = OsString>) -> u8 {
    let options = match parse_args(args) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("{message}\n{USAGE}");
            return EXIT_USAGE;
        }
    };
    if options.version {
        println!("antimalware-agent {}", env!("CARGO_PKG_VERSION"));
        return EXIT_OK;
    }
    if options.check_config {
        return match config_file::load(&options.config, options.explicit_config) {
            Ok((_, origin)) => {
                let shown = logger::escape(&options.config.to_string_lossy());
                match origin {
                    Origin::File => println!("{shown}: configuration is valid"),
                    Origin::Defaults => println!("{shown}: no file; the defaults apply"),
                }
                EXIT_OK
            }
            Err(e) => {
                eprintln!("configuration refused: {e}");
                EXIT_CONFIG
            }
        };
    }

    logger::init(LogLevel::Info);
    let config = match config_file::load(&options.config, options.explicit_config) {
        Ok((config, origin)) => {
            if origin == Origin::Defaults {
                log::info!("no configuration file at {CONFIG_PATH}; using the defaults");
            }
            config
        }
        Err(e) => {
            log::error!("configuration refused: {e}");
            return EXIT_CONFIG;
        }
    };
    logger::set_level(config.agent().log_level);
    serve(&config)
}

/// Starts everything, waits for a signal and shuts down.
fn serve(config: &Config) -> u8 {
    if !rustix::process::geteuid().is_root() {
        log::warn!("not running as root; sensors that need root will fail");
    }
    let (wake_tx, wake) = mpsc::channel();
    let mut signals = match Signals::new([SIGTERM, SIGINT, SIGHUP]) {
        Ok(signals) => signals,
        Err(e) => {
            log::error!("cannot install signal handlers: {e}");
            return EXIT_STARTUP;
        }
    };
    let signal_handle = signals.handle();
    let signal_tx = wake_tx.clone();
    let signal_thread = thread::Builder::new()
        .name("signals".to_owned())
        .spawn(move || {
            for signal in signals.forever() {
                match signal {
                    SIGHUP => log::info!(
                        "SIGHUP: reload is not implemented yet (P1.4.6); keeping the \
                         current configuration"
                    ),
                    SIGTERM | SIGINT => {
                        let name = if signal == SIGTERM {
                            "SIGTERM"
                        } else {
                            "SIGINT"
                        };
                        let _ = signal_tx.send(Wake::Signal(name));
                    }
                    _ => {}
                }
            }
        });
    let signal_thread = match signal_thread {
        Ok(thread) => thread,
        Err(e) => {
            log::error!("cannot start the signal thread: {e}");
            return EXIT_STARTUP;
        }
    };
    let code = run_pipeline(config, &wake_tx, &wake);
    signal_handle.close();
    let _ = signal_thread.join();
    code
}

fn run_pipeline(config: &Config, wake_tx: &mpsc::Sender<Wake>, wake: &mpsc::Receiver<Wake>) -> u8 {
    let state_dir = config.agent().state_dir.as_path();
    let ids = identity::load_or_create_host_id(state_dir)
        .and_then(|host| Ok((host, identity::new_boot_id()?)));
    let (host_id, boot_id) = match ids {
        Ok(ids) => ids,
        Err(e) => {
            log::error!("cannot start: {e}");
            return EXIT_STARTUP;
        }
    };
    let capacity = config.pipeline().queue_capacity.get();
    let failure_tx = wake_tx.clone();
    let sensors = sensors(config);
    let sensor_count = sensors.len();
    let pipeline = Pipeline::start(
        usize::try_from(capacity).unwrap_or(usize::MAX),
        sensors,
        EventStamper::new(boot_id, host_id),
        Box::new(CountingConsumer::new()),
        Box::new(move || {
            let _ = failure_tx.send(Wake::ConsumerFailed);
        }),
    );
    let pipeline = match pipeline {
        Ok(pipeline) => pipeline,
        Err(e) => {
            log::error!("cannot start the pipeline: {e}");
            return EXIT_STARTUP;
        }
    };
    log::info!(
        "{READY}: version {}, host id {host_id}, boot id {boot_id}, {sensor_count} sensors, \
         queue capacity {capacity}",
        env!("CARGO_PKG_VERSION")
    );

    match wake.recv() {
        Ok(Wake::Signal(name)) => log::info!("{name}: shutting down"),
        Ok(Wake::ConsumerFailed) => log::error!("consumer failed: shutting down"),
        Err(_) => log::error!("wake channel closed: shutting down"),
    }
    let report = pipeline.shutdown(Instant::now() + SHUTDOWN_DEADLINE);
    let queue = &report.snapshot.queue;
    log::info!(
        "stopped: {} events accepted, {} consumed, {} evicted, {} refused, {} left",
        queue.accepted,
        queue.consumed,
        queue.evicted,
        queue.refused,
        queue.length
    );
    if report.is_clean() {
        EXIT_OK
    } else {
        log::error!("unclean shutdown");
        EXIT_UNCLEAN
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Options, String> {
        parse_args(args.iter().map(OsString::from))
    }

    #[test]
    fn arguments_parse() {
        let defaults = parse(&[]).unwrap();
        assert_eq!(defaults.config, PathBuf::from(CONFIG_PATH));
        assert!(!defaults.explicit_config && !defaults.check_config && !defaults.version);
        let all = parse(&["--check-config", "--config", "/root/a.toml", "--version"]).unwrap();
        assert_eq!(all.config, PathBuf::from("/root/a.toml"));
        assert!(all.explicit_config && all.check_config && all.version);
        assert_eq!(parse(&["--config"]).unwrap_err(), "--config needs a path");
        assert!(parse(&["--config", "/a", "--config", "/b"]).is_err());
        assert_eq!(
            parse(&["--bogus\n"]).unwrap_err(),
            "unknown argument --bogus\\n"
        );
        assert!(parse(&["-h"]).is_err());
    }
}
