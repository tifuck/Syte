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
//! - [`EXIT_UNCLEAN`] (1): stopped, but a sensor, the consumer, the
//!   control thread or the `alerts` thread did not finish within the
//!   shutdown deadline, or the consumer failed.
//! - [`EXIT_USAGE`] (2): unknown or incomplete arguments.
//! - [`EXIT_CONFIG`] (3): the configuration file was refused.
//! - [`EXIT_UNREADABLE`] (5): with `--check-config` only, the file could
//!   not be opened or read (missing at an explicit path, permission
//!   denied, an I/O error): the check could not judge it. At startup that
//!   is [`EXIT_CONFIG`] like any other refusal.
//! - [`EXIT_STARTUP`] (4): startup failed after the configuration was read
//!   (state directory, host id, signal handlers, threads), or another
//!   agent listens on the control socket. Other control-socket problems
//!   (an unsafe directory, a file in the way) are logged at error level and
//!   the agent runs without the socket: protection does not depend on a
//!   client (ADR-0016).
//!
//! A systemd unit can exclude [`EXIT_USAGE`] and [`EXIT_CONFIG`] from
//! restarts (`RestartPreventExitStatus=`), since a restart cannot fix them
//! (P5.3.1).
//!
//! # Signals
//!
//! SIGTERM and SIGINT request a shutdown. SIGHUP requests a configuration
//! reload (`systemctl reload` sends it): the main thread re-reads the file
//! the agent started with and applies what can change at runtime
//! (`reload` module docs); requests that arrive during a reload are
//! merged into one more. A dedicated thread waits for the signals
//! (`signal-hook`'s iterator: the handler only writes to a pipe, the
//! thread blocks reading it) and forwards them to the main thread. A
//! second SIGTERM during shutdown changes nothing; the shutdown is bounded
//! anyway.
//!
//! # Readiness
//!
//! When the pipeline runs, the agent logs [`READY`] at info level. Tests
//! wait for that line. Under systemd it also sends `READY=1` at that
//! point, starts the watchdog thread if the unit has `WatchdogSec=`, and
//! sends `STOPPING=1` when the shutdown begins (`service` module docs).
//! A reload is framed by `RELOADING=1` (with `MONOTONIC_USEC=`) and
//! `READY=1`, whose status text says whether it applied or was refused.
//!
//! # Alerts
//!
//! The `alerts` thread opens the store in `agent.state_dir` before the
//! pipeline starts and is its only owner (`alerts` module docs); the
//! consumer reaches it through its `AlertPath`. A store that does not
//! open is logged at error level and the agent runs without stored
//! alerts (`alerts.store_available` is 0 in `ctl status`): protection
//! does not depend on the store. Without it, the main thread reports
//! aggregate rule matches and exhausted events at most once per health
//! interval and once more on shutdown. A refused rule pack or skipped local
//! files, at start or on a reload, raise their health flags once the
//! pipeline runs; with a store these become health alerts. Shutdown
//! closes manual admission before draining the pipeline, control thread
//! and workers, then stops the `alerts` thread,
//! all within the one deadline, of which the `alerts` thread keeps
//! `alerts::SHUTDOWN_RESERVE` for itself.
//!
//! # File sensor
//!
//! After the built-in sensors, the agent registers the file sensor (`file`
//! module docs, P2.1.1): the direct children of `/etc/cron.d` and
//! `/etc/systemd/system`. It needs root and the `fanotify` capability; one
//! that cannot start raises `agent:sensor-failed` and leaves the rest
//! running. Test-hook builds never register it: their sensors are mocks.
//!
//! # Network monitoring
//!
//! Only with `agent.network_monitor`, the agent starts the network worker
//! and its feed (`network` module) before the sensors, and the process
//! sensor attaches its optional socket hooks. `agent.udp_monitor`,
//! `agent.dns_queries` and `agent.network_accounting` widen it. Host packet
//! headers and raw socket events require `agent.network_packets`. With
//! detection, `agent.network_auth` separately opts into structured local
//! authentication outcomes for the reporting process. Without the
//! first opt-in there is no thread, channel, hook or counter for it, and the
//! history of an earlier run is removed. On shutdown the feed is flushed
//! after the sensors and before the consumer, and the worker stops last
//! (`alerts::network` module docs).
//!
//! # Namespaces and capabilities
//!
//! Before it registers sensors, the agent probes whether it runs in the
//! initial pid and time namespaces (`probe` module docs, P1.4.10) and
//! which kernel and system features the host has (`probe::features`,
//! P1.4.3), and logs the result. Outside the initial namespaces, or
//! without a feature the process sensor needs, it still starts, degraded:
//! the process sensor stays out (`sensors` module docs), and `status`
//! lists every capability, marking those the built-in sensors need as
//! required. Outside the initial pid namespace the control socket refuses
//! peers without a pid in the agent's pid namespace (`control::server`).
//!
//! The agent runs in the foreground: no fork, no pid file (systemd runs
//! it, ADR-0011). It runs unprivileged too (tests, development); it says
//! so once at warn level, and sensors that need root fail on their own.

use std::cell::Cell;
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc;
use std::thread;
use std::time::Instant;

use std::path::Path;
use std::sync::Arc;

use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::Signals;
use syte_common::{BootId, CONFIG_PATH, Config, EventStamper, LogLevel, RuleHealth, StoreConfig};
use syte_engine::alert::AgentAlert;
use syte_sensor_linux::exec::{ExecCounters, NetworkOptions};
use syte_trusted_files::config_file::{self, LoadError, Origin};

use crate::alerts::{
    AlertPath, AlertService, HEALTH_INTERVAL, LiveRules, LocalActivity, NetworkControl,
    NetworkLink, retention,
};
use crate::control::manual::Manual;
use crate::control::observe::Observer;
use crate::control::scan::{Inbox, ScanAlerts, ScanBounds, Scanner};
use crate::control::server::{ControlServer, StatusSource};
use crate::control::socket::{ControlSocket, SocketError};
use crate::control::tap::{EventTap, Hub};
use crate::control::{Limits, SUBSCRIBERS_MAX_BYTES, access};
use crate::identity;
use crate::logger;
#[cfg(test)]
use crate::network::SocketCounters;
use crate::network::{Feed, Hooks, Inputs, Network, Sources, Tap, log_lists};
#[cfg(test)]
use crate::pipeline::CounterSource;
use crate::pipeline::{Pipeline, PipelineStats, SHUTDOWN_DEADLINE, ShutdownReport};
use crate::policy::{self, Desk};
use crate::probe;
use crate::probe::features::FANOTIFY_CAPABILITY;
use crate::reload::{self, ConfigState, Outcome, Requests};
use crate::rules;
use crate::sensors::{self, SocketTap};
use crate::service::notify::Notifier;
use crate::service::watchdog::{self, Watch, Watchdog};
use crate::stage::lineage::Lineage;
use crate::stage::{Consumer, Observed};
use crate::test_hooks;

pub(crate) mod datagrams;
mod file;
pub(crate) mod homes;
mod network_auth;
mod packets;
#[cfg(feature = "preexec-lab")]
mod preexec;
mod raw_network;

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
/// `--check-config`: the file could not be opened or read.
pub const EXIT_UNREADABLE: u8 = 5;

/// The message logged once the agent runs.
pub const READY: &str = "agent ready";

/// The longest a shutdown waits for socket facts to reach their consumers.
const FLUSH_MAX: std::time::Duration = std::time::Duration::from_secs(1);

const USAGE: &str = "usage: syte-agent [--config <path>] [--check-config] [--version]";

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
    /// SIGHUP: reload the configuration.
    Reload,
    /// A policy change waits on the desk (`policy` module docs).
    Policy,
    /// The consumer panicked.
    ConsumerFailed,
}

/// Resolves the admin group and creates the control socket
/// (`control::socket`). A missing group gives a root-only socket and a
/// warning.
fn control_socket(config: &Config, euid: u32) -> Result<ControlSocket, SocketError> {
    let control = config.control();
    let name = control.admin_group.as_str();
    let gid = match access::read_db(Path::new(access::GROUP_FILE)) {
        Ok(group) => access::group_gid(&group, name),
        Err(e) => {
            log::warn!("cannot read {}: {e}", access::GROUP_FILE);
            None
        }
    };
    if gid.is_none() {
        log::warn!(
            "admin group `{name}` not found in {}: the control socket is root-only (0600) \
             until the group exists and the agent restarts",
            access::GROUP_FILE
        );
    }
    let path = control.socket_path.path().as_path();
    let socket = ControlSocket::bind(path, euid, gid)?;
    let shown = logger::escape(&path.to_string_lossy());
    match socket.group() {
        Some(gid) => log::info!("control socket {shown}: mode 0660, group `{name}` (gid {gid})"),
        None => log::info!("control socket {shown}: mode 0600"),
    }
    Ok(socket)
}

/// Opens the store and starts the `alerts` thread; `None`, logged, when
/// either fails (module docs, alerts).
fn start_alerts(state_dir: &Path, store: &StoreConfig) -> Option<(AlertService, AlertPath)> {
    match AlertService::start(state_dir, retention(store)) {
        Ok(started) => Some(started),
        Err(e) => {
            log::error!(
                "alert delivery degraded: alert store unavailable; rule evaluation continues \
                 without allowlists or stored alerts until restart"
            );
            log::debug!("alert store startup failed: {e}");
            None
        }
    }
}

/// [`tapped_consumer`] without socket evidence.
#[cfg(test)]
pub(crate) fn live_consumer(
    path: Option<AlertPath>,
    hub: &Arc<Hub>,
    lineage: Lineage,
    state: &Arc<ConfigState>,
    scans: Arc<Inbox>,
) -> (Box<dyn Consumer>, Option<Arc<LocalActivity>>) {
    tapped_consumer(path, hub, lineage, state, scans, None)
}

/// Observe, tap and evaluate in either mode. Only the output changes.
pub(crate) fn tapped_consumer(
    path: Option<AlertPath>,
    hub: &Arc<Hub>,
    lineage: Lineage,
    state: &Arc<ConfigState>,
    scans: Arc<Inbox>,
    sockets: Option<Tap>,
) -> (Box<dyn Consumer>, Option<Arc<LocalActivity>>) {
    let (rules, local) = LiveRules::new(Arc::clone(state), path, scans);
    let mut consumer = Observed::new(rules)
        .with_lineage(lineage)
        .with(Box::new(EventTap::new(Arc::clone(hub))));
    if let Some(tap) = sockets {
        consumer = consumer.with(Box::new(tap));
    }
    (Box::new(consumer), local)
}

/// What [`start_network`] started, for the feed.
pub(crate) struct Started {
    network: Network,
    worker: crate::network::Worker,
    control: Option<NetworkControl>,
    inputs: Inputs,
}

impl Started {
    /// Start the feed over these sources.
    pub(crate) fn feed(
        self,
        exec: Option<Arc<ExecCounters>>,
        datagrams: Option<Arc<datagrams::Datagrams>>,
        host: bool,
        proc_root: PathBuf,
    ) -> std::io::Result<Feed> {
        let sources = Sources {
            exec,
            datagrams,
            control: self.control,
            host,
            proc_root,
        };
        Feed::start(self.network, self.worker, self.inputs, sources)
    }
}

/// The network worker, its channels and its consumers on the alert path, only
/// with `agent.network_monitor`. They must exist before the sensor and the
/// event consumer that write to them. Call it without the opt-in too: an
/// earlier run's history has to go. Without a store (`path`) the worker
/// reports `store_incomplete` and `no_detector`. `prepare` is for tests.
pub(crate) fn start_network(
    config: &Config,
    boot_id: BootId,
    path: Option<&mut AlertPath>,
    prepare: impl FnOnce(&mut NetworkLink),
) -> Option<(Started, SocketTap, Tap)> {
    let agent = config.agent();
    let (hooks, link) = match path.map(|path| path.connect_network(boot_id, config)) {
        Some(Ok((hooks, link))) => (hooks, Some(link)),
        Some(Err(e)) => {
            log::error!("network history and detection unavailable: {e:?}");
            (Hooks::default(), None)
        }
        None => (Hooks::default(), None),
    };
    if !agent.network_monitor {
        return None;
    }
    let (network, worker) = Network::start(boot_id, config, hooks)
        .map_err(|e| log::error!("network monitoring unavailable: {e}"))
        .ok()?;
    let control = link.map(|mut link| {
        prepare(&mut link);
        link.connect(network.clone())
    });
    if let Some(control) = &control {
        log_lists(control.reload(config));
    }
    let (inputs, facts, tap) = Inputs::new();
    let options = NetworkOptions {
        udp: agent.udp_monitor,
        accounting: agent.network_accounting,
        events: true,
    };
    let started = Started {
        network,
        worker,
        control,
        inputs,
    };
    Some((started, (options, facts), tap))
}

/// The file sensor with its counters and health path; none in test-hook
/// builds (module docs, file sensor).
fn file_sensor(
    initial_namespaces: bool,
) -> Option<(
    file::FileSensor,
    Arc<file::FileCounters>,
    Arc<file::FileHealth>,
)> {
    if cfg!(all(feature = "test-hooks", debug_assertions)) {
        return None;
    }
    file::FileSensor::new(initial_namespaces)
}

/// `SO_PEERCRED` uids are relative to the agent's user namespace. A
/// namespace-local uid 0 must not grant host response privileges.
fn manual_host(euid: u32, namespaces: &probe::Namespaces, user: &probe::NsFile) -> bool {
    // USER_NS_INIT_INO (linux/nsfs.h).
    const USER_NS_INIT_INO: u64 = 0xEFFF_FFFD;
    euid == 0
        && namespaces.is_initial()
        && matches!(
            user,
            probe::NsFile::Nsfs {
                ino: USER_NS_INIT_INO
            }
        )
}

fn same_namespace(ours: &probe::NsFile, init: &probe::NsFile) -> bool {
    matches!(ours, probe::NsFile::Nsfs { .. }) && ours == init
}

fn root_host(
    uid: u32,
    euid: u32,
    namespaces: &probe::Namespaces,
    user: &probe::NsFile,
    mount: &probe::NsFile,
    init_mount: &probe::NsFile,
) -> bool {
    uid == 0 && manual_host(euid, namespaces, user) && same_namespace(mount, init_mount)
}

#[cfg(not(feature = "preexec-lab"))]
fn warn_preexec(config: &Config) {
    if !config.response().pre_exec_list.is_empty() {
        log::warn!("response.pre_exec_list ignored: pre-exec support is not compiled in");
    }
}

#[cfg(feature = "preexec-lab")]
fn preexec_host(
    host: &probe::Host,
    uid: u32,
    euid: u32,
    user: &probe::NsFile,
    mount: &probe::NsFile,
    init_mount: &probe::NsFile,
) -> bool {
    root_host(uid, euid, &host.namespaces, user, mount, init_mount)
        && host.features.fanotify.is_available()
        && host.features.fanotify_permission.is_available()
}

/// Registration and the startup hook report are not evidence of live coverage.
#[cfg(feature = "preexec-lab")]
const PREEXEC_GAUGES: [&str; 8] = [
    "sensor.process.built_in",
    "sensor.process.attached",
    "sensor.process.fork.attached",
    "sensor.process.exit.attached",
    "sensor.process.connect.attached",
    "sensor.file.ld_so_preload.watched",
    "sensor.file.cron_d.watched",
    "sensor.file.systemd_system.watched",
];

#[cfg(feature = "preexec-lab")]
fn preexec_coverage(sources: &[syte_common::Counter]) -> bool {
    PREEXEC_GAUGES.iter().all(|name| {
        sources
            .iter()
            .any(|c| c.name.as_str() == *name && c.value == 1)
    })
}

#[cfg(feature = "preexec-lab")]
fn preexec_ready(stats: &PipelineStats, store: &AlertService, deadline: Instant) -> bool {
    let store = store.stats();
    loop {
        let live = stats.snapshot();
        if store.failed()
            || live.sensors.iter().any(|sensor| !sensor.covers())
            || live
                .stage
                .iter()
                .any(|c| c.name.as_str() == "consumer.failed" && c.value != 0)
        {
            return false;
        }
        if preexec_coverage(&live.sources) {
            return store.counters().iter().all(|c| {
                c.value == 0
                    || !matches!(
                        c.name.as_str(),
                        "alerts.store_failed"
                            | "alerts.update_failed"
                            | "alerts.allowlist_invalid"
                            | "alerts.allowlist_load_failed"
                    )
            });
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// Raises the rule health flags `rules` calls for.
fn raise_rule_health(stats: &PipelineStats, rules: &rules::Rules) {
    if rules.pack_refused() {
        stats.raise_health(AgentAlert::PackRefused);
    }
    if rules.has_skipped_local() {
        stats.raise_health(AgentAlert::LocalRulesSkipped);
    }
}

/// Starts the watchdog thread if systemd asks for keep-alives
/// (`WATCHDOG_USEC`) and there is a socket to send them to.
fn start_watchdog(notifier: &Arc<Notifier>, watches: Vec<Box<dyn Watch>>) -> Option<Watchdog> {
    let interval = watchdog::interval(
        std::env::var_os(watchdog::WATCHDOG_USEC).as_deref(),
        std::env::var_os(watchdog::WATCHDOG_PID).as_deref(),
        std::process::id(),
    );
    let interval = match interval {
        Ok(Some(interval)) if notifier.is_enabled() => interval,
        Ok(_) => return None,
        Err(e) => {
            log::warn!("{e}; no watchdog keep-alives");
            return None;
        }
    };
    match Watchdog::start(Arc::clone(notifier), interval, watches) {
        Ok(watchdog) => {
            log::info!(
                "watchdog: keep-alive every {:?} while every essential thread progresses \
                 (systemd timeout {interval:?})",
                watchdog::tick(interval)
            );
            Some(watchdog)
        }
        Err(e) => {
            log::error!("cannot start the watchdog thread: {e}; systemd will restart the agent");
            None
        }
    }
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
        println!("syte-agent {}", env!("CARGO_PKG_VERSION"));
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
                match e {
                    LoadError::Io(..) => EXIT_UNREADABLE,
                    _ => EXIT_CONFIG,
                }
            }
        };
    }

    logger::init(LogLevel::Info);
    let (config, origin) = match config_file::load(&options.config, options.explicit_config) {
        Ok((config, origin)) => {
            if origin == Origin::Defaults {
                log::info!("no configuration file at {CONFIG_PATH}; using the defaults");
            }
            (config, origin)
        }
        Err(e) => {
            log::error!("configuration refused: {e}");
            return EXIT_CONFIG;
        }
    };
    logger::set_level(config.agent().log_level);
    #[cfg(not(feature = "preexec-lab"))]
    warn_preexec(&config);
    let rules = match rules::load(&config, None, Path::new(access::PASSWD_FILE)) {
        Ok(rules) => rules,
        Err(error) => {
            log::error!("startup refused: {}", error.reason);
            return EXIT_STARTUP;
        }
    };
    serve(&options, Arc::new(ConfigState::new(config, origin, rules)))
}

/// Starts everything, waits for a signal and shuts down.
fn serve(options: &Options, state: Arc<ConfigState>) -> u8 {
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
    let requests = Arc::new(Requests::default());
    let signal_requests = Arc::clone(&requests);
    let signal_thread = thread::Builder::new()
        .name("signals".to_owned())
        .spawn(move || {
            for signal in signals.forever() {
                match signal {
                    SIGHUP => {
                        if signal_requests.request() {
                            let _ = signal_tx.send(Wake::Reload);
                        }
                    }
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
    let notifier = Arc::new(Notifier::from_env());
    let reloader = Reloader {
        options,
        state: &state,
        requests: &requests,
        auth: network_auth::Consent::startup(&state.current()),
    };
    let code = run_pipeline(&reloader, &wake_tx, &wake, &notifier);
    signal_handle.close();
    let _ = signal_thread.join();
    code
}

/// What the main thread needs to reload.
struct Reloader<'a> {
    options: &'a Options,
    state: &'a Arc<ConfigState>,
    requests: &'a Requests,
    auth: Option<Arc<network_auth::Consent>>,
}

impl Reloader<'_> {
    /// Reloads now (a pending SIGHUP included) and returns what it did.
    fn apply(
        &self,
        hub: &Hub,
        feed: Option<&Feed>,
        notifier: &Notifier,
        status: &str,
        stats: &PipelineStats,
    ) -> Outcome {
        self.requests.take();
        let refusals = self.state.pack_refusals();
        let homes = self.state.rule_health();
        notifier.reloading(&format!("{status}; reloading the configuration"));
        let path = &self.options.config;
        let loaded = config_file::load(path, self.options.explicit_config);
        // An opt-out in a valid file must not wait for, or depend on, the
        // rules that come with it.
        let file = feed.and(loaded.as_ref().ok()).map(|(file, _)| file.clone());
        let narrowed = Cell::new(false);
        let load_rules = |config: &Config, running: &rules::Rules| {
            if let (Some(feed), Some(file)) = (feed, &file) {
                if let Some(auth) = &self.auth {
                    auth.narrow(file);
                }
                if feed.narrow(file) {
                    narrowed.set(true);
                    log::info!("network collection narrowed; opting in again needs a restart");
                }
            }
            rules::load(config, Some(running), Path::new(access::PASSWD_FILE))
        };
        let outcome = reload::reload(self.state, path, loaded, load_rules, |config| {
            logger::set_level(config.agent().log_level);
            #[cfg(not(feature = "preexec-lab"))]
            warn_preexec(config);
            let buffer = config.control().client_buffer_bytes.get();
            hub.set_limit(usize::try_from(buffer).unwrap_or(usize::MAX));
        });
        self.state
            .raise_home_health(&homes, |kind| stats.raise_health(kind));
        if self.state.pack_refusals() > refusals {
            stats.raise_health(AgentAlert::PackRefused);
        }
        if matches!(outcome, Outcome::Reloaded { .. }) && self.state.rules().has_skipped_local() {
            stats.raise_health(AgentAlert::LocalRulesSkipped);
        }
        if let (Outcome::Reloaded { .. }, Some(feed), Some(file)) = (&outcome, feed, &file) {
            feed.reload(file, narrowed.get());
        }
        let text = match outcome {
            Outcome::Reloaded { .. } => format!("{status}; configuration reloaded"),
            Outcome::Refused(_) => format!(
                "{status}; configuration reload failed, previous configuration kept (see the \
                 journal)"
            ),
        };
        notifier.ready(&text);
        outcome
    }
}

/// The end of every shutdown: the alerts thread stores what the consumer and
/// the network worker queued, then the worker stops. Stopping it revokes
/// whatever is still queued, so never earlier. Returns whether each ended.
pub(crate) fn finish(
    alerts: Option<AlertService>,
    feed: Option<Feed>,
    deadline: Instant,
) -> (bool, bool) {
    let stored = alerts.is_none_or(|alerts| alerts.shutdown(deadline));
    (stored, feed.is_none_or(|feed| feed.finish(deadline)))
}

/// Stop the sensors and the consumer. Socket facts reach detection and
/// history through the feed, not the queue, so flush it in between, bounded
/// by [`FLUSH_MAX`]. Returns whether that finished.
pub(crate) fn drain(
    pipeline: Pipeline,
    feed: Option<&mut Feed>,
    deadline: Instant,
) -> (ShutdownReport, bool) {
    let mut flushed = true;
    let report = pipeline.shutdown_after(deadline, || {
        if let Some(feed) = feed {
            flushed = feed.flush(deadline.min(Instant::now() + FLUSH_MAX));
        }
    });
    (report, flushed)
}

fn run_pipeline(
    reloader: &Reloader<'_>,
    wake_tx: &mpsc::Sender<Wake>,
    wake: &mpsc::Receiver<Wake>,
    notifier: &Arc<Notifier>,
) -> u8 {
    let started = Instant::now();
    let config = &*reloader.state.current();
    let euid = rustix::process::geteuid().as_raw();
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
    // Before the sensors start: a second agent on the same socket stops
    // here. Any other socket problem leaves the agent running without
    // it (ADR-0016).
    let socket = match control_socket(config, euid) {
        Ok(socket) => Some(socket),
        Err(e) if e.is_in_use() => {
            log::error!("cannot start: control socket {e}");
            return EXIT_STARTUP;
        }
        Err(e) => {
            log::error!("control socket unavailable: {e}; running without it");
            None
        }
    };
    let buffer = usize::try_from(config.control().client_buffer_bytes.get()).unwrap_or(usize::MAX);
    let hub = match Hub::new(buffer, SUBSCRIBERS_MAX_BYTES) {
        Ok(hub) => Arc::new(hub),
        Err(e) => {
            log::error!("cannot start: control socket wake-up: {e}");
            if let Some(socket) = socket {
                socket.remove();
            }
            return EXIT_STARTUP;
        }
    };
    let (alerts, mut path) = start_alerts(state_dir, config.store()).unzip();
    let capacity = config.pipeline().queue_capacity.get();
    let queue_bytes = config.pipeline().queue_bytes.get();
    let failure_tx = wake_tx.clone();
    // Before any sensor: process keys need the initial pid and time
    // namespaces for both the process sensor and the startup walk, and
    // the kernel features decide which sensors are attempted.
    let proc_root = probe::proc_root();
    let host = probe::startup(
        &proc_root,
        &probe::sys_root(),
        &probe::run_root(),
        euid == 0,
    );
    let namespaces = &host.namespaces;
    let (network, sockets, tap) = match start_network(config, boot_id, path.as_mut(), |_| ()) {
        Some((started, sockets, tap)) => (Some(started), Some(sockets), Some(tap)),
        None => (None, None, None),
    };
    // The sensors of this build (`sensors` module): the process sensor
    // when its program is embedded and the host can run it.
    let sensors::Registered {
        mut sensors,
        counters: mut sensor_counters,
        exec,
        health: sensor_health,
        requires,
    } = sensors::registered(&host, sockets);
    let mut requires = requires.to_vec();
    let file_health =
        file_sensor(host.namespaces.is_initial()).map(|(sensor, counters, health)| {
            sensors.push(Box::new(sensor));
            sensor_counters.push(counters);
            requires.push(FANOTIFY_CAPABILITY);
            health
        });
    // These opt-ins belong to the startup configuration, never a reload.
    let agent = config.agent();
    let watch_homes = agent.scan_downloads || agent.watch_user_persistence;
    let real = !cfg!(any(test, feature = "test-hooks"));
    let monitor_host = real
        && (watch_homes || agent.udp_monitor || agent.network_monitor)
        && root_host(
            rustix::process::getuid().as_raw(),
            euid,
            namespaces,
            &probe::read_ns_file(Path::new("/proc/self/ns/user")),
            &probe::read_ns_file(Path::new("/proc/self/ns/mnt")),
            &probe::read_ns_file(Path::new("/proc/1/ns/mnt")),
        );
    let home_health = (real && watch_homes).then(|| {
        let (sensor, counters, health) =
            homes::sensor(agent.scan_downloads, agent.watch_user_persistence);
        sensor_counters.push(counters);
        if monitor_host {
            sensors.push(sensor);
        } else {
            log::error!("home monitoring unavailable: requires root in host namespaces");
            health.raise(AgentAlert::SensorFailed);
        }
        health
    });
    let lineage = Lineage::new(sensor_health.seed.clone()).with_view(Arc::clone(&hub), boot_id);
    let tree_counters = lineage.stats();
    let scans = Arc::new(Inbox::default());
    // Answers and callers need both opt-ins; questions alone need only one.
    let udp = (real && agent.udp_monitor).then(|| {
        Arc::new(if network.is_some() && agent.dns_queries {
            datagrams::Datagrams::with_dns_answers()
        } else {
            datagrams::Datagrams::default()
        })
    });
    let detector = network
        .as_ref()
        .is_some_and(|started| started.control.is_some());
    let mut feed = network.and_then(|started| {
        // The dropped channel also stops the sensor's socket hooks.
        started
            .feed(exec.clone(), udp.clone(), monitor_host, proc_root.clone())
            .map_err(|e| log::error!("network monitoring unavailable: {e}"))
            .ok()
    });
    let scans_inbox = Arc::clone(&scans);
    let (mut consumer, local) =
        tapped_consumer(path, &hub, lineage, reloader.state, scans_inbox, tap);
    if real && agent.network_packets {
        if monitor_host
            && let Some(network) = feed.as_ref().map(Feed::network)
            && network.packets_enabled()
            && same_namespace(
                &probe::read_ns_file(Path::new("/proc/self/ns/net")),
                &probe::read_ns_file(Path::new("/proc/1/ns/net")),
            )
        {
            sensors.push(packets::sensor(network.clone()));
            sensors.push(raw_network::sensor(network.clone()));
            consumer = raw_network::guard(network, consumer);
        } else {
            log::error!("packet monitoring unavailable: requires host root and network worker");
        }
    }
    if real && let Some(auth) = &reloader.auth {
        if monitor_host
            && detector
            && let Some(health) = feed.as_ref().and_then(|f| f.network().auth_health())
            && let Some(exec) = &exec
        {
            sensors.push(auth.sensor(Arc::clone(exec), health));
            consumer = auth.guard(consumer);
        } else {
            log::error!(
                "network authentication unavailable: requires host root, process sensor and live detection"
            );
        }
    }
    let alert_stats = alerts
        .as_ref()
        .map(AlertService::stats)
        .or_else(|| local.as_ref().map(|activity| activity.stats.clone()));
    let sensor_count = sensors.len();
    let pipeline = Pipeline::start_with_budget(
        usize::try_from(capacity).unwrap_or(usize::MAX),
        usize::try_from(queue_bytes).unwrap_or(usize::MAX),
        sensors,
        EventStamper::new(boot_id, host_id),
        consumer,
        Box::new(move || {
            let _ = failure_tx.send(Wake::ConsumerFailed);
        }),
    );
    let mut pipeline = match pipeline {
        Ok(pipeline) => pipeline,
        Err(e) => {
            log::error!("cannot start the pipeline: {e}");
            if let Some(socket) = socket {
                socket.remove();
            }
            let deadline = Instant::now() + SHUTDOWN_DEADLINE;
            if let Some(feed) = &mut feed {
                feed.flush(deadline);
            }
            finish(alerts, feed, deadline);
            return EXIT_STARTUP;
        }
    };
    if let Some(counters) = feed.as_ref().and_then(Feed::counters) {
        pipeline.add_counters(counters);
    }
    let udp_worker = udp.as_ref().and_then(|stats| {
        pipeline.add_counters(stats.clone());
        if !monitor_host
            || !same_namespace(
                &probe::read_ns_file(Path::new("/proc/self/ns/net")),
                &probe::read_ns_file(Path::new("/proc/1/ns/net")),
            )
        {
            log::error!("UDP monitoring unavailable: requires root in host namespaces");
            return None;
        }
        datagrams::start(Arc::clone(stats), agent.dns_queries)
            .map_err(|e| log::error!("UDP monitoring unavailable: {e}"))
            .ok()
    });
    // `observations` reads `/proc` by process key: only where keys match it.
    let (observer, observer_thread) = namespaces
        .is_initial()
        .then(|| Observer::start_with_sources(Arc::clone(&hub), proc_root.clone(), exec, udp))
        .and_then(|started| {
            started
                .map_err(|e| log::error!("observations unavailable: cannot start the sampler: {e}"))
                .ok()
        })
        .unzip();
    let scan_alerts = || {
        let wake_stats = pipeline.stats();
        ScanAlerts {
            inbox: Arc::clone(&scans),
            wake: Box::new(move || wake_stats.wake_consumer()),
        }
    };
    let (scanner, scanner_thread) = Scanner::start(
        Arc::clone(reloader.state),
        Arc::clone(&hub),
        boot_id,
        test_hooks::scan_bounds(ScanBounds::default()),
        Some(scan_alerts()),
    )
    .map_err(|e| log::error!("scans unavailable: cannot start the scanner: {e}"))
    .ok()
    .unzip();
    #[cfg(feature = "preexec-lab")]
    let host_ok = !cfg!(any(test, feature = "test-hooks"))
        && alerts.is_some()
        && sensor_health.seed.is_some()
        && preexec_host(
            &host,
            rustix::process::getuid().as_raw(),
            euid,
            &probe::read_ns_file(Path::new("/proc/self/ns/user")),
            &probe::read_ns_file(Path::new("/proc/self/ns/mnt")),
            &probe::read_ns_file(Path::new("/proc/1/ns/mnt")),
        );
    #[cfg(feature = "preexec-lab")]
    let mut preexec = (!cfg!(any(test, feature = "test-hooks"))).then(|| {
        preexec::Controller::new(
            alerts.as_ref().map(|service| service.client(None)),
            scan_alerts(),
            host_ok,
        )
    });
    #[cfg(feature = "preexec-lab")]
    if let Some(controller) = &preexec {
        pipeline.add_counters(controller.counters());
    }
    if let Some(seed) = &sensor_health.seed {
        pipeline.start_seed(Arc::clone(seed), proc_root);
    }
    for source in sensor_counters {
        pipeline.add_counters(source);
    }
    pipeline.add_counters(tree_counters);
    let stats = pipeline.stats();
    sensor_health.connect(pipeline.stats());
    for health in file_health.into_iter().chain(home_health) {
        health.connect(pipeline.stats());
    }
    if let Some(alerts) = &alerts {
        let stats = pipeline.stats();
        alerts.connect_health(move |kind| stats.raise_health(kind));
    }
    raise_rule_health(&stats, &reloader.state.rules());
    reloader
        .state
        .raise_home_health(&RuleHealth::default(), |kind| stats.raise_health(kind));
    // Only the main thread waits for asynchronous sensor attachment, and
    // only during startup. Each reload samples live coverage again.
    #[cfg(feature = "preexec-lab")]
    let attach_deadline = Instant::now() + std::time::Duration::from_secs(1);
    #[cfg(feature = "preexec-lab")]
    let configure = |controller: &mut preexec::Controller| {
        let config = reloader.state.current();
        let response = config.response();
        controller.note_configured(!response.pre_exec_list.is_empty());
        // Detection keeps the old publication on refusal. Denial must not.
        if reloader.state.last_reload_failed() {
            return;
        }
        if host_ok
            && response.mode == syte_common::Mode::Protect
            && !response.pre_exec_list.is_empty()
            && response.pre_exec_timeout_ms != 0
            && alerts
                .as_ref()
                .is_none_or(|store| !preexec_ready(&stats, store, attach_deadline))
        {
            log::warn!("pre-exec unavailable: unhealthy store or incomplete live coverage");
            return;
        }
        controller.configure(reloader.state);
    };
    #[cfg(feature = "preexec-lab")]
    if let Some(controller) = preexec.as_mut() {
        configure(controller);
    }
    let policy_tx = wake_tx.clone();
    let desk = Arc::new(Desk::new(Arc::clone(&hub), move || {
        let _ = policy_tx.send(Wake::Policy);
    }));
    let status = StatusSource {
        stats: pipeline.stats(),
        host_id,
        boot_id,
        started,
        config: Arc::clone(reloader.state),
        alerts: alert_stats.clone(),
        capabilities: host.capabilities(&requires),
        observer,
        policy: Some(Arc::clone(&desk)),
        scanner,
    };
    let limits = test_hooks::control_limits(Limits::default());
    // Answers of the `alerts` thread wake the control thread.
    let alert_client = alerts
        .as_ref()
        .map(|service| service.client(Some(Arc::clone(&hub))));
    let (manual, manual_thread) = alert_client
        .as_ref()
        .filter(|_| socket.is_some() && !cfg!(any(test, feature = "test-hooks")))
        .filter(|_| {
            let user = probe::read_ns_file(Path::new("/proc/self/ns/user"));
            manual_host(euid, namespaces, &user)
        })
        .and_then(|client| {
            Manual::start(
                client.clone(),
                Arc::clone(reloader.state),
                Arc::clone(&hub),
                boot_id,
                state_dir.to_path_buf(),
                status.scanner.clone(),
            )
            .map_err(|e| log::error!("manual response unavailable: cannot start worker: {e}"))
            .ok()
        })
        .unzip();
    let control = socket.and_then(|socket| {
        let path = socket.path().to_path_buf();
        ControlServer::start_with_workers(
            socket,
            Arc::clone(&hub),
            alert_client,
            (manual, feed.as_ref().map(Feed::network)),
            status,
            limits,
            euid,
        )
        .map_err(|e| {
            log::error!("control socket unavailable: cannot start its thread: {e}");
            let _ = std::fs::remove_file(&path);
        })
        .ok()
    });
    log::info!(
        "{READY}: version {}, host id {host_id}, boot id {boot_id}, {sensor_count} sensors, \
         queue capacity {capacity}, queue bytes {queue_bytes}",
        env!("CARGO_PKG_VERSION")
    );

    let running = format!("running, {sensor_count} sensors");
    notifier.ready(&running);
    let mut watches: Vec<Box<dyn Watch>> = vec![Box::new(pipeline.stats())];
    if let Some(control) = &control {
        watches.push(Box::new(control.watch()));
    }
    let watchdog = start_watchdog(notifier, watches);

    let mut next_report = Instant::now() + HEALTH_INTERVAL;
    loop {
        // Consumer-side refusals must be visible even with a stalled writer.
        let now = Instant::now();
        if now >= next_report {
            if let Some(activity) = &local {
                activity.report();
            } else if let Some(stats) = &alert_stats {
                stats.report_delivery();
            }
            next_report = now + HEALTH_INTERVAL;
        }
        let message = wake.recv_timeout(next_report.saturating_duration_since(now));
        let change = match message {
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Ok(Wake::Reload) => {
                if !reloader.requests.take() {
                    continue;
                }
                log::info!("SIGHUP: reloading the configuration");
                None
            }
            Ok(Wake::Policy) => {
                let Some(job) = desk.take() else { continue };
                Some(job)
            }
            Ok(Wake::Signal(name)) => {
                log::info!("{name}: shutting down");
                break;
            }
            Ok(Wake::ConsumerFailed) => {
                log::error!("consumer failed: shutting down");
                break;
            }
            Err(_) => {
                log::error!("wake channel closed: shutting down");
                break;
            }
        };
        // Stop before even writing a managed override. A timeout is not
        // evidence that the old generation can no longer answer an exec.
        #[cfg(feature = "preexec-lab")]
        if let Some(controller) = preexec.as_mut()
            && !controller.disarm()
        {
            let why = "pre-exec shutdown not confirmed; retry the reload";
            reloader.state.refuse(why.to_owned());
            if let Some((ticket, _)) = change {
                desk.finish(ticket, Err((syte_common::ErrorCode::Busy, why.to_owned())));
            } else {
                notifier.reloading(&format!("{running}; reloading the configuration"));
                notifier.ready(&format!("{running}; configuration reload failed: {why}"));
            }
            continue;
        }
        let apply = || reloader.apply(&hub, feed.as_ref(), notifier, &running, &stats);
        let answer = if let Some((ticket, request)) = change {
            let result = policy::execute(
                request,
                reloader.state,
                boot_id,
                Path::new(access::PASSWD_FILE),
                apply,
            );
            Some((ticket, result))
        } else {
            apply();
            None
        };
        // A managed change can fail before calling apply at all.
        #[cfg(feature = "preexec-lab")]
        if let Some(controller) = preexec.as_mut()
            && answer.as_ref().is_none_or(|(_, result)| result.is_ok())
        {
            configure(controller);
        }
        if let Some((ticket, result)) = answer {
            desk.finish(ticket, result);
        }
    }
    // The control socket stays open while the pipeline drains.
    if let Some(thread) = manual_thread.as_ref() {
        thread.stop();
    }
    let deadline = Instant::now() + SHUTDOWN_DEADLINE;
    #[cfg(feature = "preexec-lab")]
    let preexec_finished = preexec.as_mut().is_none_or(preexec::Controller::disarm);
    if let Some(watchdog) = watchdog {
        watchdog.stop();
    }
    notifier.stopping("shutting down");
    // The alerts thread keeps its reserve of the one deadline.
    let others = if alerts.is_some() {
        crate::alerts::others_deadline(deadline)
    } else {
        deadline
    };
    // Stop scan admission first. Bound the wait for the current file so
    // a blocked scanner cannot spend the consumer's entire drain budget.
    // LiveRules closes the inbox before its last drain even on timeout.
    let scan_deadline = others.min(Instant::now() + std::time::Duration::from_secs(1));
    let scanner_finished = scanner_thread.is_none_or(|thread| thread.shutdown(scan_deadline));
    // Drain before closing control so subscribers get every event before `end`.
    let (report, flushed) = drain(pipeline, feed.as_mut(), others);
    if (!report.consumer_finished || report.consumer_failed)
        && let Some(stats) = &alert_stats
    {
        stats.abandon_scans();
    }
    let control_finished = control.is_none_or(|control| control.shutdown(others));
    let manual_finished = manual_thread.is_none_or(|thread| thread.shutdown(others));
    let observer_finished = observer_thread.is_none_or(|thread| thread.shutdown(others));
    let udp_finished = udp_worker.is_none_or(|worker| worker.shutdown(others));
    let (alerts_finished, network_finished) = finish(alerts, feed, deadline);
    if let Some(activity) = local {
        activity.report();
    }
    if let Some(stats) = alert_stats {
        stats.report_delivery();
    }
    let queue = &report.snapshot.queue;
    log::info!(
        "stopped: {} events accepted, {} consumed, {} evicted, {} refused, {} left",
        queue.accepted,
        queue.consumed,
        queue.evicted,
        queue.refused,
        queue.length
    );
    #[cfg(feature = "preexec-lab")]
    let clean = report.is_clean() && preexec_finished;
    #[cfg(not(feature = "preexec-lab"))]
    let clean = report.is_clean();
    if clean
        && control_finished
        && manual_finished
        && observer_finished
        && scanner_finished
        && udp_finished
        && flushed
        && network_finished
        && alerts_finished
    {
        EXIT_OK
    } else {
        log::error!("unclean shutdown");
        EXIT_UNCLEAN
    }
}

/// The sources that `run_pipeline` can add to the process sensor's, the
/// lineage's and the alert service's, each with every opt-in on. Keep it
/// complete: the capacity test of `status` counts them.
#[cfg(test)]
pub(crate) fn optional_counters() -> Vec<Arc<dyn CounterSource>> {
    let (_, files, _) = file::FileSensor::new(true).unwrap();
    let (_, homes, _) = homes::sensor(true, true);
    vec![
        files,
        homes,
        Arc::new(datagrams::Datagrams::with_dns_answers()),
        Arc::new(SocketCounters(Arc::default())),
        #[cfg(feature = "preexec-lab")]
        preexec::idle_counters(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_host_requires_root_and_initial_namespaces() {
        use probe::{Namespaces, NsFile, NsState};

        let mut namespaces = Namespaces {
            pid: NsState::Initial,
            time: NsState::Initial,
        };
        let user = NsFile::Nsfs { ino: 0xEFFF_FFFD };
        assert!(manual_host(0, &namespaces, &user));
        assert!(!manual_host(1000, &namespaces, &user));
        assert!(!manual_host(0, &namespaces, &NsFile::Missing));
        let nested = NsFile::Nsfs {
            ino: probe::DYNAMIC_FIRST_INO,
        };
        assert!(!manual_host(0, &namespaces, &nested));
        namespaces.time = NsState::Unknown("unreadable".into());
        assert!(!manual_host(0, &namespaces, &user));
        namespaces.time = NsState::Initial;
        namespaces.pid = NsState::NonInitial {
            ino: probe::DYNAMIC_FIRST_INO,
        };
        assert!(!manual_host(0, &namespaces, &user));
    }

    #[test]
    fn monitoring_requires_host_credentials_and_verified_namespace_matches() {
        use probe::{Namespaces, NsFile, NsState};

        let ns = Namespaces {
            pid: NsState::Initial,
            time: NsState::Initial,
        };
        let user = NsFile::Nsfs { ino: 0xEFFF_FFFD };
        let mount = NsFile::Nsfs { ino: 123 };
        let other = NsFile::Nsfs { ino: 124 };
        assert!(root_host(0, 0, &ns, &user, &mount, &mount));
        assert!(!root_host(1, 0, &ns, &user, &mount, &mount));
        assert!(!root_host(0, 1, &ns, &user, &mount, &mount));
        assert!(!root_host(0, 0, &ns, &other, &mount, &mount));
        assert!(!root_host(0, 0, &ns, &user, &mount, &other));
        assert!(!same_namespace(&NsFile::Missing, &NsFile::Missing));
        let fake = NsFile::OtherFs { magic: 42 };
        assert!(!same_namespace(&fake, &fake));
    }

    #[cfg(feature = "preexec-lab")]
    #[test]
    fn preexec_requires_host_credentials_mount_and_permission_evidence() {
        use probe::features::{Features, Probed};
        use probe::{Host, Namespaces, NsFile, NsState};

        let mut host = Host {
            namespaces: Namespaces {
                pid: NsState::Initial,
                time: NsState::Initial,
            },
            features: Features::all_available(),
        };
        let user = NsFile::Nsfs { ino: 0xEFFF_FFFD };
        let mount = NsFile::Nsfs { ino: 123 };
        let other = NsFile::Nsfs { ino: 124 };
        assert!(preexec_host(&host, 0, 0, &user, &mount, &mount));
        assert!(!preexec_host(&host, 1, 0, &user, &mount, &mount));
        assert!(!preexec_host(&host, 0, 1, &user, &mount, &mount));
        assert!(!preexec_host(&host, 0, 0, &other, &mount, &mount));
        assert!(!preexec_host(&host, 0, 0, &user, &mount, &other));
        let missing = NsFile::Missing;
        assert!(!preexec_host(&host, 0, 0, &user, &missing, &missing));
        host.features.fanotify_permission = Probed::Unknown("unverified".into());
        assert!(!preexec_host(&host, 0, 0, &user, &mount, &mount));
    }

    #[cfg(feature = "preexec-lab")]
    #[test]
    fn preexec_coverage_requires_every_live_gauge_on_each_check() {
        let mut counters = PREEXEC_GAUGES.map(|name| syte_common::Counter {
            name: syte_common::Ident::new(name).unwrap(),
            value: 1,
        });
        assert!(!preexec_coverage(&counters[1..]));
        for i in 0..counters.len() {
            counters[i].value = 0;
            assert!(!preexec_coverage(&counters));
            counters[i].value = 1;
            assert!(preexec_coverage(&counters));
        }
    }

    fn empty_config() -> Arc<ConfigState> {
        Arc::new(ConfigState::new(
            Config::default(),
            Origin::Defaults,
            rules::Rules::empty(),
        ))
    }

    #[test]
    fn with_or_without_a_store_lineage_tracks_even_when_the_tap_has_no_client() {
        use syte_common::{BootId, HostId, Priority, RequestId, SharedBody};

        use crate::alerts::HealthFlags;
        use crate::control::tap::Item;
        use crate::test_support::{TempDir, WAIT, event};

        let tmp = TempDir::new("daemon-lineage");
        for store in [false, true] {
            let (service, path) = store
                .then(|| {
                    AlertService::start(
                        &tmp.path().join("state"),
                        retention(&StoreConfig::default()),
                    )
                    .unwrap()
                })
                .unzip();
            let hub = Arc::new(Hub::new(1 << 20, SUBSCRIBERS_MAX_BYTES).unwrap());
            let lineage = Lineage::new(None);
            let stats = lineage.stats();
            let (mut consumer, local) =
                live_consumer(path, &hub, lineage, &empty_config(), Arc::default());
            assert_eq!(local.is_none(), store);
            let mut ids =
                EventStamper::new(BootId::from_bytes([1; 16]), HostId::from_bytes([2; 16]));
            consumer.consume(ids.stamp(event(Priority::Low, 3)).unwrap());
            let sub = hub.subscribe(RequestId::new(7), None);
            assert_eq!(sub.next_event_id().get(), 1);
            let exit = ids.stamp(event(Priority::Normal, 4)).unwrap();
            let expected = SharedBody::event(&exit).unwrap();
            consumer.consume(exit);
            assert_eq!(hub.take_all(&sub), [Item::Event(expected)]);
            let mut counters = Vec::new();
            stats.counters(&mut counters);
            assert_eq!(counters.len(), 10);
            for (name, value) in [("tree.live_events", 2), ("tree.exit_visible", 1)] {
                assert!(
                    counters
                        .iter()
                        .any(|c| c.name.as_str() == name && c.value == value)
                );
            }
            let flags = HealthFlags::default();
            flags.raise(AgentAlert::QueueLoss);
            consumer.finish(&flags, &mut ids);
            let next = ids.stamp(event(Priority::Normal, 5)).unwrap();
            assert_eq!(next.event_id.get(), 2 + u64::from(store));
            drop(consumer);
            if let Some(service) = service {
                let stats = service.stats();
                assert!(service.shutdown(Instant::now() + WAIT));
                assert!(
                    stats
                        .counters()
                        .iter()
                        .any(|c| c.name.as_str() == "alerts.stored" && c.value == 1)
                );
            }
        }
    }

    fn queued_exits(store: bool, pids: [u32; 4], rejected: u64) {
        use syte_common::{
            BootId, HostId, MonoTime, Priority, ProcessKey, ProcessRef, RequestId, SharedBody,
        };
        use syte_sensor_linux::procfs::NS_PER_TICK;

        use crate::control::tap::Item;
        use crate::queue::Queue;
        use crate::stage::ConsumerStage;
        use crate::stage::lineage::startup::Startup;
        use crate::test_support::{WAIT, event, seed_fixture, wait_until};

        let tmp = seed_fixture();
        // A regular file in place of the state directory fails even as root.
        let state = tmp.path().join(if store { "state" } else { "1/stat" });
        let (service, path) = start_alerts(&state, &StoreConfig::default()).unzip();
        assert_eq!(path.is_some(), store);
        let hub = Arc::new(Hub::new(1 << 20, SUBSCRIBERS_MAX_BYTES).unwrap());
        let sub = hub.subscribe(RequestId::new(7), None);
        let queue = Arc::new(Queue::new(pids.len(), 1));
        let startup = Arc::<Startup>::default();
        let lineage = Lineage::new(Some(Arc::clone(&startup)));
        let stats = lineage.stats();
        let count = |name: &str| {
            let mut counters = Vec::new();
            stats.counters(&mut counters);
            counters
                .iter()
                .find(|c| c.name.as_str() == name)
                .unwrap()
                .value
        };
        let worker = Arc::clone(&startup)
            .start(tmp.path().to_owned(), &queue)
            .unwrap();
        let boot = BootId::from_bytes([1; 16]);
        let host = HostId::from_bytes([2; 16]);
        let mut ids = EventStamper::new(boot, host);
        let expected = pids.map(|pid| {
            let mut exit = event(Priority::Normal, pid);
            exit.proc = Some(ProcessRef::new(ProcessKey::new(pid, NS_PER_TICK)));
            exit.ts_mono_ns = MonoTime::from_nanos(NS_PER_TICK + u64::from(pid));
            queue.try_send(0, exit.clone()).unwrap();
            Item::Event(SharedBody::event(&ids.stamp(exit).unwrap()).unwrap())
        });
        // Both the FIFO and the publication are ready before the first take.
        startup.attached();
        assert!(worker.join(Instant::now() + WAIT));
        assert_eq!(count("tree.seed_pending"), 1);
        let stage = ConsumerStage::start(
            &queue,
            EventStamper::new(boot, host),
            live_consumer(path, &hub, lineage, &empty_config(), Arc::default()).0,
            Box::new(|| panic!("consumer failed")),
        )
        .unwrap();
        wait_until("queued exits and completed seed", || {
            count("tree.live_events") == 4 && count("tree.seed_pending") == 0
        });
        assert_eq!(count("tree.seed_incomplete"), 0);
        queue.close();
        let stage_stats = stage.stats();
        assert!(stage.join(Instant::now() + WAIT));
        assert!(!stage_stats.failed());
        assert_eq!(count("tree.seeds_rejected"), rejected, "{pids:?}");
        assert_eq!(count("tree.seeded"), 40 - rejected);
        assert_eq!(count("tree.exit_visible"), 4);
        let snapshot = queue.snapshot();
        assert_eq!((snapshot.accepted, snapshot.consumed), (4, 4));
        assert_eq!(hub.take_all(&sub), expected);
        if let Some(service) = service {
            assert!(service.shutdown(Instant::now() + WAIT));
        }
    }

    #[test]
    fn queued_exits_interleave_seed_batches_with_and_without_a_store() {
        for store in [true, false] {
            // One batch after each exit: 1..=16, 17..=32, 33..=40.
            // Pid 1 is a zombie. Exits for 2, 17 and 33 beat their seeds;
            // those for 16, 32 and 40 arrive after admission instead.
            queued_exits(store, [2, 17, 33, 40], 4);
            queued_exits(store, [2, 16, 32, 40], 2);
        }
    }

    #[test]
    fn socket_monitoring_starts_nothing_without_its_own_opt_in() {
        let boot = BootId::from_bytes([1; 16]);
        for text in ["", "agent.udp_monitor = true\nagent.dns_queries = true"] {
            let config = Config::from_toml_str(text).unwrap();
            assert!(start_network(&config, boot, None, |_| ()).is_none());
        }
        for (udp, accounting) in [(false, false), (true, false), (false, true)] {
            let text = format!(
                "[agent]\nnetwork_monitor = true\nudp_monitor = {udp}\nnetwork_accounting = {accounting}"
            );
            let config = Config::from_toml_str(&text).unwrap();
            let (started, (options, _facts), _tap) =
                start_network(&config, boot, None, |_| ()).unwrap();
            assert_eq!((options.udp, options.accounting), (udp, accounting));
            assert!(options.events);
            let deadline = Instant::now() + crate::test_support::WAIT;
            assert!(started.worker.shutdown(deadline));
        }
    }

    #[test]
    fn a_valid_opt_out_narrows_even_when_the_rules_are_refused() {
        use std::fs;
        use std::os::unix::fs::PermissionsExt;

        use sha2::Digest;
        use syte_common::{HostId, Sha256};

        use crate::stage::CountingConsumer;
        use crate::test_support::{TempDir, WAIT, wait_until};

        let tmp = TempDir::new("daemon-narrow");
        let put = |name: &str, text: &str| {
            let path = tmp.path().join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, text).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        };
        let rule = "format: 1\nid: LNX-EXEC-0001\ntitle: T\ndescription: D\n\
                    false_positives: [none known]\nseverity: low\nconfidence: low\n\
                    event: process.exec\n";
        let mut manifest = String::from(
            "#pack-manifest 1\n#pack: default\n#version: 1\n#min_agent: 0.0.0\n\
             #created: 2026-12-13\n#format_behavior: 1\n#format_yara: 1\n\n",
        );
        for (name, text) in [
            ("behavior/execution/LNX-EXEC-0001.yaml", rule),
            ("yara/check.yar", "rule demo { condition: false }"),
        ] {
            put(&format!("pack/{name}"), text);
            let digest = Sha256::from_bytes(sha2::Sha256::digest(text.as_bytes()).into());
            manifest.push_str(&format!("{digest} {} {name}\n", text.len()));
        }
        put("pack/pack.manifest", &manifest);
        for dir in [
            "",
            "pack",
            "pack/behavior",
            "pack/behavior/execution",
            "pack/yara",
        ] {
            let mode = fs::Permissions::from_mode(0o700);
            fs::set_permissions(tmp.path().join(dir), mode).unwrap();
        }
        let write = |agent: &str, store: &str| {
            let rules = format!(
                "[agent]\n{agent}\n[rules]\npackaged_dir = {:?}\nlocal_dir = {:?}\n{store}",
                tmp.path().join("pack"),
                tmp.path().join("local")
            );
            put("agent.toml", &rules);
        };
        let all = "network_monitor = true\nudp_monitor = true\nnetwork_detection = true";
        let kept = "[store]\nnetwork_history_ms = 60000\n";
        write(all, kept);
        let options = Options {
            config: tmp.path().join("agent.toml"),
            explicit_config: true,
            check_config: false,
            version: false,
        };
        let (config, origin) = config_file::load(&options.config, true).unwrap();
        let rules = rules::load(&config, None, Path::new(access::PASSWD_FILE)).unwrap();
        assert!(rules.pack().is_some());
        let boot = BootId::from_bytes([1; 16]);
        let wanted = syte_common::NetworkCoverage::from(&config);
        let kept_dir = tmp.path().join("state");
        let (service, mut path) = AlertService::start(&kept_dir, crate::alerts::KEEP_ALL).unwrap();
        let (started, _sockets, _tap) =
            start_network(&config, boot, Some(&mut path), |_| ()).unwrap();
        let network = started.network.clone();
        let exec = Arc::<ExecCounters>::default();
        let sensor = Some(Arc::clone(&exec));
        let mut feed = started.feed(sensor, None, true, "/proc".into()).unwrap();
        let state = Arc::new(ConfigState::new(config, origin, rules));
        let reloader = Reloader {
            options: &options,
            state: &state,
            requests: &Requests::default(),
            auth: network_auth::Consent::startup(&state.current()),
        };
        let hub = Hub::new(1 << 20, SUBSCRIBERS_MAX_BYTES).unwrap();
        let pipeline = Pipeline::start(
            16,
            vec![],
            EventStamper::new(boot, HostId::from_bytes([2; 16])),
            Box::new(CountingConsumer::new()),
            Box::new(|| {}),
        )
        .unwrap();
        let reload = || {
            let notifier = Notifier::new(None);
            reloader.apply(&hub, Some(&feed), &notifier, "test", &pipeline.stats())
        };
        let udp = || network.page(Default::default()).unwrap().coverage.udp;
        assert!(udp());
        let (at, wall) = crate::alerts::health_clock();
        assert!(network.try_send(syte_common::NetworkFact {
            at,
            wall,
            phase: syte_common::NetPhase::Attempt,
            socket: None,
            connection: syte_common::Connection {
                protocol: syte_common::Protocol::Tcp,
                direction: Some(syte_common::Direction::Outbound),
                local: None,
                remote: Some("192.0.2.4:443".parse().unwrap()),
            },
            peer_source: None,
            process: None,
            actor: syte_common::NetActor::Unknown,
            cgroup: None,
            ifindex: None,
            started: None,
            errno: None,
            traffic: None,
        }));
        wait_until("the record is stored", || {
            let counters = service.stats().counters();
            counters
                .iter()
                .any(|c| c.name.as_str() == "alerts.network_stored" && c.value == 1)
        });

        // Nothing narrows on a file the agent does not accept as valid.
        write("udp_monitor = maybe", kept);
        assert!(matches!(reload(), Outcome::Refused(_)));
        assert!(udp() && !exec.udp().revoked);

        write("network_monitor = true", "");
        put("pack/pack.manifest", "#pack-manifest 1\n");
        assert!(matches!(reload(), Outcome::Refused(_)));
        assert!(state.current().agent().udp_monitor);
        assert!(!udp() && exec.udp().revoked);
        // Both consumers on the alert path follow in the same step.
        let coverage = network.page(Default::default()).unwrap().coverage;
        assert!(!coverage.detection && coverage.history_ms == 0);
        let rows = || {
            syte_store::Store::open(&kept_dir)
                .unwrap()
                .list_network(
                    &Default::default(),
                    &wanted,
                    crate::alerts::health_clock().1,
                )
                .unwrap()
                .records
        };
        wait_until("the history is removed", || rows().items().is_empty());

        put("pack/pack.manifest", &manifest);
        write(all, kept);
        assert!(matches!(reload(), Outcome::Reloaded { .. }));
        assert!(!udp(), "opting in again needs a restart");
        write("", "");
        assert!(matches!(reload(), Outcome::Reloaded { .. }));
        assert!(exec.tcp_status().revoked);
        assert!(!network.page(Default::default()).unwrap().coverage.enabled);
        let (report, flushed) = drain(pipeline, Some(&mut feed), Instant::now() + WAIT);
        assert!(report.is_clean() && flushed);
        drop(path);
        assert!(service.shutdown(Instant::now() + WAIT));
        assert!(feed.finish(Instant::now() + WAIT));
    }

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
        assert_eq!(
            parse(&["--config", "/a", "--config", "/b"]).unwrap_err(),
            "--config given twice"
        );
        assert_eq!(
            parse(&["--bogus\n"]).unwrap_err(),
            "unknown argument --bogus\\n"
        );
        assert!(parse(&["-h"]).is_err());
    }
}
