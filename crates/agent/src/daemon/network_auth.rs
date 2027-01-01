//! Optional local PAM reports for network citations. Check field names on
//! kernel audit USER_AUTH entries, reading only allowlisted values. Never
//! inspect MESSAGE, account, terminal, address, command line or session values.
//! journald-audit.c (systemd 249, 252, 257) marks the kernel envelope with
//! `_`; AUDIT_FIELD_* are userspace claims, not proof of a login or a session.
//! A reporter must still be alive, in its original lifetime and running the
//! reported system binary. This deliberately misses short-lived processes,
//! non-root reporters and journals without the structured audit fields.

use std::ffi::CStr;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use rustix::time::{ClockId, clock_gettime};
use syte_common::{
    AuthEvent, AuthService, Config, Event, EventKind, EventPayload, EventStamper, Ident,
    MessageText, MonoTime, Outcome, ProcessKey, ProcessRef, Sensor, SensorContext, SensorError,
    SensorEvent, WallTime,
};
use syte_engine::process_tree::ProcessTree;
use syte_sensor_linux::exec::ExecCounters;
use syte_sensor_linux::procfs::{NS_PER_TICK, parse::parse_stat};

use crate::alerts::{HealthFlags, boot_ns, health_clock};
use crate::network::{AuthHealth, AuthStatus};
use crate::runner::MAX_POLL_TIMEOUT;
use crate::stage::Consumer;

const KINDS: &[EventKind] = &[EventKind::AuthLogin, EventKind::AuthSu, EventKind::AuthSudo];
const MS: u64 = 1_000_000;
const MAX_AGE: u64 = 1_000 * MS;

/// A reload can withdraw consent, never grant it. The second check, at
/// delivery, also covers events already queued by the sensor.
pub(super) struct Consent(RwLock<bool>);

impl Consent {
    fn requested(config: &Config) -> bool {
        let agent = config.agent();
        agent.network_monitor && agent.network_detection && agent.network_auth
    }

    pub(super) fn startup(config: &Config) -> Option<Arc<Self>> {
        Self::requested(config).then(|| Arc::new(Self(RwLock::new(true))))
    }

    pub(super) fn enabled(&self) -> bool {
        self.0.read().is_ok_and(|enabled| *enabled)
    }

    pub(super) fn narrow(&self, file: &Config) -> bool {
        !Self::requested(file) && self.disable()
    }

    fn disable(&self) -> bool {
        let mut enabled = self
            .0
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        std::mem::replace(&mut *enabled, false)
    }

    pub(super) fn sensor(
        self: &Arc<Self>,
        exec: Arc<ExecCounters>,
        health: Arc<AuthHealth>,
    ) -> Box<dyn Sensor> {
        Box::new(Auth {
            exec,
            health,
            name: Ident::new("network_auth")
                .unwrap_or_else(|_| unreachable!("literal sensor name")),
            consent: Arc::clone(self),
        })
    }

    pub(super) fn guard(self: &Arc<Self>, next: Box<dyn Consumer>) -> Box<dyn Consumer> {
        Box::new(Guard {
            consent: Arc::clone(self),
            next,
        })
    }
}

struct Guard {
    consent: Arc<Consent>,
    next: Box<dyn Consumer>,
}

impl Guard {
    fn deliver(&mut self, event: Event, send: impl FnOnce(&mut dyn Consumer, Event)) {
        // No reload between admission and detector observation. Never wait
        // behind a reload on the consumer thread.
        if !KINDS.contains(&event.kind()) {
            send(&mut *self.next, event);
        } else if let Ok(enabled) = self.consent.0.try_read()
            && *enabled
        {
            send(&mut *self.next, event);
        }
    }
}

impl Consumer for Guard {
    fn consume(&mut self, event: Event) {
        self.deliver(event, |next, event| next.consume(event));
    }

    fn consume_stamped(
        &mut self,
        event: Event,
        tree: Option<&ProcessTree>,
        flags: &HealthFlags,
        stamper: &mut EventStamper,
    ) {
        self.deliver(event, |next, event| {
            next.consume_stamped(event, tree, flags, stamper)
        });
    }

    fn batch_consumed(&mut self) {
        self.next.batch_consumed();
    }
    fn idle(&mut self) {
        self.next.idle();
    }
    fn health(&mut self, flags: &HealthFlags, stamper: &mut EventStamper) -> Option<Duration> {
        self.next.health(flags, stamper)
    }
    fn finish(&mut self, flags: &HealthFlags, stamper: &mut EventStamper) {
        self.next.finish(flags, stamper);
    }
}

struct Auth {
    name: Ident,
    consent: Arc<Consent>,
    exec: Arc<ExecCounters>,
    health: Arc<AuthHealth>,
}

impl Auth {
    fn attached(&self) -> bool {
        let tcp = self.exec.tcp_status();
        self.exec.snapshot().attached != 0
            && !tcp.revoked
            && (tcp.listen
                || tcp.accept
                || self.exec.connect().attached != 0
                || self.exec.udp().attached != 0)
    }
}

impl Sensor for Auth {
    fn name(&self) -> &Ident {
        &self.name
    }
    fn kinds(&self) -> &[EventKind] {
        KINDS
    }

    fn run(&mut self, ctx: SensorContext<'_>) -> Result<(), SensorError> {
        // Registration alone does not prove there is a network sensor to
        // correlate with. Wait through initial attachment without journal I/O.
        let started = Instant::now();
        let mut journal = None;
        watch(ctx, &self.consent, &self.health, || {
            if !self.attached() {
                if journal.is_some() || started.elapsed() >= Duration::from_secs(10) {
                    return Err(SensorError::Failed(MessageText::from(
                        "network hooks unavailable",
                    )));
                }
                std::thread::sleep(MAX_POLL_TIMEOUT);
                return Ok(None);
            }
            let journal = match &mut journal {
                Some(reader) => reader,
                None => {
                    let opened = journal::Journal::open()?;
                    self.health.set(AuthStatus::Waiting);
                    journal.insert(opened)
                }
            };
            journal.next(&self.health)
        })
    }
}

fn unavailable() -> SensorError {
    SensorError::Failed(MessageText::from(
        "local authentication audit source unavailable",
    ))
}

// Includes a panic caught by the sensor runner.
struct Running<'a>(&'a AuthHealth);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.set(AuthStatus::Stopped);
    }
}

// None means an idle poll, Some(None) a refused record. Bound work even
// if the journal supplies a continuous stream of malformed entries.
fn watch(
    ctx: SensorContext<'_>,
    consent: &Consent,
    health: &AuthHealth,
    mut next: impl FnMut() -> Result<Option<Option<SensorEvent>>, SensorError>,
) -> Result<(), SensorError> {
    let _running = Running(health);
    let mut burst = 0;
    while !ctx.stop_requested() && consent.enabled() {
        let record = next().inspect_err(|_| {
            consent.disable();
        })?;
        if let Some(event) = record {
            ctx.seen(1);
            if let Some(event) = event.filter(|_| !ctx.stop_requested() && consent.enabled()) {
                match ctx.try_emit(event) {
                    Ok(()) => health.set(AuthStatus::Admitted(boot_ns())),
                    Err(syte_common::SendError::Full) => health.set(AuthStatus::QueueFull),
                    Err(syte_common::SendError::Closed) => break,
                }
            } else {
                ctx.filtered(1);
            }
        }
        burst += 1;
        if burst == 16 && !ctx.stop_requested() && consent.enabled() {
            std::thread::sleep(Duration::from_millis(50));
            burst = 0;
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct Clock {
    boot: u64,
    mono: u64,
    wall: u64,
}

impl Clock {
    fn now() -> Result<Self, SensorError> {
        for _ in 0..3 {
            let first = boot_ns();
            let mono = Duration::try_from(clock_gettime(ClockId::Monotonic))
                .ok()
                .and_then(|d| u64::try_from(d.as_nanos()).ok())
                .ok_or_else(unavailable)?;
            let (boot, wall) = health_clock();
            let last = boot_ns();
            if first == 0
                || wall.as_unix_nanos() == 0
                || last.checked_sub(first).is_none_or(|d| d > MS / 4)
            {
                continue;
            }
            return Ok(Self {
                boot: boot.as_nanos(),
                mono,
                wall: wall.as_unix_nanos(),
            });
        }
        Err(unavailable())
    }

    // The journal timestamps receipt on CLOCK_MONOTONIC, kernel audit
    // supplies the source time on CLOCK_REALTIME, socket keys use BOOTTIME.
    // Refuse a discontinuity, including a suspend across this observation.
    fn agrees(self, since: Self) -> bool {
        let Some(elapsed) = self.boot.checked_sub(since.boot) else {
            return false;
        };
        [
            self.mono.checked_sub(since.mono),
            self.wall.checked_sub(since.wall),
        ]
        .into_iter()
        .all(|d| d.is_some_and(|n| n.abs_diff(elapsed) < MS))
    }
}

struct Report {
    pid: u32,
    source: u64,
    image: &'static str,
    service: AuthService,
    outcome: Outcome,
}

fn decimal(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes[0] == b'0' || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

// sd_journal_get_data returns the first match, not a unique match. Inspect
// each name up to '=' before touching any value, even a single byte of it.
const FIELD_LIMIT: usize = 128;
const ENTRY_FIELDS_MAX: usize = 64;
const SELECTED: [&CStr; 9] = [
    c"_TRANSPORT",
    c"_AUDIT_TYPE",
    c"_AUDIT_ID",
    c"_UID",
    c"_PID",
    c"_SOURCE_REALTIME_TIMESTAMP",
    c"AUDIT_FIELD_OP",
    c"AUDIT_FIELD_EXE",
    c"AUDIT_FIELD_RES",
];

#[derive(Default)]
struct Projection {
    values: [Option<Vec<u8>>; SELECTED.len()],
    count: usize,
}

impl Projection {
    fn add(&mut self, len: usize, mut byte: impl FnMut(usize) -> Option<u8>) -> Option<()> {
        if self.count == ENTRY_FIELDS_MAX {
            return None;
        }
        self.count += 1;
        let mut name = [0; 65];
        for i in 0..name.len() {
            let b = byte(i)?;
            if b != b'=' {
                name[i] = b;
                continue;
            }
            let Some(slot) = SELECTED.iter().position(|key| key.to_bytes() == &name[..i]) else {
                return Some(());
            };
            if self.values[slot].is_some() || len >= FIELD_LIMIT {
                return None;
            }
            self.values[slot] = Some((i + 1..len).map(byte).collect::<Option<_>>()?);
            return Some(());
        }
        None
    }

    fn finish(mut self) -> Option<Report> {
        report(|key| self.values[SELECTED.iter().position(|&k| k == key)?].take())
    }
}

fn report(mut get: impl FnMut(&CStr) -> Option<Vec<u8>>) -> Option<Report> {
    if get(c"_TRANSPORT")? != b"audit"
        || get(c"_AUDIT_TYPE")? != b"1100"
        || get(c"_UID")? != b"0"
        || get(c"AUDIT_FIELD_OP")? != b"PAM:authentication"
    {
        return None;
    }
    let pid = u32::try_from(decimal(&get(c"_PID")?)?).ok()?;
    if pid <= 1 {
        return None;
    }
    decimal(&get(c"_AUDIT_ID")?)?;
    // Kernel audit stamps milliseconds; journald projects microseconds.
    let source = decimal(&get(c"_SOURCE_REALTIME_TIMESTAMP")?)?.checked_mul(1_000)?;
    if !source.is_multiple_of(MS) {
        return None;
    }
    let outcome = match get(c"AUDIT_FIELD_RES")?.as_slice() {
        b"success" => Outcome::Success,
        b"failed" => Outcome::Failure,
        _ => return None,
    };
    // Never use an arbitrary journal string as a lookup path.
    let exe = get(c"AUDIT_FIELD_EXE")?;
    let (image, service) = [
        ("/usr/sbin/sshd", AuthService::Sshd),
        ("/usr/lib/openssh/sshd-session", AuthService::Sshd),
        ("/usr/libexec/openssh/sshd-session", AuthService::Sshd),
        ("/usr/bin/login", AuthService::Login),
        ("/usr/bin/su", AuthService::Su),
        ("/usr/bin/sudo", AuthService::Sudo),
    ]
    .into_iter()
    .find(|(path, _)| path.as_bytes() == exe)?;
    Some(Report {
        pid,
        source,
        image,
        service,
        outcome,
    })
}

fn process(pid: u32) -> Option<ProcessKey> {
    let mut buf = [0; 4096];
    let mut file = fs::File::open(format!("/proc/{pid}/stat")).ok()?;
    let n = file.read(&mut buf).ok()?;
    if n == buf.len() {
        return None;
    }
    let stat = parse_stat(&buf[..n]).ok()?;
    if stat.pid != pid || stat.kernel_thread || stat.exiting {
        return None;
    }
    Some(ProcessKey::new(pid, stat.start_ns()?))
}

fn same_image(pid: u32, path: &str) -> bool {
    let Ok(expected) = fs::symlink_metadata(path) else {
        return false;
    };
    expected.is_file()
        && expected.uid() == 0
        && expected.mode() & 0o022 == 0
        && fs::metadata(format!("/proc/{pid}/exe"))
            .is_ok_and(|live| live.dev() == expected.dev() && live.ino() == expected.ino())
}

impl Report {
    fn event(
        self,
        start: Clock,
        now: Clock,
        received_mono: u64,
        received_wall: u64,
        mut lookup: impl FnMut(u32) -> Option<ProcessKey>,
        image: impl FnOnce(u32, &str) -> bool,
    ) -> Option<SensorEvent> {
        let age = now.wall.checked_sub(self.source)?;
        let delay = now.mono.checked_sub(received_mono)?;
        if !now.agrees(start)
            || age > MAX_AGE
            || self.source < start.wall
            || received_mono < start.mono
            || received_wall < self.source
            || now.wall.checked_sub(received_wall)?.abs_diff(delay) >= MS
        {
            return None;
        }
        // The *entire* start tick must precede even the earliest plausible
        // source time. A PID reused during the start tick is not proof.
        let earliest = now.boot.checked_sub(age)?.checked_sub(2 * MS)?;
        let key = lookup(self.pid)?;
        if key.pid() != self.pid
            || key.start_ns() == 0
            || key.start_ns().checked_add(NS_PER_TICK)? >= earliest
            || !image(self.pid, self.image)
            || lookup(self.pid)? != key
        {
            return None;
        }
        let auth = AuthEvent {
            service: self.service,
            outcome: self.outcome,
            user: None,
            target_user: None,
            source: None,
            session: None,
            tty: None,
        };
        let payload = match auth.service {
            AuthService::Su => EventPayload::AuthSu(auth),
            AuthService::Sudo => EventPayload::AuthSudo(auth),
            _ => EventPayload::AuthLogin(auth),
        };
        // Cite only operations after observed journal receipt, not a
        // guessed sub-millisecond ordering within a kernel audit timestamp.
        Some(SensorEvent {
            ts_mono_ns: MonoTime::from_nanos(
                now.boot.checked_sub(delay)?.checked_add(MS)?.min(now.boot),
            ),
            ts_wall: WallTime::from_unix_nanos(received_wall),
            proc: Some(ProcessRef::new(key)),
            payload,
        })
    }
}

// Keep the existing systemd ABI optional: no dependency on a development
// package or library load for hosts which never opt in.
#[allow(unsafe_code)]
mod journal {
    use std::ffi::{c_int, c_void};
    use std::ptr;

    use super::*;

    const LOCAL_SYSTEM: c_int = 1 | 4; // SD_JOURNAL_LOCAL_ONLY | SD_JOURNAL_SYSTEM
    type Handle = *mut c_void;

    struct Library(Handle);

    impl Drop for Library {
        fn drop(&mut self) {
            // SAFETY: owns one successful dlopen, released after the journal.
            unsafe { libc::dlclose(self.0) };
        }
    }

    macro_rules! api {
        ($($name:ident($($arg:ty),*) $(-> $ret:ty)?;)+) => {
            struct Api {
                $($name: unsafe extern "C" fn($($arg),*) $(-> $ret)?,)+
                _library: Library,
            }

            impl Api {
                fn load() -> Result<Self, SensorError> {
                    // SAFETY: fixed NUL-terminated SONAME of the system library.
                    let lib = unsafe { libc::dlopen(c"libsystemd.so.0".as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
                    if lib.is_null() { return Err(unavailable()); }
                    let lib = Library(lib);
                    $(let $name = {
                        let name = concat!(stringify!($name), "\0");
                        // SAFETY: live dlopen handle and NUL-terminated symbol name.
                        let address = unsafe { libc::dlsym(lib.0, name.as_ptr().cast()) };
                        if address.is_null() { return Err(unavailable()); }
                        // SAFETY: POSIX dlsym, matching sd-journal.h signatures
                        // below. Api owns the library for every use.
                        unsafe { std::mem::transmute::<Handle, unsafe extern "C" fn($($arg),*) $(-> $ret)?>(address) }
                    };)+
                    Ok(Self { $($name,)+ _library: lib })
                }
            }
        };
    }

    api! {
        sd_journal_open(*mut Handle, c_int) -> c_int;
        sd_journal_close(Handle);
        sd_journal_add_match(Handle, *const c_void, usize) -> c_int;
        sd_journal_set_data_threshold(Handle, usize) -> c_int;
        sd_journal_get_usage(Handle, *mut u64) -> c_int;
        sd_journal_seek_realtime_usec(Handle, u64) -> c_int;
        sd_journal_next(Handle) -> c_int;
        sd_journal_wait(Handle, u64) -> c_int;
        sd_journal_get_realtime_usec(Handle, *mut u64) -> c_int;
        sd_journal_get_monotonic_usec(Handle, *mut u64, *mut c_void) -> c_int;
        sd_journal_restart_data(Handle);
        sd_journal_enumerate_data(Handle, *mut *const c_void, *mut usize) -> c_int;
    }

    pub(super) struct Journal {
        api: Api,
        handle: Handle,
        start: Clock,
    }

    impl Drop for Journal {
        fn drop(&mut self) {
            // SAFETY: single owner on the opening thread, the API still loaded.
            unsafe { (self.api.sd_journal_close)(self.handle) };
        }
    }

    impl Journal {
        pub(super) fn open() -> Result<Self, SensorError> {
            let api = Api::load()?;
            let start = Clock::now()?;
            let mut handle = ptr::null_mut();
            // SAFETY: writable handle slot. No current-user or remote journals.
            if unsafe { (api.sd_journal_open)(&mut handle, LOCAL_SYSTEM) } < 0 || handle.is_null() {
                return Err(unavailable());
            }
            let mut journal = Self { api, handle, start };
            // SAFETY: all journal calls use this thread's live handle.
            if unsafe { (journal.api.sd_journal_set_data_threshold)(handle, FIELD_LIMIT) } < 0 {
                return Err(unavailable());
            }
            for filter in [
                c"_TRANSPORT=audit",
                c"_AUDIT_TYPE=1100",
                c"_UID=0",
                c"AUDIT_FIELD_OP=PAM:authentication",
            ] {
                // SAFETY: zero length requests a NUL-terminated filter.
                if unsafe { (journal.api.sd_journal_add_match)(handle, filter.as_ptr().cast(), 0) }
                    < 0
                {
                    return Err(unavailable());
                }
            }
            journal.reset()?;
            Ok(journal)
        }

        fn reset(&mut self) -> Result<(), SensorError> {
            self.start = Clock::now()?;
            let mut size = 0;
            // SAFETY: live journal, initialized out slot; seek to fresh data only.
            let ok = unsafe {
                (self.api.sd_journal_get_usage)(self.handle, &mut size) >= 0
                    && size > 0
                    && (self.api.sd_journal_seek_realtime_usec)(
                        self.handle,
                        self.start.wall / 1_000,
                    ) >= 0
            };
            if !ok {
                return Err(unavailable());
            }
            Ok(())
        }

        fn report(&mut self) -> Option<Report> {
            let mut projection = Projection::default();
            // SAFETY: the current entry belongs to this thread's live handle.
            unsafe { (self.api.sd_journal_restart_data)(self.handle) };
            loop {
                let mut data = ptr::null();
                let mut len = 0;
                // SAFETY: valid out slots. Never use enumerate_available_data:
                // it can silently skip a second, unreadable outcome.
                match unsafe {
                    (self.api.sd_journal_enumerate_data)(self.handle, &mut data, &mut len)
                } {
                    0 => return projection.finish(),
                    1 if !data.is_null() => (),
                    _ => return None,
                }
                projection.add(len, |i| {
                    if i >= len.min(FIELD_LIMIT) {
                        return None;
                    }
                    // SAFETY: within the borrowed field, before any further
                    // journal call. Non-selected values are never dereferenced.
                    Some(unsafe { *data.cast::<u8>().add(i) })
                })?;
            }
        }

        pub(super) fn next(
            &mut self,
            health: &AuthHealth,
        ) -> Result<Option<Option<SensorEvent>>, SensorError> {
            // SAFETY: live handle owned solely by this thread.
            match unsafe { (self.api.sd_journal_next)(self.handle) } {
                0 => {
                    let timeout =
                        u64::try_from(MAX_POLL_TIMEOUT.as_micros()).map_err(|_| unavailable())?;
                    // SAFETY: same handle; wait bounded by the sensor poll budget.
                    match unsafe { (self.api.sd_journal_wait)(self.handle, timeout) } {
                        0 | 1 => (),
                        2 => {
                            health.set(AuthStatus::Waiting);
                            self.reset()?; // rotation: no replay across invalidation
                        }
                        _ => return Err(unavailable()),
                    }
                    return Ok(None);
                }
                1 => (),
                _ => return Err(unavailable()),
            }
            let now = Clock::now()?;
            if !now.agrees(self.start) {
                health.set(AuthStatus::Waiting);
                self.reset()?;
                return Ok(Some(None));
            }
            Ok(Some(self.event(now, health)))
        }

        fn event(&mut self, now: Clock, health: &AuthHealth) -> Option<SensorEvent> {
            let (mut mono, mut wall) = (0, 0);
            // SAFETY: valid out slots. A NULL boot-id output requires the
            // current boot (sd_journal_get_monotonic_usec returns -ESTALE otherwise).
            let valid = unsafe {
                (self.api.sd_journal_get_monotonic_usec)(self.handle, &mut mono, ptr::null_mut())
                    >= 0
                    && (self.api.sd_journal_get_realtime_usec)(self.handle, &mut wall) >= 0
            };
            if !valid {
                return None;
            }
            self.report()
                .or_else(|| {
                    health.set(AuthStatus::Unstructured);
                    None
                })?
                .event(
                    self.start,
                    now,
                    mono.checked_mul(1_000)?,
                    wall.checked_mul(1_000)?,
                    process,
                    same_image,
                )
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use syte_common::{
        BootId, Connection, Direction, EventSink, HostId, NetActor, NetPhase, NetworkFact,
        Protocol, SendError, SensorCounters, SocketKey, StopSignal,
    };
    use syte_engine::network::NetworkDetector;

    use super::*;

    const START: Clock = Clock {
        boot: 500 * MS,
        mono: 400 * MS,
        wall: 5_000 * MS,
    };
    const NOW: Clock = Clock {
        boot: 900 * MS,
        mono: 800 * MS,
        wall: 5_400 * MS,
    };
    const KEY: ProcessKey = ProcessKey::new(42, 600 * MS);
    const BOOT: BootId = BootId::from_bytes([1; 16]);
    const DETECT: &str = "[agent]\nnetwork_monitor = true\nnetwork_detection = true";

    fn opted_in() -> Config {
        Config::from_toml_str(&format!("{DETECT}\nnetwork_auth = true")).unwrap()
    }

    fn fields(key: &CStr) -> Option<Vec<u8>> {
        Some(
            match key.to_bytes() {
                b"_TRANSPORT" => "audit",
                b"_AUDIT_TYPE" => "1100",
                b"_AUDIT_ID" => "19",
                b"_UID" => "0",
                b"_PID" => "42",
                b"_SOURCE_REALTIME_TIMESTAMP" => "5300000",
                b"AUDIT_FIELD_OP" => "PAM:authentication",
                b"AUDIT_FIELD_EXE" => "/usr/sbin/sshd",
                b"AUDIT_FIELD_RES" => "failed",
                _ => panic!("unexpected journal field"),
            }
            .as_bytes()
            .to_vec(),
        )
    }

    fn accepted(record: Report) -> SensorEvent {
        record
            .event(START, NOW, 750 * MS, 5_350 * MS, |_| Some(KEY), |_, _| true)
            .unwrap()
    }

    // Synthetic subset of journald-audit.c process_audit_string: kernel
    // audit time 5.300:19, USER_AUTH; userspace exe is already unquoted.
    // systemd 257 adds source time at dispatch, 249 and 252 in the mapper.
    const PROJECTED: &[&[u8]] = &[
        b"_TRANSPORT=audit",
        b"_AUDIT_TYPE=1100",
        b"_AUDIT_ID=19",
        b"SYSLOG_FACILITY=4",
        b"SYSLOG_IDENTIFIER=audit",
        b"_PID=42",
        b"_UID=0",
        b"AUDIT_FIELD_OP=PAM:authentication",
        b"AUDIT_FIELD_EXE=/usr/sbin/sshd",
        b"AUDIT_FIELD_RES=failed",
        b"_SOURCE_REALTIME_TIMESTAMP=5300000",
    ];

    fn add(projection: &mut Projection, field: &[u8]) -> Option<()> {
        projection.add(field.len(), |i| field.get(i).copied())
    }

    #[test]
    fn journal_projection_skips_private_values_regardless_of_order() {
        let mut p = Projection::default();
        for key in [
            "MESSAGE=",
            "AUDIT_FIELD_ACCT=",
            "AUDIT_FIELD_HOSTNAME=",
            "AUDIT_FIELD_ADDR=",
            "AUDIT_FIELD_TERMINAL=",
            "AUDIT_FIELD_CMD=",
            "_CMDLINE=",
            "_AUDIT_SESSION=",
        ] {
            // Only the name and delimiter exist. Access to even the first
            // byte of the declared value would panic.
            p.add(4096, |i| Some(key.as_bytes()[i])).unwrap();
        }
        for field in PROJECTED.iter().rev() {
            add(&mut p, field).unwrap();
        }
        assert_eq!(
            accepted(p.finish().unwrap()),
            accepted(report(fields).unwrap())
        );
        let mut p = Projection::default();
        for field in PROJECTED {
            let field = match *field {
                b"AUDIT_FIELD_RES=failed" => b"AUDIT_FIELD_RES=success".as_slice(),
                b"AUDIT_FIELD_EXE=/usr/sbin/sshd" => {
                    b"AUDIT_FIELD_EXE=/usr/lib/openssh/sshd-session".as_slice()
                }
                other => other,
            };
            add(&mut p, field).unwrap();
        }
        let EventPayload::AuthLogin(auth) = accepted(p.finish().unwrap()).payload else {
            panic!()
        };
        assert_eq!(
            (auth.service, auth.outcome),
            (AuthService::Sshd, Outcome::Success)
        );
    }

    #[test]
    fn no_first_match_on_ambiguous_truncated_or_over_budget_projection() {
        for extra in [
            "AUDIT_FIELD_RES=success",
            "AUDIT_FIELD_RES=failed",
            "AUDIT_FIELD_RES=",
            "_PID=45",
            "AUDIT_FIELD_EXE=/usr/bin/su",
            "_UID=0",
            "AUDIT_FIELD_RES",
        ] {
            let mut p = Projection::default();
            for field in PROJECTED {
                add(&mut p, field).unwrap();
            }
            assert!(add(&mut p, extra.as_bytes()).is_none());
        }
        for result in [
            "_AUDIT_FIELD_RES=success",
            "AUDIT_FIELD_RES=succes",
            "AUDIT_FIELD_RES=failed'",
        ] {
            let mut p = Projection::default();
            for field in PROJECTED
                .iter()
                .filter(|f| !f.starts_with(b"AUDIT_FIELD_RES="))
            {
                add(&mut p, field).unwrap();
            }
            add(&mut p, result.as_bytes()).unwrap();
            assert!(p.finish().is_none());
        }
        let mut p = Projection::default();
        let key = b"AUDIT_FIELD_RES=";
        assert!(p.add(FIELD_LIMIT, |i| Some(key[i])).is_none());
        let mut p = Projection::default();
        for _ in 0..ENTRY_FIELDS_MAX {
            add(&mut p, b"EXTRA=").unwrap();
        }
        assert!(add(&mut p, b"AUDIT_FIELD_RES=success").is_none());
    }

    #[test]
    fn only_structured_user_auth_and_only_reporter_metadata() {
        for (exe, service, kind, outcome) in [
            (
                "/usr/sbin/sshd",
                AuthService::Sshd,
                EventKind::AuthLogin,
                Outcome::Failure,
            ),
            (
                "/usr/bin/login",
                AuthService::Login,
                EventKind::AuthLogin,
                Outcome::Success,
            ),
            (
                "/usr/bin/sudo",
                AuthService::Sudo,
                EventKind::AuthSudo,
                Outcome::Success,
            ),
            (
                "/usr/bin/su",
                AuthService::Su,
                EventKind::AuthSu,
                Outcome::Failure,
            ),
        ] {
            let event = accepted(
                report(|key| match key.to_bytes() {
                    b"AUDIT_FIELD_EXE" => Some(exe.as_bytes().to_vec()),
                    b"AUDIT_FIELD_RES" if outcome == Outcome::Success => Some(b"success".to_vec()),
                    _ => fields(key),
                })
                .unwrap(),
            );
            assert_eq!(event.proc, Some(ProcessRef::new(KEY)));
            assert_eq!(event.kind(), kind);
            let (EventPayload::AuthLogin(auth)
            | EventPayload::AuthSu(auth)
            | EventPayload::AuthSudo(auth)) = event.payload
            else {
                panic!()
            };
            assert_eq!(
                auth,
                AuthEvent {
                    service,
                    outcome,
                    user: None,
                    target_user: None,
                    source: None,
                    session: None,
                    tty: None
                }
            );
            assert_eq!(event.ts_wall.as_unix_nanos(), 5_350 * MS);
            assert_eq!(event.ts_mono_ns.as_nanos(), 851 * MS);
        }
    }

    #[test]
    fn refuse_missing_or_untrusted_fields_without_message_fallback() {
        for (key, bad) in [
            (c"_TRANSPORT", "journal"),
            (c"_UID", "1000"),
            (c"_AUDIT_TYPE", "1105"),
            (c"_AUDIT_ID", "not-a-serial"),
            (c"_SOURCE_REALTIME_TIMESTAMP", "5300001"),
            (c"AUDIT_FIELD_OP", "PAM:session_open"),
            (c"AUDIT_FIELD_RES", "ok"),
            (c"AUDIT_FIELD_RES", "fail"),
            (c"AUDIT_FIELD_RES", "success'"),
            (c"AUDIT_FIELD_RES", "success failed"),
            (c"AUDIT_FIELD_RES", "success\0"),
            (c"AUDIT_FIELD_EXE", "sshd"),
            (c"AUDIT_FIELD_EXE", "/opt/sshd"),
            (c"_PID", "+42"),
            (c"_PID", "1"),
            (c"_PID", "4294967296"),
            (c"_SOURCE_REALTIME_TIMESTAMP", "18446744073709551615"),
        ] {
            for replacement in [None, Some(bad.as_bytes().to_vec())] {
                assert!(
                    report(|k| if k == key {
                        replacement.clone()
                    } else {
                        fields(k)
                    })
                    .is_none()
                );
            }
        }
    }

    #[test]
    fn reject_reuse_same_tick_exit_and_different_image() {
        let check = |before, after, same| {
            let mut keys = [before, after].into_iter();
            report(fields).unwrap().event(
                START,
                NOW,
                750 * MS,
                5_350 * MS,
                |_| keys.next().flatten(),
                |_, _| same,
            )
        };
        for other in [
            None,
            Some(ProcessKey::new(43, 600 * MS)),
            Some(ProcessKey::new(42, 0)),
            Some(ProcessKey::new(42, 790 * MS)),
            Some(ProcessKey::new(42, 800 * MS)),
            Some(ProcessKey::new(42, 830 * MS)),
        ] {
            assert!(check(other, other, true).is_none());
            assert!(check(Some(KEY), other, true).is_none());
        }
        assert!(check(Some(KEY), Some(KEY), false).is_none());
    }

    #[test]
    fn reject_clock_jump_suspend_lag_replay_and_future() {
        for (now, source, receipt) in [
            (
                Clock {
                    wall: NOW.wall + MS,
                    ..NOW
                },
                5_300,
                5_350,
            ),
            (
                Clock {
                    mono: NOW.mono - MS,
                    ..NOW
                },
                5_300,
                5_350,
            ),
            (NOW, 5_300, 5_360),
            (NOW, 5_351, 5_350),
            (NOW, 5_401, 5_350),
            (NOW, 4_999, 5_350),
            (
                Clock {
                    boot: 2_000 * MS,
                    mono: 1_900 * MS,
                    wall: 6_500 * MS,
                },
                5_300,
                5_350,
            ),
        ] {
            let mut input = report(fields).unwrap();
            input.source = source * MS;
            assert!(
                input
                    .event(
                        START,
                        now,
                        750 * MS,
                        receipt * MS,
                        |_| Some(KEY),
                        |_, _| true
                    )
                    .is_none()
            );
        }
    }

    #[test]
    fn only_same_lifetime_caller_gets_the_outcome_citation() {
        let mut stamps = EventStamper::new(BOOT, HostId::from_bytes([2; 16]));
        let event = stamps.stamp(accepted(report(fields).unwrap())).unwrap();
        for actor in [KEY, ProcessKey::new(KEY.pid(), 860 * MS)] {
            let mut detector = NetworkDetector::new(BOOT);
            detector.observe_event(&event);
            let findings = detector.observe(&NetworkFact {
                at: MonoTime::from_nanos(950 * MS),
                wall: WallTime::from_unix_nanos(5_450 * MS),
                phase: NetPhase::Attempt,
                socket: Some(SocketKey {
                    netns: 2,
                    lifetime: 3,
                }),
                connection: Connection {
                    protocol: Protocol::Tcp,
                    direction: Some(Direction::Outbound),
                    local: None,
                    remote: Some("192.0.2.6:443".parse().unwrap()),
                },
                peer_source: None,
                process: Some(actor),
                actor: NetActor::Caller,
                cgroup: None,
                ifindex: None,
                started: None,
                errno: None,
                traffic: None,
            });
            let cites = &findings[0].evidence().citations;
            if actor == KEY {
                assert_eq!(cites.len(), 1);
                assert_eq!(cites[0].key, event.key());
                assert_eq!(cites[0].outcome, Some(Outcome::Failure));
            } else {
                assert!(cites.is_empty());
            }
        }
    }

    #[derive(Default)]
    struct Sink(Mutex<Vec<SensorEvent>>);

    impl EventSink for Sink {
        fn try_send(&self, event: SensorEvent) -> Result<(), SendError> {
            self.0.lock().unwrap().push(event);
            Ok(())
        }
    }

    #[test]
    fn opt_out_drops_in_flight_and_queued_events_and_needs_restart() {
        let off = Config::from_toml_str(DETECT).unwrap();
        assert!(Consent::startup(&off).is_none());
        let gate = Consent::startup(&opted_in()).unwrap();
        let sink = Sink::default();
        let counters = SensorCounters::new();
        let stop = StopSignal::new();
        let ctx = SensorContext::new(&sink, &counters, &stop);
        let mut stamps = EventStamper::new(BOOT, HostId::from_bytes([2; 16]));
        let event = accepted(report(fields).unwrap());
        let queued = stamps.stamp(event.clone()).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let mut consumer = gate.guard(Box::new(move |e: Event| tx.send(e.key()).unwrap()));
        consumer.consume_stamped(queued.clone(), None, &HealthFlags::default(), &mut stamps);
        assert_eq!(rx.try_recv().unwrap(), queued.key());
        watch(ctx, &gate, &AuthHealth::default(), || {
            assert!(gate.narrow(&off));
            Ok(Some(Some(event.clone())))
        })
        .unwrap();
        assert!(!gate.narrow(&opted_in()) && !gate.enabled());
        watch(ctx, &gate, &AuthHealth::default(), || {
            panic!("journal touched after opt-out")
        })
        .unwrap();
        consumer.consume(queued.clone());
        consumer.consume_stamped(queued, None, &HealthFlags::default(), &mut stamps);
        assert!(rx.try_recv().is_err());
        let mut ordinary = event;
        ordinary.payload = EventPayload::ProcessExit(syte_common::Exit::default());
        let ordinary = stamps.stamp(ordinary).unwrap();
        consumer.consume_stamped(ordinary.clone(), None, &HealthFlags::default(), &mut stamps);
        assert_eq!(rx.try_recv().unwrap(), ordinary.key());
        assert!(sink.0.lock().unwrap().is_empty());
    }

    #[test]
    fn full_queue_never_marks_a_verified_report_as_admitted() {
        struct Full;
        impl EventSink for Full {
            fn try_send(&self, _: SensorEvent) -> Result<(), SendError> {
                Err(SendError::Full)
            }
        }
        let gate = Consent::startup(&opted_in()).unwrap();
        let counters = SensorCounters::new();
        let stop = StopSignal::new();
        let health = AuthHealth::default();
        let ctx = SensorContext::new(&Full, &counters, &stop);
        let mut event = Some(accepted(report(fields).unwrap()));
        watch(ctx, &gate, &health, || {
            if let Some(event) = event.take() {
                return Ok(Some(Some(event)));
            }
            assert_eq!(health.status(0), AuthStatus::QueueFull);
            stop.request();
            Ok(None)
        })
        .unwrap();
        assert_eq!(health.status(0), AuthStatus::Stopped);
    }

    #[test]
    fn source_loss_is_reported_and_stop_does_not_read() {
        let gate = Consent::startup(&opted_in()).unwrap();
        let sink = Sink::default();
        let counters = SensorCounters::new();
        let stop = StopSignal::new();
        let ctx = SensorContext::new(&sink, &counters, &stop);
        let mut records = [
            None,
            Some(None),
            Some(Some(accepted(report(fields).unwrap()))),
        ]
        .into_iter();
        let health = AuthHealth::default();
        health.set(AuthStatus::Waiting);
        let result = watch(ctx, &gate, &health, || {
            if records.len() == 0 {
                assert!(matches!(health.status(0), AuthStatus::Admitted(t) if t > 0));
            } else {
                assert_eq!(health.status(0), AuthStatus::Waiting);
            }
            records.next().ok_or_else(unavailable)
        });
        assert_eq!(result, Err(unavailable()));
        assert_eq!(health.status(0), AuthStatus::Stopped);
        assert!(!gate.enabled());
        let counts = counters.status(gate.sensor(Arc::default(), Arc::default()).name().clone());
        assert_eq!(
            (counts.seen, counts.filtered, counts.sent, counts.dropped),
            (2, 1, 1, 0)
        );
        assert_eq!(sink.0.lock().unwrap().len(), 1);
        let active = Consent::startup(&opted_in()).unwrap();
        stop.request();
        watch(ctx, &active, &AuthHealth::default(), || {
            panic!("journal touched after stop")
        })
        .unwrap();
        active
            .sensor(Arc::default(), Arc::default())
            .run(ctx)
            .unwrap();
    }
}
