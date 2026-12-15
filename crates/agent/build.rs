//! Embeds the exec-sensor eBPF object (P1.3.1) when the build names one.
//!
//! - `ANTIMALWARE_EXEC_SENSOR_OBJECT`: path of the object built by
//!   `scripts/ebpf-build.sh exec-sensor`.
//! - `ANTIMALWARE_EXEC_SENSOR_SHA256`: its expected SHA-256, recorded when
//!   the object was built and verified.
//!
//! Both set: the object must have that digest and be an eBPF ELF object,
//! or the build fails; it is copied to `OUT_DIR` and the `sensors` module
//! embeds it (cfg `exec_sensor_object`). Neither set: no process sensor in
//! this build, and the agent says so. One without the other fails. No
//! digest or path is built into the source.
//!
//! With the `require-exec-sensor` feature (packaging builds) neither set
//! fails too, and so does the `test-hooks` feature.

use std::env;
use std::fs;
use std::path::PathBuf;

use sha2::{Digest, Sha256};

const OBJECT: &str = "ANTIMALWARE_EXEC_SENSOR_OBJECT";
const DIGEST: &str = "ANTIMALWARE_EXEC_SENSOR_SHA256";

/// `EM_BPF` (include/uapi/linux/elf-em.h), little-endian in `e_machine`.
const EM_BPF: [u8; 2] = [247, 0];

fn main() -> Result<(), String> {
    println!("cargo:rerun-if-env-changed={OBJECT}");
    println!("cargo:rerun-if-env-changed={DIGEST}");
    println!("cargo:rustc-check-cfg=cfg(exec_sensor_object)");
    let required = env::var_os("CARGO_FEATURE_REQUIRE_EXEC_SENSOR").is_some();
    if required && env::var_os("CARGO_FEATURE_TEST_HOOKS").is_some() {
        return Err("require-exec-sensor cannot be combined with test-hooks".to_owned());
    }
    let (path, want) = match (env::var_os(OBJECT), env::var(DIGEST)) {
        (None, Err(_)) if required => {
            return Err(format!("require-exec-sensor: set {OBJECT} and {DIGEST}"));
        }
        (None, Err(_)) => return Ok(()),
        (Some(path), Ok(want)) => (PathBuf::from(path), want.trim().to_ascii_lowercase()),
        _ => return Err(format!("set both {OBJECT} and {DIGEST}, or neither")),
    };
    if want.len() != 64 || !want.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("{DIGEST} is not a SHA-256 in hex"));
    }
    println!("cargo:rerun-if-changed={}", path.display());
    let bytes = fs::read(&path).map_err(|e| format!("{OBJECT}: cannot read: {e}"))?;
    let got: String = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if got != want {
        return Err(format!("{OBJECT}: SHA-256 {got}, expected {want}"));
    }
    // ELF magic, 64-bit (EI_CLASS 2), little-endian (EI_DATA 1), EM_BPF.
    if !bytes.starts_with(b"\x7fELF\x02\x01") || bytes.get(18..20) != Some(&EM_BPF[..]) {
        return Err(format!(
            "{OBJECT}: not a little-endian 64-bit eBPF ELF object"
        ));
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").ok_or("OUT_DIR not set")?).join("exec-sensor.o");
    fs::write(&out, &bytes).map_err(|e| format!("cannot write {}: {e}", out.display()))?;
    println!("cargo:rustc-cfg=exec_sensor_object");
    println!("cargo:rustc-env=ANTIMALWARE_EXEC_SENSOR_SHA256={got}");
    Ok(())
}
