//! Helpers shared by the IOC tests. Indicators are generated: random
//! digests and documentation address ranges, never real indicators.
#![cfg(test)]
#![allow(dead_code, reason = "each test binary uses a subset of the helpers")]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use antimalware_engine::ioc::{Code, Diagnostic, IocLoad, IocSetBuilder, ParsedList, parse_list};
use antimalware_engine::rules::Source;

/// A valid local list header of `list_type`: lines 1 to 5. Entries
/// follow from line 6.
pub fn head(list_type: &str) -> String {
    format!(
        "#ioc-list 1\n#type: {list_type}\n#id: local-t\n#source: in-house\n#license: MIT OR Apache-2.0\n"
    )
}

/// The same header for a pack list with id `id` (its path is
/// `<id>.ioc.txt`).
pub fn pack_head(list_type: &str, id: &str) -> String {
    format!(
        "#ioc-list 1\n#type: {list_type}\n#id: {id}\n#source: in-house\n#license: MIT OR Apache-2.0\n"
    )
}

pub fn local(text: &str) -> ParsedList {
    parse_list(Source::Local, "t.ioc.txt", text.as_bytes())
}

/// The findings as (code, line, column); file-level findings at (0, 0).
pub fn findings(diags: &[Diagnostic]) -> Vec<(Code, u32, u32)> {
    diags
        .iter()
        .map(|d| {
            let (line, column) = d.position().map_or((0, 0), |p| (p.line(), p.column()));
            (d.code(), line, column)
        })
        .collect()
}

pub fn codes(list: &ParsedList) -> Vec<(Code, u32, u32)> {
    findings(list.diagnostics())
}

/// Builds a set from (source, path, text) files.
pub fn load(files: &[(Source, &str, &str)]) -> IocLoad {
    let mut builder = IocSetBuilder::new();
    for (source, path, text) in files {
        builder.add_file(*source, path, text.as_bytes());
    }
    builder.finish()
}

/// Deterministic pseudo-random digests (xorshift), distinct for distinct
/// seeds in practice.
pub fn digests(count: usize, seed: u64) -> Vec<[u8; 32]> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut next = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    (0..count)
        .map(|_| {
            let mut d = [0u8; 32];
            for chunk in d.chunks_mut(8) {
                chunk.copy_from_slice(&next().to_le_bytes());
            }
            d
        })
        .collect()
}

pub fn hex(digest: &[u8; 32]) -> String {
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// A list body of one digest per line.
pub fn hash_lines(digests: &[[u8; 32]]) -> String {
    let mut out = String::with_capacity(digests.len() * 65);
    for d in digests {
        out.push_str(&hex(d));
        out.push('\n');
    }
    out
}

/// A directory under the system temp dir, removed on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(name: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "antimalware-ioc-test-{}-{}-{name}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, content).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
