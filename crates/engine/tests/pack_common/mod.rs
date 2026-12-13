//! Helpers shared by the pack tests.
#![cfg(test)]
#![allow(dead_code, reason = "each test binary uses a subset of the helpers")]

use antimalware_common::Sha256;
use antimalware_engine::pack::{
    AgentVersion, Code, PackEntry, PackError, VerifiedPack, verify_pack,
};
use sha2::Digest;

/// The agent version the tests verify with.
pub fn agent() -> AgentVersion {
    AgentVersion::parse("1.0.0").unwrap()
}

/// The SHA-256 of `bytes` as the manifest writes it.
pub fn hex(bytes: &[u8]) -> String {
    Sha256::from_bytes(sha2::Sha256::digest(bytes).into()).to_string()
}

/// The inventory line of a file.
pub fn inventory_line(path: &str, bytes: &[u8]) -> String {
    format!("{} {} {path}", hex(bytes), bytes.len())
}

/// A small valid pack: lines 2 to 7 are the header, line 8 is blank, and
/// the inventory starts on line 9 with `fim/system.yaml`, then
/// `ioc/a.ioc.txt` on line 10. A `README.md` is in the root.
pub struct Pack {
    pub header: Vec<String>,
    pub files: Vec<(String, Vec<u8>)>,
    pub extra: Vec<(String, Option<Vec<u8>>)>,
}

impl Pack {
    pub fn new() -> Self {
        Self {
            header: [
                "pack: default",
                "version: 7",
                "min_agent: 1.0.0",
                "created: 2026-12-13",
                "format_ioc: 1",
                "format_fim: 1",
            ]
            .map(str::to_owned)
            .to_vec(),
            files: vec![
                ("fim/system.yaml".to_owned(), b"format: 1\n".to_vec()),
                ("ioc/a.ioc.txt".to_owned(), b"#ioc-list 1\n".to_vec()),
            ],
            extra: vec![("README.md".to_owned(), Some(b"# Pack\n".to_vec()))],
        }
    }

    /// Replaces the header line that starts with `key: `.
    pub fn set(mut self, key: &str, value: &str) -> Self {
        let prefix = format!("{key}: ");
        let line = format!("{key}: {value}");
        match self.header.iter_mut().find(|h| h.starts_with(&prefix)) {
            Some(h) => *h = line,
            None => self.header.push(line),
        }
        self
    }

    /// Removes the header line that starts with `key: `.
    pub fn unset(mut self, key: &str) -> Self {
        let prefix = format!("{key}: ");
        self.header.retain(|h| !h.starts_with(&prefix));
        self
    }

    pub fn file(mut self, path: &str, bytes: &[u8]) -> Self {
        self.files.push((path.to_owned(), bytes.to_vec()));
        self
    }

    pub fn entry(mut self, path: &str, bytes: Option<&[u8]>) -> Self {
        self.extra
            .push((path.to_owned(), bytes.map(<[u8]>::to_vec)));
        self
    }

    /// The manifest: magic line, header, a blank line, the inventory of
    /// `files` sorted by path.
    pub fn manifest(&self) -> String {
        let mut files: Vec<&(String, Vec<u8>)> = self.files.iter().collect();
        files.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let lines = files
            .iter()
            .map(|(path, bytes)| inventory_line(path, bytes));
        let mut text = "#pack-manifest 1\n".to_owned();
        for h in &self.header {
            text.push_str(&format!("#{h}\n"));
        }
        text.push('\n');
        for line in lines {
            text.push_str(&line);
            text.push('\n');
        }
        text
    }

    pub fn entries(&self) -> Vec<PackEntry<'_>> {
        self.files
            .iter()
            .map(|(path, bytes)| PackEntry {
                path,
                bytes: Some(bytes),
            })
            .chain(self.extra.iter().map(|(path, bytes)| PackEntry {
                path,
                bytes: bytes.as_deref(),
            }))
            .collect()
    }

    pub fn verify(&self) -> Result<VerifiedPack<'_>, PackError> {
        let manifest = self.manifest();
        verify_pack(Some(manifest.as_bytes()), &self.entries(), agent())
    }

    /// Verifies `manifest` against this pack's entries.
    pub fn verify_with<'a>(&'a self, manifest: &str) -> Result<VerifiedPack<'a>, PackError> {
        verify_pack(Some(manifest.as_bytes()), &self.entries(), agent())
    }
}

/// `text` with its line `number` (from 1) replaced by `line`, or removed
/// when `line` is `None`.
pub fn replace_line(text: &str, number: usize, line: Option<&str>) -> String {
    let mut lines: Vec<&str> = text.split('\n').collect();
    match line {
        Some(line) => lines[number - 1] = line,
        None => {
            lines.remove(number - 1);
        }
    }
    lines.join("\n")
}

/// `text` with `line` inserted as line `number`.
pub fn insert_line(text: &str, number: usize, line: &str) -> String {
    let mut lines: Vec<&str> = text.split('\n').collect();
    lines.insert(number - 1, line);
    lines.join("\n")
}

/// The findings as (code, line, column); (0, 0) without a position.
pub fn findings(result: Result<VerifiedPack<'_>, PackError>) -> Vec<(Code, u32, u32)> {
    let error = result.expect_err("the pack must be refused");
    error
        .diagnostics()
        .iter()
        .map(|d| {
            let (line, column) = d.position().map_or((0, 0), |p| (p.line(), p.column()));
            (d.code(), line, column)
        })
        .collect()
}
