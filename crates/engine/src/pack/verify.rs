//! Pack verification (PACKS.md 5.4, 7.4): the manifest against the
//! entries the loader read, and the verified pack it gives.

use std::collections::HashMap;

use antimalware_common::Sha256;
use sha2::Digest;

use crate::pack::diag::{Code, Diagnostics, PackError, excerpt};
use crate::pack::manifest::{ContentKind, MANIFEST_NAME, Manifest, SIGNATURE_NAME, parse};
use crate::pack::version::{AgentVersion, PackRecord};
use crate::rules::{Position, RuleFile, Source};

/// One entry under the pack root, as the loader found it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackEntry<'a> {
    /// The path relative to the pack root, components separated by `/`.
    pub path: &'a str,
    /// The content of a regular file; `None` for anything else (symlink,
    /// device, FIFO, socket, a directory too deep).
    pub bytes: Option<&'a [u8]>,
}

/// A content file of a verified pack: listed in the inventory, with the
/// listed size and SHA-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackFile<'a> {
    kind: ContentKind,
    path: &'a str,
    bytes: &'a [u8],
}

impl<'a> PackFile<'a> {
    /// The content kind.
    pub const fn kind(&self) -> ContentKind {
        self.kind
    }

    /// The path relative to the pack root, for example
    /// `fim/system.yaml`.
    pub const fn path(&self) -> &'a str {
        self.path
    }

    /// The path relative to the kind's directory, for example
    /// `system.yaml`: what the kind's parser takes.
    pub fn relative_path(&self) -> &'a str {
        self.path
            .split_once('/')
            .map_or(self.path, |(_, rest)| rest)
    }

    /// The file's bytes.
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

/// A pack whose manifest is valid and whose files are exactly the listed
/// ones. Its content still goes through each format's parser (PACKS.md
/// 8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPack<'a> {
    manifest: Manifest,
    digest: Sha256,
    files: Vec<PackFile<'a>>,
}

impl<'a> VerifiedPack<'a> {
    /// The manifest's header.
    pub const fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// The SHA-256 of the manifest's exact bytes.
    pub const fn digest(&self) -> Sha256 {
        self.digest
    }

    /// The content files, in inventory order (byte order of their paths).
    pub fn files(&self) -> &[PackFile<'a>] {
        &self.files
    }

    /// The content files of one kind, in inventory order.
    pub fn files_of(&self, kind: ContentKind) -> impl Iterator<Item = &PackFile<'a>> {
        self.files.iter().filter(move |f| f.kind == kind)
    }

    /// The behavior files as input for
    /// [`load_rule_set`](crate::rules::load_rule_set): paths relative to
    /// `behavior/` and `source`, which is
    /// [`Source::PackagedPack`] or [`Source::UpdatedPack`] for the pack
    /// this is.
    pub fn rule_files(&self, source: Source) -> Vec<RuleFile<'a>> {
        self.files_of(ContentKind::Behavior)
            .map(|file| RuleFile {
                source,
                path: file.relative_path(),
                bytes: file.bytes,
            })
            .collect()
    }

    /// The pack's record for [`decide`](crate::pack::decide).
    pub fn record(&self) -> PackRecord {
        PackRecord::from_parts(self.manifest.pack(), self.manifest.version(), self.digest)
    }
}

/// Whether an unlisted entry belongs in a pack: the manifest and its
/// signature in the root, or a documentation file (PACKS.md 2.3).
fn allowed_unlisted(path: &str) -> bool {
    let documentation = path.ends_with(".md") && !path.split('/').any(|part| part.starts_with('.'));
    documentation || path == MANIFEST_NAME || path == SIGNATURE_NAME
}

/// Verifies a pack: the manifest's exact bytes (`None` when the pack has
/// none) against the entries the loader read, for an agent of version
/// `agent` (PACKS.md 5.4).
///
/// Returns a verified pack or every finding, never part of a pack. Pure
/// and bounded: the manifest's size is checked before it is read, each
/// listed file is hashed at most once and only when its size matches, and
/// unlisted files are never hashed. Work is linear in the manifest's bytes,
/// the entries and the listed files' bytes.
pub fn verify_pack<'a>(
    manifest: Option<&[u8]>,
    entries: &[PackEntry<'a>],
    agent: AgentVersion,
) -> Result<VerifiedPack<'a>, PackError> {
    let mut diags = Diagnostics::default();
    let Some(bytes) = manifest else {
        diags.push(
            Code::P001,
            MANIFEST_NAME,
            None,
            format!("the pack has no `{MANIFEST_NAME}` in its root"),
        );
        return Err(PackError::new(diags));
    };
    let Some(parsed) = parse(bytes, agent, &mut diags) else {
        return Err(PackError::new(diags));
    };

    let mut by_path: HashMap<&str, &PackEntry<'a>> = HashMap::with_capacity(entries.len());
    for entry in entries {
        if by_path.insert(entry.path, entry).is_some() {
            diags.push(
                Code::P015,
                entry.path,
                None,
                "the entry was given twice".to_owned(),
            );
        }
    }

    let mut files = Vec::with_capacity(parsed.items.len());
    for item in &parsed.items {
        let Some(entry) = by_path.get(item.path) else {
            diags.push(
                Code::P014,
                MANIFEST_NAME,
                Some(Position::new(item.line, item.path_column)),
                format!("{} is listed but not in the pack", excerpt(item.path)),
            );
            continue;
        };
        // An entry that is not a regular file is reported below.
        let Some(content) = entry.bytes else {
            continue;
        };
        let size = u64::try_from(content.len()).unwrap_or(u64::MAX);
        if size != item.size {
            diags.push(
                Code::P016,
                MANIFEST_NAME,
                Some(Position::new(item.line, item.size_column)),
                format!(
                    "{} is {size} bytes; the inventory says {}",
                    excerpt(item.path),
                    item.size
                ),
            );
            continue;
        }
        let digest: [u8; 32] = sha2::Sha256::digest(content).into();
        if digest != item.digest {
            diags.push(
                Code::P017,
                MANIFEST_NAME,
                Some(Position::new(item.line, 1)),
                format!(
                    "{} has SHA-256 {}; the inventory says {}",
                    excerpt(item.path),
                    Sha256::from_bytes(digest),
                    Sha256::from_bytes(item.digest)
                ),
            );
            continue;
        }
        files.push(PackFile {
            kind: item.kind,
            path: entry.path,
            bytes: content,
        });
    }

    for entry in entries {
        if entry.bytes.is_none() {
            diags.push(
                Code::P015,
                entry.path,
                None,
                "not a regular file: a pack holds regular files only".to_owned(),
            );
        } else if !parsed.listed.contains(entry.path) && !allowed_unlisted(entry.path) {
            diags.push(
                Code::P015,
                entry.path,
                None,
                "not in the inventory and not a documentation file".to_owned(),
            );
        }
    }

    match parsed.manifest {
        Some(manifest) if diags.errors() == 0 => Ok(VerifiedPack {
            manifest,
            digest: Sha256::from_bytes(sha2::Sha256::digest(bytes).into()),
            files,
        }),
        _ => Err(PackError::new(diags)),
    }
}
