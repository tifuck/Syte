//! The IOC set: every loaded list in lookup structures, built under the
//! failure policy of IOC-LISTS.md 2.3, immutable once built.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use syte_common::Sha256;

use crate::ioc::diag::{Code, Diagnostic};
use crate::ioc::limits::{IP_ENTRIES_MAX, LABELS_MAX, LISTS_MAX, Limit, SHA256_ENTRIES_MAX};
use crate::ioc::parse::{
    Entries, ListInfo, NO_LABEL, Net, ParsedList, SUFFIX, mask4, mask6, parse_list,
};
use crate::rules::diag::excerpt;
use crate::rules::{Cidr, PackStatus, Source};

/// Generations handed out to sets: unique and increasing within the
/// process.
pub(super) static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

/// A matched entry's list and label, kept once per distinct pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Meta {
    list: u16,
    label: u32,
}

/// The networks of one prefix length, sorted, with their metadata.
#[derive(Debug, Default)]
struct PrefixTable<T> {
    prefix: u8,
    nets: Box<[T]>,
    meta: Box<[u32]>,
}

/// The loaded indicators. Immutable and `Send + Sync`: an update builds a
/// new set and the agent swaps it in whole (P6.7.3).
#[derive(Debug)]
pub struct IocSet {
    generation: u64,
    lists: Box<[ListInfo]>,
    labels: Box<[Box<str>]>,
    metas: Box<[Meta]>,
    digests: Box<[[u8; 32]]>,
    digest_meta: Box<[u32]>,
    v4: Box<[PrefixTable<u32>]>,
    v6: Box<[PrefixTable<u128>]>,
}

impl Default for IocSet {
    fn default() -> Self {
        Self::empty()
    }
}

/// A SHA-256 match: what an alert reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HashMatch<'a> {
    digest: Sha256,
    list: &'a ListInfo,
    label: Option<&'a str>,
}

impl<'a> HashMatch<'a> {
    /// The matched digest.
    pub const fn digest(&self) -> Sha256 {
        self.digest
    }

    /// The list of the entry that matched (IOC-LISTS.md 4.5 says which
    /// when several lists hold the digest).
    pub const fn list(&self) -> &'a ListInfo {
        self.list
    }

    /// The entry's label, if it has one.
    pub const fn label(&self) -> Option<&'a str> {
        self.label
    }
}

/// An IP match: the most specific network that contains the address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpMatch<'a> {
    network: Cidr,
    list: &'a ListInfo,
    label: Option<&'a str>,
}

impl<'a> IpMatch<'a> {
    /// The matched network; a single address is a /32 or /128 network.
    pub const fn network(&self) -> Cidr {
        self.network
    }

    /// The list of the entry that matched.
    pub const fn list(&self) -> &'a ListInfo {
        self.list
    }

    /// The entry's label, if it has one.
    pub const fn label(&self) -> Option<&'a str> {
        self.label
    }
}

impl IocSet {
    /// A set without lists, for an agent that has loaded none yet.
    pub fn empty() -> Self {
        Self {
            generation: NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
            lists: Box::default(),
            labels: Box::default(),
            metas: Box::default(),
            digests: Box::default(),
            digest_meta: Box::default(),
            v4: Box::default(),
            v6: Box::default(),
        }
    }

    /// The set's generation: unique and increasing within the process. A
    /// clean verdict quotes it; a newer set has a larger one.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// The loaded lists, in precedence order: local lists first (path
    /// order), then the pack's.
    pub fn lists(&self) -> &[ListInfo] {
        &self.lists
    }

    /// Distinct SHA-256 digests in the set.
    pub const fn sha256_len(&self) -> usize {
        self.digests.len()
    }

    /// Whether this list still owns a digest after precedence and deduplication.
    /// Linear in the retained digests; check at configuration time, not per file.
    pub fn has_sha256_for(&self, id: &str) -> bool {
        self.digest_meta
            .iter()
            .any(|&index| self.meta(index).is_some_and(|(list, _)| list.id() == id))
    }

    /// Distinct IP networks in the set.
    pub fn ip_len(&self) -> usize {
        let v4: usize = self.v4.iter().map(|t| t.nets.len()).sum();
        let v6: usize = self.v6.iter().map(|t| t.nets.len()).sum();
        v4 + v6
    }

    /// Heap bytes held by the lookup arrays and labels (not the list
    /// headers), for status reporting and the memory budget.
    pub fn memory_bytes(&self) -> usize {
        let tables4: usize = self.v4.iter().map(|t| t.nets.len() * 8).sum();
        let tables6: usize = self.v6.iter().map(|t| t.nets.len() * 20).sum();
        let labels: usize = self.labels.iter().map(|l| l.len() + 16).sum();
        self.digests.len() * 36 + self.metas.len() * size_of::<Meta>() + tables4 + tables6 + labels
    }

    fn meta(&self, index: u32) -> Option<(&ListInfo, Option<&str>)> {
        let meta = self.metas.get(usize::try_from(index).ok()?)?;
        let list = self.lists.get(usize::from(meta.list))?;
        let label = match meta.label {
            NO_LABEL => None,
            n => self.labels.get(usize::try_from(n).ok()?).map(AsRef::as_ref),
        };
        Some((list, label))
    }

    /// The entry for `digest`, if a loaded list has it. Binary search over
    /// a sorted array: no allocation.
    pub fn lookup_sha256(&self, digest: &Sha256) -> Option<HashMatch<'_>> {
        let index = self.digests.binary_search(digest.as_bytes()).ok()?;
        let (list, label) = self.meta(*self.digest_meta.get(index)?)?;
        Some(HashMatch {
            digest: *digest,
            list,
            label,
        })
    }

    /// The most specific network that contains `addr`, if any (RULES.md
    /// 5.7: an IPv4-mapped IPv6 address is looked up as IPv4). No
    /// allocation. `net.remote.ioc` is `lookup_ip(remote).is_some()`.
    pub fn lookup_ip(&self, addr: IpAddr) -> Option<IpMatch<'_>> {
        let addr = match addr {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(addr, IpAddr::V4),
            v4 @ IpAddr::V4(_) => v4,
        };
        let (prefix, meta, network) = match addr {
            IpAddr::V4(v4) => {
                let bits = u32::from(v4);
                self.v4.iter().find_map(|t| {
                    let net = bits & mask4(t.prefix);
                    let i = t.nets.binary_search(&net).ok()?;
                    Some((t.prefix, *t.meta.get(i)?, IpAddr::V4(net.into())))
                })?
            }
            IpAddr::V6(v6) => {
                let bits = u128::from(v6);
                self.v6.iter().find_map(|t| {
                    let net = bits & mask6(t.prefix);
                    let i = t.nets.binary_search(&net).ok()?;
                    Some((t.prefix, *t.meta.get(i)?, IpAddr::V6(net.into())))
                })?
            }
        };
        let (list, label) = self.meta(meta)?;
        Some(IpMatch {
            network: Cidr {
                addr: network,
                prefix,
            },
            list,
            label,
        })
    }
}

/// The result of [`IocSetBuilder::finish`]: the set and every finding.
#[derive(Debug)]
pub struct IocLoad {
    set: IocSet,
    diagnostics: Vec<Diagnostic>,
    pack: PackStatus,
    skipped: Vec<Box<str>>,
}

impl IocLoad {
    /// The built set.
    pub const fn set(&self) -> &IocSet {
        &self.set
    }

    /// The built set, to swap in.
    pub fn into_set(self) -> IocSet {
        self.set
    }

    /// Every finding of every file, in load order (pack, then local).
    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    /// Whether the pack's lists loaded. On [`PackStatus::Failed`] the
    /// caller keeps the previous set or rolls the update back, and raises
    /// a critical health alert (IOC-LISTS.md 2.3).
    pub const fn pack(&self) -> PackStatus {
        self.pack
    }

    /// The paths of local files skipped because of an error (each one is
    /// a health alert).
    pub fn skipped_files(&self) -> &[Box<str>] {
        &self.skipped
    }
}

/// Builds an [`IocSet`] from list files, one at a time, so the caller
/// holds one file's bytes at once. The failure policy is applied in
/// [`finish`](Self::finish).
#[derive(Debug, Default)]
pub struct IocSetBuilder {
    lists: Vec<ParsedList>,
    diagnostics: Vec<Diagnostic>,
}

/// Whether a path is one the loader reads: no hidden component and the
/// `.ioc.txt` suffix (IOC-LISTS.md 2.2).
fn wanted(path: &str) -> bool {
    path.ends_with(SUFFIX) && !path.split('/').any(|part| part.starts_with('.'))
}

/// Running totals checked against the global limits.
#[derive(Default)]
struct Totals {
    lists: usize,
    sha256: usize,
    ip: usize,
    labels: HashSet<Box<str>>,
}

impl Totals {
    /// The first limit the totals would exceed with `list` added.
    fn exceeded(&self, list: &ParsedList) -> Option<Limit> {
        let (sha256, ip) = match &list.entries {
            Entries::Sha256(v) => (v.len(), 0),
            Entries::Ip(v) => (0, v.len()),
            Entries::None => (0, 0),
        };
        let new_labels = list
            .labels
            .iter()
            .filter(|l| !self.labels.contains(*l))
            .count();
        if self.lists + 1 > LISTS_MAX {
            Some(Limit::Lists)
        } else if self.sha256 + sha256 > SHA256_ENTRIES_MAX {
            Some(Limit::Sha256Entries)
        } else if self.ip + ip > IP_ENTRIES_MAX {
            Some(Limit::IpEntries)
        } else if self.labels.len() + new_labels > LABELS_MAX {
            Some(Limit::Labels)
        } else {
            None
        }
    }

    fn add(&mut self, list: &ParsedList) {
        self.lists += 1;
        match &list.entries {
            Entries::Sha256(v) => self.sha256 += v.len(),
            Entries::Ip(v) => self.ip += v.len(),
            Entries::None => {}
        }
        self.labels.extend(list.labels.iter().cloned());
    }
}

fn file_finding(path: &str, id: Option<&str>, code: Code, message: String) -> Diagnostic {
    Diagnostic::whole_file(code, path, id, message)
}

fn limit_message(limit: Limit, what: &str) -> String {
    format!(
        "{what} over the limit `{}` ({})",
        limit.name(),
        limit.value()
    )
}

impl IocSetBuilder {
    /// A builder without lists.
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses one file and keeps it for [`finish`](Self::finish). Files
    /// without the `.ioc.txt` suffix or with a hidden path component are
    /// ignored (`false`); a local path inside a subdirectory is skipped
    /// with I101. The caller has already skipped symlinks and other
    /// non-regular files (reporting them with I101).
    pub fn add_file(&mut self, source: Source, path: &str, bytes: &[u8]) -> bool {
        if !wanted(path) {
            return false;
        }
        if source == Source::Local && path.contains('/') {
            self.diagnostics.push(file_finding(
                path,
                None,
                Code::I101,
                "directories inside `rules.d` are not read".to_owned(),
            ));
            return true;
        }
        self.add(parse_list(source, path, bytes));
        true
    }

    /// Keeps a list parsed by [`parse_list`].
    pub fn add(&mut self, list: ParsedList) {
        self.lists.push(list);
    }

    /// Applies the failure policy (IOC-LISTS.md 2.3) and builds the set.
    ///
    /// The lists of the updated pack are used if any was added, else those
    /// of the packaged pack. The pack loads all or nothing; local lists
    /// load one by one in path order, and a local list with an error, a
    /// duplicate id or a total over its limit is skipped.
    pub fn finish(self) -> IocLoad {
        let has_update = self.lists.iter().any(|l| l.source == Source::UpdatedPack);
        let pack_source = if has_update {
            Source::UpdatedPack
        } else {
            Source::PackagedPack
        };
        let (mut pack, mut local): (Vec<ParsedList>, Vec<ParsedList>) = self
            .lists
            .into_iter()
            .filter(|l| l.source == pack_source || l.source == Source::Local)
            .partition(|l| l.source == pack_source);
        pack.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
        local.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));

        let mut diagnostics = self.diagnostics;
        let mut ids: HashSet<Box<str>> = HashSet::new();

        // The pack: all or nothing.
        let mut pack_failed = pack.iter().any(ParsedList::has_errors);
        if !pack_failed {
            let mut totals = Totals::default();
            let mut extra = Vec::new();
            for list in &pack {
                let id = list.info.as_ref().map_or("", ListInfo::id);
                if !ids.insert(id.into()) {
                    extra.push(file_finding(
                        &list.path,
                        Some(id),
                        Code::I014,
                        format!("duplicate list id {} in the pack", excerpt(id)),
                    ));
                    pack_failed = true;
                }
                if let Some(limit) = totals.exceeded(list) {
                    extra.push(file_finding(
                        &list.path,
                        Some(id),
                        Code::I015,
                        limit_message(limit, "the pack is"),
                    ));
                    pack_failed = true;
                    break;
                }
                totals.add(list);
            }
            for finding in extra {
                if let Some(list) = pack.iter_mut().find(|l| *l.path == *finding.path()) {
                    list.push(finding);
                }
            }
        }
        let status = match (pack.is_empty(), pack_failed) {
            (true, _) => PackStatus::Absent,
            (false, false) => PackStatus::Loaded,
            (false, true) => PackStatus::Failed,
        };
        for list in &mut pack {
            diagnostics.extend(list.take_diagnostics());
        }
        if pack_failed {
            pack.clear();
            ids.clear();
        }

        // Local lists, each on its own, in path order.
        let mut skipped = Vec::new();
        let mut accepted = Vec::new();
        let mut totals = Totals::default();
        for list in &pack {
            totals.add(list);
        }
        for (index, list) in local.iter_mut().enumerate() {
            diagnostics.extend(list.take_diagnostics());
            let id = list.info.as_ref().map(ListInfo::id);
            let problem = match id {
                None => Some(None),
                Some(id) if ids.contains(id) => Some(Some((
                    Code::I014,
                    format!(
                        "duplicate list id {}: ids are unique across all sources",
                        excerpt(id)
                    ),
                ))),
                Some(_) => totals
                    .exceeded(list)
                    .map(|limit| Some((Code::I015, limit_message(limit, "the loaded lists are")))),
            };
            match problem {
                None => {
                    totals.add(list);
                    ids.insert(id.unwrap_or_default().into());
                    accepted.push(index);
                }
                Some(finding) => {
                    if let Some((code, message)) = finding {
                        diagnostics.push(file_finding(&list.path, id, code, message));
                    }
                    skipped.push(list.path.clone());
                }
            }
        }

        // Precedence order: local lists first, then the pack's.
        let mut local_kept: Vec<ParsedList> = Vec::with_capacity(accepted.len());
        for (index, list) in local.into_iter().enumerate() {
            if accepted.contains(&index) {
                local_kept.push(list);
            }
        }
        let lists: Vec<ParsedList> = local_kept.into_iter().chain(pack).collect();
        IocLoad {
            set: build(lists),
            diagnostics,
            pack: status,
            skipped,
        }
    }
}

/// Builds the lookup structures from lists in precedence order. Every list
/// is valid and within the totals.
fn build(lists: Vec<ParsedList>) -> IocSet {
    let mut infos = Vec::with_capacity(lists.len());
    let mut labels: Vec<Box<str>> = Vec::new();
    let mut label_index: HashMap<Box<str>, u32> = HashMap::new();
    let mut metas: Vec<Meta> = Vec::new();
    let mut meta_index: HashMap<Meta, u32> = HashMap::new();
    let mut hashes: Vec<([u8; 32], u32)> = Vec::new();
    let mut v4: Vec<(u8, u32, u32)> = Vec::new();
    let mut v6: Vec<(u8, u128, u32)> = Vec::new();

    for (list_index, list) in lists.into_iter().enumerate() {
        let (Some(info), Ok(list_index)) = (list.info, u16::try_from(list_index)) else {
            continue;
        };
        infos.push(info);
        // This list's label indexes into the set's.
        let local: Vec<u32> = list
            .labels
            .into_iter()
            .map(|label| {
                let next = u32::try_from(labels.len()).unwrap_or(NO_LABEL);
                *label_index.entry(label.clone()).or_insert_with(|| {
                    labels.push(label);
                    next
                })
            })
            .collect();
        let mut meta_of = |label: u32| {
            let label = match label {
                NO_LABEL => NO_LABEL,
                n => usize::try_from(n)
                    .ok()
                    .and_then(|n| local.get(n).copied())
                    .unwrap_or(NO_LABEL),
            };
            let meta = Meta {
                list: list_index,
                label,
            };
            let next = u32::try_from(metas.len()).unwrap_or(u32::MAX);
            *meta_index.entry(meta).or_insert_with(|| {
                metas.push(meta);
                next
            })
        };
        match list.entries {
            Entries::Sha256(entries) => {
                hashes.extend(entries.iter().map(|e| (e.digest, meta_of(e.label))));
            }
            Entries::Ip(entries) => {
                for e in &entries {
                    match e.net {
                        Net::V4(net, prefix) => v4.push((prefix, net, meta_of(e.label))),
                        Net::V6(net, prefix) => v6.push((prefix, net, meta_of(e.label))),
                    }
                }
            }
            Entries::None => {}
        }
    }

    // A stable sort keeps the entry of the highest-precedence list first.
    hashes.sort_by_key(|h| h.0);
    hashes.dedup_by(|later, first| later.0 == first.0);
    let digests: Box<[[u8; 32]]> = hashes.iter().map(|h| h.0).collect();
    let digest_meta: Box<[u32]> = hashes.iter().map(|h| h.1).collect();
    drop(hashes);

    IocSet {
        generation: NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
        lists: infos.into(),
        labels: labels.into(),
        metas: metas.into(),
        digests,
        digest_meta,
        v4: tables(v4),
        v6: tables(v6),
    }
}

/// One table per prefix length, longest prefix first, each sorted by
/// network with duplicates (equal network, lower precedence) removed.
fn tables<T: Ord + Copy + Default>(mut nets: Vec<(u8, T, u32)>) -> Box<[PrefixTable<T>]> {
    nets.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    nets.dedup_by(|later, first| later.0 == first.0 && later.1 == first.1);
    nets.chunk_by(|a, b| a.0 == b.0)
        .map(|group| PrefixTable {
            prefix: group.first().map_or(0, |g| g.0),
            nets: group.iter().map(|g| g.1).collect(),
            meta: group.iter().map(|g| g.2).collect(),
        })
        .collect()
}

#[test]
fn only_retained_digests_count_for_a_list() {
    let mut builder = IocSetBuilder::new();
    let digest = "ab".repeat(32);
    for (id, body) in [
        ("local-a", &digest[..]),
        ("local-b", &digest[..]),
        ("local-c", ""),
    ] {
        let text = format!(
            "#ioc-list 1\n#type: sha256\n#id: {id}\n#source: in-house\n\
             #license: MIT OR Apache-2.0\n{body}\n"
        );
        builder.add_file(Source::Local, &format!("{id}.ioc.txt"), text.as_bytes());
    }
    let set = builder.finish().into_set();
    assert_eq!(set.lists().len(), 3);
    assert_eq!(set.sha256_len(), 1);
    assert!(set.has_sha256_for("local-a"));
    assert!(!set.has_sha256_for("local-b"));
    assert!(!set.has_sha256_for("local-c"));
    assert!(!set.has_sha256_for("local-unknown"));
}
