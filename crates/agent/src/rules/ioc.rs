//! The IOC list loader (P3.3.7): the pack's lists from the verified pack,
//! the local `*.ioc.txt` lists from `rules.d`, built into one IOC set with
//! the engine's builder (OVERVIEW.md, "Loading detection content";
//! IOC-LISTS.md 2).
//!
//! Local lists go to the builder under their full path (the configured
//! directory is absolute), pack lists under their path relative to
//! `ioc/`, so a diagnostic of a pack list is the one whose path does not
//! start with `/`.

use std::time::{SystemTime, UNIX_EPOCH};

use syte_engine::ioc::limits::FILE_MAX_BYTES;
use syte_engine::ioc::{IocLoad, IocSet, IocSetBuilder, ListType, parse_list};
use syte_engine::pack::ContentKind;
use syte_engine::rules::Source;

use super::len;
use super::walk::{Bounds, Item, Want};

/// The bounds of the IOC walk of `rules.d`: no subdirectories, 8192
/// entries, 128 MiB (two lists of the largest size).
pub(crate) const LOCAL_BOUNDS: Bounds = Bounds {
    depth: 1,
    entries: 8192,
    total_bytes: 128 << 20,
    list_irregular: false,
};

/// The suffix of list files (IOC-LISTS.md 2.2).
pub(crate) const SUFFIX: &str = ContentKind::Ioc.suffix();

/// What the IOC walk of `rules.d` does with a name: lists are read up to
/// the list size limit; every other name is the rule walk's.
pub(crate) fn want(path: &str) -> Want {
    if !path.starts_with('.') && path.ends_with(SUFFIX) {
        Want::Read(len(FILE_MAX_BYTES))
    } else {
        Want::Hidden
    }
}

/// Whether a diagnostic's path is a pack list's (module docs).
pub(crate) fn in_pack(path: &str) -> bool {
    !path.starts_with('/')
}

/// The IOC set of one load and the entries of each list parsed, by path.
#[derive(Debug)]
pub(crate) struct Lists {
    /// The builder's result.
    pub load: IocLoad,
    /// Valid entries of each parsed list, by the path it was parsed under.
    pub entries: Vec<(Box<str>, usize)>,
}

impl Lists {
    /// The valid entries of the list parsed under `path`.
    pub fn entries_of(&self, path: &str) -> usize {
        self.entries
            .iter()
            .find(|(p, _)| **p == *path)
            .map_or(0, |(_, n)| *n)
    }
}

/// Lists parsed for one set: the pack's first (while the pack's bytes are
/// held), then the local ones.
#[derive(Debug, Default)]
pub(crate) struct Pending {
    builder: IocSetBuilder,
    entries: Vec<(Box<str>, usize)>,
}

impl Pending {
    /// Parses the pack's lists (path relative to `ioc/`, bytes). The
    /// result borrows nothing, so the pack's bytes can go before the local
    /// lists are read.
    pub fn pack<'a>(lists: impl IntoIterator<Item = (&'a str, &'a [u8])>) -> Self {
        let mut pending = Self::default();
        for (path, bytes) in lists {
            pending.add(Source::PackagedPack, path, bytes);
        }
        pending
    }

    fn add(&mut self, source: Source, path: &str, bytes: &[u8]) {
        let list = parse_list(source, path, bytes);
        self.entries.push((path.into(), list.len()));
        self.builder.add(list);
    }

    /// Parses one local list the walk of `local_dir` handed over and
    /// releases its bytes before the walk reads the next one (IOC-LISTS.md
    /// 6). Lists are parsed in the walk's order.
    pub fn local(&mut self, local_dir: &str, item: Item) {
        if let Some(bytes) = item.bytes {
            let dir = local_dir.trim_end_matches('/');
            self.add(Source::Local, &format!("{dir}/{}", item.path), &bytes);
        }
    }

    /// Builds the set from the lists parsed (IOC-LISTS.md 2.3). When the
    /// pack's lists fail, the set holds the local lists only, as a build
    /// without the pack would.
    pub fn finish(self) -> Lists {
        Lists {
            load: self.builder.finish(),
            entries: self.entries,
        }
    }
}

/// Advisory only: sample the published lists, not files or load times.
pub(super) fn ip_quality(set: &IocSet, now: SystemTime) -> [(&'static str, usize); 4] {
    let today = now
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|elapsed| days_before(1970) + elapsed.as_secs() / 86_400)
        .filter(|day| *day < days_before(10_000));
    let (mut lists, mut stale, mut future, mut undated) = (0, 0, 0, 0);
    for list in set.lists() {
        if list.source() != Source::Local || list.list_type() != ListType::Ip {
            continue;
        }
        lists += 1;
        match today.zip(list.date().and_then(generated_day)) {
            None => undated += 1,
            Some((now, date)) if date > now => future += 1,
            Some((now, date)) if now - date > 30 => stale += 1,
            Some(_) => {}
        }
    }
    [
        ("ioc.ip.local.lists", lists),
        ("ioc.ip.local.stale", stale),
        ("ioc.ip.local.future", future),
        ("ioc.ip.local.undated", undated),
    ]
}

/// Gregorian days before January 1 of a positive year.
fn days_before(year: u64) -> u64 {
    let y = year - 1;
    365 * y + y / 4 - y / 100 + y / 400
}

/// The loader checks YYYY-MM-DD and field ranges, not calendar validity.
fn generated_day(date: &str) -> Option<u64> {
    let (year, rest) = date.split_once('-')?;
    let (month, day) = rest.split_once('-')?;
    let year = year.parse::<u64>().ok()?;
    let month = month.parse::<usize>().ok()?.checked_sub(1)?;
    let day = day.parse::<u64>().ok()?;
    if !(1..=9999).contains(&year) {
        return None;
    }
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let feb = 28 + u64::from(leap);
    let months = [31, feb, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if day == 0 || day > *months.get(month)? {
        return None;
    }
    Some(days_before(year) + months[..month].iter().sum::<u64>() + day - 1)
}

#[cfg(test)]
mod tests;
