//! The IOC list loader (P3.3.7): the pack's lists from the verified pack,
//! the local `*.ioc.txt` lists from `rules.d`, built into one IOC set with
//! the engine's builder (OVERVIEW.md, "Loading detection content";
//! IOC-LISTS.md 2).
//!
//! Local lists go to the builder under their full path (the configured
//! directory is absolute), pack lists under their path relative to
//! `ioc/`, so a diagnostic of a pack list is the one whose path does not
//! start with `/`.

use syte_engine::ioc::limits::FILE_MAX_BYTES;
use syte_engine::ioc::{IocLoad, IocSetBuilder, parse_list};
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

#[cfg(test)]
mod tests;
