//! Target selection (YARA.md section 4): what a file is, from its first
//! bytes and its name.

use std::path::Path;

/// What a file is, for target selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContentType {
    /// ELF: an executable, shared library, object or kernel module.
    Elf,
    /// Audio, image or video, by magic number.
    Media,
    /// A script: `#!` first, or a script name suffix.
    Script,
    /// Anything else.
    Other,
}

impl ContentType {
    /// Whether files of this type are scanned.
    pub const fn is_target(self) -> bool {
        matches!(self, Self::Elf | Self::Script)
    }
}

/// Media magic numbers: (offset, bytes).
const MEDIA_MAGIC: &[(usize, &[u8])] = &[
    (0, b"\xFF\xD8\xFF"),      // JPEG
    (0, b"\x89PNG\r\n\x1A\n"), // PNG
    (0, b"GIF8"),              // GIF
    (0, b"RIFF"),              // WAV, AVI, WebP
    (4, b"ftyp"),              // ISO base media: MP4, MOV, HEIC
    (0, b"\x1A\x45\xDF\xA3"),  // Matroska, WebM
    (0, b"ID3"),               // MP3 with an ID3 tag
    (0, b"OggS"),              // Ogg
    (0, b"fLaC"),              // FLAC
];

/// Script and script-library name suffixes, lowercase, without the dot.
const SCRIPT_SUFFIXES: &[&str] = &[
    "sh", "bash", "zsh", "ksh", "csh", "fish", "py", "pyw", "pl", "pm", "rb", "php", "phtml", "js",
    "mjs", "cjs", "lua", "tcl", "awk", "ps1",
];

/// The content type of a file from `head`, its first bytes (up to
/// [`HEAD_BYTES`](crate::yara::limits::HEAD_BYTES)), and its path: ELF
/// magic, then media magic, then `#!`, then the name suffix without ASCII
/// case (YARA.md section 4).
pub fn content_type(path: &Path, head: &[u8]) -> ContentType {
    if head.starts_with(b"\x7FELF") {
        return ContentType::Elf;
    }
    let at = |offset: usize, magic: &[u8]| head.get(offset..).is_some_and(|h| h.starts_with(magic));
    if MEDIA_MAGIC.iter().any(|&(offset, magic)| at(offset, magic)) {
        return ContentType::Media;
    }
    if head.starts_with(b"#!") {
        return ContentType::Script;
    }
    let script_name = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| SCRIPT_SUFFIXES.iter().any(|s| s.eq_ignore_ascii_case(e)));
    if script_name {
        ContentType::Script
    } else {
        ContentType::Other
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(name: &str, head: &[u8]) -> ContentType {
        content_type(Path::new(name), head)
    }

    #[test]
    fn elf_and_scripts_are_targets() {
        assert_eq!(of("/usr/bin/x", b"\x7FELF\x02\x01\x01"), ContentType::Elf);
        assert_eq!(of("/root/run.txt", b"#!/bin/sh\n"), ContentType::Script);
        assert_eq!(of("/root/a.PY", b"import os"), ContentType::Script);
        for suffix in SCRIPT_SUFFIXES {
            assert_eq!(of(&format!("/root/x.{suffix}"), b""), ContentType::Script);
        }
        assert!(ContentType::Elf.is_target());
        assert!(ContentType::Script.is_target());
    }

    #[test]
    fn media_wins_over_a_script_name() {
        let heads: [&[u8]; 9] = [
            b"\xFF\xD8\xFF\xE0",
            b"\x89PNG\r\n\x1A\n",
            b"GIF89a",
            b"RIFF\0\0\0\0WAVE",
            b"\0\0\0\x18ftypmp42",
            b"\x1A\x45\xDF\xA3",
            b"ID3\x03",
            b"OggS\0",
            b"fLaC",
        ];
        for head in heads {
            assert_eq!(of("/root/x.sh", head), ContentType::Media, "{head:?}");
        }
        assert!(!ContentType::Media.is_target());
    }

    #[test]
    fn anything_else_is_other() {
        assert_eq!(of("/root/notes.txt", b"hello"), ContentType::Other);
        assert_eq!(of("/root/.bashrc", b"alias x=y"), ContentType::Other);
        assert_eq!(of("/root/x", b""), ContentType::Other);
        // A magic too short to tell.
        assert_eq!(of("/root/x", b"\x7FEL"), ContentType::Other);
        assert_eq!(of("/root/x", b"\0\0\0\x18fty"), ContentType::Other);
        assert_eq!(of("/root/x.sh.gz", b"\x1F\x8B"), ContentType::Other);
        assert!(!ContentType::Other.is_target());
    }
}
