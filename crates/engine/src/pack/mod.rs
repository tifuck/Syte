//! Detection content packs (PACKS.md, P3.5.6): the manifest, verification
//! of a pack against it, and the replace-or-refuse decision between packs.
//!
//! A pack is a trust boundary: nothing in it is parsed before
//! [`verify_pack`] accepts the manifest and every file. The function is
//! pure: the loader reads the manifest's bytes and the pack's entries and
//! passes them in; the result is a [`VerifiedPack`] whose files go to the
//! content parsers ([`VerifiedPack::rule_files`] for
//! [`load_rule_set`](crate::rules::load_rule_set),
//! [`VerifiedPack::files_of`] for the IOC and watchlist loaders), or a
//! [`PackError`] with every finding. [`decide`] then says whether the
//! verified pack may replace the active one.
//!
//! ```
//! use antimalware_common::Sha256;
//! use antimalware_engine::pack::{AgentVersion, ContentKind, PackEntry, verify_pack};
//! use sha2::Digest;
//!
//! let list: &[u8] = b"format: 1\n";
//! let digest = Sha256::from_bytes(sha2::Sha256::digest(list).into());
//! let manifest = format!(
//!     "#pack-manifest 1\n#pack: default\n#version: 1\n#min_agent: 0.0.0\n\
//!      #created: 2026-12-13\n#format_fim: 1\n\n{digest} {} fim/demo.yaml\n",
//!     list.len()
//! );
//! let entries = [
//!     PackEntry { path: "README.md", bytes: Some(b"# Demo\n") },
//!     PackEntry { path: "fim/demo.yaml", bytes: Some(list) },
//! ];
//! let agent = AgentVersion::parse("0.1.0").unwrap();
//! let pack = verify_pack(Some(manifest.as_bytes()), &entries, agent).unwrap();
//! assert_eq!(pack.manifest().version(), 1);
//! let fim: Vec<_> = pack.files_of(ContentKind::Fim).map(|f| f.relative_path()).collect();
//! assert_eq!(fim, ["demo.yaml"]);
//! ```

mod diag;
pub mod limits;
mod manifest;
mod verify;
mod version;

pub use diag::{Code, Diagnostic, PackError};
pub use manifest::{ContentKind, MANIFEST_NAME, Manifest, SIGNATURE_NAME};
pub use verify::{PackEntry, PackFile, VerifiedPack, verify_pack};
pub use version::{AgentVersion, Decision, PackRecord, Refusal, Request, decide};
