//! Test-only minisign signer: runtime-generated Ed25519 keys through the
//! `openssl` command (3.0 or later), so no key is ever committed. Writes
//! minisign public keys and pre-hashed (`ED`) or legacy (`Ed`) signature
//! files. Shared by the tests of `antimalware-common` and
//! `antimalware-ctl` (`#[path]`).
#![cfg(test)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// A key pair in a private directory.
pub struct Signer {
    pem: PathBuf,
    dir: PathBuf,
    key_id: [u8; 8],
    public: Vec<u8>,
}

fn openssl(args: &[&str]) -> Vec<u8> {
    let out = Command::new("openssl").args(args).output().unwrap();
    assert!(
        out.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// Standard base64 with padding, as minisign writes it.
pub fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(
                    ALPHABET[usize::try_from((n >> (18 - 6 * i)) & 63).unwrap()],
                ));
            } else {
                out.push('=');
            }
        }
    }
    out
}

impl Signer {
    /// A new Ed25519 key with this minisign key id, its files in `dir`.
    pub fn new(dir: &Path, name: &str, key_id: [u8; 8]) -> Self {
        fs::create_dir_all(dir).unwrap();
        let pem = dir.join(format!("{name}-TEST-ONLY.pem"));
        let pem_text = pem.to_str().unwrap();
        openssl(&["genpkey", "-algorithm", "ed25519", "-out", pem_text]);
        let der = openssl(&["pkey", "-in", pem_text, "-pubout", "-outform", "DER"]);
        let public = der[der.len() - 32..].to_vec();
        Self {
            pem,
            dir: dir.to_path_buf(),
            key_id,
            public,
        }
    }

    /// The base64 line of the minisign public key.
    pub fn public_key(&self) -> String {
        base64(&[&b"Ed"[..], &self.key_id, &self.public].concat())
    }

    fn raw_sign(&self, message: &[u8]) -> Vec<u8> {
        let input = self.dir.join("to-sign");
        fs::write(&input, message).unwrap();
        let sig = openssl(&[
            "pkeyutl",
            "-sign",
            "-rawin",
            "-inkey",
            self.pem.to_str().unwrap(),
            "-in",
            input.to_str().unwrap(),
        ]);
        assert_eq!(sig.len(), 64);
        sig
    }

    /// A pre-hashed minisign signature file of `message`.
    pub fn sign(&self, message: &[u8]) -> String {
        let input = self.dir.join("to-hash");
        fs::write(&input, message).unwrap();
        let digest = openssl(&["dgst", "-blake2b512", "-binary", input.to_str().unwrap()]);
        self.signature(b"ED", &digest)
    }

    /// A legacy (not pre-hashed) minisign signature file of `message`.
    pub fn sign_legacy(&self, message: &[u8]) -> String {
        self.signature(b"Ed", message)
    }

    fn signature(&self, algorithm: &[u8; 2], signed: &[u8]) -> String {
        let sig = self.raw_sign(signed);
        // As sign-release.sh: minisign -t "$repo $tag $manifest".
        let comment = "example/repo v0.2.0 release-manifest.txt";
        let global = self.raw_sign(&[&sig[..], comment.as_bytes()].concat());
        format!(
            "untrusted comment: signature from a TEST-ONLY key\n{}\ntrusted comment: {comment}\n{}\n",
            base64(&[&algorithm[..], &self.key_id, &sig].concat()),
            base64(&global)
        )
    }
}
