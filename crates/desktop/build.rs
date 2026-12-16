//! Seal the product UI into one UTF-8 document. No runtime resource paths.

use std::env;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

// CSP uses base64, not hex. The 32-byte digest always needs one '='.
fn hash(source: &str) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::with_capacity(44);
    let mut bits = 0_usize;
    let mut count = 0;
    for byte in Sha256::digest(source.as_bytes()) {
        bits = (bits << 8) | usize::from(byte);
        count += 8;
        while count >= 6 {
            count -= 6;
            encoded.push(char::from(TABLE[(bits >> count) & 63]));
        }
    }
    encoded.push(char::from(TABLE[(bits << (6 - count)) & 63]));
    encoded.push('=');
    encoded
}

fn read(path: &Path) -> Result<String> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(format!("not a regular UI file: {}", path.display()).into());
    }
    let text = fs::read_to_string(path)?;
    if text.contains('\0') {
        return Err("NUL in UI source".into());
    }
    // Hash exactly the characters the HTML parser sees.
    Ok(text.replace("\r\n", "\n").replace('\r', "\n"))
}

fn bundle(paths: &[PathBuf], extension: &str) -> Result<String> {
    let mut source = String::new();
    for path in paths {
        if path.extension().is_some_and(|ext| ext == extension) {
            let text = read(path)?;
            let lower = text.to_ascii_lowercase();
            if lower.contains("</script") || lower.contains("</style") {
                return Err(format!("closing tag in {}", path.display()).into());
            }
            source.push_str(&text);
            source.push('\n');
        }
    }
    if source.trim().is_empty() {
        return Err(format!("missing UI .{extension} resources").into());
    }
    Ok(source)
}

fn main() -> Result<()> {
    println!("cargo:rerun-if-changed=ui");
    let template = read(Path::new("ui/index.html"))?;
    let mut paths = fs::read_dir("ui")?
        .map(|entry| entry.map(|file| file.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.sort();
    let css = bundle(&paths, "css")?;
    let js = bundle(&paths, "js")?;
    let policy = format!(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; \
         base-uri 'none'; form-action 'none'; connect-src 'none'; object-src 'none'; \
         frame-src 'none'; script-src 'sha256-{}'; style-src 'sha256-{}'\">",
        hash(&js),
        hash(&css),
    );
    for marker in ["<head>", "<!--STYLE-->", "<!--SCRIPTS-->"] {
        if template.matches(marker).count() != 1 {
            return Err(format!("expected exactly one {marker} in ui/index.html").into());
        }
    }
    let (prefix, head) = template.split_once("<head>").ok_or("missing head")?;
    let (before, rest) = head
        .split_once("<!--STYLE-->")
        .ok_or("missing style slot")?;
    let (between, after) = rest
        .split_once("<!--SCRIPTS-->")
        .ok_or("missing script slot")?;
    // Nothing capable of loading content may precede the policy.
    if !prefix.trim_start().starts_with('<') {
        return Err("expected the document root before head".into());
    }
    for tag in prefix.split('<').skip(1).map(str::trim) {
        if !(tag.starts_with("html ") && tag.ends_with('>'))
            && tag != "html>"
            && !tag.eq_ignore_ascii_case("!doctype html>")
        {
            return Err("only doctype and html may precede head".into());
        }
    }
    let html = format!(
        "{prefix}<head>{policy}{before}<style>{css}</style>{between}<script>{js}</script>{after}\0"
    );
    let out = PathBuf::from(env::var_os("OUT_DIR").ok_or("missing OUT_DIR")?);
    fs::write(out.join("index.html"), html)?;
    Ok(())
}
