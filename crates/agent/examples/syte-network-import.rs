//! Standalone offline administration; never starts or contacts the agent.

use std::ffi::OsString;
use std::process::ExitCode;

use syte_agent::network_sources::import;
use syte_common::Sha256;

fn command(mut args: impl Iterator<Item = OsString>) -> Result<Option<Sha256>, ()> {
    match (args.next(), args.next(), args.next()) {
        (Some(cmd), None, None) if cmd == "withdraw" => Ok(None),
        (Some(cmd), Some(pin), None) if cmd == "apply" => pin
            .to_str()
            .and_then(|s| s.parse().ok())
            .map(Some)
            .ok_or(()),
        _ => Err(()),
    }
}

fn main() -> ExitCode {
    let Ok(reviewed) = command(std::env::args_os().skip(1)) else {
        eprintln!("Usage: syte-network-import apply MANIFEST_SHA256 | withdraw");
        return ExitCode::FAILURE;
    };
    match import::update(reviewed) {
        Ok(summary) => {
            let status = match summary.expires {
                Some(expiry) => format!(
                    "IP lists: {}; domain lists: {}; expires: {expiry}",
                    summary.ip, summary.domain
                ),
                None => "withdrawn".to_owned(),
            };
            println!(
                "Edition {}: {status}. Reload the agent to apply.",
                summary.edition
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!(
                "Import not confirmed ({error:?}); check the protected receipt before reloading"
            );
            ExitCode::FAILURE
        }
    }
}

#[test]
fn only_explicit_review_or_withdrawal() {
    let digest = syte_engine::ioc::network::digest(b"manifest");
    let parse = |input: &str| command(input.split_whitespace().map(OsString::from));
    assert_eq!(parse(&format!("apply {digest}")), Ok(Some(digest)));
    assert_eq!(parse("withdraw"), Ok(None));
    for invalid in [
        "",
        "apply",
        "apply path",
        "withdraw all",
        &format!("apply {digest} extra"),
    ] {
        assert_eq!(parse(invalid), Err(()));
    }
}
