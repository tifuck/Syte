use syte_common::NetworkParams;

/// Complete arguments after the program name, also exercised by the ctl parser tests.
pub(super) fn argv(params: NetworkParams) -> Option<Vec<String>> {
    if !params.valid() {
        return None;
    }
    let mut args = vec!["network".into()];
    if let Some(before) = params.before {
        args.extend(["--before".into(), before.to_string()]);
    }
    args.extend(["--limit".into(), params.limit.to_string(), "--json".into()]);
    Some(args)
}
