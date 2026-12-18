#!/bin/sh
# Stage the locked build and run live-alert.sh in a disposable Fedora guest.
# See tests/integration/README.md for the build and prerequisites.
set -eu
: "${B:?release directory}" "${SHA:?object digest}"
set -- "$B"/build/serde_json/*/out/libserde_json-*.rlib
if [ "$#" != 1 ] || [ ! -f "$1" ]; then
	echo "expected one release serde_json library under $B/build" >&2
	exit 1
fi
serde_json=$1
set --
for dir in "$B"/build/*/*/out; do
	set -- "$@" -L "dependency=$dir"
done
art=$(mktemp -d "$B/../guest-XXXXXXXX")
trap 'rm -rf "$art"' EXIT
rustc --edition=2024 --crate-name live_alert_json -O -D warnings \
    "$@" --extern "serde_json=$serde_json" \
    tests/integration/live-alert-json.rs -o "$art/live-alert-json"
cp "$B/syte-agent" "$B/syte-ctl" \
    tests/integration/live-alert.sh tests/integration/exec-sensor-lib.sh \
    tests/scenarios/LNX-EXEC-0004.sh rules/pack.manifest \
    rules/behavior/execution/LNX-EXEC-0004.yaml \
    rules/fim/sensitive.yaml rules/fim/system.yaml \
    rules/ioc/eset-linux.ioc.txt rules/yara/eset-linux.yar \
    rules/yara/reversinglabs-linux.yar rules/yara/syte-test.yar "$art/"
(cd "$art" && sha256sum -- * >live.sha256 && cat live.sha256)
manifest=$(sha256sum <"$art/live.sha256" | cut -d' ' -f1)
pin=50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0
sh scripts/vm-test.sh --accel kvm --check --pin "$pin" \
    --boot-timeout 240 --timeout 120 fedora "$art"/* \
    -- timeout --foreground -k 32 80 sh live-alert.sh --in-disposable-vm "$SHA" "$manifest"
