#!/bin/sh
# Run from the repository root, with a locked release build (see README).
set -eu
case ${1-} in
fedora) pin=50bdc5e70f6a24f540932d15411c1c6ae9fcfa40fb990d876d83c5cc823b2ad0 ;;
rocky9) pin=4f88f4209de50813d8054ab97309e7169a580206a0c4ea04f375d36c4846d50e ;;
*) echo 'usage: sh tests/integration/core-performance.sh fedora|rocky9' >&2; exit 2 ;;
esac
: "${VM_TEST_CACHE:?private VM cache}" "${CARGO_TARGET_DIR:?release build target}"
sha=$(sha256sum <"$CARGO_TARGET_DIR/bpfel-unknown-none/release/exec-sensor" | cut -d' ' -f1)
art=$(mktemp -d "$CARGO_TARGET_DIR/bench.XXXXXXXX")
trap 'rm -rf "$art"' EXIT
cp "$CARGO_TARGET_DIR/release/syte-agent" "$CARGO_TARGET_DIR/release/syte-ctl" \
	tests/integration/core-performance.py "$art/"
cp --parents rules/pack.manifest rules/behavior/*/*.yaml rules/fim/*.yaml \
	rules/ioc/*.ioc.txt rules/yara/*.yar "$art/"
(
	cd "$art"
	sha256sum syte-agent syte-ctl core-performance.py rules/pack.manifest >bench.sha256
	cat bench.sha256
)
manifest=$(sha256sum <"$art/bench.sha256" | cut -d' ' -f1)
# The guest checks the transferred binaries and driver. The daemon checks
# every pack file against its inventory before the first measurement.
sh scripts/vm-test.sh --cache "$VM_TEST_CACHE" --accel kvm --check --pin "$pin" \
	--cpus 2 --memory 4G --boot-timeout 180 --timeout 900 "$1" "$art"/* -- sh -ec '
	umask 077
	dir=$(mktemp -d /var/tmp/bench.XXXXXXXX)
	trap "rm -rf $dir" EXIT
	cp -r syte-agent syte-ctl core-performance.py bench.sha256 rules "$dir/"
	cd "$dir"
	printf "%s  bench.sha256\n" "$2" | sha256sum --strict -c -
	sha256sum --strict -c bench.sha256
	dnf -q -y --setopt=install_weak_deps=False install rust make >install.log 2>&1 || {
		echo "guest rust/make installation failed" >&2; exit 1;
	}
	rustc --version
	python3 --version
	make --version | head -1
	timeout -k 10 780 python3 -I -u core-performance.py --in-disposable-vm "$1"
' sh "$sha" "$manifest"
