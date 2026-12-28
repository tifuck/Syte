#!/bin/sh
# Exercise the real staging scan without a build, a test mode or any executable inputs.
# Run from the repository root: sh scripts/tests/bundle-privacy-test.sh
set -efu
unset CDPATH
export LC_ALL=C

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
sed -n '/^die() /p; /^reject() {$/,/^}$/p; /^scan_privacy() {$/,/^}$/p; /^scan_privacy /p' \
	packaging/bundle.sh > "$tmp/scan.sh"
export root=/fixture/source HOME=/fixture/home target="$tmp" cargo_home=/fixture/cargo sysroot=/fixture/rust OBJ=/fixture/object
export agent=usr/bin/syte-agent pack=usr/share/syte/rules
rule=$pack/behavior/persistence/LNX-PERSIST-0007.yaml
other=usr/bin/syte-ctl
mkdir -p "$tmp/usr/bin" "$tmp/${rule%/*}"
cp "rules/${rule#"$pack/"}" "$tmp/$rule"
cd "$tmp"

n=0
check() {
	n=$((n + 1))
	want=$1 label=$2
	shift 2
	rc=0
	sh -efu ./scan.sh "$@" >out 2>&1 || rc=$?
	if [ "$rc" != "$want" ] || [ -e home-scan ] || grep -aFq 'private-fixture' out; then
		printf 'FAIL case %s: %s (exit %s, expected %s; check diagnostic privacy)\n' "$n" "$label" "$rc" "$want" >&2
		exit 1
	fi
}

marker=$(printf '/home/\300\001/')
user=private-fixture
bad=/home/$user/source
printf '\000%s\000' "$marker" > "$agent"
printf 'ordinary bytes\000' > "$other"
check 0 'staged rule and agent format bytes' "$rule" "$agent" "$other"
HOME='/home/?*/' check 1 'literal local path overrides rule syntax' "$rule"
HOME=$marker check 1 'literal local path overrides format marker' "$agent"
check 1 'missing input' "$agent" missing
target=$other check 1 'scan write error' "$agent"

for candidate in '/home/?*/' '/home/./' '/home/../' "$marker" "$bad"; do
	printf '\000%s' "$candidate" > "$other"
	check 1 'no exception in another file' "$other"
done
for candidate in "$marker" '/home/*/' '/home/?/' '/home/?*x/' '/home/.../' "$bad"; do
	printf '/home/?*/ %s' "$candidate" > "$rule"
	check 1 'mixed rule line' "$rule"
done
printf '/home/../home/./home/?*/' > "$rule"
check 0 'overlapping literal rule components' "$rule"
printf '/home/../%s' "${bad#/}" > "$rule"
check 1 'overlapping rule path' "$rule"

for candidate in "$bad" "$(printf '/home/\303\251/')" "$(printf '/home/\300\002/')" "$(printf '/home/\300\001x/')" \
	'/home/?*/' '/home/./' '/home/../' "SYTE_TEST_$user" \
	"/Users/$user/" '/.cargo/' '/.rustup/' '/tmp/fixture/source.rs' '/var/tmp/fixture/source.h' '/root/fixture/source.c' \
	"$root" "$HOME" "$target" "$cargo_home" "$sysroot" "$OBJ"; do
	printf '%s\000%s' "$marker" "$candidate" > "$agent"
	check 1 'mixed binary line' "$agent"
done
printf '%s%s' "$marker" "${bad#/}" > "$agent"
check 1 'overlapping agent path' "$agent"
printf '/home/\300\000/' > "$agent"
check 1 'NUL in a component is not the Rust marker' "$agent"
printf 'PASS bundle privacy scan (%s cases)\n' "$n"
