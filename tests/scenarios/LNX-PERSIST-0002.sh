#!/bin/sh
# T1543.002: create, write, replace and delete a unit file that does nothing.
set -eu

if [ "$#" -ne 1 ] || [ "$1" != --in-disposable-vm ]; then
	echo 'usage: sh LNX-PERSIST-0002.sh --in-disposable-vm' >&2
	exit 2
fi
systemd-detect-virt --quiet --vm || { echo 'disposable VM required' >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo 'guest root required' >&2; exit 1; }
[ -d /etc/systemd/system ] || { echo '/etc/systemd/system required' >&2; exit 1; }

umask 077
file=
staged=
cleanup() { rm -f ${file:+"$file"} ${staged:+"$staged"}; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
# Only a comment is written; no reload, enable or start.
file=$(mktemp --suffix=.service /etc/systemd/system/syte-scenario-XXXXXXXX)
printf 'path=%s\n' "$file"
staged=$(mktemp /etc/syte-scenario.XXXXXXXX)
echo '# syte scenario: no unit' >"$file"
sleep 1
echo '# syte scenario: no unit' >"$staged"
mv -f "$staged" "$file"
sleep 1
rm "$file"
sleep 1
