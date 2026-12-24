#!/bin/sh
# T1053.003: create, write, replace and delete a cron.d file that has no job.
set -eu

if [ "$#" -ne 1 ] || [ "$1" != --in-disposable-vm ]; then
	echo 'usage: sh LNX-PERSIST-0001.sh --in-disposable-vm' >&2
	exit 2
fi
systemd-detect-virt --quiet --vm || { echo 'disposable VM required' >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo 'guest root required' >&2; exit 1; }
[ -d /etc/cron.d ] || { echo '/etc/cron.d required' >&2; exit 1; }

umask 077
file=
staged=
cleanup() { rm -f ${file:+"$file"} ${staged:+"$staged"}; }
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
# Only a comment is written: cron has nothing to run.
file=$(mktemp /etc/cron.d/syte-scenario-XXXXXXXX)
printf 'path=%s\n' "$file"
staged=$(mktemp /etc/syte-scenario.XXXXXXXX)
echo '# syte scenario: no job' >"$file"
sleep 1
echo '# syte scenario: no job' >"$staged"
mv -f "$staged" "$file"
sleep 1
rm "$file"
sleep 1
