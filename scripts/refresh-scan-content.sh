#!/bin/sh
# Regenerates the third-party starter scan content of the default pack from
# pinned upstream commits (rules/ioc/README.md, rules/yara/README.md).
#
# Usage: sh scripts/refresh-scan-content.sh [--eset COMMIT] [--rl COMMIT]
#
# Run by hand only: CI, builds and tests never fetch content. Needs curl
# and network access. COMMIT is a full 40-digit commit id of
# github.com/eset/malware-ioc (--eset) or
# github.com/reversinglabs/reversinglabs-yara-rules (--rl); the defaults are
# the commits the files in rules/ were generated from. Writes
# rules/ioc/eset-linux.ioc.txt, rules/yara/eset-linux.yar and
# rules/yara/reversinglabs-linux.yar from the upstream files listed below,
# unchanged except for line ends, the deduplicated and lowercased digests,
# and the imports moved to the top of each YARA file. Before committing,
# check the upstream licences again, review the diff, update the pack
# manifest (rules/README.md) and run the tests it names.
#
# Exit status: 0 written, 1 a download or check failed, 2 usage.
set -eu

LC_ALL=C
export LC_ALL

eset=b32ec0c4fba9c45421d72749fe09ae8b703d318f
rl=e0a0be54aa1e11ccfd6854e4f19e9476f328fd84

# ESET families with Linux samples: directory and label.
families='kobalos:Kobalos windigo:Windigo sshdoor:SSHDoor moose:Moose
mozi:Mozi rakos:Rakos bootkitty:Bootkitty sprysocks:SprySOCKS'
eset_rules='kobalos/kobalos.yar moose/linux-moose.yar mozi/mozi.yar
rakos/rakos.yar sshdoor/sshdoor.yar windigo/ebury.yar windigo/helimod.yar
windigo/windigo-onimiki.yar'
rl_rules='backdoor/Linux.Backdoor.AutoColor backdoor/Linux.Backdoor.BPFDoor
backdoor/Linux.Backdoor.ChaosRAT backdoor/Linux.Backdoor.GTPDOOR
backdoor/Linux.Backdoor.GobRAT backdoor/Linux.Backdoor.Krasue
backdoor/Linux.Backdoor.Linodas backdoor/Linux.Backdoor.NoodRAT
backdoor/Linux.Backdoor.PondRAT backdoor/Linux.Backdoor.PygmyGoat
backdoor/Linux.Backdoor.Sshdinjector backdoor/Linux.Backdoor.WolfsBane
backdoor/Linux.Trojan.ChinaZ ransomware/Linux.Ransomware.GwisinLocker
ransomware/Linux.Ransomware.Helldown ransomware/Linux.Ransomware.KillDisk
ransomware/Linux.Ransomware.LuckyJoe ransomware/Linux.Ransomware.RedAlert
rootkit/Linux.Rootkit.Pumakit trojan/Linux.Trojan.AcidRain
trojan/Linux.Trojan.BiBiWiper virus/Linux.Virus.Vit'

die() {
	printf 'refresh-scan-content: %s\n' "$*" >&2
	exit "${2:-1}"
}

usage='usage: refresh-scan-content.sh [--eset COMMIT] [--rl COMMIT]'
while [ $# -gt 0 ]; do
	case $1 in
	--eset) [ $# -ge 2 ] || die "$usage" 2
		eset=$2
		shift ;;
	--rl) [ $# -ge 2 ] || die "$usage" 2
		rl=$2
		shift ;;
	*) die "$usage" 2 ;;
	esac
	shift
done
for rev in "$eset" "$rl"; do
	case $rev in
	*[!0-9a-f]*) die "not a full commit id: $rev" 2 ;;
	esac
	[ "${#rev}" = 40 ] || die "not a full commit id: $rev" 2
done

top=$(git rev-parse --show-toplevel 2>/dev/null) || die 'not in a git work tree'
cd "$top" || die 'cannot enter the work tree'
command -v curl >/dev/null || die 'curl is required'

tmp=$(mktemp -d) || die 'mktemp failed'
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM

eset_raw=https://raw.githubusercontent.com/eset/malware-ioc/$eset
rl_raw=https://raw.githubusercontent.com/reversinglabs/reversinglabs-yara-rules/$rl
date=$(date -u +%Y-%m-%d)

# Downloads $1 to $2 with LF line ends; at most 4 MiB, HTTPS only.
fetch() {
	curl -fsSL --proto '=https' --max-time 60 --max-filesize 4194304 \
		-o "$tmp/raw" "$1" || die "download failed: $1"
	tr -d '\r' < "$tmp/raw" > "$2"
}

# Prints file $2 with every line prefixed by $1 (comment lines).
commented() {
	awk -v p="$1" '{ if ($0 == "") print p; else print p " " $0 }' "$2"
}

# Writes the YARA files named by $2 (paths relative to $1, without the
# imports) after their sorted, deduplicated imports.
yara_body() {
	: > "$tmp/imports"
	: > "$tmp/rules"
	for f in $2; do
		fetch "$1/$f" "$tmp/one"
		grep '^import "[a-z]*"$' "$tmp/one" >> "$tmp/imports" || true
		printf '\n// ---- %s ----\n\n' "$f" >> "$tmp/rules"
		grep -v '^import "[a-z]*"$' "$tmp/one" >> "$tmp/rules" || true
	done
	sort -u "$tmp/imports"
	cat "$tmp/rules"
}

fetch "$eset_raw/LICENSE" "$tmp/eset-license"
fetch "$rl_raw/LICENSE" "$tmp/rl-license"

# The IOC list: every digest once, lowercase, labelled with its family.
: > "$tmp/digests"
for pair in $families; do
	dir=${pair%%:*}
	fetch "$eset_raw/$dir/samples.sha256" "$tmp/samples"
	awk -v label="ESET ${pair#*:}" -v file="$dir/samples.sha256" '
	NF == 0 { next }
	{
		h = tolower($1)
		if (NF != 1 || length(h) != 64 || h ~ /[^0-9a-f]/) {
			print "unexpected line " NR " in " file > "/dev/stderr"
			exit 1
		}
		print h " " label
	}' "$tmp/samples" >> "$tmp/digests" || die "bad digest list: $dir"
done
names=$(for pair in $families; do printf '%s\n' "${pair%%:*}"; done | paste -sd ' ' -)
{
	printf '#ioc-list 1\n#type: sha256\n#id: eset-linux\n'
	printf '#source: https://github.com/eset/malware-ioc/tree/%s\n' "$eset"
	printf '#license: BSD-2-Clause\n'
	printf '#description: SHA-256 digests of Linux malware samples ESET published for Kobalos, Windigo (Ebury and related), SSH backdoors, Moose, Mozi, Rakos, Bootkitty and SprySOCKS.\n'
	printf '#date: %s\n#severity: high\n#confidence: medium\n\n' "$date"
	printf '# Generated by scripts/refresh-scan-content.sh from samples.sha256 of:\n'
	printf '# %s\n' "$names"
	printf '# Upstream licence:\n#\n'
	commented '#' "$tmp/eset-license"
	printf '\n'
	awk '!seen[$1]++' "$tmp/digests"
} > "$tmp/eset-linux.ioc.txt"

{
	printf '// Linux rules from ESET malware-ioc, merged into one namespace.\n'
	printf '// Author: ESET spol. s r.o. (each rule names its author)\n'
	printf '// Source: https://github.com/eset/malware-ioc/tree/%s\n' "$eset"
	printf '// License: BSD-2-Clause, upstream licence below\n'
	printf '// Generated by scripts/refresh-scan-content.sh on %s; rule text\n' "$date"
	printf '// unchanged except for line ends and imports moved to the top.\n//\n'
	commented '//' "$tmp/eset-license"
	yara_body "$eset_raw" "$eset_rules"
} > "$tmp/eset-linux.yar"

rl_files=$(for f in $rl_rules; do printf 'yara/%s.yara ' "$f"; done)
{
	printf '// Linux rules from ReversingLabs YARA rules, merged into one namespace.\n'
	printf '// Author: ReversingLabs\n'
	printf '// Source: https://github.com/reversinglabs/reversinglabs-yara-rules/tree/%s\n' "$rl"
	printf '// License: MIT, upstream licence below\n'
	printf '// Generated by scripts/refresh-scan-content.sh on %s; rule text\n' "$date"
	printf '// unchanged except for line ends and imports moved to the top.\n//\n'
	commented '//' "$tmp/rl-license"
	yara_body "$rl_raw" "$rl_files"
} > "$tmp/reversinglabs-linux.yar"

mv "$tmp/eset-linux.ioc.txt" rules/ioc/eset-linux.ioc.txt
mv "$tmp/eset-linux.yar" rules/yara/eset-linux.yar
mv "$tmp/reversinglabs-linux.yar" rules/yara/reversinglabs-linux.yar
echo 'Written. Review the diff, then update rules/pack.manifest (rules/README.md).'
