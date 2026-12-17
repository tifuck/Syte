#!/bin/sh
# Fixed QMP actions for the private desktop guest display (1280x800).
# usage: qmp.sh SOCK screendump FILE
#        qmp.sh SOCK key KEY[+KEY...][,KEY+KEY...]
#        qmp.sh SOCK type TEXT        (printable ASCII, at most 80 characters)
#        qmp.sh SOCK click X Y [left|right|middle]
set -eu
LC_ALL=C
sock=$1 op=$2
W=1280 H=800
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
# Run a list of QMP commands on one connection. The first line is the
# capabilities handshake; each following line is a complete command.
session() {
	{
		printf '{"execute":"qmp_capabilities"}\r\n'
		sleep 0.15
		cat
		sleep 0.3
	} | timeout 8s socat - UNIX-CONNECT:"$sock" >"$tmp"
	[ -s "$tmp" ] && ! grep -q '"error"' "$tmp" || {
		echo "qmp: $op failed: $(tr -d '\r' <"$tmp" | tail -n 2)" >&2
		exit 1
	}
}
expect_returns() {
	[ "$(grep -o '"return"' "$tmp" | wc -l)" -ge "$1" ] || {
		echo "qmp: $op incomplete: $(tr -d '\r' <"$tmp" | tail -n 2)" >&2
		exit 1
	}
}
qcode() {
	case $1 in
	ctrl) echo ctrl ;; shift) echo shift ;; alt) echo alt ;; super) echo meta_l ;;
	spc|space) echo spc ;; ret|enter) echo ret ;; esc|escape) echo esc ;;
	tab) echo tab ;; backspace) echo backspace ;; delete|del) echo delete ;;
	up|down|left|right|home|end|pgup|pgdn) echo "$1" ;;
	f[1-9]|f1[0-2]) echo "$1" ;;
	-) echo minus ;; =) echo equal ;; .) echo dot ;; /) echo slash ;;
	,) echo comma ;; ';') echo semicolon ;; "'") echo apostrophe ;;
	[A-Za-z0-9]) printf '%s' "$1" | tr 'A-Z' 'a-z' ;;
	*) return 1 ;;
	esac
}
axis() { printf '%s' $(( ($1 * 32767 + ($2 - 1) / 2) / ($2 - 1) )); }
key_command() {
	keys=
	for k in "$@"; do
		c=$(qcode "$k") || { echo "qmp: unknown key $k" >&2; exit 2; }
		keys="$keys{\"type\":\"qcode\",\"data\":\"$c\"},"
	done
	printf '{"execute":"send-key","arguments":{"keys":[%s],"hold-time":10}}\n' "$(printf '%s' "$keys" | sed 's/,$//')"
}
case $op in
	screendump)
		case $3 in ''|/*|*..*|*[!a-z0-9_-]*) echo 'qmp: bad screen name' >&2; exit 2 ;; esac
		dir=${sock%/*}
		[ "$dir" != "$sock" ] || { echo 'qmp: socket path needs a directory' >&2; exit 2; }
		rm -f "$dir/$3.ppm"
		printf '{"execute":"screendump","arguments":{"filename":"%s"}}\n' "$dir/$3.ppm" | session
		expect_returns 2
		;;
	key)
		set -f
		old=$IFS
		IFS=,
		for chord in $3; do
			IFS=+
			# shellcheck disable=SC2086 # chord words are keys
			set -- $chord
			IFS=$old
			key_command "$@"
			sleep 0.15
		done | session
		IFS=$old
		set +f
		;;
	type)
		text=$3
		[ "${#text}" -le 80 ] || { echo 'qmp: text too long' >&2; exit 2; }
		case $text in *[!A-Za-z0-9\ ._/-]*) echo 'qmp: unsupported character' >&2; exit 2 ;; esac
		n=0
		while [ "$n" -lt "${#text}" ]; do
			ch=$(printf '%s' "$text" | cut -c$((n + 1)))
			case $ch in
			' ') printf '{"execute":"send-key","arguments":{"keys":[{"type":"qcode","data":"spc"}],"hold-time":10}}\n' ;;
			[A-Z]) key_command shift "$ch" ;;
			*) key_command "$ch" ;;
			esac
			sleep 0.08
			n=$((n + 1))
		done | session
		;;
	click)
		x=$3 y=$4 button=${5:-left}
		case $button in left|right|middle) ;; *) echo 'qmp: bad button' >&2; exit 2 ;; esac
		[ "$x" -ge 0 ] && [ "$x" -lt "$W" ] && [ "$y" -ge 0 ] && [ "$y" -lt "$H" ] || { echo 'qmp: point outside screen' >&2; exit 2; }
		ax=$(axis "$x" "$W") ay=$(axis "$y" "$H")
		# One connection and a short press: reconnecting between press and
		# release would hold the button long enough for a long-press menu.
		{
			printf '{"execute":"input-send-event","arguments":{"events":[{"type":"abs","data":{"axis":"x","value":%s}},{"type":"abs","data":{"axis":"y","value":%s}}]}}\n' "$ax" "$ay"
			sleep 0.15
			printf '{"execute":"input-send-event","arguments":{"events":[{"type":"btn","data":{"down":true,"button":"%s"}}]}}\n' "$button"
			sleep 0.08
			printf '{"execute":"input-send-event","arguments":{"events":[{"type":"btn","data":{"down":false,"button":"%s"}}]}}\n' "$button"
		} | session
		expect_returns 4
		;;
	*) echo 'qmp: unknown action' >&2; exit 2 ;;
esac
