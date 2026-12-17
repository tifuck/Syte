#!/bin/sh
# Shared with the authenticated desktop installer. As a systemd post-start
# command this takes no arguments, performs no account edits and touches
# only the default socket. Never interpret the enrollment record as code.

desktop_file() {
	[ ! -L "$1" ] && [ -f "$1" ] || return 1
	case $(stat -c '%u:%h:%a' "$1") in
		"$uid":1:[0-7][0145][0145]) ;;
		*) return 1 ;;
	esac
	[ "$(stat -c %s "$1")" -le 4194304 ]
}

# Resolve the same local records as the agent. Reject aliases (including
# zero-padded IDs), malformed records and lines the agent would skip.
desktop_account() (
	case $1 in ''|[!a-zA-Z_]*|*[!a-zA-Z0-9_-]*) exit 1 ;; esac
	[ "${#1}" -le 32 ] || exit 1
	desktop_file "$root/etc/passwd" && desktop_file "$root/etc/group" || exit 1
	awk -F: -v user="$1" '
		function valid(n) { return n ~ /^[1-9][0-9]*$/ && n+0 < 4294967295 && n+0 != 65534 }
		/^($|#)/ { next }
		length($0) > 65536 || /\r/ { bad=1 }
		FILENAME == ARGV[1] {
			if (NF != 7 || $3 !~ /^[0-9]+$/ || $4 !~ /^[0-9]+$/) bad=1
			uids[$3+0]++
			if ($1 == user) {
				users++; u=$3; p=$4
				if ($7 ~ /\/(false|nologin)$/) bad=1
			}
			next
		}
		{
			if (NF != 4 || $3 !~ /^[0-9]+$/) bad=1
			gids[$3+0]++; groups[$1]++; names[$3+0]=$1; ids[$3+0]=$3
			if ($1 == "antimalware") {
				g=$3; n=split($4,m,",")
				for (i=1; i<=n; i++) if (m[i]==user) members++
			}
		}
		END {
			if (bad || users != 1 || !valid(u) || u+0 < 1000 || uids[u+0] != 1 ||
				!valid(p) || gids[p+0] != 1 || !valid(ids[p+0]) || groups[names[p+0]] != 1 ||
				names[p+0] !~ /^[a-zA-Z_][a-zA-Z0-9_.-]*$/ || members > 1) exit 1
			if (!groups["antimalware"]) { print u, p, "missing no"; exit }
			if (!valid(g) || gids[g+0] != 1 || groups["antimalware"] != 1) exit 1
			print u, p, g, ((p == g || members == 1) ? "yes" : "no")
		}' "$root/etc/passwd" "$root/etc/group"
)

# Numeric and named NSS lookups must agree with the local files. The
# dedicated group may be absent only before its initial creation.
desktop_nss() (
	[ -z "$root" ] || exit 0
	for key in "$1" "$2"; do
		row=$(getent passwd "$key") || exit 1
		printf '%s\n' "$row" | awk -F: -v n="$1" -v u="$2" -v g="$3" '
			NR!=1 || NF!=7 || $1!=n || $3!=u || $4!=g { exit 1 }' || exit 1
	done
	# Rollback may need to remove a just-added member before NSS caches
	# refresh. Always check identity; require membership agreement for grants.
	for gid in "$3" "$4"; do
		if [ "$gid" = missing ]; then
			if getent group antimalware >/dev/null; then exit 1; else [ "$?" = 2 ] || exit 1; fi
			continue
		fi
		name=$(awk -F: -v gid="$gid" '$3==gid { print $1 }' "$root/etc/group") || exit 1
		[ -n "$name" ] || exit 1
		[ "$gid" != "$4" ] || [ "$name" = antimalware ] || exit 1
		for key in "$name" "$gid"; do
			row=$(getent group "$key") || exit 1
			printf '%s\n' "$row" | awk -F: -v n="$name" -v g="$gid" -v u="$1" -v primary="$3" -v member="${5-}" '
				NR!=1 || NF!=4 || $1!=n || $3!=g { exit 1 }
				n=="antimalware" && member!="" {
					present=(primary==g || index("," $4 ",", "," u ",")!=0)
					if (present != (member=="yes")) exit 1
				}' || exit 1
		done
	done
	if [ -n "${5-}" ] && [ "$4" != missing ]; then
		ids=$(id -G -- "$1") || exit 1
		case " $ids " in *" $4 "*) [ "$5" = yes ] ;; *) [ "$5" = no ] ;; esac
	fi
)

desktop_socket() (
	[ -z "$root" ] || exit 1
	for parent in / /etc /run /run/antimalware; do
		[ ! -L "$parent" ] && [ -d "$parent" ] || exit 1
		case $(stat -c '%u:%a' "$parent") in 0:[0-7][0145][0145]) ;; *) exit 1 ;; esac
	done
	[ ! -L "$socket" ] && [ -S "$socket" ] && [ "$(stat -c '%u:%g:%a:%h' "$socket")" = "0:$reader_gid:660:1" ] || exit 1
)

# Require an exact base ACL before adding a named user. Never recompute
# the mask, edit an inherited/foreign ACL or change directory permissions.
desktop_acl() (
	desktop_socket || exit 1
	base='user::rw-
group::rw-
other::---'
	grant="user::rw-
user:$reader_uid:rw-
group::rw-
mask::rw-
other::---"
	current=$(getfacl -cpn "$socket") || exit 1
	case $1 in
		grant)
			[ "$current" = "$base" ] || exit 1
			[ "$(desktop_account "$reader")" = "$reader_uid $primary $reader_gid yes" ] || exit 1
			desktop_nss "$reader" "$reader_uid" "$primary" "$reader_gid" yes || exit 1
			setfacl -n -m "u:$reader_uid:rw-,m::rw-" "$socket" || exit 1 ;;
		revoke)
			[ "$current" = "$grant" ] || exit 1
			setfacl -n -x "u:$reader_uid,m:" "$socket" || exit 1
			[ "$(getfacl -cpn "$socket")" = "$base" ]
			exit $? ;;
		bare) [ "$current" = "$base" ]; exit $? ;;
		check) ;;
		*) exit 1 ;;
	esac
	[ "$(getfacl -cpn "$socket")" = "$grant" ]
)

if [ "$0" = /usr/lib/antimalware/desktop-access.sh ]; then
	set -efu
	export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
	[ "$#" = 0 ] && [ "$(id -u)" = 0 ] || exit 1
	root= uid=0 socket=/run/antimalware/ctl.sock
	for parent in /usr /usr/lib /usr/lib/antimalware; do
		[ ! -L "$parent" ] && [ -d "$parent" ] || exit 1
		case $(stat -c '%u:%a' "$parent") in 0:[0-7][0145][0145]) ;; *) exit 1 ;; esac
	done
	exec 8</usr/lib/antimalware
	flock -x 8
	file=/usr/lib/antimalware/desktop-user
	desktop_file "$file" && [ "$(stat -c %a "$file")" = 600 ] || exit 1
	read -r reader reader_uid primary reader_gid ownership < "$file"
	case $ownership in added|existing) ;; *) exit 1 ;; esac
	desktop_acl grant || { echo 'antimalware: desktop socket access unavailable' >&2; exit 1; }
fi
