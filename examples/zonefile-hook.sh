#!/bin/sh
# Maintain one local TXT fragment. Use a single writer per file.
set -eu
[ "$#" -eq 4 ] || { echo "usage: $0 file add|del fqdn value" >&2; exit 2; }
file=$1
action=$2
name=${3%.}
value=$4
LC_ALL=C
export LC_ALL
case "$name" in ''|*[!a-zA-Z0-9_.-]*) echo "invalid name" >&2; exit 2 ;; esac
case "$value" in *[![:print:]]*) echo "expected printable ASCII" >&2; exit 2 ;; esac
[ "${#value}" -le 255 ] || { echo "TXT string too long" >&2; exit 2; }
escaped=$(printf '%s\n' "$value" | sed 's/["\\]/\\&/g')
record="$name. 60 IN TXT \"$escaped\""
case "$action" in
    add)
        printf '%s\n' "$record" >> "$file"
        ;;
    del)
        [ -f "$file" ] || exit 0
        tmp=$(mktemp "$file.XXXXXX")
        trap 'rm -f "$tmp"' EXIT
        RECORD="$record" awk '$0 != ENVIRON["RECORD"]' "$file" > "$tmp"
        mv "$tmp" "$file"
        ;;
    *) echo "unknown action" >&2; exit 2 ;;
esac
