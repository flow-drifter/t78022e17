#!/bin/sh
# Signs what scripts/build-release.sh says is to be signed next: first the edges and the guard, and after its
# `finish` Core's package.
#
#   scripts/sign-release.sh OUT KEY   KEY: the file with the minisign secret key, without a password
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
list=$(mktemp)
trap 'rm -f "$list"' EXIT
"$root/scripts/build-release.sh" files "$1" > "$list"
tab=$(printf '\t')
while IFS=$tab read -r comment file; do
	minisign -S -s "$2" -m "$file" -x "$file.minisig" -t "$comment" > /dev/null
	echo "signed: $comment" >&2
done < "$list"
