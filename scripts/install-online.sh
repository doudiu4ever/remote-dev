#!/usr/bin/env bash
# Run this trusted release script on the target. Never upload the invite.
set -euo pipefail
umask 077
version=0.9.0
asset="remote-dev-v$version-linux.bin"
url="https://github.com/doudiu4ever/remote-dev/releases/download/v$version"
if [[ $# -lt 2 || $1 != --invite || ! -f $2 ]]; then
    echo "usage: bash install-online.sh --invite FILE [--mode foreground|background|systemd] [--user USER] [--dir DIR]" >&2
    exit 1
fi
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
for name in "$asset.sha256" "$asset"; do
    curl -q -fSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 300 \
        --output "$tmp/$name" "$url/$name"
done
actual=$(sha256sum < "$tmp/$asset")
printf '%s  %s\n' "${actual%% *}" "$asset" | cmp -s - "$tmp/$asset.sha256" || {
    echo 'Installer checksum mismatch' >&2
    exit 1
}
# Keep the checked self-extracting installer readable as $0 after cleanup.
# The foreground supervisor must inherit our PID and receive its signals.
exec 9< "$tmp/$asset"
rm -rf -- "$tmp"
trap - EXIT
exec bash /proc/self/fd/9 "$@"
