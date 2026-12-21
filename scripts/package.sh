#!/usr/bin/env bash
set -euo pipefail
binaries=(amd64/remote-dev arm64/remote-dev)
files=("${binaries[@]}" checksums.sha256 VERSION)
for file in "${files[@]}"; do
    if [[ -L $1/$file || ! -f $1/$file ]]; then
        echo "expected a regular file, not a symbolic link: $file" >&2
        exit 1
    fi
done
sh scripts/check-version.sh - < "$1/VERSION"
(
    unset CDPATH
    cd -P -- "$1/."
    # Match the installer's checks before replacing an existing package.
    for binary in "${binaries[@]}"; do
        grep -Eq "^[[:xdigit:]]{64} [ *]$binary$" checksums.sha256 ||
            { echo "missing checksum for $binary" >&2; exit 1; }
    done
    sha256sum -c checksums.sha256
)
# Publish by rename even when TMPDIR is on a different filesystem.
dest=$(dirname -- "$2")
mkdir -p -- "$dest"
tmp=$(mktemp -d -- "$dest/.remote-dev.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
tar -C "$1" -czf "$tmp/data" "${files[@]}"
sum=$(sha256sum "$tmp/data")
sed "s/@SHA256@/${sum%% *}/" scripts/install.sh > "$tmp/installer"
cat "$tmp/data" >> "$tmp/installer"
mv -T -- "$tmp/installer" "$2"
