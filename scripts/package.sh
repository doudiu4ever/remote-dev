#!/usr/bin/env bash
set -euo pipefail
binaries=(amd64/remote-dev arm64/remote-dev)
files=("${binaries[@]}" checksums.sha256 VERSION)
if [[ $1/amd64 -ef $1/arm64 ]]; then
    echo "architecture directories must be distinct" >&2
    exit 1
fi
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
        grep -aEq "^[[:xdigit:]]{64} [ *]$binary$" checksums.sha256 ||
            { echo "missing checksum for $binary" >&2; exit 1; }
    done
    # Only the two binaries travel with the manifest in both archives.
    [[ $(grep -ac '^' checksums.sha256) == "${#binaries[@]}" ]] ||
        { echo "unexpected entries in checksums.sha256" >&2; exit 1; }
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
# The developer plugin consumes the same verified payload without running
# the Worker enrollment installer. Publish both next to the .bin asset.
archive="${2%.bin}.tar.gz"
printf '%s  %s\n' "${sum%% *}" "${archive##*/}" > "$tmp/checksum"
installer_sum=$(sha256sum "$tmp/installer")
printf '%s  %s\n' "${installer_sum%% *}" "${2##*/}" > "$tmp/installer-checksum"
assets=("$archive" "$archive.sha256" "$2.sha256" "$2")
sources=(data checksum installer-checksum installer)
# Serialize preflight, replacement and any EXIT rollback for this directory.
exec {publish_fd}<"$dest"
flock -x "$publish_fd"
# Keep old files in place until every destination has passed preflight.
for i in "${!assets[@]}"; do
    path=${assets[i]}
    if [[ -L $path || ( -e $path && ! -f $path ) ]]; then
        echo "invalid package destination $path" >&2
        exit 1
    fi
    if [[ -f $path ]]; then
        ln -- "$path" "$tmp/old-$i"
    fi
done
# A failed later rename must not leave a mixture of old and new assets.
rollback() {
    local i failed=0
    for i in "${!assets[@]}"; do
        if [[ -e $tmp/${sources[i]} ]]; then
            continue
        fi
        if [[ -e $tmp/old-$i ]]; then
            mv -T -- "$tmp/old-$i" "${assets[i]}" || failed=1
        else
            rm -f -- "${assets[i]}" || failed=1
        fi
    done
    if ((failed)); then
        echo "incomplete package rollback, inspect $tmp" >&2
    else
        rm -rf -- "$tmp"
    fi
}
trap rollback EXIT
for i in "${!assets[@]}"; do
    mv -T -- "$tmp/${sources[i]}" "${assets[i]}"
done
trap 'rm -rf -- "$tmp"' EXIT
