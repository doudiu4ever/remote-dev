#!/usr/bin/env bash
set -euo pipefail
umask 077

die() { echo "$*" >&2; exit 1; }
mode=foreground
account=$(id -un)
dir=
invite=
unit=remote-dev
while (( $# )); do
    (( $# >= 2 )) || die "missing value for $1"
    case "$1" in
        --mode) mode=$2 ;;
        --dir)
            [[ -n $2 ]] || die "--dir must not be empty"
            dir=$2 ;;
        --invite) invite=$2 ;;
        --user) account=$2 ;;
        --service) unit=$2 ;;
        *) die "unknown option $1" ;;
    esac
    shift 2
done
[[ -f $invite ]] || die "pass --invite FILE"
[[ $account =~ ^[a-zA-Z_][a-zA-Z_0-9.-]*$ ]] || die "invalid account"
uid=$(id -u "$account")
(( uid == EUID || EUID == 0 )) || die "cannot switch user"
[[ $unit =~ ^remote-dev(-[a-zA-Z0-9]+)*$ ]] || die "invalid service name"
case $mode in
    systemd)
        (( EUID == 0 )) || die "systemd installation requires root"
        [[ -d /run/systemd/system ]] || die "systemd is unavailable"
        state=$(systemctl show -p LoadState "$unit.service") || die "cannot query systemd"
        [[ $state == LoadState=not-found ]] || die "service exists or cannot be loaded"
        dir=${dir:-/opt/$unit} ;;
    background|foreground)
        if [[ -z $dir ]]; then
            home=$(getent passwd "$account" | cut -d: -f6)
            dir="$home/.$unit-worker"
        fi ;;
    *) die "expected foreground, background or systemd" ;;
esac
# mkdir and enrollment must select the same directory, even below a symlink.
[[ $dir/ != */../* ]] || die "unsafe installation path: remove .. components"
[[ $dir =~ ^/[a-zA-Z0-9_./-]+$ && ! -e $dir && ! -L $dir ]] || die "need an unused absolute installation directory"
case $(uname -sm) in
    'Linux x86_64') arch=amd64 ;;
    'Linux aarch64'|'Linux arm64') arch=arm64 ;;
    *) die "unsupported operating system or architecture" ;;
esac
tmp=$(mktemp -d)
created=0
privileged_parent=0
cleanup() {
    rm -rf "$tmp"
    if (( created )) && "${runner[@]}" test ! -e "$dir/device.json"; then
        # Never recursively remove a user-controlled tree. Enrollment itself
        # releases its empty update directory on failure.
        "${runner[@]}" unlink -- "$dir/remote-dev" 2>/dev/null || :
        if (( privileged_parent )); then
            rmdir -- "$dir" 2>/dev/null || :
        else
            "${runner[@]}" rmdir -- "$dir" 2>/dev/null || :
        fi
    fi
}
trap cleanup EXIT
start=$(awk '/^__REMOTE_DEV_ARCHIVE__$/ { print NR+1; exit }' "$0")
[[ -n $start ]] || die "missing payload"
tail -n +"$start" "$0" > "$tmp/pkg"
if [[ $0 == /proc/self/fd/9 ]]; then
    exec 9<&-
fi
echo "@SHA256@  $tmp/pkg" | sha256sum -c - >/dev/null
tar -xzf "$tmp/pkg" -C "$tmp"
(
    cd "$tmp"
    # sha256sum -c alone accepts a manifest that omits one architecture.
    for binary in amd64/remote-dev arm64/remote-dev; do
        grep -Eq "^[[:xdigit:]]{64} [ *]$binary$" checksums.sha256 ||
            die "missing checksum for $binary"
    done
    sha256sum -c checksums.sha256
)
runner=()
if (( EUID != uid )); then
    command -v runuser >/dev/null
    runner=(runuser -u "$account" --)
fi
if [[ $mode == background ]]; then
    "${runner[@]}" sh -ec 'command -v nohup >/dev/null && command -v sleep >/dev/null' ||
        die "background installation needs nohup and sleep for $account"
fi
if (( EUID == 0 )) && { (( uid == 0 )) || ! "${runner[@]}" test -w "$(dirname -- "$dir")"; }; then
    # Check each ancestor without following symlinks. In a sticky, root-owned
    # directory such as /tmp other users cannot replace root-owned children.
    parent=
    IFS=/ read -ra parts <<< "$(dirname -- "$dir")"
    for part in "${parts[@]}"; do
        [[ -n $part && $part != . ]] || continue
        parent="$parent/$part"
        read -r owner hex < <(stat -c '%u %f' -- "$parent")
        modebits=$((16#$hex))
        (( owner == 0 && (modebits & 0170000) == 0040000 &&
           ((modebits & 022) == 0 || (modebits & 01000) != 0) )) || die "unsafe installation parent"
    done
    mkdir -m 700 -- "$dir"
    privileged_parent=1
    created=1
    chown "$uid" "$dir"
else
    "${runner[@]}" mkdir -m 700 -- "$dir"
    created=1
fi
"${runner[@]}" sh -ec 'umask 077; set -C; cat > "$1/remote-dev"; chmod 700 "$1/remote-dev"' sh "$dir" < "$tmp/$arch/remote-dev"
# Keep the invitation on the operator's side of the user boundary.
"${runner[@]}" "$dir/remote-dev" enroll --dir "$dir" --invite - < "$invite"
"${runner[@]}" test -s "$dir/device.json" || die "enrollment incomplete"
created=0
rm -rf "$tmp"
trap - EXIT
echo "Paired in $dir ($arch, $account, $mode)"
case $mode in
    foreground) exec "${runner[@]}" "$dir/remote-dev" reverse --dir "$dir" ;;
    background)
        "${runner[@]}" sh -ec '
            cd "$1"
            nohup ./remote-dev reverse --dir "$1" </dev/null >worker.log 2>&1 &
            pid=$!
            # A shell can start an asynchronous job even if exec fails.
            # Check local startup without requiring Hub connectivity.
            sleep 1
            if ! kill -0 "$pid" 2>/dev/null; then
                wait "$pid" || :
                echo "Worker exited during startup. See $1/worker.log" >&2
                exit 1
            fi
            if ! echo "$pid" >worker.pid; then
                kill "$pid" 2>/dev/null || :
                exit 1
            fi
        ' sh "$dir" ;;
    systemd)
        file="/etc/systemd/system/$unit.service"
        (set -C; cat > "$file" <<UNIT
[Unit]
Description=remote-dev reverse worker
After=network-online.target

[Service]
User=$account
ExecStart=$dir/remote-dev reverse --dir $dir
Restart=on-failure
RestartSec=5
UMask=0077

[Install]
WantedBy=multi-user.target
UNIT
        )
        chmod 644 "$file"
        systemctl daemon-reload
        systemctl enable --now "$unit.service"
        systemctl is-active --quiet "$unit.service" ;;
esac
exit 0
__REMOTE_DEV_ARCHIVE__
