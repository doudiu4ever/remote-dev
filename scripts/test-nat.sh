#!/usr/bin/env bash
# Run only in disposable namespaces. Exiting PID 1 also stops the Hub and Workers.
set -euo pipefail
binary=$(realpath -e "${1:?pass the path to a native Linux remote-dev binary}")
exec timeout -k 5s 90s unshare --user --map-root-user --mount --propagation private \
    --net --pid --fork --kill-child --mount-proc bash -euo pipefail -s -- "$binary" <<'LAB'
# Keep the build directory accessible even when TMPDIR is under /run.
cd -- "$(dirname -- "$1")"
binary="./$(basename -- "$1")"
mount -t tmpfs -o mode=0700 tmpfs /run
export REMOTE_DEV_DIR=/run/keys/hub
trap 'echo "NAT test failed at line $LINENO" >&2; [[ ! -f /run/hub.log ]] || cat /run/hub.log >&2' ERR

# Only the gateway has two interfaces. The Hub has no route to the LAN.
for node in hub edge; do
    ip netns add "$node"
    ip -n "$node" link set lo up
done
ip link add wan type veth peer name eth0 netns hub
ip link add lan type veth peer name eth0 netns edge
ip addr add 192.0.2.1/24 dev wan
ip addr add 10.0.0.1/24 dev lan
ip link set wan up
ip link set lan up
ip -n hub addr add 192.0.2.2/24 dev eth0
ip -n edge addr add 10.0.0.2/24 dev eth0
ip -n hub link set eth0 up
ip -n edge link set eth0 up
ip -n edge route add default via 10.0.0.1

sysctl -qw net.ipv4.ip_forward=1
nft -f - <<'RULES'
table ip gateway {
    chain forward {
        type filter hook forward priority filter; policy drop;
        iifname "lan" oifname "wan" ip daddr 192.0.2.2 tcp dport 9443 accept
        iifname "wan" oifname "lan" ct state established accept
    }
    chain postrouting {
        type nat hook postrouting priority srcnat;
        oifname "wan" masquerade
    }
}
RULES

# The second Worker connects locally in the Hub namespace, outside the outage.
"$binary" init --dir /run/keys --hosts edge,other
ip netns exec hub "$binary" hub --listen 192.0.2.2:9443 2>/run/hub.log &
for attempt in {1..100}; do
    [[ -S $REMOTE_DEV_DIR/admin.sock ]] && break
    sleep 0.05
done

# Older jq versions may exit successfully on empty input with -e alone.
result() {
    "$binary" "$@" | jq -se '
        if length == 1 and (.[0] | type == "object") then .[0]
        else error("expected exactly one JSON object") end'
}
open_session() {
    result session open --host "$1" --reverse | jq -er '.id | strings | select(length > 0)'
}
wait_online() {
    result session wait "$1" --timeout 5s | jq -e --arg id "$1" '.id == $id and .state == "online"' >/dev/null
}
probe() {
    result probe --host "$1" | jq -ceS --arg name "$1" '
        if .host == $name and .route == "reverse-mtls" and
           (.generation | type == "number" and . > 0) and (.instance | type == "string" and length > 0)
        then . else error("unexpected probe result") end'
}
check_remaining() {
    local current
    result list | jq -e --argjson other "$other" '.hosts == [$other]' >/dev/null
    current=$(probe other)
    [[ $current == "$other" ]]
}

other_id=$(open_session other)
ip netns exec hub "$binary" reverse --dir /run/keys/other --to 192.0.2.2:9443 &
wait_online "$other_id"
other=$(probe other)

sid=$(open_session edge)
dial=(ip netns exec edge "$binary" reverse --dir /run/keys/edge --to 192.0.2.2:9443)
"${dial[@]}" &
first=$!
wait_online "$sid"
before=$(probe edge)
ip netns exec hub ss -4Hnt state established '( sport = :9443 and dst 192.0.2.1 )' | grep -q .
echo 'PASS reverse mTLS through source NAT'

# Drop both directions without stopping a process or sending TCP resets.
nft 'add chain ip gateway outage { type filter hook forward priority -10; policy drop; }'
start=$SECONDS
while true; do
    state=$(result session show "$sid" | jq -er --arg id "$sid" 'select(.id == $id) | .state')
    elapsed=$((SECONDS - start))
    if (( elapsed > 55 )); then
        echo "No waiting state within 55s, last state $state" >&2
        exit 1
    fi
    [[ $state == waiting ]] && break
    [[ $state == online ]]
    sleep 0.5
done
kill -0 "$first"
check_remaining
echo "PASS silent outage detected after ${elapsed}s, other route intact"
kill "$first"
wait "$first"
nft delete chain ip gateway outage

"${dial[@]}" &
second=$!
wait_online "$sid"
probe edge | jq -e --argjson old "$before" \
    '.generation > $old.generation and .instance != $old.instance' >/dev/null
echo 'PASS re-dial on the same session with a new generation'

result session close "$sid" | jq -e --arg id "$sid" '.id == $id and .state == "closed"' >/dev/null
wait "$second"
if timeout 5s "${dial[@]}" 2>/run/retry.log; then
    echo 'Closed session accepted a Worker' >&2
    exit 1
else
    [[ $? == 1 ]]
fi
grep -q 'no active authorization for this route' /run/hub.log
grep -q 'connection ended before the initial probe' /run/retry.log
check_remaining
echo 'PASS closed session rejected the next connection, other route intact'
LAB
