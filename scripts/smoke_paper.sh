#!/usr/bin/env bash
# Run the built Paper JAR on the newest Paper server release and verify startup, commands, and shutdown.
set -euo pipefail

test "${MINECRAFT_EULA:-}" = true || { echo "Minecraft EULA acceptance is required" >&2; exit 1; }

user_agent="AuthSecured-CI/1.0 (https://github.com/touchfalls/authsecured)"
shopt -s nullglob
jars=(platform-paper/build/libs/authsecured-paper-*.jar)
if [ "${#jars[@]}" -ne 1 ]; then
    echo "Expected exactly one Paper JAR in platform-paper/build/libs, found ${#jars[@]}" >&2
    exit 1
fi
plugin_jar="$(cd "$(dirname "${jars[0]}")" && pwd)/$(basename "${jars[0]}")"

# Pick the newest supported Paper version (1.21+ or 26.x) with a STABLE default server build.
download_url=""
versions=$(curl -fsSL --retry 3 -H "User-Agent: $user_agent" \
    "https://fill.papermc.io/v3/projects/paper" \
    | jq -r '.versions | to_entries | map(.value[]) | .[] | select(test("^(1\\.21|26\\.)"))')
for version in $versions; do
    url=$(curl -fsSL --retry 2 -H "User-Agent: $user_agent" \
        "https://fill.papermc.io/v3/projects/paper/versions/$version/builds" 2>/dev/null \
        | jq -r '[ .[] | select(.channel == "STABLE" and (.downloads."server:default".url // "") != "") ] | max_by(.id) | .downloads."server:default".url // empty' || true)
    if [ -n "$url" ]; then
        echo "Selected Paper $version ($url)"
        download_url="$url"
        break
    fi
done
if [ -z "$download_url" ]; then
    echo "Could not find a downloadable Paper server build from Fill API" >&2
    exit 1
fi

dir=$(mktemp -d)
server_pid=""
terminate_server() {
    local pid="$1"
    if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
        return 0
    fi
    kill "$pid" 2>/dev/null || true
    for _ in $(seq 1 5); do
        if ! kill -0 "$pid" 2>/dev/null; then
            return 0
        fi
        sleep 1
    done
    kill -9 "$pid" 2>/dev/null || true
}
cleanup() {
    if [ -n "$server_pid" ]; then
        terminate_server "$server_pid"
        wait "$server_pid" 2>/dev/null || true
    fi
    rm -rf "$dir"
}
trap cleanup EXIT

mkdir "$dir/plugins"
cp "$plugin_jar" "$dir/plugins/"
cd "$dir"
curl -fsSL --retry 3 -H "User-Agent: $user_agent" "$download_url" -o paper.jar
printf 'eula=%s\n' "$MINECRAFT_EULA" > eula.txt
printf 'server-ip=127.0.0.1\nserver-port=0\nonline-mode=false\nview-distance=3\nsimulation-distance=3\nallow-nether=false\ngenerate-structures=false\nlevel-type=minecraft\\:flat\nspawn-monsters=false\nspawn-animals=false\n' > server.properties
printf 'settings:\n  allow-end: false\n' > bukkit.yml

mkfifo stdin.fifo
exec 3<> stdin.fifo
: > startup.log
java -Xmx1G -jar paper.jar --nogui < stdin.fifo > startup.log 2>&1 &
server_pid=$!

started=false
for _ in $(seq 1 180); do
    if grep -Fq 'Done (' startup.log; then
        started=true
        break
    fi
    if ! kill -0 "$server_pid" 2>/dev/null; then
        break
    fi
    sleep 1
done

if [ "$started" = true ]; then
    printf 'authadmin session gettimeout\n' >&3
    for _ in $(seq 1 15); do
        if grep -Fq 'Current session timeout' startup.log; then
            break
        fi
        sleep 1
    done
    printf 'stop\n' >&3
    for _ in $(seq 1 30); do
        if ! kill -0 "$server_pid" 2>/dev/null; then
            break
        fi
        sleep 1
    done
fi
exec 3>&-

terminate_server "$server_pid"
wait "$server_pid" || true
server_pid=""

cat startup.log
grep -Fq 'AuthSecured plugin successfully enabled!' startup.log
grep -Fq 'Done (' startup.log
grep -Fq 'Current session timeout' startup.log
grep -Fq 'AuthSecured plugin disabled.' startup.log
