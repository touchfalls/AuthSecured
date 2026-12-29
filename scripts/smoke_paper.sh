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

source "$(dirname "$0")/smoke_common.sh"
mkdir "$dir/plugins"
cp "$plugin_jar" "$dir/plugins/"
cd "$dir"
curl -fsSL --retry 3 -H "User-Agent: $user_agent" "$download_url" -o paper.jar
printf 'eula=%s\n' "$MINECRAFT_EULA" > eula.txt
printf 'server-ip=127.0.0.1\nserver-port=0\nonline-mode=false\nview-distance=3\nsimulation-distance=3\nallow-nether=false\ngenerate-structures=false\nlevel-type=minecraft\\:flat\nspawn-monsters=false\nspawn-animals=false\n' > server.properties
printf 'settings:\n  allow-end: false\n' > bukkit.yml

run_smoke_server paper.jar --nogui
grep -Fq 'AuthSecured plugin successfully enabled!' startup.log
grep -Fq 'AuthSecured plugin disabled.' startup.log
