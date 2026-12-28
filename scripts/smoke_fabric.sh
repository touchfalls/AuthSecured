#!/usr/bin/env bash
# Run the published 26.x artifact on the newest supported server, using its matching Fabric API.
set -euo pipefail

test "${MINECRAFT_EULA:-}" = true || { echo "Minecraft EULA acceptance is required" >&2; exit 1; }
loader=$(sed -n 's/^fabric_loader_version=//p' gradle.properties)
api=$(sed -n 's/^ *"26\.[^"]*" to "\([^"]*\)".*/\1/p' platform-fabric/build.gradle.kts | tail -1)
mc=${api#*+}
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
mkdir "$dir/mods"
cp platform-fabric/build/libs/authsecured-fabric-*+mc26.x.jar "$dir/mods/"
cd "$dir"
curl -fsSL --retry 3 "https://meta.fabricmc.net/v2/versions/loader/$mc/$loader/1.1.2/server/jar" -o launch.jar
curl -fsSL --retry 3 "https://maven.fabricmc.net/net/fabricmc/fabric-api/fabric-api/$api/fabric-api-$api.jar" -o mods/fabric-api.jar
printf 'eula=%s\n' "$MINECRAFT_EULA" > eula.txt
printf 'server-ip=127.0.0.1\nserver-port=0\nview-distance=3\nsimulation-distance=3\n' > server.properties
printf 'authadmin session gettimeout\nstop\n' | timeout 180 java -Xmx1G -jar launch.jar nogui 2>&1 | tee startup.log
grep -Fq 'AuthSecured initialized for Fabric' startup.log
grep -Fq 'Done (' startup.log
grep -Fq 'Current session timeout' startup.log
