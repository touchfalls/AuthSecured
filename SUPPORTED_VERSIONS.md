# Supported Minecraft versions

AuthSecured supports dedicated servers from Minecraft 1.21 through the current
stable release, 26.4.1.

## Paper-compatible servers

The single `authsecured-paper-1.4.1.jar` artifact is compiled against the
lowest supported Paper API (`1.21`) and uses only API calls retained by newer
Paper, Purpur, Spigot, and Leaf releases through `26.4.1`.

The same artifact runs on Folia. There it changes a player's state on the
thread of the region that owns the player and runs server-wide timers on the
global region, because Folia has no single server thread.

## Fabric servers

Starting with 1.4.0, AuthSecured publishes **three Fabric artifacts**:

- `authsecured-fabric-1.4.1+mc1.21.1.jar` — Minecraft `1.21.1` (LTS, Java 21)
- `authsecured-fabric-1.4.1+mc1.21.11.jar` — Minecraft `1.21.11` (Java 21)
- `authsecured-fabric-1.4.1+mc26.x.jar` — **single universal JAR** for the
  entire `26.x` line (`26.1` through `26.4.1`, Java 25+)

Install the matching Fabric API release for your Minecraft version:

| Minecraft | Artifact | Fabric API |
| --- | --- | --- |
| 1.21.1 | `authsecured-fabric-1.4.1+mc1.21.1.jar` | 0.116.15+1.21.1 |
| 1.21.11 | `authsecured-fabric-1.4.1+mc1.21.11.jar` | 0.141.6+1.21.11 |
| 26.1 | `authsecured-fabric-1.4.1+mc26.x.jar` | 0.145.1+26.1 |
| 26.1.1 | `authsecured-fabric-1.4.1+mc26.x.jar` | 0.145.4+26.1.1 |
| 26.1.2 | `authsecured-fabric-1.4.1+mc26.x.jar` | 0.155.2+26.1.2 |
| 26.2 | `authsecured-fabric-1.4.1+mc26.x.jar` | 0.157.0+26.2 |
| 26.3 | `authsecured-fabric-1.4.1+mc26.x.jar` | 0.164.0+26.3 |
| 26.4 | `authsecured-fabric-1.4.1+mc26.x.jar` | 0.169.4+26.4 |
| 26.4.1 | `authsecured-fabric-1.4.1+mc26.x.jar` | 0.170.1+26.4.1 |

Intermediate `1.21` and `1.21.2`–`1.21.10` Fabric builds remain available in
release `1.3.2`.

Minecraft 1.21.x artifacts target Java 21. Minecraft 26.x artifacts target
Java 25, matching the corresponding dedicated server requirement.

Run `./build_fabric_matrix.sh` to compile every supported Fabric artifact.
