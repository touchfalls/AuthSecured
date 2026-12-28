# AuthSecured 1.4.0

- **Universal Fabric 26.x JAR:** a single `authsecured-fabric-1.4.0+mc26.x.jar` now supports Minecraft `26.1` through `26.4.1`, alongside dedicated builds for `1.21.1` (LTS) and `1.21.11`.
- **Minecraft 26.4 and 26.4.1 support** for both Fabric and Paper/Purpur/Folia/Spigot/Leaf.
- **Fabric LuckPerms support:** `/authadmin` checks `authsecured.admin.<operation>` and `authsecured.admin` through `fabric-permissions-api` when installed, falling back to vanilla OP levels `0–4`.
- **EasyAuth SQLite migration:** import existing accounts with `/authadmin import easyauth <sqlite-file>` without overwriting existing AuthSecured accounts.
- **Transparent Argon2i and BCrypt verification:** imported legacy hashes verify immediately and upgrade automatically to AuthSecured's Argon2id settings on the player's next successful login.
- **Documentation and release pipeline:** added a Fabric + Velocity (`FabricProxy-Lite`) setup guide, parallel GitHub Actions release builds, and CurseForge upload automation.

Back up your database before upgrading or importing accounts.
