# AuthSecured

Modern, privacy-safe password and two-factor authentication for **Fabric
(`1.21.1`, `1.21.11`, `26.1`–`26.4.1`)** and **Paper / Purpur / Folia / Spigot /
Leaf (`1.21`–`26.4.1`)** dedicated servers — built from one shared core.

## Why AuthSecured

- **Argon2id password hashing** (Bouncy Castle) with automatic background
  rehashing when you raise cost settings or migrate older BCrypt/Argon2i hashes.
- **Built-in 2FA (TOTP)** via `/2fa` with encrypted secrets and one-time backup
  codes.
- **Easy migration from EasyAuth** via `/authadmin import easyauth <sqlite-file>`
  (preserves Argon2id, Argon2i, and BCrypt passwords without overwriting
  existing accounts).
- **Fabric LuckPerms support** (`fabric-permissions-api`) with automatic
  fallback to vanilla OP permission levels 0–4.
- **Privacy-safe Discord & Telegram alerts** for failed logins and new-address
  logins/restores, plus `/authadmin notifications test` and `/authadmin doctor`.
- **Production storage & scaling:** SQLite (WAL) out of the box, PostgreSQL +
  HikariCP and Redis rate limiting for multi-server Velocity/BungeeCord
  networks, and full **Folia** region-thread support.
- **IP-verified reconnect sessions** with optional `session.extend-while-online`
  for seamless proxy server switching.
- **Full pre-authentication restrictions**, configurable login timeout,
  in-game audit log, click-to-copy temporary password reset, and automatic
  password redaction from server logs.
- **5 languages:** English, Russian, Spanish, Italian, and French.

## Supported servers

- **Fabric:** one universal `authsecured-fabric-1.4.0+mc26.x.jar` covers the
  entire `26.1`–`26.4.1` line, plus dedicated builds for `1.21.1` (LTS) and
  `1.21.11` (install with the matching Fabric API). Intermediate `1.21` and
  `1.21.2`–`1.21.10` Fabric builds remain available in release `1.3.2`.
- **Paper, Purpur, Folia, Spigot, Leaf:** one plugin JAR (`authsecured-paper-1.4.0.jar`)
  covers `1.21` through `26.4.1`.

## Installation

1. Place `authsecured-fabric-1.4.0+mc26.x.jar` (or `+mc1.21.1` / `+mc1.21.11`)
   + Fabric API in `mods/`, or `authsecured-paper-1.4.0.jar` in `plugins/`. Do
   not install both together.
2. Java 21 is required for Minecraft `1.21.x`; Java 25+ for Minecraft `26.x`.
3. Start once to generate `config/authsecured/` (Fabric) or
   `plugins/AuthSecured/` (Paper). On single servers `ip-secret.key` is
   generated automatically (back it up); on multi-server networks set the same
   `AUTHSECURED_IP_SECRET` on every backend.
4. Migrating from EasyAuth? Run `/authadmin import easyauth <path-to-easyauth.db>`
   and verify your setup with `/authadmin doctor`.

Author: touchfalls · License: MIT.
