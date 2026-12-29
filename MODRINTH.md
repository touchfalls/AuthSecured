# AuthSecured

AuthSecured adds password login and optional two-factor authentication to dedicated Minecraft servers. Install it as a **Paper plugin** or a **Fabric server mod**. Players can join with a vanilla client.

## Why AuthSecured?

- **Server-side only** — no client modifications required.
- **Built-in two-factor authentication** — compatible with authenticator apps.
- **EasyAuth migration** (since AuthSecured 1.4.0) — preserve existing accounts and supported passwords.
- **Universal Fabric 26.x support** — one JAR for multiple Minecraft versions.
- **Flexible storage** — SQLite, PostgreSQL and Redis integration.
- **Free and open source** — MIT licensed.

## Security

- Argon2id password hashing with automatic hash upgrades.
- Two-factor authentication (TOTP) with encrypted secrets and one-time backup codes.
- Brute-force protection with per-account and per-IP rate limiting.
- Automatic temporary account locking after repeated failed attempts.
- Configurable registration limits per IP address.
- Common password and username-based password rejection.
- Sensitive authentication command filtering in server logs.
- Optional Discord and Telegram security notifications.
- Security audit logging.

## Player experience

- Simple password registration and login.
- Optional IP-bound reconnect sessions.
- Player-controlled session revocation.
- Configurable authentication timeout.
- Automatic authentication for verified online-mode players.
- Password changes and account recovery.
- English, Russian, Spanish, Italian and French translations.

## Pre-authentication restrictions

Control what players can do before logging in.

- Movement and flight
- Chat and commands
- Inventory access
- Block breaking and placement
- Item pickup and dropping
- Combat and damage
- Entity and block interactions
- Hunger changes

Restrictions are configurable through `config.yml`.

## Administration

- In-game server status and configuration diagnostics.
- Authentication history and security audit logs.
- Granular permissions for individual administrative operations.
- LuckPerms integration on Fabric through `fabric-permissions-api`.
- Expiring temporary passwords with forced password changes.
- Account unlocking and management.
- Runtime configuration reload.
- Discord webhook and Telegram notification testing.

## Moving from EasyAuth?

Starting with **AuthSecured 1.4.0**, you can migrate accounts directly from an EasyAuth SQLite database. Players with supported password hashes can keep their existing passwords.

Supported password formats:

- Argon2id
- Argon2i
- BCrypt

Legacy hashes automatically upgrade to Argon2id after a successful login. Existing AuthSecured accounts are never overwritten.

Back up both databases, verify player UUIDs and place `easyauth.db` inside the server directory. Run the following command in the local server console.

```text
authadmin import easyauth easyauth.db
```

**Note:** TOTP secrets and passkeys are not transferred. Players must configure their authenticator again.

## Compatibility

| Platform | Minecraft versions |
|---|---|
| Paper | 1.21–26.4.1 |
| Purpur | 1.21–26.4.1 |
| Folia | 1.21–26.4.1 |
| Spigot | 1.21–26.4.1 |
| Leaf | 1.21–26.4.1 |
| Fabric | 1.21.1, 1.21.11, 26.1–26.4.1 |

### Fabric

Starting with AuthSecured 1.4.0, a single universal Fabric JAR supports Minecraft 26.1 through 26.4.1.

Fabric requires the matching Fabric API for your Minecraft version.

### Java requirements

- Minecraft 1.21.x — Java 21
- Minecraft 26.x — Java 25 or newer

## Installation

1. Download the appropriate AuthSecured JAR.
2. Place the plugin in `plugins/` or the Fabric mod in `mods/`.
3. Install Fabric API if using Fabric.
4. Start your server.
5. Review the generated configuration and back up `ip-secret.key`.
6. Run `/authadmin doctor` to verify your installation.

Do not install both platform artifacts on the same server.

## Commands

| Command | Description |
|---|---|
| `/register` | Create an account |
| `/login` | Authenticate |
| `/logout` | End authentication |
| `/changepassword` | Change your password |
| `/authstatus` | Check authentication status |
| `/sessions` | Manage saved sessions |
| `/2fa` | Manage two-factor authentication |
| `/authadmin status` | View server status |
| `/authadmin doctor` | Run diagnostics |
| `/authadmin audit` | View security events |
| `/authadmin resetpassword` | Generate a temporary password |
| `/authadmin unlock` | Unlock an account |
| `/authadmin reload` | Reload configuration |

## Open Source

AuthSecured is free and open source. Contributions, suggestions and bug reports are welcome.

[GitHub](https://github.com/touchfalls/AuthSecured) · [Report an issue](https://github.com/touchfalls/AuthSecured/issues)

**Author:** touchfalls

**License:** MIT
