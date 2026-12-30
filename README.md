# AuthSecured 1.4.1

AuthSecured is one authentication codebase delivered as either a server plugin
or a Fabric server mod. It supports Minecraft 1.21 through the current stable
release, 26.4.1.

## Platforms

- Paper, Purpur, Folia, Spigot, and Leaf: install `authsecured-paper-1.4.1.jar`
  in `plugins/`.
- Fabric: install `authsecured-fabric-1.4.1+mc26.x.jar` for any `26.x` release
  (`26.1`–`26.4.1`), or the exact `+mc1.21.1` / `+mc1.21.11` JAR in `mods/`,
  together with the matching Fabric API release.
- Minecraft 1.21.x requires Java 21. Minecraft 26.x requires Java 25 or newer.

The complete target list and Fabric API mapping are documented in
[SUPPORTED_VERSIONS.md](SUPPORTED_VERSIONS.md).

## Features

- Argon2id password hashing through Bouncy Castle, plus transparent verification
  and automatic Argon2id upgrade for migrated Argon2i and BCrypt hashes.
- [EasyAuth SQLite migration](docs/deployment.md#migrating-from-easyauth) via `/authadmin import easyauth <sqlite-file>`.
- SQLite by default, with PostgreSQL support and HikariCP connection pooling.
- Account and IP rate limiting through Redis or an in-memory fallback.
- Optional reconnect sessions with persistent/non-persistent storage and IP
  verification, optionally kept alive while the player stays online so a
  reconnect or proxy server switch does not ask for the password again.
- English, Russian, Spanish, Italian, and French messages.
- Pre-authentication restrictions for movement, chat, commands, inventory,
  interaction, block actions, combat, item pickup/drop, and hunger.
- Always-on redaction of authentication command arguments from Fabric command
  diagnostics and debug exception logs.
- A Paper log filter blocks raw login, registration, and password-change
  commands before formatting, while event interception protects later dispatch.
- Configurable authentication deadline with automatic kick.
- Runtime status, diagnostics, granular admin permissions, and audit viewing.
- Secure temporary password reset that forces the player to choose a permanent
  password before authentication completes.
- Optional privacy-safe failed-login and new-address alerts through Discord webhooks or a
  Telegram bot, with per-player cooldown.
- Shared domain and application services across Paper and Fabric, with only the
  server API adapters kept platform-specific.

## Build

Requirements: Bash and JDK 25+ (JDK 26 recommended) to run Gradle 9.9.0 and Fabric Loom 1.20.2. Gradle toolchains
select Java 21 for Paper / Minecraft 1.21.x and Java 25-compatible bytecode for 26.x.

```bash
./build_and_test.sh
```

This runs every unit/integration test and builds:

- `build/libs/authsecured-paper-1.4.1.jar`
- `build/libs/authsecured-fabric-1.4.1+mc26.x.jar`

Build every supported Fabric target:

```bash
./build_fabric_matrix.sh
```

GitHub Actions runs the same tests and builds for every push and pull request,
and builds every Fabric target listed in `build_fabric_matrix.sh` in parallel.
Every target tests command registration. If the repository owner has accepted the
[Minecraft EULA](https://aka.ms/MinecraftEULA), setting the Actions variable
`MINECRAFT_EULA=true` also starts the universal JAR on the newest supported
Fabric server in both workflows. The check waits for startup and verifies a
console command on localhost. To run it locally after building, use
`MINECRAFT_EULA=true bash scripts/smoke_fabric.sh` after accepting the EULA.
Pushing a `v<version>` tag runs the Release workflow, which builds all of them and
publishes the GitHub and Modrinth releases.

Build one Fabric target:

```bash
./gradlew :platform-fabric:clean :platform-fabric:build -Pminecraft_version=1.21.11
```

## Installation

1. Stop the server.
2. Copy the correct artifact to `plugins/` (Paper-compatible server) or `mods/`
   (Fabric server). Fabric also requires Fabric API for the exact game version.
3. Start once to generate `config/authsecured/` on Fabric or
   `plugins/AuthSecured/` on Paper.
4. Without `AUTHSECURED_IP_SECRET`, AuthSecured generates `ip-secret.key` in its
   data directory and uses it on subsequent starts. Back up this file. For a
   network sharing a database or Redis, set the same long random
   `AUTHSECURED_IP_SECRET` on every server before players join. It overrides the file.
   Changing the secret invalidates IP-bound sessions and rate-limit identities
   and prevents decryption of existing 2FA secrets. Restore the original secret
   or use `/authadmin resetpassword` for affected accounts to reset their 2FA.
   Set database and Redis environment variables when those integrations are enabled.
5. Review online-mode bypass and all pre-authentication restrictions before
   exposing the server publicly.

Passwords are accepted as command arguments because Minecraft has no native
masked server-command input. AuthSecured never logs those values. Fabric redacts
authentication arguments before diagnostics. Paper blocks its built-in raw
command record before console formatting and also redacts the later command
event. `/authadmin resetpassword` does not accept a password argument at all.
Its temporary password uses only safe letters and digits. An in-game
administrator can copy it by clicking the highlighted password with the left
mouse button.
Players should still avoid reusing a password from any other service.

Do not install both artifacts on the same server. They contain the same core but
target different server APIs.

## Commands

| Command | Usage | Permission |
| --- | --- | --- |
| `/register` | `/register <password> <confirmation>` | everyone |
| `/login` | `/login <password>` | everyone |
| `/changepassword` | `/changepassword <old> <new>` | everyone |
| `/logout` | `/logout` | everyone |
| `/authstatus` | `/authstatus` | everyone |
| `/sessions` | `/sessions [revoke]` shows or ends your saved sessions | everyone |
| `/2fa` | `/2fa enable`, `/2fa confirm <code>`, `/2fa disable <code>`, `/2fa regenerate <code>`, `/2fa status`. After `/login`, `/2fa <code>` finishes the login | everyone |
| `/authadmin status` | show service and database state | `authsecured.admin.status` / level 2 |
| `/authadmin info <player>` | show account, 2FA and session status | `authsecured.admin.info` / level 2 |
| `/authadmin doctor` | run configuration diagnostics | `authsecured.admin.doctor` / level 3 |
| `/authadmin notifications test [discord\|telegram]` | send a test message and report delivery | `authsecured.admin.notifications` / level 3 |
| `/authadmin reload` | reload runtime configuration | `authsecured.admin.reload` / level 3 |
| `/authadmin session gettimeout` | show the active session timeout | `authsecured.admin.session` / level 3 |
| `/authadmin session settimeout <seconds>` | change timeout for new sessions immediately | `authsecured.admin.session` / level 3 |
| `/authadmin audit [limit]` | show recent privacy-safe audit records | `authsecured.admin.audit` / level 3 |
| `/authadmin audit player <name> [limit]` | filter audit records by account | `authsecured.admin.audit` / level 3 |
| `/authadmin unlock <player>` | unlock an account | `authsecured.admin.unlock` / level 3 |
| `/authadmin unregister <player>` | delete an account | `authsecured.admin.unregister` / level 4 |
| `/authadmin resetpassword <player>` | generate an expiring temporary password for another player in-game | `authsecured.admin.resetpassword` / level 4 |
| `/authadmin import easyauth <sqlite-file>` | import accounts from an EasyAuth SQLite database | `authsecured.admin.import` / level 4 |

Paper permission plugins and Fabric permission mods supporting
`fabric-permissions-api` (such as LuckPerms) may grant one operation
(`authsecured.admin.<operation>`) or the parent `authsecured.admin` node. When
no Fabric permission provider sets a node, Fabric falls back to the vanilla OP
levels in `admin.fabric-permission-levels`.

Use `/changepassword` for your own account. An administrative reset revokes saved
sessions and removes 2FA so the player can recover access. The player must replace
the temporary password before a session can be saved again. Restoring a saved
session shows failed login attempts since the last full login and keeps the counter intact.

`/logout` ends local authorization immediately. Both `/logout` and
`/sessions revoke` revoke the saved session IDs found in a database snapshot.
If the write fails, the server blocks local auto-restore of those sessions and
retries the same IDs. If the snapshot cannot be read, the retry uses session IDs
already observed by this backend. See [deployment notes](docs/deployment.md#deferred-session-revocation-during-database-outages)
for the scope of this guarantee.

Both alert types are off by default. Enable `notifications.login-failures.enabled`
for failed attempts or `notifications.new-address.enabled` for successful logins and saved
sessions from a changed address. Enable at least one channel with `notifications.discord.enabled`
or `notifications.telegram.enabled`. Alerts never include passwords or IP addresses. Each alert
type has a separate cooldown per player using `notifications.login-failures.cooldown-seconds`. Credentials can be entered directly in `config.yml`, or more safely
through `AUTHSECURED_DISCORD_WEBHOOK`, `AUTHSECURED_TELEGRAM_BOT_TOKEN`, and
`AUTHSECURED_TELEGRAM_CHAT_ID`. Restart after changing notification endpoints.
Run `/authadmin doctor` to see the active configuration for each channel. Run
`/authadmin notifications test` to check delivery to both channels, or add
`discord` or `telegram` to test one. Each server allows one test send every
10 seconds. Automatic alerts are limited to 10 events per 10 seconds across all players. Put direct Telegram chat IDs in quotes in `config.yml`.

Audit and expired-session cleanup runs off the server thread at the configured
interval. `logging.audit.retention-days` controls how long audit rows remain.
For proxy networks using shared Redis limits, set `redis.required: true` so
authentication fails closed if Redis becomes unavailable. Optional Redis uses
local limits during an outage, including at startup, and retries on the first
operation after a minute. After a deferred reset, shared failed-attempt
counters keep their original TTL. Redis clears only locks known to predate
the reset. `/authadmin doctor` distinguishes the two modes and
reports the active database transport and Argon2 settings after a reload.
Restart the server to apply changes to these settings.

## Configuration and deployment

Back up the database before upgrading. Schema V7 normalizes existing SQLite timestamps to
nine fractional digits. Allow time for this migration on large audit tables. SQLite uses
WAL with synchronous mode NORMAL, so a power loss can discard recently committed changes.
The database executor queues up to 64 pending tasks per worker and rejects new work
during overload. Before recording the next password or authenticator failure, the stored account
counter drops by one per full quiet window (`security.rate-limit.login.per-account.window-seconds`,
600 seconds by default). Timed locks keep their configured duration.

The generated configuration contains database, Redis, password policy, session,
online-mode bypass, localization, and restriction settings. See
[docs/deployment.md](docs/deployment.md) for production notes and
[docs/architecture.md](docs/architecture.md) for module boundaries.

## License

[MIT](LICENSE)

Author: touchfalls.
