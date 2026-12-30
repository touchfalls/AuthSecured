# Deployment Guide

## Production Network Topology

```text
Internet ──► Proxy (optional) ──► Paper/Purpur plugin or Fabric server mod
                                               │
                                               └──► SQLite or PostgreSQL + optional Redis
```

## Platform installation

- Paper-compatible server: copy `authsecured-paper-<version>.jar` to `plugins/`.
- Fabric server: copy `authsecured-fabric-<version>+mc26.x.jar` for any 26.x release
  (or `+mc1.21.1` / `+mc1.21.11` for 1.21.x) and the matching Fabric API to `mods/`.
  See [SUPPORTED_VERSIONS.md](../SUPPORTED_VERSIONS.md) for the full mapping.
- Use Java 21 for Minecraft 1.21.x and Java 25 or newer for Minecraft 26.x.
- Never load both AuthSecured artifacts in one server process.

## Recommended Environment Variables
- `AUTHSECURED_DB_PASSWORD`: PostgreSQL database password
- `AUTHSECURED_IP_SECRET`: long random server secret for IP HMAC hashing and for
  encrypting two-factor secrets; keep it stable and backed up. If it changes,
  IP-bound sessions end and players with `/2fa` enabled cannot log in until an
  administrator runs `/authadmin resetpassword` for them. Without the variable the
  secret is the generated `ip-secret.key` file, which needs the same care.
- `AUTHSECURED_REDIS_URI`: Optional Redis connection string
- `AUTHSECURED_DISCORD_WEBHOOK`: Optional Discord webhook for login alerts
- `AUTHSECURED_TELEGRAM_BOT_TOKEN`: Optional Telegram bot token
- `AUTHSECURED_TELEGRAM_CHAT_ID`: Telegram destination used with the bot token

Keep every credential in the server environment. Do not paste database
passwords, webhook URLs, or Telegram bot tokens directly into `config.yml`.
Enable `notifications.login-failures.enabled` for failed attempts and
`notifications.new-address.enabled` for address changes on successful logins and restored
sessions. Restart after changing alert settings.

For proxied offline-mode backends, restrict direct backend access and configure
the proxy's secure player forwarding. Otherwise UUIDs and client addresses are
not trustworthy. Back up the database before upgrades and test the selected
platform artifact on a staging server first.

To let players log in once and then move between backend servers of a proxy
network, give every backend the same PostgreSQL database and the same
`AUTHSECURED_IP_SECRET`, keep `session.enabled` and `session.persistent` on, and
set `session.extend-while-online: true`. A server switch is a new connection to
another backend, which then accepts the shared session; with the extension
enabled that session stays valid however long the player has been online, and
`session.timeout-seconds` counts from when they leave the network. Only the session
used by the current connection is extended. Other saved sessions keep their own expiry.
New PostgreSQL sessions use the database clock for their lifetime, so backend clock
differences do not shorten them or let cleanup remove them early. Sessions saved by an
older version retain their existing expiry times until they are replaced or expire.

Each PostgreSQL backend checks online accounts in a single batch every two seconds.
A password change, administrative reset or account deletion on another backend
ends the old authorization on the next successful check. If PostgreSQL is unreachable,
remote changes take effect after connectivity returns.
After a failed or delayed check, a connection whose saved session has been deleted
must authenticate again unless its absence was already observed during a normal check.
This also applies if its session expired and was cleaned up during the interruption,
because it cannot be distinguished from a revocation.

### Deferred Session Revocation During Database Outages

`/logout` ends local authorization immediately. Both commands stop renewing
the affected bound session and revoke saved session IDs from a database snapshot.
Backends can have different clocks without changing which IDs are revoked.

- If the write fails, local auto-restore of the affected IDs is blocked.
  Maintenance retries those IDs without selecting sessions created later.
- If the initial read fails, local auto-restore waits for the retry. The server
  retries only IDs it observed at login or session restore, including local
  writes still in progress at the request. Unobserved sessions can remain active. Run
  `/sessions revoke` once the database is available to revoke all currently
  saved sessions.
- Deferred requests live in memory. A restart loses the pending retry and
  other backends cannot see the revocation before it commits to shared PostgreSQL.

## Fabric Behind Velocity (`FabricProxy-Lite`)

1. Install **FabricProxy-Lite** on each Fabric backend and configure Velocity
   with `player-info-forwarding-mode = "modern"` using the same forwarding
   secret file on Velocity and every backend.
2. Keep `online-mode=false` in each backend's `server.properties` and firewall
   the backend port so only the Velocity host can connect directly.
3. Match `hackOnlineMode` in `FabricProxy-Lite` to your Velocity `online-mode`
   setting:
   - **Offline-mode proxy (cracked / password auth):** keep
     `auth.online-mode.trust-proxy-uuid: false` in AuthSecured `config.yml`,
     otherwise every forwarded player could bypass password authentication.
   - **Online-mode proxy (Mojang-verified players only):** you may enable
     `auth.online-mode.trust-proxy-uuid: true` only when Velocity runs in
     `online-mode = true` and direct backend access is blocked.
4. For multi-backend Fabric networks, share one PostgreSQL database, one
   `AUTHSECURED_IP_SECRET` environment variable, optional Redis (`redis.required: true`),
   and `session.extend-while-online: true`.
5. Run `/authadmin doctor` once at least two players are connected: the
   **Player IP addresses** check fails if IP forwarding is misconfigured and
   every player still appears under the proxy's local address.

## Migrating from EasyAuth

1. Back up both your EasyAuth SQLite file and your AuthSecured database.
2. Check that the destination server assigns the same UUIDs as EasyAuth. Keep
   online mode and proxy forwarding consistent. AuthSecured uses the first valid
   UUID from `forced_uuid`, the SQLite `uuid` column, then the JSON `uuid` field.
   If none is valid, it derives an offline UUID from the case-sensitive username.
   A matching name alone cannot authorize a different UUID. If UUIDs differ,
   correct the forwarding or identity configuration before importing.
3. Start AuthSecured and run `/authadmin import easyauth <path-to-easyauth.db>`
   from the **server console** (the file must be inside the server directory).
4. Existing AuthSecured accounts are skipped and never overwritten. Imported
   Argon2id, Argon2i, and BCrypt hashes work immediately; legacy Argon2i and
   BCrypt hashes are automatically upgraded to AuthSecured's Argon2id settings
   on each player's first successful login.
5. Verify a login with a migrated account before retiring EasyAuth. TOTP and
   passkeys are not imported. Ask players to set up TOTP with `/2fa enable`.
