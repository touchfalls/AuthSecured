# AuthSecured 1.4.1

**Security update for Paper and Fabric.** We recommend upgrading before reopening your server to players. Earlier builds could expose passwords or 2FA codes in logs and allow some actions before login. Updating protects future logins. See below for what to do about existing logs.

## What changed

- **Command privacy.** Paper and Fabric now filter sensitive commands in Log4j, including commands with extra spaces. Conflicting login aliases are blocked before authentication to keep passwords out of unrelated plugins and mods.
- **Admin permissions.** Paper rejects command blocks and proxied senders for `/authadmin`. Fabric rejects invalid permission levels such as `.nan` that could grant access to ordinary players.
- **Pre-login restrictions.** Fabric blocks additional attacks, portal travel, inventory actions and operator packets. Paper closes open inventories on logout and protects vehicles, hanging entities and books. Locked players no longer attract mobs on Paper.
- **Two-factor authentication.** Concurrent setup requests can no longer overwrite an active authenticator. Codes checked against a replaced or disabled secret are rejected.
- **Sessions and reconnects.** Registration and permanent password selection after a temporary reset now create a session when enabled. Delayed logout and timeout tasks check the current connection. Starting a server with nonpersistent sessions no longer clears shared database sessions.
- **Database reliability.** SQLite now compares timestamps consistently within the same second and handles competing writes more reliably. PostgreSQL uses the application clock for session expiry.
- **Overload protection.** Registration and login share limits on concurrent password checks. Redis failures trigger a cooldown, pending work is bounded and notification bursts are limited.
- **EasyAuth imports.** Large imports process accounts one at a time. The importer rejects unsafe paths and skips virtual tables.

## Upgrading from 1.4.0

1. **Stop player traffic and shut down all backends sharing the database.** Schedule extra time for the first start if you have large audit tables. Use a full restart for this update.
2. **Back up the database and AuthSecured data folder.** Keep the old JAR separately. For SQLite, copy the database and any accompanying `-wal` and `-shm` files together after shutdown. For PostgreSQL, take a restorable backup. Preserve the exact `ip-secret.key` or `AUTHSECURED_IP_SECRET` value. Changing it breaks existing authenticator secrets and IP-bound sessions.
3. **Replace the old JAR.** Install the Paper build in `plugins/` or the matching Fabric build in `mods/` with the correct Fabric API. Keep only one AuthSecured JAR per server. Keep your existing accounts and configuration. No EasyAuth reimport is needed. Check that `admin.fabric-permission-levels` contains only integers from 0 to 4.
4. **Start one backend first.** AuthSecured automatically migrates SQLite and PostgreSQL to schema 7. SQLite rewrites timestamps, and both databases update indexes. Wait for startup to finish. Check `/authadmin status` and `/authadmin doctor` before starting the other upgraded backends.
5. **Test before reopening.** Use a test account to check pre-login restrictions, login, 2FA, logout and reconnect. If you share sessions, also test switching servers through the proxy. Use disposable credentials when checking that logs hide arguments.

**If migration fails**, keep all backends offline. Save the error privately. To roll back, restore the pre-upgrade database, configuration, secret and matching old JARs together. Replacing the JAR alone leaves the upgraded schema in place.

## If credentials may have been exposed

- Restrict access to current and archived logs, hosting consoles and command-spy records. Keep any evidence private. Never post raw logs in a support ticket.
- Review `/authadmin audit` and admin permissions for unexpected activity. Ask affected players to change exposed passwords wherever reused, revoke saved sessions with `/sessions revoke` and check `/2fa status`.
- If a player unexpectedly lost 2FA or cannot sign in, verify their identity before using `/authadmin resetpassword <player>`. This clears their 2FA setup. Deliver the temporary password privately and have them set a new password and re-enable 2FA.
