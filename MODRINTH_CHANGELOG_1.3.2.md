# AuthSecured 1.3.2

- Database work uses a bounded queue. During overload, new work fails promptly and JDBC stays off the server thread.
- An account loses one stored login failure per full quiet window before its next failed attempt. The default window is 600 seconds. Active blocks still keep their configured duration.
- The audit log records reloads, session timeout changes, and saved-session revocations from logout. Doctor reports failed audit writes since startup.
- Players are warned when a valid saved session is restored from an address different from their last successful login. Discord and Telegram can also report address changes. Enable this with `notifications.new-address.enabled`.
- Use `/authadmin notifications test [discord|telegram]` to verify delivery. Doctor reports each channel separately.
- Short session timeouts now work with automatic extension. This release also fixes configuration upgrades, authenticator setup links, and session lookups.

Back up the database before upgrading. AuthSecured updates the SQLite and PostgreSQL schemas to version 6.
