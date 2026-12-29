package io.github.touchfalls.authsecured.ports;

import io.github.touchfalls.authsecured.domain.auth.AuthState;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Port for managing pre-authentication player restrictions.
 * Implemented by each platform adapter.
 */
public interface PlayerRestrictionAdapter {
    void setPlayerAuthenticated(UUID playerUuid);
    void setPlayerUnauthenticated(UUID playerUuid, Object location);

    /**
     * Keeps the player restricted but allows the temporary-password change flow.
     * Adapters that do not track this state reject pre-login password changes.
     */
    default void setPasswordChangeRequired(UUID playerUuid) {
    }
    void removePlayer(UUID playerUuid);
    boolean isAuthenticated(UUID playerUuid);
    AuthState getAuthState(UUID playerUuid);

    /** Thread-safe lookup of an online player's auth state; empty when the player is offline. */
    default Optional<AuthState> findOnlineAuthState(UUID playerUuid) {
        return Optional.empty();
    }

    /** Snapshot of the online players that are currently authenticated. */
    Set<UUID> getAuthenticatedPlayers();
}
