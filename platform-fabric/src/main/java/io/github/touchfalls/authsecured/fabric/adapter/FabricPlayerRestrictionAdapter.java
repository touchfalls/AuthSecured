package io.github.touchfalls.authsecured.fabric.adapter;

import io.github.touchfalls.authsecured.domain.auth.AuthState;
import io.github.touchfalls.authsecured.ports.PlayerRestrictionAdapter;

import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import java.util.concurrent.ConcurrentHashMap;

public final class FabricPlayerRestrictionAdapter implements PlayerRestrictionAdapter {

    private final Map<UUID, AuthState> playerStates = new ConcurrentHashMap<>();
    private volatile Consumer<UUID> commandListRefresher = playerUuid -> { };

    public void setCommandListRefresher(Consumer<UUID> commandListRefresher) {
        this.commandListRefresher = commandListRefresher == null ? playerUuid -> { } : commandListRefresher;
    }

    @Override
    public void setPlayerAuthenticated(UUID playerUuid) {
        boolean changed = playerStates.put(playerUuid, AuthState.AUTHENTICATED) != AuthState.AUTHENTICATED;
        if (changed) commandListRefresher.accept(playerUuid);
    }

    @Override
    public void setPlayerUnauthenticated(UUID playerUuid, Object location) {
        boolean changed = playerStates.put(playerUuid, AuthState.AUTH_REQUIRED) == AuthState.AUTHENTICATED;
        if (changed) commandListRefresher.accept(playerUuid);
    }

    @Override
    public void setPasswordChangeRequired(UUID playerUuid) {
        playerStates.computeIfPresent(playerUuid, (uuid, state) ->
                state == AuthState.AUTHENTICATED ? state : AuthState.PASSWORD_CHANGE_REQUIRED);
    }

    @Override
    public void removePlayer(UUID playerUuid) {
        playerStates.remove(playerUuid);
    }

    @Override
    public boolean isAuthenticated(UUID playerUuid) {
        return getAuthState(playerUuid) == AuthState.AUTHENTICATED;
    }

    @Override
    public AuthState getAuthState(UUID playerUuid) {
        return playerStates.getOrDefault(playerUuid, AuthState.AUTH_REQUIRED);
    }

    @Override
    public Optional<AuthState> findOnlineAuthState(UUID playerUuid) {
        return Optional.ofNullable(playerStates.get(playerUuid));
    }

    @Override
    public Set<UUID> getAuthenticatedPlayers() {
        return playerStates.entrySet().stream()
                .filter(entry -> entry.getValue() == AuthState.AUTHENTICATED)
                .map(Map.Entry::getKey)
                .collect(Collectors.toUnmodifiableSet());
    }
}
