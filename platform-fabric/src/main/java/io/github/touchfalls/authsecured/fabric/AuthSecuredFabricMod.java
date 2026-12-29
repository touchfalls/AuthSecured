package io.github.touchfalls.authsecured.fabric;

import io.github.touchfalls.authsecured.logging.SensitiveCommandLogFilter;
import java.util.Set;
import com.mojang.brigadier.tree.RootCommandNode;
import io.github.touchfalls.authsecured.bootstrap.DependencyContainer;
import io.github.touchfalls.authsecured.domain.auth.AuthResult;
import io.github.touchfalls.authsecured.bootstrap.MaintenanceService;
import io.github.touchfalls.authsecured.fabric.adapter.FabricAuthPlatform;
import io.github.touchfalls.authsecured.fabric.adapter.FabricLogger;
import io.github.touchfalls.authsecured.fabric.adapter.FabricPlayerRestrictionAdapter;
import io.github.touchfalls.authsecured.fabric.command.FabricCommandRegistration;
import io.github.touchfalls.authsecured.infrastructure.config.ConfigManager;
import io.github.touchfalls.authsecured.util.PremiumIdentity;
import net.fabricmc.api.DedicatedServerModInitializer;
import net.fabricmc.fabric.api.entity.event.v1.ServerLivingEntityEvents;
import net.fabricmc.fabric.api.event.lifecycle.v1.ServerLifecycleEvents;
import net.fabricmc.fabric.api.event.lifecycle.v1.ServerTickEvents;
import net.fabricmc.fabric.api.message.v1.ServerMessageEvents;
import net.fabricmc.fabric.api.networking.v1.ServerPlayConnectionEvents;
import net.minecraft.network.chat.Component;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.level.ServerPlayer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;
import java.net.SocketAddress;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public final class AuthSecuredFabricMod implements DedicatedServerModInitializer {

    private static final Logger LOGGER = LoggerFactory.getLogger("AuthSecured");
    private static volatile AuthSecuredFabricMod instance;

    private final FabricPlayerRestrictionAdapter restrictionAdapter = new FabricPlayerRestrictionAdapter();
    private final Map<UUID, String> playerAddresses = new ConcurrentHashMap<>();
    private final Map<UUID, UUID> connectionIds = new ConcurrentHashMap<>();
    private FabricAuthPlatform platform;
    private volatile DependencyContainer container;
    private SensitiveCommandLogFilter logFilter;
    private volatile Set<String> unavailableAliases = Set.of();
    private volatile boolean initialized;
    private int timeoutTickCounter;

    @Override
    public void onInitializeServer() {
        instance = this;
        this.platform = new FabricAuthPlatform(new FabricLogger(LOGGER), restrictionAdapter,
                net.fabricmc.loader.api.FabricLoader.getInstance().getConfigDir().resolve("authsecured"));
        this.platform.setAddressSource(playerAddresses::values);
        this.restrictionAdapter.setCommandListRefresher(this::refreshCommands);

        FabricCommandRegistration.register(this);
        registerLifecycleEvents();
        registerConnectionEvents();
        registerRestrictionEvents();
        registerAuthenticationTimeout();
        LOGGER.info("AuthSecured Fabric adapter registered; core initialization will run during server startup.");
    }

    private void registerLifecycleEvents() {
        ServerLifecycleEvents.SERVER_STARTING.register(server -> {
            platform.setServer(server);
            try {
                logFilter = SensitiveCommandLogFilter.install();
                this.container = new DependencyContainer(platform);
                this.container.init();
                this.initialized = true;
                LOGGER.info("AuthSecured initialized for Fabric at {}",
                        platform.getDataFolder().getAbsolutePath());
            } catch (Exception | LinkageError exception) {
                initialized = false;
                if (container != null) {
                    try {
                        container.close();
                    } catch (RuntimeException closeFailure) {
                        LOGGER.warn("AuthSecured cleanup after a failed start also failed");
                    }
                    container = null;
                }
                LOGGER.error("AuthSecured failed to initialize; players will remain restricted", exception);
            }
        });

        ServerLifecycleEvents.SERVER_STOPPED.register(server -> {
            initialized = false;
            var current = container;
            container = null;
            try {
                if (current != null) current.close();
            } finally {
                if (logFilter != null) logFilter.close();
                logFilter = null;
                platform.setServer(null);
                playerAddresses.clear();
                connectionIds.clear();
            }
            LOGGER.info("AuthSecured Fabric adapter stopped.");
        });
    }

    private void registerConnectionEvents() {
        ServerPlayConnectionEvents.JOIN.register((handler, sender, server) -> {
            ServerPlayer player = handler.getPlayer();
            UUID uuid = player.getUUID();
            String address = extractAddress(handler.getRemoteAddress());
            UUID connectionId = UUID.randomUUID();
            connectionIds.put(uuid, connectionId);
            if (address == null) playerAddresses.remove(uuid);
            else playerAddresses.put(uuid, address);
            restrictionAdapter.setPlayerUnauthenticated(uuid, null);
            DependencyContainer current = container;
            if (!initialized || current == null) {
                handler.disconnect(Component.literal("§cAuthSecured is not initialized."));
                return;
            }

            ConfigManager config = current.getConfigManager();
            if (config.getBoolean("auth.online-mode.bypass-password", true)
                    && PremiumIdentity.isVerified(uuid, platform.isOnlineMode(),
                    config.getBoolean("auth.online-mode.trust-proxy-uuid", false))) {
                restrictionAdapter.setPlayerAuthenticated(uuid);
                current.getAuthenticationTimeoutService().clear(uuid);
                player.sendSystemMessage(Component.literal(message(player, "messages.auth-bypass",
                        "§aOnline-mode active: automatically authenticated!")));
                return;
            }

            if (player.isPassenger() && isRestricted(uuid, "restrictions.freeze-player", true)) {
                player.stopRiding();
            }
            current.getAuthenticationTimeoutService().start(uuid);
            byte[] ipHash = current.getIpHashService().hashIp(address);
            current.getAuthService().restoreSession(uuid, player.getName().getString(), ipHash)
                    .thenCompose(result -> {
                        if (result == AuthResult.SUCCESS || result == AuthResult.SUCCESS_NEW_ADDRESS) {
                            runForCurrentConnection(uuid, connectionId, () -> {
                                restrictionAdapter.setPlayerAuthenticated(uuid);
                                current.getAuthenticationTimeoutService().clear(uuid);
                                platform.sendMessage(uuid, message(uuid, "messages.session-restored",
                                        "§aSession restored automatically!"));
                                if (result == AuthResult.SUCCESS_NEW_ADDRESS) {
                                    platform.sendMessage(uuid, message(uuid, "messages.login-new-address", "§eLogin from a new address."));
                                }
                            });
                            return java.util.concurrent.CompletableFuture.completedFuture(null);
                        }
                        return current.getAuthService().isRegistered(uuid).thenAccept(registered ->
                                runForCurrentConnection(uuid, connectionId, () -> platform.sendMessage(uuid, message(uuid,
                                        registered ? "messages.login-prompt" : "messages.register-prompt",
                                        registered
                                                ? "§ePlease log in using /login <password>"
                                                : "§ePlease register using /register <password> <confirmPassword>"))));
                    })
                    .exceptionally(throwable -> {
                        LOGGER.error("Failed to establish authentication state for {}", player.getName().getString(), throwable);
                        return null;
                    });
        });

        ServerPlayConnectionEvents.DISCONNECT.register((handler, server) -> {
            UUID uuid = handler.getPlayer().getUUID();
            boolean authenticated = restrictionAdapter.isAuthenticated(uuid);
            DependencyContainer currentContainer = container;
            if (currentContainer != null) {
                currentContainer.getCommandExecutor().clearPendingLogin(uuid);
                currentContainer.getAuthenticationTimeoutService().clear(uuid);
                if (initialized && authenticated) {
                    // With session.extend-while-online the session lifetime now starts at disconnect.
                    currentContainer.getSessionService().extendActiveSessions(List.of(uuid))
                            .exceptionally(throwable -> {
                                LOGGER.error("Session extension failed for {}", handler.getPlayer().getName().getString());
                                return null;
                            });
                }
            }
            restrictionAdapter.removePlayer(uuid);
            playerAddresses.remove(uuid);
            connectionIds.remove(uuid);
        });
    }

    private void registerAuthenticationTimeout() {
        ServerTickEvents.END_SERVER_TICK.register(server -> {
            if (!initialized) return;
            timeoutTickCounter++;
            if (timeoutTickCounter % MaintenanceService.POLL_INTERVAL_TICKS == 0) {
                container.getMaintenanceService().runIfDue(System.currentTimeMillis());
            }
            if (timeoutTickCounter < 20) return;
            timeoutTickCounter = 0;
            for (ServerPlayer player : server.getPlayerList().getPlayers()) {
                if (!restrictionAdapter.isAuthenticated(player.getUUID())) {
                    container.getAuthenticationTimeoutService().ensureStarted(player.getUUID());
                }
            }
            for (UUID uuid : container.getAuthenticationTimeoutService().drainExpired(Instant.now())) {
                if (!restrictionAdapter.isAuthenticated(uuid) && platform.isPlayerOnline(uuid)) {
                    container.getSecurityService().logSecurityEvent(
                            null,
                            io.github.touchfalls.authsecured.domain.security.SecurityEventType.AUTH_TIMEOUT,
                            null,
                            "{\"reason\":\"authentication_deadline\"}"
                    );
                    platform.disconnectPlayer(uuid, message(uuid,
                            "messages.authentication-timeout-kick",
                            "§cAuthentication time expired. Reconnect and try again."
                    ));
                }
            }
        });
    }

    private void registerRestrictionEvents() {
        ServerMessageEvents.ALLOW_CHAT_MESSAGE.register((message, sender, params) -> {
            if (isRestricted(sender.getUUID(), "restrictions.block-chat", true)) {
                sender.sendSystemMessage(Component.literal(message(sender, "messages.must-auth",
                        "§cYou must authenticate before doing this!")));
                return false;
            }
            return true;
        });

        ServerLivingEntityEvents.ALLOW_DAMAGE.register((entity, source, amount) -> {
            if (entity instanceof ServerPlayer player
                    && isRestricted(player.getUUID(), "restrictions.block-damage-taken", true)) {
                return false;
            }
            if (source.getEntity() instanceof ServerPlayer player
                    && isRestricted(player.getUUID(), "restrictions.block-damage-dealt", true)) {
                return false;
            }
            return true;
        });
    }

    private static String extractAddress(SocketAddress socketAddress) {
        if (socketAddress instanceof InetSocketAddress inetAddress) {
            return inetAddress.getAddress() != null ? inetAddress.getAddress().getHostAddress() : null;
        }
        return null;
    }

    public boolean isInitialized() {
        return initialized;
    }

    public DependencyContainer getContainer() {
        return container;
    }

    public FabricPlayerRestrictionAdapter getRestrictionAdapter() {
        return restrictionAdapter;
    }

    public String getPlayerAddress(UUID uuid) {
        return playerAddresses.get(uuid);
    }

    public boolean isRestricted(UUID uuid, String configPath, boolean defaultValue) {
        if (restrictionAdapter.isAuthenticated(uuid)) {
            return false;
        }
        DependencyContainer currentContainer = container;
        return !initialized || currentContainer == null
                ? defaultValue
                : currentContainer.getConfigManager().getBoolean(configPath, defaultValue);
    }

    public void setUnavailableAliases(Set<String> aliases) {
        unavailableAliases = Set.copyOf(aliases);
    }

    private static String label(String command) {
        String name = command.stripLeading().toLowerCase(Locale.ROOT).split("\\s+", 2)[0];
        return name.startsWith("/") ? name : "/" + name;
    }

    public boolean isCommandBlocked(UUID uuid, String command) {
        if (restrictionAdapter.isAuthenticated(uuid)) return false;
        DependencyContainer current = container;
        if (!initialized || current == null || command == null) return true;
        String label = label(command);
        ConfigManager config = current.getConfigManager();
        return unavailableAliases.contains(label) || (config.getBoolean("restrictions.block-commands", true)
                && config.getAllowedCommands().stream().noneMatch(label::equalsIgnoreCase));
    }

    public void filterCommands(UUID uuid, RootCommandNode<?> root) {
        if (restrictionAdapter.isAuthenticated(uuid)) return;
        root.getChildren().removeIf(node -> isCommandBlocked(uuid, node.getName()));
    }

    /**
     * True when a connection under this name would replace a logged-in player who is connected from
     * another address. The name is compared without case: "sTeve" has another UUID but looks like
     * "Steve". An online-mode server lets vanilla replace the player, since Mojang proved the identity.
     */
    public boolean isForeignReplacement(MinecraftServer server, String name, SocketAddress newAddress) {
        if (!initialized || name == null || platform.isOnlineMode()) return false;
        String address = extractAddress(newAddress);
        for (ServerPlayer online : server.getPlayerList().getPlayers()) {
            if (online.getName().getString().equalsIgnoreCase(name) && isForeignReplacement(
                    restrictionAdapter.isAuthenticated(online.getUUID()), playerAddresses.get(online.getUUID()), address)) {
                return true;
            }
        }
        return false;
    }

    static boolean isForeignReplacement(boolean onlineAuthenticated, String onlineAddress, String newAddress) {
        return onlineAuthenticated && (onlineAddress == null || !onlineAddress.equals(newAddress));
    }

    public boolean shouldBlockFlight(UUID uuid) {
        if (restrictionAdapter.isAuthenticated(uuid)) {
            return false;
        }
        DependencyContainer currentContainer = container;
        return !initialized || currentContainer == null
                || !currentContainer.getConfigManager().getBoolean("restrictions.allow-flight", false);
    }

    public void runOnServerThread(Runnable task) {
        platform.runTaskOnMainThread(task);
    }

    public String message(String key, String fallback) {
        DependencyContainer currentContainer = container;
        return currentContainer != null
                ? currentContainer.getConfigManager().getMessage(key, fallback)
                : fallback;
    }

    public String message(UUID playerUuid, String key, String fallback) {
        DependencyContainer currentContainer = container;
        return currentContainer != null
                ? currentContainer.getConfigManager().getMessageForLocale(
                        platform.getPlayerLocale(playerUuid), key, fallback)
                : fallback;
    }

    public String message(ServerPlayer player, String key, String fallback) {
        DependencyContainer currentContainer = container;
        if (currentContainer == null) return fallback;
        String locale = player != null && player.clientInformation() != null
                ? player.clientInformation().language() : null;
        return currentContainer.getConfigManager().getMessageForLocale(locale, key, fallback);
    }

    private void runForCurrentConnection(UUID uuid, UUID connectionId, Runnable task) {
        MinecraftServer server = platform.getServer();
        if (server == null) return;
        ServerTasks.enqueue(server, () -> {
            if (initialized && platform.isPlayerOnline(uuid)
                    && connectionId.equals(connectionIds.get(uuid))) {
                task.run();
            }
        });
    }

    private void refreshCommands(UUID uuid) {
        platform.runTaskOnMainThread(() -> {
            MinecraftServer server = platform.getServer();
            if (server == null) return;
            ServerPlayer player = server.getPlayerList().getPlayer(uuid);
            if (player != null && player.connection != null) {
                server.getCommands().sendCommands(player);
            }
        });
    }

    public static AuthSecuredFabricMod getInstance() {
        return instance;
    }
}
