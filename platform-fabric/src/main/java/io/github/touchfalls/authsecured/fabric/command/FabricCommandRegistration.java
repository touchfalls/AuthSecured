package io.github.touchfalls.authsecured.fabric.command;

import io.github.touchfalls.authsecured.bootstrap.AdminOperations;
import io.github.touchfalls.authsecured.domain.auth.TemporaryPasswordReset;
import io.github.touchfalls.authsecured.fabric.AuthSecuredFabricMod;
import io.github.touchfalls.authsecured.fabric.mixin.CommandSourceStackAccessor;
import io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier.Channel;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import io.github.touchfalls.authsecured.ports.UnifiedCommandExecutor;
import io.github.touchfalls.authsecured.util.FailureDiagnostics;
import io.github.touchfalls.authsecured.util.SecretRedactor;
import com.mojang.brigadier.CommandDispatcher;
import com.mojang.brigadier.suggestion.SuggestionProvider;
import com.mojang.brigadier.suggestion.Suggestions;
import com.mojang.brigadier.suggestion.SuggestionsBuilder;
import com.mojang.brigadier.arguments.ArgumentType;
import com.mojang.brigadier.arguments.IntegerArgumentType;
import com.mojang.brigadier.arguments.StringArgumentType;
import com.mojang.brigadier.builder.LiteralArgumentBuilder;
import net.fabricmc.fabric.api.command.v2.CommandRegistrationCallback;
import net.minecraft.commands.CommandSourceStack;
import net.minecraft.commands.Commands;
import net.minecraft.network.chat.Component;
import net.minecraft.server.MinecraftServer;
import net.minecraft.server.level.ServerPlayer;

import java.lang.invoke.MethodHandleProxies;
import java.lang.invoke.MethodHandles;
import java.lang.invoke.MethodType;
import java.util.Arrays;
import java.util.List;
import java.util.HashSet;
import java.util.Set;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.function.Predicate;

public final class FabricCommandRegistration {

    private FabricCommandRegistration() {
    }

    public static void register(AuthSecuredFabricMod mod) {
        CommandRegistrationCallback.EVENT.register((dispatcher, registryAccess, environment) ->
                registerCommands(dispatcher, mod));
    }

    static void registerCommands(CommandDispatcher<CommandSourceStack> dispatcher, AuthSecuredFabricMod mod) {
        registerPlayerCommands(dispatcher, mod);
        registerAdminCommands(dispatcher, mod);
    }

    // 26.4 requires serializable Minecraft wrappers. The universal JAR also runs on 26.1 without them.
    private static ArgumentType<String> greedyString() {
        return stringArgument("greedyString", StringArgumentType.greedyString());
    }

    private static ArgumentType<String> word() {
        return stringArgument("word", StringArgumentType.word());
    }

    @SuppressWarnings("unchecked")
    private static ArgumentType<String> stringArgument(String method, ArgumentType<String> legacy) {
        try {
            return (ArgumentType<String>) Class.forName("net.minecraft.commands.arguments.StringArgument")
                    .getMethod(method).invoke(null);
        } catch (ClassNotFoundException legacyVersion) {
            return legacy;
        } catch (ReflectiveOperationException error) {
            throw new IllegalStateException("Cannot create Minecraft string argument", error);
        }
    }

    @SuppressWarnings("unchecked")
    private static ArgumentType<Integer> positiveInteger(int max) {
        try {
            return (ArgumentType<Integer>) Class.forName("net.minecraft.commands.arguments.IntegerArgument")
                    .getMethod("integer", int.class, int.class).invoke(null, 1, max);
        } catch (ClassNotFoundException legacyVersion) {
            return IntegerArgumentType.integer(1, max);
        } catch (ReflectiveOperationException error) {
            throw new IllegalStateException("Cannot create Minecraft integer argument", error);
        }
    }

    private static void registerPlayerCommands(CommandDispatcher<CommandSourceStack> dispatcher,
                                               AuthSecuredFabricMod mod) {
        // Brigadier's unquoted StringArgumentType.string() only accepts [0-9A-Za-z_.+-], so a
        // password with any other character would need client-side quoting Paper never requires.
        // greedyString() has no such restriction; splitTokens() then reproduces Paper's own
        // args[0]/args[1] parsing (first token, next token, anything further silently ignored)
        // so a password typed the same way behaves the same way on both platforms.
        dispatcher.register(Commands.literal("register")
                .then(Commands.argument("passwords", greedyString())
                        .executes(context -> {
                            ServerPlayer player = context.getSource().getPlayerOrException();
                            if (!ready(mod, player)) return 0;
                            String[] parts = splitTokens(StringArgumentType.getString(context, "passwords"));
                            if (parts == null) {
                                send(context.getSource(), message(mod, context.getSource(), "messages.register-usage",
                                        "§cUsage: /register <password> <confirmPassword>"));
                                return 0;
                            }
                            executor(mod).executeRegister(player.getUUID(), player.getName().getString(),
                                    parts[0].toCharArray(), parts[1].toCharArray(),
                                    mod.getPlayerAddress(player.getUUID()));
                            return 1;
                        })));
        dispatcher.register(Commands.literal("reg").redirect(dispatcher.getRoot().getChild("register")));

        dispatcher.register(Commands.literal("login")
                .then(Commands.argument("password", greedyString()).executes(context -> {
                    ServerPlayer player = context.getSource().getPlayerOrException();
                    if (!ready(mod, player)) return 0;
                    executor(mod).executeLogin(player.getUUID(), player.getName().getString(),
                            firstToken(StringArgumentType.getString(context, "password")).toCharArray(),
                            mod.getPlayerAddress(player.getUUID()));
                    return 1;
                })));
        dispatcher.register(Commands.literal("l").redirect(dispatcher.getRoot().getChild("login")));

        dispatcher.register(Commands.literal("changepassword")
                .then(Commands.argument("passwords", greedyString())
                        .executes(context -> {
                            ServerPlayer player = context.getSource().getPlayerOrException();
                            if (!ready(mod, player)) return 0;
                            String[] parts = splitTokens(StringArgumentType.getString(context, "passwords"));
                            if (parts == null) {
                                send(context.getSource(), message(mod, context.getSource(), "messages.changepass-usage",
                                        "§cUsage: /changepassword <oldPassword> <newPassword>"));
                                return 0;
                            }
                            executor(mod).executeChangePassword(player.getUUID(), player.getName().getString(),
                                    parts[0].toCharArray(), parts[1].toCharArray(),
                                    mod.getPlayerAddress(player.getUUID()));
                            return 1;
                        })));
        dispatcher.register(Commands.literal("cp").redirect(dispatcher.getRoot().getChild("changepassword")));

        dispatcher.register(Commands.literal("logout").executes(context -> {
            ServerPlayer player = context.getSource().getPlayerOrException();
            if (!ready(mod, player)) return 0;
            executor(mod).executeLogout(player.getUUID());
            return 1;
        }));
        dispatcher.register(Commands.literal("authstatus").executes(context -> {
            ServerPlayer player = context.getSource().getPlayerOrException();
            if (!ready(mod, player)) return 0;
            executor(mod).executeAuthStatus(player.getUUID());
            return 1;
        }));
        dispatcher.register(Commands.literal("sessions")
                .executes(context -> {
                    ServerPlayer player = context.getSource().getPlayerOrException();
                    if (!ready(mod, player)) return 0;
                    executor(mod).executeSessions(player.getUUID(), false);
                    return 1;
                })
                .then(Commands.literal("revoke").executes(context -> {
                    ServerPlayer player = context.getSource().getPlayerOrException();
                    if (!ready(mod, player)) return 0;
                    executor(mod).executeSessions(player.getUUID(), true);
                    return 1;
                })));
        dispatcher.register(Commands.literal("2fa")
                .executes(context -> twoFactor(mod, context.getSource().getPlayerOrException(), ""))
                .then(Commands.argument("arguments", greedyString()).executes(context ->
                        twoFactor(mod, context.getSource().getPlayerOrException(),
                                StringArgumentType.getString(context, "arguments")))));
        Set<String> registeredPasswordNames = new HashSet<>(Set.of("l", "reg", "cp"));
        Set<String> unavailable = new HashSet<>();
        Map.of("l", "login", "reg", "register", "cp", "changepassword").forEach((alias, canonical) -> {
            var node = dispatcher.getRoot().getChild(alias);
            if (node == null || node.getRedirect() != dispatcher.getRoot().getChild(canonical)
                    || node.getCommand() != null || !node.getChildren().isEmpty()) {
                unavailable.add("/" + alias);
            }
        });
        mod.setUnavailableAliases(unavailable);
        for (String canonical : List.of("login", "register", "changepassword", "2fa")) {
            var node = dispatcher.getRoot().getChild(canonical);
            if (node == null) continue;
            registeredPasswordNames.add(canonical);
            dispatcher.getRoot().getChildren().stream()
                    .filter(candidate -> candidate.getRedirect() == node)
                    .forEach(candidate -> registeredPasswordNames.add(candidate.getName()));
        }
        SecretRedactor.registerPasswordAliases(registeredPasswordNames);
    }

    private static int twoFactor(AuthSecuredFabricMod mod, ServerPlayer player, String arguments) {
        if (!ready(mod, player)) return 0;
        String[] args = arguments.isBlank() ? new String[0] : arguments.strip().split("\\s+");
        executor(mod).executeTwoFactor(player.getUUID(), player.getName().getString(), args,
                mod.getPlayerAddress(player.getUUID()));
        return 1;
    }

    private static void registerAdminCommands(CommandDispatcher<CommandSourceStack> dispatcher,
                                              AuthSecuredFabricMod mod) {
        LiteralArgumentBuilder<CommandSourceStack> root = Commands.literal("authadmin")
                .requires(FabricPermissions.requirement(source -> mod.isInitialized() && isAuthenticatedSource(mod, source)));

        root.then(Commands.literal("status")
                .requires(permitted(mod, "status", 2))
                .executes(context -> completeLines(mod, context.getSource(), operations(mod, context.getSource()).status())));
        root.then(Commands.literal("info")
                .requires(permitted(mod, "info", 2))
                .then(playerArgument("player").executes(context -> completeLines(mod, context.getSource(),
                        operations(mod, context.getSource()).info(StringArgumentType.getString(context, "player"))))));
        root.then(Commands.literal("doctor")
                .requires(permitted(mod, "doctor", 3))
                .executes(context -> completeLines(mod, context.getSource(), operations(mod, context.getSource()).doctor())));
        root.then(Commands.literal("notifications")
                .requires(permitted(mod, "notifications", 3))
                .executes(context -> {
                    send(context.getSource(), message(mod, context.getSource(), "messages.admin-notifications-usage",
                            "&e/authadmin notifications test [discord|telegram]"));
                    return 1;
                })
                .then(Commands.literal("test")
                        .executes(context -> completeLines(mod, context.getSource(),
                                operations(mod, context.getSource()).testNotifications(List.of(Channel.values()))))
                        .then(Commands.literal("discord").executes(context -> completeLines(mod, context.getSource(),
                                operations(mod, context.getSource()).testNotifications(List.of(Channel.DISCORD)))))
                        .then(Commands.literal("telegram").executes(context -> completeLines(mod, context.getSource(),
                                operations(mod, context.getSource()).testNotifications(List.of(Channel.TELEGRAM)))))));
        root.then(Commands.literal("reload")
                .requires(permitted(mod, "reload", 3))
                .executes(context -> {
                    boolean reloaded = operations(mod, context.getSource()).reload(actor(context.getSource()));
                    send(context.getSource(), message(mod, context.getSource(),
                            reloaded ? "messages.admin-reloaded" : "messages.admin-reload-failed",
                            reloaded ? "&aConfiguration and localization reloaded."
                                    : "&cReload rejected. The previous valid configuration is still active."));
                    return 1;
                }));

        root.then(Commands.literal("session")
                .requires(permitted(mod, "session", 3))
                .then(Commands.literal("gettimeout").executes(context -> {
                    send(context.getSource(), message(mod, context.getSource(), "messages.admin-session-current",
                            "&aCurrent session timeout: &e{seconds} seconds.", Map.of(
                                    "seconds", Long.toString(operations(mod, context.getSource()).getSessionTimeoutSeconds()))));
                    return 1;
                }))
                .then(Commands.literal("settimeout")
                        .then(Commands.argument("seconds", positiveInteger(2_592_000))
                                .executes(context -> {
                                    int seconds = IntegerArgumentType.getInteger(context, "seconds");
                                    operations(mod, context.getSource()).setSessionTimeoutSeconds(seconds, actor(context.getSource()));
                                    send(context.getSource(), message(mod, context.getSource(), "messages.admin-session-changed",
                                            "&aSession timeout changed immediately to &e{seconds} seconds&a. "
                                                    + "Update config.yml to keep it after restart.",
                                            Map.of("seconds", Integer.toString(seconds))));
                                    return 1;
                                }))));

        root.then(Commands.literal("audit")
                .requires(permitted(mod, "audit", 3))
                .executes(context -> completeLines(mod, context.getSource(), operations(mod, context.getSource()).audit(10, null)))
                .then(Commands.argument("limit", positiveInteger(100))
                        .executes(context -> completeLines(mod, context.getSource(), operations(mod, context.getSource()).audit(
                                IntegerArgumentType.getInteger(context, "limit"), null))))
                .then(Commands.literal("player")
                        .then(playerArgument("player")
                                .executes(context -> completeLines(mod, context.getSource(), operations(mod, context.getSource()).audit(
                                        10, StringArgumentType.getString(context, "player"))))
                                .then(Commands.argument("limit", positiveInteger(100))
                                        .executes(context -> completeLines(mod, context.getSource(), operations(mod, context.getSource()).audit(
                                                IntegerArgumentType.getInteger(context, "limit"),
                                                StringArgumentType.getString(context, "player"))))))));

        root.then(playerBooleanCommand(mod, "unlock", 3, (source, player, actor) ->
                operations(mod, source).unlock(player, actor),
                "messages.admin-account-unlocked", "&aAccount unlocked."));
        root.then(playerBooleanCommand(mod, "unregister", 4, (source, player, actor) ->
                operations(mod, source).unregister(player, actor),
                "messages.admin-account-unregistered", "&aAccount unregistered."));

        root.then(Commands.literal("resetpassword")
                .requires(permitted(mod, "resetpassword", 4))
                .then(playerArgument("player").executes(context -> {
                    CommandSourceStack source = context.getSource();
                    if (!source.isPlayer()) {
                        // The console and RCON responses are written to the server log;
                        // only an in-game sender can receive the password without logging it.
                        send(source, message(mod, source, "messages.admin-reset-console-blocked",
                                "&cRun this command in-game. The console and RCON cannot receive "
                                        + "the password without writing it to the server log."));
                        return 1;
                    }
                    String player = StringArgumentType.getString(context, "player");
                    if (source.getPlayerOrException().getName().getString().equalsIgnoreCase(player)) {
                        send(source, message(mod, source, "messages.admin-reset-self",
                                "&cUse /changepassword for your own account."));
                        return 1;
                    }
                    PlatformLogger logger = mod.getContainer().getPlatform().getLogger();
                    operations(mod, source).issueTemporaryPassword(player, actor(source)).whenComplete((reset, error) ->
                            scheduleTemporaryPasswordDelivery(source.getServer(), reset, error, logger,
                                    () -> validateTemporaryPasswordDelivery(mod, source, player, reset, error, logger)));
                    return 1;
                })));

        root.then(Commands.literal("import")
                .requires(permitted(mod, "import", 4))
                .executes(context -> {
                    send(context.getSource(), message(mod, context.getSource(), "messages.admin-import-usage",
                            "&e/authadmin import easyauth <sqlite-file>"));
                    return 1;
                })
                .then(Commands.literal("easyauth")
                        .then(Commands.argument("path", greedyString())
                                .executes(context -> completeLines(mod, context.getSource(),
                                        operations(mod, context.getSource()).importEasyAuth(
                                                StringArgumentType.getString(context, "path"),
                                                isLocalConsole(context.getSource())))))));

        dispatcher.register(root);
    }

    @FunctionalInterface
    private interface PlayerAdminOperation {
        CompletableFuture<Boolean> run(CommandSourceStack source, String player, java.util.UUID actor);
    }

    private static LiteralArgumentBuilder<CommandSourceStack> playerBooleanCommand(
            AuthSecuredFabricMod mod, String name, int defaultLevel,
            PlayerAdminOperation operation,
            String successKey, String successFallback) {
        return Commands.literal(name)
                .requires(permitted(mod, name, defaultLevel))
                .then(playerArgument("player").executes(context -> {
                    operation.run(context.getSource(), StringArgumentType.getString(context, "player"), actor(context.getSource()))
                            .whenComplete((success, error) -> context.getSource().getServer().execute(() ->
                                    send(context.getSource(), error == null && Boolean.TRUE.equals(success)
                                            ? message(mod, context.getSource(), successKey, successFallback)
                                            : message(mod, context.getSource(), "messages.admin-account-not-found-or-failed",
                                            "&cAccount not found or operation failed."))));
                    return 1;
                }));
    }

    private static com.mojang.brigadier.builder.RequiredArgumentBuilder<CommandSourceStack, String>
    playerArgument(String name) {
        return Commands.argument(name, word()).suggests(playerSuggestions());
    }

    @SuppressWarnings("unchecked")
    private static SuggestionProvider<CommandSourceStack> playerSuggestions() {
        try {
            Class<?> type = Class.forName("net.minecraft.commands.suggestions.ServerOnlyCustomSuggestion");
            var suggest = MethodHandles.lookup().findStatic(FabricCommandRegistration.class, "suggestPlayers",
                    MethodType.methodType(CompletableFuture.class, MinecraftServer.class, SuggestionsBuilder.class));
            // ServerOnlyCustomSuggestion.generate also receives a command context between server and builder.
            var provider = MethodHandleProxies.asInterfaceInstance(type,
                    MethodHandles.dropArguments(suggest, 1, Object.class));
            return (SuggestionProvider<CommandSourceStack>) Class.forName("net.minecraft.commands.suggestions.SuggestionProviders")
                    .getMethod("serverOnly", type).invoke(null, provider);
        } catch (ClassNotFoundException legacyVersion) {
            return (context, builder) -> suggestPlayers(context.getSource().getServer(), builder);
        } catch (ReflectiveOperationException error) {
            throw new IllegalStateException("Cannot create Minecraft player suggestions", error);
        }
    }

    private static CompletableFuture<Suggestions> suggestPlayers(MinecraftServer server, SuggestionsBuilder builder) {
        for (String playerName : server.getPlayerNames()) {
            if (playerName.toLowerCase(java.util.Locale.ROOT).startsWith(builder.getRemainingLowerCase())) {
                builder.suggest(playerName);
            }
        }
        return builder.buildFuture();
    }

    private static int completeLines(AuthSecuredFabricMod mod, CommandSourceStack source,
                                     CompletableFuture<List<String>> future) {
        future.whenComplete((lines, error) -> source.getServer().execute(() -> {
            if (error != null) send(source, message(mod, source, "messages.admin-operation-failed",
                    "&cOperation failed. Check the server log."));
            else lines.forEach(line -> send(source, line));
        }));
        return 1;
    }

    static void scheduleTemporaryPasswordDelivery(MinecraftServer server, TemporaryPasswordReset reset,
                                                  Throwable error, PlatformLogger logger, Runnable deliver) {
        if (error != null) {
            logger.severe("Temporary password creation failed (" + FailureDiagnostics.causeTypes(error) + ")");
        }
        try {
            if (server == null || !server.isRunning()) {
                discardTemporaryPassword(reset, logger);
                return;
            }
            server.executeIfPossible(() -> {
                try {
                    deliver.run();
                } catch (RuntimeException failure) {
                    discardTemporaryPassword(reset, logger);
                    logger.severe("Temporary password delivery failed (" + FailureDiagnostics.causeTypes(failure) + ")");
                }
            });
        } catch (RuntimeException stopped) {
            discardTemporaryPassword(reset, logger);
        }
    }

    private static void validateTemporaryPasswordDelivery(AuthSecuredFabricMod mod, CommandSourceStack source, String player,
                                                          TemporaryPasswordReset reset, Throwable error, PlatformLogger logger) {
        if (reset == null || error != null || !mod.isInitialized()) {
            deliverTemporaryPassword(mod, source, player, reset, error, false, logger);
            return;
        }
        operations(mod, source).isTemporaryPasswordCurrent(reset).whenComplete((current, validationError) -> {
            boolean stillCurrent = Boolean.TRUE.equals(current);
            if (!stillCurrent) reset.destroy();
            if (validationError != null) {
                logger.severe("Temporary password validation failed (" + FailureDiagnostics.causeTypes(validationError) + ")");
            }
            scheduleTemporaryPasswordDelivery(source.getServer(), reset, null, logger,
                    () -> deliverTemporaryPassword(mod, source, player, reset, null, stillCurrent, logger));
        });
    }

    static void deliverTemporaryPassword(AuthSecuredFabricMod mod, CommandSourceStack source, String player,
                                         TemporaryPasswordReset reset, Throwable error, boolean current, PlatformLogger logger) {
        if (!mod.isInitialized() || source == null || !source.isPlayer()) {
            discardTemporaryPassword(reset, logger);
            return;
        }
        ServerPlayer recipient = source.getPlayer();
        boolean currentRecipient = recipient != null
                && source.getServer().getPlayerList().getPlayer(recipient.getUUID()) == recipient
                && recipient.connection != null
                && recipient.connection.isAcceptingMessages();
        if (!currentRecipient) {
            discardTemporaryPassword(reset, logger);
            return;
        }
        CommandSourceStack currentSource = FabricPermissionChecker.currentPlayerSource(recipient);
        boolean permitted = hasAdminPermission(mod, currentSource, "resetpassword", 4);
        deliverTemporaryPasswordDecision(mod, true, permitted, current, reset, error, logger,
                () -> send(currentSource, message(mod, currentSource, "messages.admin-temporary-password-undelivered",
                        "&cThe temporary password could not be delivered. Ask an authorized administrator to run /authadmin resetpassword again.")),
                () -> send(currentSource, message(mod, currentSource, "messages.admin-reset-failed",
                        "&cTemporary password creation failed. Check the server log.")),
                () -> send(currentSource, message(mod, currentSource, "messages.admin-account-not-found",
                        "&cAccount not found.")),
                passwordText -> {
                    String prefix = message(mod, currentSource, "messages.admin-temporary-password-prefix",
                            "&eTemporary password for &f{player}&e: ", Map.of("player", player));
                    sendCopyable(currentSource, prefix, passwordText);
                    send(currentSource, message(mod, currentSource, "messages.admin-temporary-password-expires",
                            "&7Expires at: {expires}. The player must use /changepassword <temporary> <new>.",
                            Map.of("expires", reset.getExpiresAt().toString())));
                    send(currentSource, message(mod, currentSource, "messages.admin-temporary-password-warning",
                            "&cThe password stays in your chat history. Clear it with F3 + D, especially when streaming or recording."));
                });
    }

    static void deliverTemporaryPasswordDecision(AuthSecuredFabricMod mod, boolean currentRecipient,
                                                 boolean stillPermitted, boolean current,
                                                 TemporaryPasswordReset reset, Throwable error, PlatformLogger logger,
                                                 Runnable sendUndelivered, Runnable sendFailed, Runnable sendNotFound,
                                                 java.util.function.Consumer<String> sendSecret) {
        boolean stillCurrent = current && error == null && reset != null
                && mod != null && mod.isInitialized()
                && operations(mod, null).isTemporaryPasswordLocallyCurrent(reset);
        deliverTemporaryPasswordDecision(currentRecipient, stillPermitted, stillCurrent, reset, error, logger,
                sendUndelivered, sendFailed, sendNotFound, sendSecret);
    }

    static void deliverTemporaryPasswordDecision(boolean currentRecipient, boolean stillPermitted, boolean current,
                                                 TemporaryPasswordReset reset, Throwable error, PlatformLogger logger,
                                                 Runnable sendUndelivered, Runnable sendFailed, Runnable sendNotFound,
                                                 java.util.function.Consumer<String> sendSecret) {
        if (!currentRecipient) {
            discardTemporaryPassword(reset, logger);
            return;
        }
        if (!stillPermitted) {
            discardTemporaryPassword(reset, logger);
            if (reset != null) sendUndelivered.run();
            return;
        }
        if (error != null) {
            discardTemporaryPassword(reset, logger);
            sendFailed.run();
            return;
        }
        if (reset == null) {
            sendNotFound.run();
            return;
        }
        if (!current || reset.isExpired(java.time.Instant.now())) {
            discardTemporaryPassword(reset, logger);
            sendUndelivered.run();
            return;
        }
        char[] password = reset.copyPassword();
        try {
            sendSecret.accept(new String(password));
        } finally {
            Arrays.fill(password, '\0');
            reset.destroy();
        }
    }

    private static void discardTemporaryPassword(TemporaryPasswordReset reset, PlatformLogger logger) {
        if (reset == null) return;
        reset.destroy();
        logger.warning("Temporary password for account " + reset.getPlayerUuid()
                + " was not delivered. Run /authadmin resetpassword again.");
    }

    private static Predicate<CommandSourceStack> permitted(AuthSecuredFabricMod mod, String operation, int defaultLevel) {
        return FabricPermissions.requirement(source -> hasAdminPermission(mod, source, operation, defaultLevel));
    }

    private static boolean hasAdminPermission(AuthSecuredFabricMod mod, CommandSourceStack source,
                                              String operation, int defaultLevel) {
        if (!mod.isInitialized() || !isAuthenticatedSource(mod, source)) return false;
        int level = mod.getContainer().getConfigManager().getInt(
                "admin.fabric-permission-levels." + operation, defaultLevel, 0, 4);
        return FabricPermissions.hasPermission(source, operation, level);
    }

    static boolean isAuthenticatedSource(AuthSecuredFabricMod mod, CommandSourceStack source) {
        ServerPlayer player = source.getPlayer();
        return player == null || mod.getRestrictionAdapter().isAuthenticated(player.getUUID());
    }

    private static boolean isLocalConsole(CommandSourceStack source) {
        return !source.isPlayer() && source.getEntity() == null
                && ((CommandSourceStackAccessor) source).authsecured$source() instanceof MinecraftServer;
    }

    /** Null for the console and RCON. */
    private static java.util.UUID actor(CommandSourceStack source) {
        return source.getPlayer() == null ? null : source.getPlayer().getUUID();
    }

    private static AdminOperations operations(AuthSecuredFabricMod mod, CommandSourceStack source) {
        return new AdminOperations(mod.getContainer(), locale(source));
    }

    private static String locale(CommandSourceStack source) {
        ServerPlayer player = source == null ? null : source.getPlayer();
        return player != null && player.clientInformation() != null
                ? player.clientInformation().language() : null;
    }

    private static UnifiedCommandExecutor executor(AuthSecuredFabricMod mod) {
        return mod.getContainer().getCommandExecutor();
    }

    /** The first whitespace-delimited token, matching how Paper's args[0] is produced. */
    static String firstToken(String rest) {
        String trimmed = rest.strip();
        int space = indexOfWhitespace(trimmed);
        return space < 0 ? trimmed : trimmed.substring(0, space);
    }

    /**
     * Splits a greedy capture into exactly two whitespace-delimited tokens, the way Paper's
     * command framework already splits a whole command into {@code args[0]}/{@code args[1]}:
     * anything beyond the second token is silently ignored, just as Paper ignores {@code args[2+]}.
     * Null if there is no second token.
     */
    static String[] splitTokens(String rest) {
        String first = firstToken(rest);
        if (first.isEmpty()) return null;
        String remainder = rest.strip().substring(first.length()).strip();
        String second = firstToken(remainder);
        return second.isEmpty() ? null : new String[]{first, second};
    }

    private static int indexOfWhitespace(String value) {
        for (int i = 0; i < value.length(); i++) {
            if (Character.isWhitespace(value.charAt(i))) return i;
        }
        return -1;
    }

    private static boolean ready(AuthSecuredFabricMod mod, ServerPlayer player) {
        if (mod.isInitialized()) return true;
        player.sendSystemMessage(Component.literal(mod.message(player, "messages.initialization-failed",
                "§cAuthSecured is not initialized.")));
        return false;
    }

    private static void send(CommandSourceStack source, String message) {
        source.sendSystemMessage(Component.literal(message));
    }

    private static void sendCopyable(CommandSourceStack source, String prefix, String password) {
        source.sendSystemMessage(FabricClipboardText.create(prefix, password));
    }

    private static String message(AuthSecuredFabricMod mod, CommandSourceStack source, String key, String fallback) {
        String sourceLocale = locale(source);
        return sourceLocale == null
                ? mod.getContainer().getConfigManager().getMessage(key, fallback)
                : mod.getContainer().getConfigManager().getMessageForLocale(sourceLocale, key, fallback);
    }

    private static String message(AuthSecuredFabricMod mod, CommandSourceStack source, String key, String fallback,
                                  Map<String, String> placeholders) {
        String sourceLocale = locale(source);
        return sourceLocale == null
                ? mod.getContainer().getConfigManager().getMessage(key, fallback, placeholders)
                : mod.getContainer().getConfigManager().getMessageForLocale(sourceLocale, key, fallback, placeholders);
    }

}
