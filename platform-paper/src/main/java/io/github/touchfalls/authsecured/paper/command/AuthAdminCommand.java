package io.github.touchfalls.authsecured.paper.command;

import io.github.touchfalls.authsecured.bootstrap.AdminOperations;
import io.github.touchfalls.authsecured.bootstrap.DependencyContainer;
import io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier.Channel;
import io.github.touchfalls.authsecured.domain.auth.TemporaryPasswordReset;
import io.github.touchfalls.authsecured.paper.scheduler.PaperScheduler;
import net.md_5.bungee.api.chat.ClickEvent;
import net.md_5.bungee.api.chat.HoverEvent;
import net.md_5.bungee.api.chat.TextComponent;
import net.md_5.bungee.api.chat.hover.content.Text;
import org.bukkit.Bukkit;
import org.bukkit.command.RemoteConsoleCommandSender;
import io.github.touchfalls.authsecured.util.FailureDiagnostics;
import org.bukkit.command.Command;
import org.bukkit.command.CommandSender;
import org.bukkit.command.ConsoleCommandSender;
import org.bukkit.command.TabExecutor;
import org.bukkit.entity.Player;
import org.bukkit.plugin.Plugin;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.function.Function;

public final class AuthAdminCommand implements TabExecutor {

    private static final List<String> SUBCOMMANDS = List.of(
            "status", "info", "doctor", "notifications", "reload", "session", "audit",
            "unlock", "unregister", "resetpassword", "import");

    private final DependencyContainer container;
    private final AdminOperations operations;
    private final Plugin plugin;
    private final PaperScheduler scheduler;

    public AuthAdminCommand(DependencyContainer container, Plugin plugin, PaperScheduler scheduler) {
        this.container = container;
        this.operations = new AdminOperations(container);
        this.plugin = plugin;
        this.scheduler = scheduler;
    }

    @Override
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (args.length == 0) {
            sendUsage(sender);
            return true;
        }
        String subCommand = args[0].toLowerCase(Locale.ROOT);
        if (!hasPermission(sender, subCommand)) {
            sender.sendMessage(message(sender,
                    "messages.no-permission", "§cYou do not have permission to use this command."));
            return true;
        }

        switch (subCommand) {
            case "status" -> operationsFor(sender).status().whenComplete((lines, error) -> sendResult(sender, lines, error));
            case "info" -> handleInfo(sender, args);
            case "doctor" -> operationsFor(sender).doctor().whenComplete((lines, error) -> sendResult(sender, lines, error));
            case "notifications" -> handleNotifications(sender, args);
            case "reload" -> {
                boolean reloaded = operations.reload(actor(sender));
                sender.sendMessage(message(sender, reloaded ? "messages.admin-reloaded" : "messages.admin-reload-failed",
                        reloaded ? "&aConfiguration and localization reloaded."
                                : "&cReload rejected. The previous valid configuration is still active."));
            }
            case "session" -> handleSession(sender, args);
            case "audit" -> handleAudit(sender, args);
            case "unlock" -> handlePlayerBoolean(sender, args, "unlock",
                    target -> operations.unlock(target, actor(sender)),
                    "messages.admin-account-unlocked", "&aAccount unlocked.");
            case "unregister" -> handlePlayerBoolean(sender, args, "unregister",
                    target -> operations.unregister(target, actor(sender)),
                    "messages.admin-account-unregistered", "&aAccount unregistered.");
            case "resetpassword" -> handleTemporaryPassword(sender, args);
            case "import" -> handleImport(sender, args);
            default -> sendUsage(sender);
        }
        return true;
    }

    private void handleInfo(CommandSender sender, String[] args) {
        if (args.length != 2) {
            sender.sendMessage(message(sender, "messages.admin-player-usage",
                    "&cUsage: /authadmin {operation} <player>", Map.of("operation", "info")));
            return;
        }
        operationsFor(sender).info(args[1]).whenComplete((lines, error) -> sendResult(sender, lines, error));
    }

    private void handleImport(CommandSender sender, String[] args) {
        if (args.length < 3 || !"easyauth".equalsIgnoreCase(args[1])) {
            sender.sendMessage(message(sender, "messages.admin-import-usage",
                    "&e/authadmin import easyauth <sqlite-file>"));
            return;
        }
        String path = String.join(" ", Arrays.copyOfRange(args, 2, args.length));
        operationsFor(sender).importEasyAuth(path, sender instanceof ConsoleCommandSender)
                .whenComplete((lines, error) -> sendResult(sender, lines, error));
    }

    private void handleNotifications(CommandSender sender, String[] args) {
        if (args.length < 2 || args.length > 3 || !"test".equalsIgnoreCase(args[1])) {
            sendNotificationsUsage(sender);
            return;
        }
        List<Channel> channels = args.length == 2 ? List.of(Channel.values())
                : switch (args[2].toLowerCase(Locale.ROOT)) {
                    case "discord" -> List.of(Channel.DISCORD);
                    case "telegram" -> List.of(Channel.TELEGRAM);
                    default -> List.of();
                };
        if (channels.isEmpty()) {
            sendNotificationsUsage(sender);
            return;
        }
        operationsFor(sender).testNotifications(channels).whenComplete((lines, error) -> sendResult(sender, lines, error));
    }

    private void sendNotificationsUsage(CommandSender sender) {
        sender.sendMessage(message(sender, "messages.admin-notifications-usage",
                "&e/authadmin notifications test [discord|telegram]"));
    }

    private void handleSession(CommandSender sender, String[] args) {
        if (args.length < 2) {
            sender.sendMessage(message(sender, "messages.admin-session-usage",
                    "&cUsage: /authadmin session <gettimeout|settimeout <seconds>>"));
            return;
        }
        if ("gettimeout".equalsIgnoreCase(args[1])) {
            long seconds = operations.getSessionTimeoutSeconds();
            sender.sendMessage(message(sender, "messages.admin-session-current",
                    "&aCurrent session timeout: &e{seconds} seconds.",
                    Map.of("seconds", Long.toString(seconds))));
            return;
        }
        if (!"settimeout".equalsIgnoreCase(args[1]) || args.length != 3) {
            sender.sendMessage(message(sender, "messages.admin-session-set-usage",
                    "&cUsage: /authadmin session settimeout <seconds>"));
            return;
        }
        try {
            long seconds = Long.parseLong(args[2]);
            operations.setSessionTimeoutSeconds(seconds, actor(sender));
            sender.sendMessage(message(sender, "messages.admin-session-changed",
                    "&aSession timeout changed immediately to &e{seconds} seconds&a. "
                            + "Update config.yml to keep it after restart.",
                    Map.of("seconds", Long.toString(seconds))));
        } catch (IllegalArgumentException exception) {
            sender.sendMessage(message(sender, "messages.admin-session-invalid",
                    "&cTimeout must be an integer from 1 to 2592000 seconds."));
        }
    }

    private void handleAudit(CommandSender sender, String[] args) {
        int limit = 10;
        String player = null;
        try {
            if (args.length >= 2 && "player".equalsIgnoreCase(args[1])) {
                if (args.length < 3) {
                    sender.sendMessage(message(sender, "messages.admin-audit-player-usage",
                            "&cUsage: /authadmin audit player <name> [limit]"));
                    return;
                }
                player = args[2];
                if (args.length >= 4) limit = Integer.parseInt(args[3]);
            } else if (args.length >= 2) {
                limit = Integer.parseInt(args[1]);
            }
        } catch (NumberFormatException exception) {
            sender.sendMessage(message(sender, "messages.admin-audit-limit-invalid",
                    "&cAudit limit must be an integer from 1 to 100."));
            return;
        }
        if (limit < 1 || limit > 100) {
            sender.sendMessage(message(sender, "messages.admin-audit-limit-invalid",
                    "&cAudit limit must be an integer from 1 to 100."));
            return;
        }
        operationsFor(sender).audit(limit, player).whenComplete((lines, error) -> sendResult(sender, lines, error));
    }

    private void handleTemporaryPassword(CommandSender sender, String[] args) {
        if (args.length != 2) {
            sender.sendMessage(message(sender, "messages.admin-reset-usage",
                    "&cUsage: /authadmin resetpassword <player>"));
            return;
        }
        if (!(sender instanceof Player player)) {
            // The console and RCON senders write sendMessage() to the server log;
            // only an in-game sender can receive the password without logging it.
            sender.sendMessage(message(sender, "messages.admin-reset-console-blocked",
                    "&cRun this command in-game. The console and RCON cannot receive "
                            + "the password without writing it to the server log."));
            return;
        }
        if (player.getName().equalsIgnoreCase(args[1])) {
            sender.sendMessage(message(sender, "messages.admin-reset-self", "&cUse /changepassword for your own account."));
            return;
        }
        operations.issueTemporaryPassword(args[1], actor(sender)).whenComplete((reset, error) -> {
            if (error != null) {
                logSevere("Temporary password creation failed (" + FailureDiagnostics.causeTypes(error) + ")");
            }
            java.util.concurrent.atomic.AtomicBoolean discarded = new java.util.concurrent.atomic.AtomicBoolean();
            Runnable undelivered = () -> {
                if (reset != null && discarded.compareAndSet(false, true)) {
                    reset.destroy();
                    logWarning("Temporary password for account " + reset.getPlayerUuid()
                            + " was not delivered. Run /authadmin resetpassword again.");
                }
            };
            scheduleTemporaryPasswordDelivery(player, undelivered, () -> {
                if (!canReceiveTemporaryPassword(player, reset, undelivered)) return;
                if (error != null) {
                    undelivered.run();
                    sender.sendMessage(message(sender, "messages.admin-reset-failed",
                            "&cTemporary password creation failed. Check the server log."));
                } else if (reset == null) {
                    sender.sendMessage(message(sender, "messages.admin-account-not-found", "&cAccount not found."));
                } else {
                    operations.isTemporaryPasswordCurrent(reset).whenComplete((current, validationError) -> {
                        boolean stillCurrent = Boolean.TRUE.equals(current);
                        if (!stillCurrent) reset.destroy();
                        if (validationError != null) {
                            logSevere("Temporary password validation failed (" + FailureDiagnostics.causeTypes(validationError) + ")");
                        }
                        scheduleTemporaryPasswordDelivery(player, undelivered, () -> {
                            if (!canReceiveTemporaryPassword(player, reset, undelivered)) return;
                            if (!stillCurrent || reset.isExpired(java.time.Instant.now())
                                    || !operations.isTemporaryPasswordLocallyCurrent(reset)) {
                                undelivered.run();
                                sendTemporaryPasswordUndelivered(player);
                                return;
                            }
                            deliverTemporaryPassword(sender, args[1], reset);
                        });
                    });
                }
            });
        });
    }

    private void scheduleTemporaryPasswordDelivery(Player player, Runnable undelivered, Runnable delivery) {
        try {
            scheduler.schedule(player, () -> {
                try {
                    delivery.run();
                } catch (RuntimeException failure) {
                    undelivered.run();
                    logSevere("Temporary password delivery failed (" + FailureDiagnostics.causeTypes(failure) + ")");
                }
            }, undelivered);
        } catch (RuntimeException failure) {
            undelivered.run();
            logSevere("Temporary password delivery scheduling failed (" + FailureDiagnostics.causeTypes(failure) + ")");
        }
    }

    private boolean canReceiveTemporaryPassword(Player player, TemporaryPasswordReset reset, Runnable undelivered) {
        if (!player.isOnline()) {
            undelivered.run();
            return false;
        }
        if (!hasPermission(player, "resetpassword")) {
            undelivered.run();
            if (reset != null) sendTemporaryPasswordUndelivered(player);
            return false;
        }
        return true;
    }

    private void sendTemporaryPasswordUndelivered(Player player) {
        player.sendMessage(message(player, "messages.admin-temporary-password-undelivered",
                "&cThe temporary password could not be delivered. Ask an authorized administrator to run /authadmin resetpassword again."));
    }

    private void logWarning(String message) {
        if (plugin != null) {
            plugin.getLogger().warning(message);
        } else if (container.getPlatform() != null && container.getPlatform().getLogger() != null) {
            container.getPlatform().getLogger().warning(message);
        }
    }

    private void logSevere(String message) {
        if (plugin != null) {
            plugin.getLogger().severe(message);
        } else if (container.getPlatform() != null && container.getPlatform().getLogger() != null) {
            container.getPlatform().getLogger().severe(message);
        }
    }

    private void deliverTemporaryPassword(CommandSender sender, String target, TemporaryPasswordReset reset) {
        char[] password = reset.copyPassword();
        try {
            String passwordText = new String(password);
            // BungeeCord chat components exist on Spigot and Paper; Adventure is Paper-only.
            TextComponent line = new TextComponent(TextComponent.fromLegacyText(message(sender,
                    "messages.admin-temporary-password-prefix",
                    "&eTemporary password for &f{player}&e: ", Map.of("player", target))));
            TextComponent secret = new TextComponent(TextComponent.fromLegacyText(message(sender,
                    "messages.admin-temporary-password-copy", "&f{password}", Map.of("password", passwordText))));
            secret.setClickEvent(new ClickEvent(ClickEvent.Action.COPY_TO_CLIPBOARD, passwordText));
            secret.setHoverEvent(new HoverEvent(HoverEvent.Action.SHOW_TEXT, new Text(message(sender,
                    "messages.admin-temporary-password-hover", "&aClick to copy the temporary password."))));
            line.addExtra(secret);
            sender.spigot().sendMessage(line);
            sender.sendMessage(message(sender, "messages.admin-temporary-password-expires",
                    "&7Expires at: {expires}. The player must use /changepassword <temporary> <new>.",
                    Map.of("expires", reset.getExpiresAt().toString())));
            if (sender instanceof org.bukkit.entity.Player) {
                sender.sendMessage(message(sender, "messages.admin-temporary-password-warning",
                        "&cThe password stays in your chat history. Clear it with F3 + D, especially when streaming or recording."));
            }
        } finally {
            Arrays.fill(password, '\0');
            reset.destroy();
        }
    }

    /** Null for the console and RCON. */
    private static java.util.UUID actor(CommandSender sender) {
        return sender instanceof Player player ? player.getUniqueId() : null;
    }

    private void handlePlayerBoolean(CommandSender sender, String[] args, String usage,
                                     Function<String, CompletableFuture<Boolean>> action,
                                     String successKey, String successFallback) {
        if (args.length != 2) {
            sender.sendMessage(message(sender, "messages.admin-player-usage",
                    "&cUsage: /authadmin {operation} <player>", Map.of("operation", usage)));
            return;
        }
        action.apply(args[1]).whenComplete((success, error) ->
                scheduler.schedule(sender, () -> {
                    if (error != null) {
                        sender.sendMessage(message(sender, "messages.admin-operation-failed",
                                "&cOperation failed. Check the server log."));
                        plugin.getLogger().severe("AuthSecured admin operation failed: " + usage + " (" + FailureDiagnostics.causeTypes(error) + ")");
                    } else {
                        sender.sendMessage(Boolean.TRUE.equals(success)
                                ? message(sender, successKey, successFallback)
                                : message(sender, "messages.admin-account-not-found", "&cAccount not found."));
                    }
                }));
    }

    private void sendResult(CommandSender sender, List<String> lines, Throwable error) {
        scheduler.schedule(sender, () -> {
            if (error != null) {
                sender.sendMessage(message(sender, "messages.admin-operation-failed",
                        "&cOperation failed. Check the server log."));
                plugin.getLogger().severe("AuthSecured administrative query failed (" + FailureDiagnostics.causeTypes(error) + ").");
            } else {
                lines.forEach(sender::sendMessage);
            }
        });
    }

    private boolean hasPermission(CommandSender sender, String operation) {
        if (!(sender instanceof Player || sender instanceof ConsoleCommandSender
                || sender instanceof RemoteConsoleCommandSender)) return false;
        if (sender instanceof Player player && !isPlayerAuthenticated(player)) {
            return false;
        }
        return sender.hasPermission("authsecured.admin")
                || sender.hasPermission("authsecured.admin." + operation);
    }

    private boolean isPlayerAuthenticated(Player player) {
        var platform = container.getPlatform();
        var adapter = platform == null ? null : platform.getRestrictionAdapter();
        return adapter != null && adapter.isAuthenticated(player.getUniqueId());
    }

    @Override
    public List<String> onTabComplete(CommandSender sender, Command command, String alias, String[] args) {
        if (args.length == 1) {
            return filter(SUBCOMMANDS.stream().filter(value -> hasPermission(sender, value)).toList(), args[0]);
        }
        if (args.length < 2) {
            return List.of();
        }
        String sub = args[0].toLowerCase(Locale.ROOT);
        if (!hasPermission(sender, sub)) {
            return List.of();
        }
        if (args.length == 2 && "import".equals(sub)) {
            return filter(List.of("easyauth"), args[1]);
        }
        if ("notifications".equals(sub)) {
            if (args.length == 2) return filter(List.of("test"), args[1]);
            if (args.length == 3 && "test".equalsIgnoreCase(args[1])) {
                return filter(List.of("discord", "telegram"), args[2]);
            }
        }
        if (args.length == 2 && "session".equals(sub)) {
            return filter(List.of("gettimeout", "settimeout"), args[1]);
        }
        if (args.length == 2 && "audit".equals(sub)) {
            return filter(List.of("10", "25", "50", "player"), args[1]);
        }
        if (args.length == 3 && "audit".equals(sub) && "player".equalsIgnoreCase(args[1])) {
            return filter(playerNames(), args[2]);
        }
        if (args.length == 2 && List.of("info", "unlock", "unregister", "resetpassword").contains(sub)) {
            return filter(playerNames(), args[1]);
        }
        return List.of();
    }

    private static List<String> playerNames() {
        List<String> names = new ArrayList<>();
        for (Player player : Bukkit.getOnlinePlayers()) {
            if (player.getName() != null) names.add(player.getName());
        }
        return names;
    }

    private static List<String> filter(List<String> values, String prefix) {
        String normalized = prefix == null ? "" : prefix.toLowerCase(Locale.ROOT);
        return values.stream().filter(value -> value.toLowerCase(Locale.ROOT).startsWith(normalized)).sorted().toList();
    }

    private void sendUsage(CommandSender sender) {
        sender.sendMessage(message(sender, "messages.admin-usage",
                "&e/authadmin <status|info|doctor|notifications|reload|session|audit|unlock|unregister|resetpassword|import>"));
    }

    private AdminOperations operationsFor(CommandSender sender) {
        return operations.forLocale(locale(sender));
    }

    @SuppressWarnings("deprecation") // Player.locale() is Paper-only; getLocale() also works on Spigot.
    private static String locale(CommandSender sender) {
        return sender instanceof Player player ? player.getLocale() : null;
    }

    private String message(CommandSender sender, String key, String fallback) {
        String playerLocale = locale(sender);
        return playerLocale == null
                ? container.getConfigManager().getMessage(key, fallback)
                : container.getConfigManager().getMessageForLocale(playerLocale, key, fallback);
    }

    private String message(CommandSender sender, String key, String fallback, Map<String, String> placeholders) {
        String playerLocale = locale(sender);
        return playerLocale == null
                ? container.getConfigManager().getMessage(key, fallback, placeholders)
                : container.getConfigManager().getMessageForLocale(playerLocale, key, fallback, placeholders);
    }
}
