package io.github.touchfalls.authsecured.paper.command;

import io.github.touchfalls.authsecured.infrastructure.config.ConfigManager;
import io.github.touchfalls.authsecured.ports.UnifiedCommandExecutor;
import org.bukkit.command.Command;
import org.bukkit.command.TabExecutor;
import org.bukkit.command.CommandSender;
import org.bukkit.entity.Player;

public record PlayerAuthCommand(UnifiedCommandExecutor commandExecutor, ConfigManager configManager)
        implements TabExecutor {

    @Override
    public java.util.List<String> onTabComplete(CommandSender sender, Command command, String label, String[] args) {
        return java.util.List.of();
    }

    @Override
    @SuppressWarnings("deprecation")
    public boolean onCommand(CommandSender sender, Command command, String label, String[] args) {
        if (!(sender instanceof Player player)) {
            sender.sendMessage(configManager.getMessage("messages.only-players", "&cOnly players can use this command."));
            return true;
        }
        var uuid = player.getUniqueId();
        var socket = player.getAddress();
        String ip = socket != null && socket.getAddress() != null ? socket.getAddress().getHostAddress() : null;
        switch (command.getName()) {
            case "login" -> {
                if (args.length < 1) return usage(player, "login", "/login <password>");
                commandExecutor.executeLogin(uuid, player.getName(), args[0].toCharArray(), ip);
            }
            case "register" -> {
                if (args.length < 2) return usage(player, "register", "/register <password> <confirmPassword>");
                commandExecutor.executeRegister(uuid, player.getName(), args[0].toCharArray(), args[1].toCharArray(), ip);
            }
            case "changepassword" -> {
                if (args.length < 2) return usage(player, "changepass", "/changepassword <oldPassword> <newPassword>");
                commandExecutor.executeChangePassword(uuid, player.getName(), args[0].toCharArray(), args[1].toCharArray(), ip);
            }
            case "sessions" -> {
                if (args.length > 1 || (args.length == 1 && !args[0].equalsIgnoreCase("revoke"))) {
                    return usage(player, "sessions", "/sessions [revoke]");
                }
                commandExecutor.executeSessions(uuid, args.length == 1);
            }
            case "2fa" -> commandExecutor.executeTwoFactor(uuid, player.getName(), args, ip);
            case "logout" -> commandExecutor.executeLogout(uuid);
            case "authstatus" -> commandExecutor.executeAuthStatus(uuid);
            default -> { return false; }
        }
        return true;
    }

    @SuppressWarnings("deprecation")
    private boolean usage(Player player, String key, String syntax) {
        player.sendMessage(configManager.getMessageForLocale(player.getLocale(), "messages." + key + "-usage",
                "&cUsage: " + syntax));
        return true;
    }
}
