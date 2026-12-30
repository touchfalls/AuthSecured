package io.github.touchfalls.authsecured.paper.adapter;

import io.github.touchfalls.authsecured.paper.scheduler.PaperScheduler;
import io.github.touchfalls.authsecured.ports.AuthPlatform;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import io.github.touchfalls.authsecured.ports.PlayerRestrictionAdapter;
import net.md_5.bungee.api.ChatColor;
import net.md_5.bungee.api.chat.ClickEvent;
import net.md_5.bungee.api.chat.TextComponent;
import org.bukkit.Bukkit;
import org.bukkit.entity.Player;
import org.bukkit.plugin.Plugin;

import java.io.File;
import java.util.UUID;

public class PaperAuthPlatform implements AuthPlatform {

    private final Plugin plugin;
    private final PlatformLogger logger;
    private final PlayerRestrictionAdapter restrictionAdapter;
    private final PaperScheduler scheduler;

    public PaperAuthPlatform(Plugin plugin, PlayerRestrictionAdapter restrictionAdapter, PaperScheduler scheduler) {
        this.plugin = plugin;
        this.logger = new PaperLogger(plugin.getLogger());
        this.restrictionAdapter = restrictionAdapter;
        this.scheduler = scheduler;
    }

    @Override
    public java.util.Collection<String> onlinePlayerAddresses() {
        return online.values().stream().map(OnlinePlayer::address).filter(java.util.Objects::nonNull)
                .map(java.net.InetAddress::getHostAddress).toList();
    }

    public record OnlinePlayer(UUID uuid, String name, java.net.InetAddress address, Player connection) {}
    private final java.util.Map<UUID, OnlinePlayer> online = new java.util.concurrent.ConcurrentHashMap<>();

    public java.util.Collection<OnlinePlayer> onlinePlayers() {
        return java.util.List.copyOf(online.values());
    }

    public void joined(Player player) {
        var socket = player.getAddress();
        online.put(player.getUniqueId(), new OnlinePlayer(player.getUniqueId(), player.getName(),
                socket == null ? null : socket.getAddress(), player));
    }

    public boolean left(Player player) {
        OnlinePlayer current = online.get(player.getUniqueId());
        return current != null && current.connection() == player && online.remove(current.uuid(), current);
    }

    @Override
    public File getDataFolder() {
        return plugin.getDataFolder();
    }

    @Override
    public PlatformLogger getLogger() {
        return logger;
    }

    @Override
    public PlayerRestrictionAdapter getRestrictionAdapter() {
        return restrictionAdapter;
    }

    @Override
    public void sendMessage(UUID playerUuid, String message) {
        if (message == null || message.isBlank()) return;
        Player player = Bukkit.getPlayer(playerUuid);
        if (player != null && player.isOnline()) {
            player.sendMessage(message);
        }
    }

    @Override
    public void sendCopyableMessage(UUID playerUuid, String prefix, String copyText) {
        if (copyText == null || copyText.isBlank()) return;
        Player player = Bukkit.getPlayer(playerUuid);
        if (player != null && player.isOnline()) {
            TextComponent line = new TextComponent(TextComponent.fromLegacyText(prefix == null ? "" : prefix));
            TextComponent copyable = new TextComponent(copyText);
            copyable.setColor(ChatColor.AQUA);
            copyable.setUnderlined(true);
            copyable.setClickEvent(new ClickEvent(ClickEvent.Action.COPY_TO_CLIPBOARD, copyText));
            line.addExtra(copyable);
            player.spigot().sendMessage(line);
        }
    }

    @Override
    public void runTaskOnMainThread(Runnable task) {
        scheduler.runOrScheduleGlobal(task);
    }

    @Override
    public void runTaskForPlayer(UUID playerUuid, Runnable task) {
        runTaskForPlayer(playerUuid, task, null);
    }

    @Override
    public void runTaskForPlayer(UUID playerUuid, Runnable task, Runnable onDropped) {
        Player player = Bukkit.getPlayer(playerUuid);
        if (player != null && player.isOnline()) {
            scheduler.runOrSchedule(player, task, onDropped != null ? onDropped : () -> {});
        } else if (onDropped != null) {
            onDropped.run();
        }
    }

    @Override
    public boolean isOnlineMode() {
        return Bukkit.getOnlineMode();
    }

    @Override
    public boolean isPlayerOnline(UUID playerUuid) {
        Player player = Bukkit.getPlayer(playerUuid);
        return player != null && player.isOnline();
    }

    @Override
    @SuppressWarnings("deprecation") // Player.locale() is Paper-only; getLocale() also works on Spigot.
    public String getPlayerLocale(UUID playerUuid) {
        Player player = Bukkit.getPlayer(playerUuid);
        return player != null && player.isOnline() ? player.getLocale() : null;
    }

    @Override
    public Object currentConnectionToken(UUID playerUuid) {
        // A reconnecting player gets a new Player instance; its identity is a safe token.
        Player player = Bukkit.getPlayer(playerUuid);
        return player != null && player.isOnline() ? player : null;
    }

    @Override
    public void disconnectPlayer(UUID playerUuid, String reason) {
        Player player = Bukkit.getPlayer(playerUuid);
        if (player != null && player.isOnline()) {
            scheduler.runOrSchedule(player, () -> player.kickPlayer(reason));
        }
    }
}
