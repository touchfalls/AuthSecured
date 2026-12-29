package io.github.touchfalls.authsecured.paper.command;

import io.github.touchfalls.authsecured.bootstrap.DependencyContainer;
import io.github.touchfalls.authsecured.infrastructure.config.ConfigManager;
import io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier;
import io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier.Channel;
import io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier.Result;
import io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier.Status;
import io.github.touchfalls.authsecured.paper.scheduler.PaperScheduler;
import org.bukkit.command.CommandSender;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.*;

class AuthAdminCommandTest {

    @Test
    void testNotificationRequiresItsOwnPermissionAndRespectsTheSelectedChannel() {
        DependencyContainer container = mock(DependencyContainer.class);
        ConfigManager config = mock(ConfigManager.class);
        when(container.getConfigManager()).thenReturn(config);
        when(config.getMessage(eq("messages.no-permission"), anyString())).thenReturn("permission denied");
        when(config.getMessage(eq("messages.admin-notifications-disabled"), anyString(), anyMap()))
                .thenReturn("channel disabled");
        WebhookSecurityNotifier notifier = mock(WebhookSecurityNotifier.class);
        when(container.getSecurityNotifier()).thenReturn(notifier);
        when(notifier.test(List.of(Channel.TELEGRAM))).thenReturn(CompletableFuture.completedFuture(
                List.of(new Result(Channel.TELEGRAM, Status.DISABLED, 0))));

        CommandSender sender = mock(org.bukkit.command.ConsoleCommandSender.class);
        when(sender.hasPermission("authsecured.admin.doctor")).thenReturn(true);
        PaperScheduler scheduler = mock(PaperScheduler.class);
        doAnswer(call -> {
            call.<Runnable>getArgument(1).run();
            return null;
        }).when(scheduler).schedule(eq(sender), any());
        AuthAdminCommand command = new AuthAdminCommand(container, null, scheduler);

        String[] args = {"notifications", "test", "telegram"};
        command.onCommand(sender, null, "authadmin", args);
        verify(sender).sendMessage("permission denied");
        verifyNoInteractions(notifier);
        assertEquals(List.of(), command.onTabComplete(sender, null, "authadmin", new String[]{"notifications", ""}));

        when(sender.hasPermission("authsecured.admin.notifications")).thenReturn(true);
        command.onCommand(sender, null, "authadmin", args);
        verify(notifier).test(List.of(Channel.TELEGRAM));
        verify(sender).sendMessage("channel disabled");
        assertEquals(List.of("discord", "telegram"), command.onTabComplete(sender, null, "authadmin",
                new String[]{"notifications", "test", ""}));
    }

    @Test
    void importRequiresItsOwnPermissionAndJoinsPathArguments() {
        DependencyContainer container = mock(DependencyContainer.class);
        ConfigManager config = mock(ConfigManager.class);
        var platform = mock(io.github.touchfalls.authsecured.ports.AuthPlatform.class);
        var logger = mock(io.github.touchfalls.authsecured.ports.PlatformLogger.class);
        var restrictions = mock(io.github.touchfalls.authsecured.ports.PlayerRestrictionAdapter.class);
        when(container.getConfigManager()).thenReturn(config);
        when(container.getPlatform()).thenReturn(platform);
        when(platform.getLogger()).thenReturn(logger);
        when(platform.getRestrictionAdapter()).thenReturn(restrictions);
        when(config.getMessage(eq("messages.no-permission"), anyString())).thenReturn("permission denied");
        when(config.getMessage(eq("messages.admin-import-failed"), anyString())).thenReturn("import failed");
        when(config.getMessage(eq("messages.admin-import-player-blocked"), anyString())).thenReturn("console only");

        org.bukkit.command.ConsoleCommandSender sender = mock(org.bukkit.command.ConsoleCommandSender.class);
        when(sender.hasPermission("authsecured.admin.status")).thenReturn(true);
        PaperScheduler scheduler = mock(PaperScheduler.class);
        doAnswer(call -> {
            call.<Runnable>getArgument(1).run();
            return null;
        }).when(scheduler).schedule(any(CommandSender.class), any());
        AuthAdminCommand command = new AuthAdminCommand(container, null, scheduler);

        command.onCommand(sender, null, "authadmin", new String[]{"import", "easyauth", "missing dir", "easyauth.db"});
        verify(sender).sendMessage("permission denied");
        assertEquals(List.of(), command.onTabComplete(sender, null, "authadmin", new String[]{"import", ""}));

        when(sender.hasPermission("authsecured.admin.import")).thenReturn(true);
        assertEquals(List.of("easyauth"), command.onTabComplete(sender, null, "authadmin", new String[]{"import", ""}));
        command.onCommand(sender, null, "authadmin", new String[]{"import", "easyauth", "missing dir", "easyauth.db"});
        verify(sender).sendMessage("import failed");
        verify(logger).warning(contains("NoSuchFileException"));

        // Unauthenticated player with OP/admin permission is denied before reaching any subcommand.
        java.util.UUID playerUuid = java.util.UUID.randomUUID();
        org.bukkit.entity.Player player = mock(org.bukkit.entity.Player.class);
        when(player.hasPermission("authsecured.admin")).thenReturn(true);
        when(player.hasPermission("authsecured.admin.import")).thenReturn(true);
        when(player.getUniqueId()).thenReturn(playerUuid);
        assertEquals(List.of(), command.onTabComplete(player, null, "authadmin", new String[]{""}));
        command.onCommand(player, null, "authadmin", new String[]{"resetpassword", "Victim"});
        verify(player).sendMessage("permission denied");

        // Once authenticated, the player still cannot run console-only disk import, and neither can RCON.
        when(restrictions.isAuthenticated(playerUuid)).thenReturn(true);
        command.onCommand(player, null, "authadmin", new String[]{"import", "easyauth", "easyauth.db"});
        verify(player).sendMessage("console only");

        org.bukkit.command.RemoteConsoleCommandSender rcon = mock(org.bukkit.command.RemoteConsoleCommandSender.class);
        when(rcon.hasPermission("authsecured.admin.import")).thenReturn(true);
        command.onCommand(rcon, null, "authadmin", new String[]{"import", "easyauth", "easyauth.db"});
        verify(rcon).sendMessage("console only");
    }

    @Test
    @SuppressWarnings("deprecation")
    void adminResponsesUsePlayersClientLocaleWhenAuthenticated() {
        DependencyContainer container = mock(DependencyContainer.class);
        ConfigManager config = mock(ConfigManager.class);
        var platform = mock(io.github.touchfalls.authsecured.ports.AuthPlatform.class);
        var restrictions = mock(io.github.touchfalls.authsecured.ports.PlayerRestrictionAdapter.class);
        var sessions = mock(io.github.touchfalls.authsecured.application.SessionService.class);
        when(container.getConfigManager()).thenReturn(config);
        when(container.getPlatform()).thenReturn(platform);
        when(container.getSessionService()).thenReturn(sessions);
        when(platform.getRestrictionAdapter()).thenReturn(restrictions);
        when(sessions.getTimeoutSeconds()).thenReturn(1800L);
        when(config.getMessageForLocale(eq("ru_ru"), eq("messages.admin-session-current"), anyString(), anyMap()))
                .thenReturn("Текущий тайм-аут: 1800");

        java.util.UUID playerUuid = java.util.UUID.randomUUID();
        org.bukkit.entity.Player player = mock(org.bukkit.entity.Player.class);
        when(player.getUniqueId()).thenReturn(playerUuid);
        when(player.getLocale()).thenReturn("ru_ru");
        when(player.hasPermission("authsecured.admin.session")).thenReturn(true);
        when(restrictions.isAuthenticated(playerUuid)).thenReturn(true);

        AuthAdminCommand command = new AuthAdminCommand(container, null, mock(PaperScheduler.class));
        command.onCommand(player, null, "authadmin", new String[]{"session", "gettimeout"});

        verify(player).sendMessage("Текущий тайм-аут: 1800");
    }

    @Test
    void infoRequiresItsOwnPermissionAndQueriesAccount() {
        DependencyContainer container = mock(DependencyContainer.class);
        ConfigManager config = mock(ConfigManager.class);
        var accounts = mock(io.github.touchfalls.authsecured.ports.AccountRepository.class);
        when(container.getConfigManager()).thenReturn(config);
        when(container.getAccountRepository()).thenReturn(accounts);
        when(accounts.findByUsernameNormalized("steve"))
                .thenReturn(CompletableFuture.completedFuture(java.util.Optional.empty()));
        when(config.getMessage(eq("messages.no-permission"), anyString())).thenReturn("permission denied");
        when(config.getMessage(eq("messages.admin-account-not-found"), anyString())).thenReturn("not found");

        CommandSender sender = mock(org.bukkit.command.ConsoleCommandSender.class);
        when(sender.hasPermission("authsecured.admin.status")).thenReturn(true);
        PaperScheduler scheduler = mock(PaperScheduler.class);
        doAnswer(call -> {
            call.<Runnable>getArgument(1).run();
            return null;
        }).when(scheduler).schedule(eq(sender), any());
        AuthAdminCommand command = new AuthAdminCommand(container, null, scheduler);

        command.onCommand(sender, null, "authadmin", new String[]{"info", "Steve"});
        verify(sender).sendMessage("permission denied");
        verifyNoInteractions(accounts);
        assertEquals(List.of(), command.onTabComplete(sender, null, "authadmin", new String[]{"info", ""}));
        assertEquals(List.of(), command.onTabComplete(sender, null, "authadmin", new String[]{"unlock", ""}));
        assertEquals(List.of(), command.onTabComplete(sender, null, "authadmin", new String[]{"session", ""}));
        assertEquals(List.of(), command.onTabComplete(sender, null, "authadmin", new String[]{"audit", ""}));

        when(sender.hasPermission("authsecured.admin.info")).thenReturn(true);
        command.onCommand(sender, null, "authadmin", new String[]{"info", "Steve"});
        verify(accounts).findByUsernameNormalized("steve");
        verify(sender).sendMessage("not found");
    }

    @Test
    void commandBlocksAndProxiedOperatorsHaveNoAdminCommands() {
        var command = new AuthAdminCommand(mock(DependencyContainer.class), null, mock(PaperScheduler.class));
        for (CommandSender sender : List.of(mock(org.bukkit.command.BlockCommandSender.class),
                mock(org.bukkit.command.ProxiedCommandSender.class))) {
            when(sender.hasPermission("authsecured.admin")).thenReturn(true);
            assertEquals(List.of(), command.onTabComplete(sender, null, "authadmin", new String[]{""}));
        }
    }
}
