package io.github.touchfalls.authsecured.paper.command;

import io.github.touchfalls.authsecured.bootstrap.DependencyContainer;
import io.github.touchfalls.authsecured.domain.auth.TemporaryPasswordReset;
import io.github.touchfalls.authsecured.infrastructure.config.ConfigManager;
import io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier;
import io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier.Channel;
import io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier.Result;
import io.github.touchfalls.authsecured.infrastructure.notification.WebhookSecurityNotifier.Status;
import io.github.touchfalls.authsecured.paper.scheduler.PaperScheduler;
import org.bukkit.command.CommandSender;
import org.junit.jupiter.api.Test;

import java.time.Instant;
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

    @Test
    void temporaryPasswordRejectsConsoleAndRconAndHandlesDisconnectOrPermissionLossSafely() {
        DependencyContainer container = mock(DependencyContainer.class);
        ConfigManager config = mock(ConfigManager.class);
        var platform = mock(io.github.touchfalls.authsecured.ports.AuthPlatform.class);
        var restrictions = mock(io.github.touchfalls.authsecured.ports.PlayerRestrictionAdapter.class);
        var authService = mock(io.github.touchfalls.authsecured.application.AuthService.class);
        var plugin = mock(org.bukkit.plugin.Plugin.class);
        var julLogger = mock(java.util.logging.Logger.class);
        when(plugin.getLogger()).thenReturn(julLogger);
        when(container.getConfigManager()).thenReturn(config);
        when(container.getPlatform()).thenReturn(platform);
        when(platform.getRestrictionAdapter()).thenReturn(restrictions);
        when(container.getAuthService()).thenReturn(authService);
        when(config.getInt(eq("admin.temporary-password.length"), anyInt(), anyInt(), anyInt())).thenReturn(18);
        when(config.getInt(eq("admin.temporary-password.expires-seconds"), anyInt(), anyInt(), anyInt())).thenReturn(900);
        when(config.getMessage(eq("messages.admin-reset-console-blocked"), anyString())).thenReturn("in-game only");
        when(config.getMessageForLocale(any(), eq("messages.admin-temporary-password-undelivered"), anyString()))
                .thenReturn("temporary password not delivered");
        when(config.getMessage(eq("messages.admin-temporary-password-undelivered"), anyString()))
                .thenReturn("temporary password not delivered");

        // 1. Console and RCON are rejected before issuing any temporary password.
        PaperScheduler scheduler = mock(PaperScheduler.class);
        AuthAdminCommand command = new AuthAdminCommand(container, plugin, scheduler);
        for (CommandSender nonPlayer : List.of(
                mock(org.bukkit.command.ConsoleCommandSender.class),
                mock(org.bukkit.command.RemoteConsoleCommandSender.class))) {
            when(nonPlayer.hasPermission("authsecured.admin.resetpassword")).thenReturn(true);
            command.onCommand(nonPlayer, null, "authadmin", new String[]{"resetpassword", "Steve"});
            verify(nonPlayer).sendMessage("in-game only");
        }
        verifyNoInteractions(authService);

        // 2. Admin disconnects before delivery (scheduler runs retired callback): secret wiped, logged without secret.
        java.util.UUID adminId = java.util.UUID.randomUUID();
        java.util.UUID targetId = java.util.UUID.randomUUID();
        String secret1 = "PaperSecretOne1234";
        var reset1 = new TemporaryPasswordReset(targetId, 1L, Instant.now(), secret1.toCharArray(), Instant.now().plusSeconds(900));
        org.bukkit.entity.Player admin = mock(org.bukkit.entity.Player.class);
        when(admin.getUniqueId()).thenReturn(adminId);
        when(admin.getName()).thenReturn("Admin");
        when(admin.hasPermission("authsecured.admin.resetpassword")).thenReturn(true);
        when(restrictions.isAuthenticated(adminId)).thenReturn(true);
        when(authService.issueTemporaryPassword(eq("Steve"), anyInt(), anyLong(), eq(adminId), any()))
                .thenReturn(CompletableFuture.completedFuture(reset1));
        doAnswer(call -> {
            call.<Runnable>getArgument(2).run(); // retired: admin disconnected or reconnected
            return null;
        }).when(scheduler).schedule(eq(admin), any(), any());

        command.onCommand(admin, null, "authadmin", new String[]{"resetpassword", "Steve"});
        org.junit.jupiter.api.Assertions.assertArrayEquals(new char[secret1.length()], reset1.copyPassword());
        verify(admin, never()).sendMessage(anyString());
        var warningCaptor = org.mockito.ArgumentCaptor.forClass(String.class);
        verify(julLogger).warning(warningCaptor.capture());
        org.junit.jupiter.api.Assertions.assertTrue(warningCaptor.getValue().contains(targetId.toString()));
        org.junit.jupiter.api.Assertions.assertFalse(warningCaptor.getValue().contains(secret1));

        // 3. Admin stays online but loses permission while the credential check is pending.
        clearInvocations(julLogger, admin);
        String secret2 = "PaperSecretTwo5678";
        var reset2 = new TemporaryPasswordReset(targetId, 1L, Instant.now(), secret2.toCharArray(), Instant.now().plusSeconds(900));
        var pending = new CompletableFuture<Boolean>();
        when(admin.isOnline()).thenReturn(true);
        when(authService.issueTemporaryPassword(eq("Steve"), anyInt(), anyLong(), eq(adminId), any()))
                .thenReturn(CompletableFuture.completedFuture(reset2));
        when(authService.isTemporaryPasswordCurrent(reset2)).thenReturn(pending);
        doAnswer(call -> {
            call.<Runnable>getArgument(1).run();
            return null;
        }).when(scheduler).schedule(eq(admin), any(), any());

        command.onCommand(admin, null, "authadmin", new String[]{"resetpassword", "Steve"});
        when(admin.hasPermission("authsecured.admin.resetpassword")).thenReturn(false);
        pending.complete(true);

        org.junit.jupiter.api.Assertions.assertArrayEquals(new char[secret2.length()], reset2.copyPassword());
        verify(admin).sendMessage("temporary password not delivered");
        verify(admin, never()).sendMessage(contains(secret2));
        verify(julLogger).warning(warningCaptor.capture());
        org.junit.jupiter.api.Assertions.assertTrue(warningCaptor.getValue().contains(targetId.toString()));
        org.junit.jupiter.api.Assertions.assertFalse(warningCaptor.getValue().contains(secret2));

        // 4. Scheduler rejects task (plugin stopping / server shutting down): secret is wiped and logged without secret.
        clearInvocations(julLogger, admin);
        when(admin.hasPermission("authsecured.admin.resetpassword")).thenReturn(true);
        String secret3 = "PaperSecretThree90";
        var reset3 = new TemporaryPasswordReset(targetId, 1L, Instant.now(), secret3.toCharArray(), Instant.now().plusSeconds(900));
        when(authService.issueTemporaryPassword(eq("Steve"), anyInt(), anyLong(), eq(adminId), any()))
                .thenReturn(CompletableFuture.completedFuture(reset3));
        doThrow(new IllegalStateException("Plugin disabled")).when(scheduler).schedule(eq(admin), any(), any());

        command.onCommand(admin, null, "authadmin", new String[]{"resetpassword", "Steve"});
        org.junit.jupiter.api.Assertions.assertArrayEquals(new char[secret3.length()], reset3.copyPassword());
        verify(admin, never()).sendMessage(anyString());
        verify(julLogger).warning(warningCaptor.capture());
        org.junit.jupiter.api.Assertions.assertTrue(warningCaptor.getValue().contains(targetId.toString()));
        org.junit.jupiter.api.Assertions.assertFalse(warningCaptor.getValue().contains(secret3));

        // 5. Async DB failure still logs severe error even if the admin disconnected before delivery.
        clearInvocations(julLogger, admin);
        when(admin.isOnline()).thenReturn(false);
        when(authService.issueTemporaryPassword(eq("Steve"), anyInt(), anyLong(), eq(adminId), any()))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("db failed")));
        doAnswer(call -> {
            call.<Runnable>getArgument(1).run();
            return null;
        }).when(scheduler).schedule(eq(admin), any(), any());

        command.onCommand(admin, null, "authadmin", new String[]{"resetpassword", "Steve"});
        verify(julLogger).severe(contains("IllegalStateException"));
        verify(admin, never()).sendMessage(anyString());

        // 6. A failed credential check never exposes the secret, even in the log.
        clearInvocations(julLogger, admin);
        when(admin.isOnline()).thenReturn(true);
        String secret4 = "PaperSecretFour56";
        var reset4 = new TemporaryPasswordReset(targetId, 1L, Instant.now(), secret4.toCharArray(), Instant.now().plusSeconds(900));
        when(authService.issueTemporaryPassword(eq("Steve"), anyInt(), anyLong(), eq(adminId), any()))
                .thenReturn(CompletableFuture.completedFuture(reset4));
        when(authService.isTemporaryPasswordCurrent(reset4))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException(secret4)));

        command.onCommand(admin, null, "authadmin", new String[]{"resetpassword", "Steve"});
        org.junit.jupiter.api.Assertions.assertArrayEquals(new char[secret4.length()], reset4.copyPassword());
        verify(admin).sendMessage("temporary password not delivered");
        verify(admin, never()).spigot();
        verify(julLogger).severe(contains("IllegalStateException"));
        verify(julLogger, never()).severe(contains(secret4));
    }

    @Test
    void staleQueuedTemporaryPasswordIsNotDeliveredAfterSupersedingReset() {
        var accounts = mock(io.github.touchfalls.authsecured.ports.AccountRepository.class);
        var passwords = mock(io.github.touchfalls.authsecured.application.PasswordService.class);
        var sessions = mock(io.github.touchfalls.authsecured.application.SessionService.class);
        var security = mock(io.github.touchfalls.authsecured.application.SecurityService.class);
        var login = mock(io.github.touchfalls.authsecured.application.LoginService.class);
        var authService = spy(new io.github.touchfalls.authsecured.application.AuthService(
                mock(io.github.touchfalls.authsecured.application.RegistrationService.class),
                login, passwords, sessions, security, accounts));

        java.util.UUID adminId = java.util.UUID.randomUUID();
        java.util.UUID targetId = java.util.UUID.randomUUID();
        Instant initialTime = Instant.parse("2026-01-01T12:00:00Z");
        var stored = new java.util.concurrent.atomic.AtomicReference<>(
                new io.github.touchfalls.authsecured.domain.account.Account(
                        1L, targetId, "Steve", "steve", "hash-0",
                        io.github.touchfalls.authsecured.domain.account.AccountStatus.ACTIVE,
                        0, null, initialTime, initialTime, null, initialTime));

        when(accounts.findByUsernameNormalized("steve")).thenAnswer(call ->
                CompletableFuture.completedFuture(java.util.Optional.of(stored.get())));
        when(accounts.findByUuid(targetId)).thenAnswer(call ->
                CompletableFuture.completedFuture(java.util.Optional.of(stored.get())));
        when(passwords.hashPasswordAsync(any())).thenAnswer(call ->
                CompletableFuture.completedFuture("hash-" + java.util.UUID.randomUUID()));
        when(accounts.updatePasswordHash(eq(1L), anyString(), anyString(), any(Instant.class), any()))
                .thenAnswer(call -> {
                    var current = stored.get();
                    if (!current.getPasswordHash().equals(call.getArgument(1))) {
                        return CompletableFuture.completedFuture(
                                new io.github.touchfalls.authsecured.ports.AccountRepository.PasswordUpdate(false, false));
                    }
                    Instant changedAt = call.getArgument(3);
                    Instant expiry = call.getArgument(4);
                    stored.set(new io.github.touchfalls.authsecured.domain.account.Account(
                            1L, targetId, "Steve", "steve", call.getArgument(2),
                            io.github.touchfalls.authsecured.domain.account.AccountStatus.ACTIVE,
                            0, null, initialTime, changedAt, null, changedAt, expiry != null, expiry));
                    return CompletableFuture.completedFuture(
                            new io.github.touchfalls.authsecured.ports.AccountRepository.PasswordUpdate(true, false));
                });
        when(login.clearRateLimit(anyString())).thenReturn(CompletableFuture.completedFuture(null));
        when(security.logSecurityEvent(any(), any(), any(), anyString()))
                .thenReturn(CompletableFuture.completedFuture(null));

        DependencyContainer container = mock(DependencyContainer.class);
        ConfigManager config = mock(ConfigManager.class);
        var platform = mock(io.github.touchfalls.authsecured.ports.AuthPlatform.class);
        var restrictions = mock(io.github.touchfalls.authsecured.ports.PlayerRestrictionAdapter.class);
        var executor = mock(io.github.touchfalls.authsecured.ports.UnifiedCommandExecutor.class);
        var plugin = mock(org.bukkit.plugin.Plugin.class);
        var julLogger = mock(java.util.logging.Logger.class);
        when(plugin.getLogger()).thenReturn(julLogger);
        when(container.getConfigManager()).thenReturn(config);
        when(container.getPlatform()).thenReturn(platform);
        when(platform.getRestrictionAdapter()).thenReturn(restrictions);
        when(container.getAuthService()).thenReturn(authService);
        when(container.getCommandExecutor()).thenReturn(executor);
        when(config.getInt(eq("admin.temporary-password.length"), anyInt(), anyInt(), anyInt())).thenReturn(18);
        when(config.getInt(eq("admin.temporary-password.expires-seconds"), anyInt(), anyInt(), anyInt())).thenReturn(900);
        when(config.getMessage(eq("messages.admin-temporary-password-undelivered"), anyString()))
                .thenReturn("temporary password not delivered");
        when(config.getMessage(eq("messages.admin-temporary-password-hover"), anyString()))
                .thenReturn("click to copy");
        when(config.getMessage(eq("messages.admin-temporary-password-warning"), anyString()))
                .thenReturn("chat warning");
        when(config.getMessage(eq("messages.admin-temporary-password-prefix"), anyString(), anyMap()))
                .thenReturn("Temporary password: ");
        when(config.getMessage(eq("messages.admin-temporary-password-copy"), anyString(), anyMap()))
                .thenAnswer(call -> call.<java.util.Map<String, String>>getArgument(2).get("password"));
        when(config.getMessage(eq("messages.admin-temporary-password-expires"), anyString(), anyMap()))
                .thenReturn("expires soon");

        org.bukkit.entity.Player admin = mock(org.bukkit.entity.Player.class);
        org.bukkit.entity.Player.Spigot spigot = mock(org.bukkit.entity.Player.Spigot.class);
        when(admin.getUniqueId()).thenReturn(adminId);
        when(admin.getName()).thenReturn("Admin");
        when(admin.isOnline()).thenReturn(true);
        when(admin.hasPermission("authsecured.admin.resetpassword")).thenReturn(true);
        when(admin.spigot()).thenReturn(spigot);
        when(restrictions.isAuthenticated(adminId)).thenReturn(true);

        var playerQueue = new java.util.ArrayDeque<Runnable>();
        PaperScheduler scheduler = mock(PaperScheduler.class);
        doAnswer(call -> {
            playerQueue.addLast(call.getArgument(1));
            return null;
        }).when(scheduler).schedule(eq(admin), any(), any());

        AuthAdminCommand command = new AuthAdminCommand(container, plugin, scheduler);
        var resetCaptor = org.mockito.ArgumentCaptor.forClass(TemporaryPasswordReset.class);

        // Reset #1 commits and passes DB validation, leaving its final delivery task queued.
        command.onCommand(admin, null, "authadmin", new String[]{"resetpassword", "Steve"});
        assertEquals(1, playerQueue.size());
        playerQueue.removeFirst().run();
        assertEquals(1, playerQueue.size());
        Runnable queuedDelivery1 = playerQueue.removeFirst();
        verify(authService).isTemporaryPasswordCurrent(resetCaptor.capture());
        TemporaryPasswordReset reset1 = resetCaptor.getValue();
        String secret1 = new String(reset1.copyPassword());

        // Reset #2 commits, validates, and delivers before Reset #1's queued delivery runs.
        command.onCommand(admin, null, "authadmin", new String[]{"resetpassword", "Steve"});
        playerQueue.removeFirst().run();
        verify(authService, times(2)).isTemporaryPasswordCurrent(resetCaptor.capture());
        TemporaryPasswordReset reset2 = resetCaptor.getValue();
        String secret2 = new String(reset2.copyPassword());
        org.junit.jupiter.api.Assertions.assertNotEquals(secret1, secret2);

        playerQueue.removeFirst().run();
        var deliveredComponent = org.mockito.ArgumentCaptor.forClass(net.md_5.bungee.api.chat.BaseComponent.class);
        verify(spigot, times(1)).sendMessage(deliveredComponent.capture());
        org.junit.jupiter.api.Assertions.assertTrue(deliveredComponent.getValue().toPlainText().contains(secret2));
        org.junit.jupiter.api.Assertions.assertArrayEquals(new char[secret2.length()], reset2.copyPassword());

        // Reset #1's stale queued delivery now runs: rejected, wiped, logged without secret, safe notice sent.
        queuedDelivery1.run();
        verify(spigot, times(1)).sendMessage(any(net.md_5.bungee.api.chat.BaseComponent.class));
        org.junit.jupiter.api.Assertions.assertArrayEquals(new char[secret1.length()], reset1.copyPassword());
        verify(admin).sendMessage("temporary password not delivered");
        verify(admin, never()).sendMessage(contains(secret1));
        var warningCaptor = org.mockito.ArgumentCaptor.forClass(String.class);
        verify(julLogger).warning(warningCaptor.capture());
        org.junit.jupiter.api.Assertions.assertTrue(warningCaptor.getValue().contains(targetId.toString()));
        org.junit.jupiter.api.Assertions.assertFalse(warningCaptor.getValue().contains(secret1));
        org.junit.jupiter.api.Assertions.assertFalse(warningCaptor.getValue().contains(secret2));
    }
}
