package io.github.touchfalls.authsecured;

import io.github.touchfalls.authsecured.application.AuthService;
import io.github.touchfalls.authsecured.application.AuthenticationTimeoutService;
import io.github.touchfalls.authsecured.application.LoginService;
import io.github.touchfalls.authsecured.application.SessionService;
import io.github.touchfalls.authsecured.application.TwoFactorService;
import io.github.touchfalls.authsecured.application.UnifiedCommandServiceImpl;
import io.github.touchfalls.authsecured.domain.auth.AuthResult;
import io.github.touchfalls.authsecured.domain.auth.AuthState;
import io.github.touchfalls.authsecured.infrastructure.config.LocalizationManager;
import io.github.touchfalls.authsecured.infrastructure.security.IpHashService;
import io.github.touchfalls.authsecured.ports.AuthPlatform;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import io.github.touchfalls.authsecured.ports.PlayerRestrictionAdapter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class UnifiedCommandServiceTest {

    @Test
    void unexpectedCommandFailureIsLoggedWithoutSensitiveMessage() {
        PlatformLogger logger = mock(PlatformLogger.class);
        when(platform.getLogger()).thenReturn(logger);
        UUID playerUuid = UUID.randomUUID();
        when(authService.loginWithDetails(eq(playerUuid), eq("TestPlayer"), any(), any()))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("password=secret")));
        commandExecutor.executeLogin(playerUuid, "TestPlayer", "secret".toCharArray(), "127.0.0.1").join();
        org.mockito.ArgumentCaptor<String> message = org.mockito.ArgumentCaptor.forClass(String.class);
        verify(logger).severe(message.capture());
        org.junit.jupiter.api.Assertions.assertFalse(message.getValue().contains("password=secret"));
    }

    @TempDir
    File tempDir;

    private AuthService authService;
    private AuthPlatform platform;
    private PlayerRestrictionAdapter restrictionAdapter;
    private LocalizationManager localizationManager;
    private IpHashService ipHashService;
    private UnifiedCommandServiceImpl commandExecutor;

    private static final PlatformLogger DUMMY_LOGGER = new PlatformLogger() {
        @Override public void info(String message) {}
        @Override public void warning(String message) {}
        @Override public void severe(String message) {}
    };

    @BeforeEach
    void setUp() {
        authService = mock(AuthService.class);
        platform = mock(AuthPlatform.class);
        restrictionAdapter = mock(PlayerRestrictionAdapter.class);

        when(platform.currentConnectionToken(any())).thenReturn(new Object());
        when(platform.getRestrictionAdapter()).thenReturn(restrictionAdapter);
        doAnswer(invocation -> {
            Runnable task = invocation.getArgument(0);
            task.run();
            return null;
        }).when(platform).runTaskOnMainThread(any());
        doAnswer(invocation -> {
            Runnable task = invocation.getArgument(1);
            task.run();
            return null;
        }).when(platform).runTaskForPlayer(any(), any());

        localizationManager = new LocalizationManager(tempDir, "en", DUMMY_LOGGER);
        ipHashService = new IpHashService("test-secret");

        commandExecutor = new UnifiedCommandServiceImpl(authService, platform, localizationManager, ipHashService);
    }

    @Test
    @DisplayName("Execute register command success path triggers player authentication and message")
    void testExecuteRegisterSuccess() {
        UUID playerUuid = UUID.randomUUID();
        when(authService.register(eq(playerUuid), eq("TestPlayer"), any(), any()))
                .thenReturn(CompletableFuture.completedFuture(AuthResult.SUCCESS));

        commandExecutor.executeRegister(playerUuid, "TestPlayer", "Pass123456!".toCharArray(), "Pass123456!".toCharArray(), "127.0.0.1").join();

        verify(restrictionAdapter).setPlayerAuthenticated(playerUuid);
        verify(platform).sendMessage(eq(playerUuid), anyString());
    }

    @Test
    @DisplayName("Execute login command success path triggers player authentication and message")
    void testExecuteLoginSuccess() {
        UUID playerUuid = UUID.randomUUID();
        when(authService.loginWithDetails(eq(playerUuid), eq("TestPlayer"), any(), any()))
                .thenReturn(CompletableFuture.completedFuture(LoginService.LoginOutcome.of(AuthResult.SUCCESS)));

        commandExecutor.executeLogin(playerUuid, "TestPlayer", "Pass123456!".toCharArray(), "127.0.0.1").join();

        verify(restrictionAdapter).setPlayerAuthenticated(playerUuid);
        verify(platform).sendMessage(eq(playerUuid), anyString());
    }

    @Test
    @DisplayName("Successful login notifies the player when failed attempts occurred since the last login")
    void loginNotifiesAboutPreviousFailedAttempts() {
        UUID playerUuid = UUID.randomUUID();
        when(authService.loginWithDetails(eq(playerUuid), eq("TestPlayer"), any(), any()))
                .thenReturn(CompletableFuture.completedFuture(new LoginService.LoginOutcome(AuthResult.SUCCESS, 3)));

        commandExecutor.executeLogin(playerUuid, "TestPlayer", "Pass123456!".toCharArray(), "127.0.0.1").join();

        verify(platform).sendMessage(eq(playerUuid), contains("Successfully logged in"));
        verify(platform).sendMessage(eq(playerUuid), contains("3"));
    }

    @Test
    @DisplayName("Execute logout sets player unauthenticated")
    void testExecuteLogout() {
        UUID playerUuid = UUID.randomUUID();
        when(restrictionAdapter.isAuthenticated(playerUuid)).thenReturn(true);
        when(authService.revokeSavedSessions(playerUuid))
                .thenReturn(CompletableFuture.completedFuture(null));

        commandExecutor.executeLogout(playerUuid).join();

        verify(authService).revokeSavedSessions(playerUuid);
        verify(restrictionAdapter).setPlayerUnauthenticated(playerUuid, null);
        verify(platform).sendMessage(eq(playerUuid), anyString());
    }

    @Test
    @DisplayName("Execute authstatus queries restriction adapter")
    void testExecuteAuthStatus() {
        UUID playerUuid = UUID.randomUUID();
        localizationManager.init("ru");
        when(restrictionAdapter.getAuthState(playerUuid)).thenReturn(AuthState.AUTHENTICATED);

        commandExecutor.executeAuthStatus(playerUuid);

        verify(restrictionAdapter).getAuthState(playerUuid);
        verify(platform).sendMessage(eq(playerUuid), argThat(message -> message.contains("вы авторизованы")));
    }

    @Test
    @DisplayName("Password change before login is refused without checking the password")
    void changePasswordBeforeLoginIsRejected() {
        UUID playerUuid = UUID.randomUUID();
        when(restrictionAdapter.getAuthState(playerUuid)).thenReturn(AuthState.AUTH_REQUIRED);

        commandExecutor.executeChangePassword(playerUuid, "TestPlayer",
                "guess12345".toCharArray(), "newPassword12".toCharArray(), "127.0.0.1").join();

        verify(authService, never()).changePassword(any(), any(), any(), any(), any());
        verify(restrictionAdapter, never()).setPlayerAuthenticated(any());
        verify(platform).sendMessage(eq(playerUuid), contains("/login"));
    }

    @Test
    @DisplayName("Temporary-password state may finish the login with a password change")
    void changePasswordAfterTemporaryPasswordIsAllowed() {
        UUID playerUuid = UUID.randomUUID();
        when(restrictionAdapter.getAuthState(playerUuid)).thenReturn(AuthState.PASSWORD_CHANGE_REQUIRED);
        when(authService.changePassword(eq(playerUuid), eq("TestPlayer"), any(), any(), any()))
                .thenReturn(CompletableFuture.completedFuture(AuthResult.SUCCESS));

        commandExecutor.executeChangePassword(playerUuid, "TestPlayer",
                "Temporary123".toCharArray(), "newPassword12".toCharArray(), "127.0.0.1").join();

        verify(restrictionAdapter).setPlayerAuthenticated(playerUuid);
    }

    @Test
    @DisplayName("Accepted temporary password marks the player for the password-change flow")
    void temporaryPasswordLoginMarksPasswordChangeState() {
        UUID playerUuid = UUID.randomUUID();
        when(authService.loginWithDetails(eq(playerUuid), eq("TestPlayer"), any(), any()))
                .thenReturn(CompletableFuture.completedFuture(LoginService.LoginOutcome.of(AuthResult.PASSWORD_CHANGE_REQUIRED)));

        commandExecutor.executeLogin(playerUuid, "TestPlayer", "Temporary123".toCharArray(), "127.0.0.1").join();

        verify(restrictionAdapter).setPasswordChangeRequired(playerUuid);
        verify(restrictionAdapter, never()).setPlayerAuthenticated(any());
    }

    @Test
    @DisplayName("A login result is dropped if the player reconnected under a new connection meanwhile")
    void loginResultForAnOldConnectionDoesNotAuthenticateTheNewOne() {
        UUID playerUuid = UUID.randomUUID();
        Object oldConnection = new Object();
        Object newConnection = new Object();
        when(platform.currentConnectionToken(playerUuid)).thenReturn(oldConnection, newConnection);
        when(authService.loginWithDetails(eq(playerUuid), eq("TestPlayer"), any(), any()))
                .thenReturn(CompletableFuture.completedFuture(LoginService.LoginOutcome.of(AuthResult.SUCCESS)));

        commandExecutor.executeLogin(playerUuid, "TestPlayer", "secret".toCharArray(), "127.0.0.1").join();

        verify(restrictionAdapter, never()).setPlayerAuthenticated(any());
        verify(platform, never()).sendMessage(eq(playerUuid), any());
    }

    @Test
    @DisplayName("Register is refused when the player is already authenticated")
    void registerIsRefusedWhenAlreadyAuthenticated() {
        UUID playerUuid = UUID.randomUUID();
        when(restrictionAdapter.isAuthenticated(playerUuid)).thenReturn(true);

        commandExecutor.executeRegister(playerUuid, "TestPlayer",
                "password12".toCharArray(), "password12".toCharArray(), "127.0.0.1").join();

        verify(authService, never()).register(any(), any(), any(), any());
        verify(platform).sendMessage(eq(playerUuid), anyString());
    }

    @Test
    @DisplayName("Logout is a no-op when the player is not authenticated")
    void logoutIsANoOpWhenNotAuthenticated() {
        UUID playerUuid = UUID.randomUUID();

        commandExecutor.executeLogout(playerUuid).join();

        verify(authService, never()).revokeSavedSessions(playerUuid);
        verify(restrictionAdapter, never()).setPlayerUnauthenticated(any(), any());
        verify(platform).sendMessage(eq(playerUuid), anyString());
    }

    @Test
    @DisplayName("Sessions command shows the count and remaining time, revoke ends sessions but keeps the player logged in")
    void sessionsShowsCountAndRevokeKeepsTheConnectionAuthenticated() {
        UUID playerUuid = UUID.randomUUID();
        SessionService sessionService = mock(SessionService.class);
        when(authService.getSessionService()).thenReturn(sessionService);
        when(restrictionAdapter.isAuthenticated(playerUuid)).thenReturn(true);
        when(sessionService.getActiveSessions(playerUuid)).thenReturn(
                CompletableFuture.completedFuture(new SessionService.ActiveSessions(3, Instant.now().plusSeconds(1200))),
                CompletableFuture.completedFuture(new SessionService.ActiveSessions(0, null)));
        when(authService.revokeSavedSessions(playerUuid)).thenReturn(CompletableFuture.completedFuture(null));

        commandExecutor.executeSessions(playerUuid, false).join();
        verify(platform).sendMessage(eq(playerUuid), contains("3"));
        verify(platform).sendMessage(eq(playerUuid), contains("expires in:"));

        clearInvocations(platform);
        commandExecutor.executeSessions(playerUuid, false).join();
        verify(platform).sendMessage(eq(playerUuid), contains("0"));
        verify(platform, never()).sendMessage(eq(playerUuid), contains("expires in:"));

        commandExecutor.executeSessions(playerUuid, true).join();
        verify(authService).revokeSavedSessions(playerUuid);
        verify(restrictionAdapter, never()).setPlayerUnauthenticated(any(), any());
    }

    @Test
    @DisplayName("Sessions command requires authentication")
    void sessionsRequiresAuthentication() {
        UUID playerUuid = UUID.randomUUID();

        commandExecutor.executeSessions(playerUuid, true).join();

        verify(authService, never()).revokeSavedSessions(playerUuid);
    }

    @Test
    @DisplayName("A login with an authenticator waits for /2fa and only the right code authenticates")
    void twoFactorLoginCompletesOnlyWithAValidCode() {
        UUID playerUuid = UUID.randomUUID();
        TwoFactorService twoFactor = mock(TwoFactorService.class);
        when(authService.getTwoFactorService()).thenReturn(twoFactor);
        Object token = new Object();
        when(platform.currentConnectionToken(playerUuid)).thenReturn(token);
        when(authService.loginWithDetails(eq(playerUuid), eq("TestPlayer"), any(), any()))
                .thenReturn(CompletableFuture.completedFuture(LoginService.LoginOutcome.of(AuthResult.TWO_FACTOR_REQUIRED)));
        when(twoFactor.verifyLogin(eq(playerUuid), eq("111111"), any())).thenReturn(CompletableFuture.completedFuture(
                new TwoFactorService.Outcome(TwoFactorService.Status.INVALID_CODE, false, null, null, java.util.List.of())));
        when(twoFactor.verifyLogin(eq(playerUuid), eq("222222"), any())).thenReturn(CompletableFuture.completedFuture(
                new TwoFactorService.Outcome(TwoFactorService.Status.OK, false, null, null, java.util.List.of(), -1, 2)));

        // A code before the password step has nothing to complete.
        commandExecutor.executeTwoFactor(playerUuid, "TestPlayer", new String[]{"222222"}, "127.0.0.1").join();
        verify(twoFactor, never()).verifyLogin(any(), any(), any());

        commandExecutor.executeLogin(playerUuid, "TestPlayer", "Pass123456!".toCharArray(), "127.0.0.1").join();
        verify(restrictionAdapter, never()).setPlayerAuthenticated(playerUuid);

        commandExecutor.executeTwoFactor(playerUuid, "TestPlayer", new String[]{"111111"}, "127.0.0.1").join();
        verify(restrictionAdapter, never()).setPlayerAuthenticated(playerUuid);

        commandExecutor.executeTwoFactor(playerUuid, "TestPlayer", new String[]{"222222"}, "127.0.0.1").join();
        verify(restrictionAdapter).setPlayerAuthenticated(playerUuid);
        verify(platform).sendMessage(eq(playerUuid), contains("failed login attempt"));
    }

    @Test
    @DisplayName("A code from a different connection does not complete the pending login")
    void twoFactorCodeFromAnotherConnectionIsIgnored() {
        UUID playerUuid = UUID.randomUUID();
        TwoFactorService twoFactor = mock(TwoFactorService.class);
        when(authService.getTwoFactorService()).thenReturn(twoFactor);
        when(platform.currentConnectionToken(playerUuid)).thenReturn(new Object(), new Object(), new Object());
        when(authService.loginWithDetails(eq(playerUuid), eq("TestPlayer"), any(), any()))
                .thenReturn(CompletableFuture.completedFuture(LoginService.LoginOutcome.of(AuthResult.TWO_FACTOR_REQUIRED)));

        commandExecutor.executeLogin(playerUuid, "TestPlayer", "Pass123456!".toCharArray(), "127.0.0.1").join();
        commandExecutor.executeTwoFactor(playerUuid, "TestPlayer", new String[]{"222222"}, "127.0.0.1").join();

        verify(twoFactor, never()).verifyLogin(any(), any(), any());
    }

    @Test
    @DisplayName("Player state changes run on the thread that owns that player")
    void playerStateChangesAreScheduledForThatPlayer() {
        UUID playerUuid = UUID.randomUUID();
        when(authService.loginWithDetails(eq(playerUuid), eq("TestPlayer"), any(), any()))
                .thenReturn(CompletableFuture.completedFuture(LoginService.LoginOutcome.of(AuthResult.SUCCESS)));

        commandExecutor.executeLogin(playerUuid, "TestPlayer", "Pass123456!".toCharArray(), "127.0.0.1").join();

        // Folia has no main thread: the platform must be told whose state changes.
        verify(platform).runTaskForPlayer(eq(playerUuid), any());
        verify(platform, never()).runTaskOnMainThread(any());
    }

    @Test
    @DisplayName("Revoking authentication returns an online player to the pre-login state")
    void revokeAuthenticationRestrictsAnOnlinePlayerAgain() {
        UUID playerUuid = UUID.randomUUID();
        when(platform.isPlayerOnline(playerUuid)).thenReturn(true);
        AuthenticationTimeoutService timeouts = new AuthenticationTimeoutService(true, 5);
        UnifiedCommandServiceImpl executor = new UnifiedCommandServiceImpl(
                authService, platform, localizationManager, ipHashService, timeouts);

        executor.revokeAuthentication(playerUuid, "messages.admin-password-reset-notice", "fallback");

        verify(platform).runTaskForPlayer(eq(playerUuid), any());
        verify(restrictionAdapter).setPlayerUnauthenticated(playerUuid, null);
        verify(platform).sendMessage(eq(playerUuid), contains("administrator"));
        assertEquals(List.of(playerUuid), timeouts.drainExpired(Instant.now().plusSeconds(6)));
    }

    @Test
    @DisplayName("Revoking authentication ignores a player who is not online")
    void revokeAuthenticationIgnoresAnOfflinePlayer() {
        UUID playerUuid = UUID.randomUUID();
        when(platform.isPlayerOnline(playerUuid)).thenReturn(false);

        commandExecutor.revokeAuthentication(playerUuid, "messages.admin-unregistered-notice", "fallback");

        verify(restrictionAdapter, never()).setPlayerUnauthenticated(any(), any());
        verify(platform, never()).sendMessage(any(), any());
    }

    @Test
    @DisplayName("Player messages follow each player's Minecraft client locale when available")
    void messagesFollowPlayerClientLocale() {
        UUID russianPlayer = UUID.randomUUID();
        UUID germanPlayer = UUID.randomUUID();
        when(platform.getPlayerLocale(russianPlayer)).thenReturn("ru_ru");
        when(platform.getPlayerLocale(germanPlayer)).thenReturn("de_de");
        when(restrictionAdapter.getAuthState(any())).thenReturn(AuthState.AUTHENTICATED);

        commandExecutor.executeAuthStatus(russianPlayer);
        commandExecutor.executeAuthStatus(germanPlayer);

        verify(platform).sendMessage(eq(russianPlayer), argThat(msg -> msg.contains("вы авторизованы")));
        verify(platform).sendMessage(eq(germanPlayer), argThat(msg -> msg.contains("authenticated")));
    }

    @Test
    @DisplayName("2FA status shows remaining backup codes and warns when two or fewer remain")
    void twoFactorStatusShowsBackupCountAndLowWarning() {
        UUID playerUuid = UUID.randomUUID();
        when(restrictionAdapter.isAuthenticated(playerUuid)).thenReturn(true);
        TwoFactorService twoFactor = mock(TwoFactorService.class);
        when(authService.getTwoFactorService()).thenReturn(twoFactor);
        when(twoFactor.getStatus(playerUuid)).thenReturn(
                CompletableFuture.completedFuture(new TwoFactorService.StatusInfo(true, 5)),
                CompletableFuture.completedFuture(new TwoFactorService.StatusInfo(true, 2)));

        commandExecutor.executeTwoFactor(playerUuid, "Steve", new String[]{"status"}, "127.0.0.1").join();
        verify(platform).sendMessage(eq(playerUuid), contains("remaining: §f5"));
        verify(platform, never()).sendMessage(eq(playerUuid), contains("/2fa regenerate"));

        commandExecutor.executeTwoFactor(playerUuid, "Steve", new String[]{"status"}, "127.0.0.1").join();
        verify(platform).sendMessage(eq(playerUuid), contains("remaining: §f2"));
        verify(platform).sendMessage(eq(playerUuid), contains("/2fa regenerate"));
    }

    @Test
    @DisplayName("2FA regenerate replaces backup codes and sends the new list")
    void twoFactorRegenerateSendsNewBackupCodes() {
        UUID playerUuid = UUID.randomUUID();
        when(restrictionAdapter.isAuthenticated(playerUuid)).thenReturn(true);
        TwoFactorService twoFactor = mock(TwoFactorService.class);
        when(authService.getTwoFactorService()).thenReturn(twoFactor);
        when(twoFactor.regenerateBackupCodes(eq(playerUuid), eq("123456"), any())).thenReturn(
                CompletableFuture.completedFuture(new TwoFactorService.Outcome(
                        TwoFactorService.Status.OK, false, null, null, List.of("AAAAA-BBBBB", "CCCCC-DDDDD"), 2)));

        commandExecutor.executeTwoFactor(playerUuid, "Steve", new String[]{"regenerate", "123456"}, "127.0.0.1").join();

        verify(platform).sendMessage(eq(playerUuid), contains("invalidated"));
        verify(platform).sendMessage(eq(playerUuid), contains("AAAAA-BBBBB  CCCCC-DDDDD"));
    }

    @Test
    @DisplayName("2FA regenerate never sends backup codes to a different reconnected player under the same UUID")
    void twoFactorRegenerateDropsSecretsWhenConnectionChanged() {
        UUID playerUuid = UUID.randomUUID();
        when(restrictionAdapter.isAuthenticated(playerUuid)).thenReturn(true);
        when(platform.currentConnectionToken(playerUuid)).thenReturn(new Object(), new Object());
        TwoFactorService twoFactor = mock(TwoFactorService.class);
        when(authService.getTwoFactorService()).thenReturn(twoFactor);
        when(twoFactor.regenerateBackupCodes(eq(playerUuid), eq("123456"), any())).thenReturn(
                CompletableFuture.completedFuture(new TwoFactorService.Outcome(
                        TwoFactorService.Status.OK, false, null, null, List.of("SECRET-CODE1"), 1)));

        commandExecutor.executeTwoFactor(playerUuid, "Steve", new String[]{"regenerate", "123456"}, "127.0.0.1").join();

        verify(platform, never()).sendMessage(eq(playerUuid), anyString());
    }

    @Test
    @DisplayName("2FA login using a backup code warns when two or fewer backup codes remain")
    void twoFactorBackupLoginWarnsOnLowRemainingCodes() {
        UUID playerUuid = UUID.randomUUID();
        TwoFactorService twoFactor = mock(TwoFactorService.class);
        when(authService.getTwoFactorService()).thenReturn(twoFactor);
        Object token = new Object();
        when(platform.currentConnectionToken(playerUuid)).thenReturn(token);
        when(authService.loginWithDetails(eq(playerUuid), eq("TestPlayer"), any(), any()))
                .thenReturn(CompletableFuture.completedFuture(LoginService.LoginOutcome.of(AuthResult.TWO_FACTOR_REQUIRED)));
        when(twoFactor.verifyLogin(eq(playerUuid), eq("BACKUP-CODE"), any())).thenReturn(CompletableFuture.completedFuture(
                new TwoFactorService.Outcome(TwoFactorService.Status.OK, false, null, null, List.of(), 1, 0)));

        commandExecutor.executeLogin(playerUuid, "TestPlayer", "Pass123456!".toCharArray(), "127.0.0.1").join();
        commandExecutor.executeTwoFactor(playerUuid, "TestPlayer", new String[]{"BACKUP-CODE"}, "127.0.0.1").join();

        verify(platform).sendMessage(eq(playerUuid), contains("/2fa regenerate"));
    }

    @Test
    @DisplayName("Sessions command recovers from database failures and formats sub-second remaining time")
    void sessionsRecoversFromDatabaseFailureAndFormatsSubSecondRemaining() {
        UUID playerUuid = UUID.randomUUID();
        PlatformLogger logger = mock(PlatformLogger.class);
        when(platform.getLogger()).thenReturn(logger);
        SessionService sessionService = mock(SessionService.class);
        when(authService.getSessionService()).thenReturn(sessionService);
        when(restrictionAdapter.isAuthenticated(playerUuid)).thenReturn(true);
        when(sessionService.getActiveSessions(playerUuid)).thenReturn(
                CompletableFuture.failedFuture(new IllegalStateException("db down")),
                CompletableFuture.completedFuture(new SessionService.ActiveSessions(1, Instant.now().plusMillis(500))));

        // Must complete normally (not exceptionally) and notify the player of the error.
        commandExecutor.executeSessions(playerUuid, false).join();
        verify(platform).sendMessage(eq(playerUuid), contains("internal error"));

        clearInvocations(platform);
        commandExecutor.executeSessions(playerUuid, false).join();
        verify(platform).sendMessage(eq(playerUuid), contains("1s"));
    }

    @Test
    @DisplayName("2FA enable sends the setup URI as a click-to-copy message")
    void twoFactorEnableSendsCopyableSetupLink() {
        UUID playerUuid = UUID.randomUUID();
        when(restrictionAdapter.isAuthenticated(playerUuid)).thenReturn(true);
        TwoFactorService twoFactor = mock(TwoFactorService.class);
        when(authService.getTwoFactorService()).thenReturn(twoFactor);
        String uri = "otpauth://totp/AuthSecured:Steve?secret=JBSWY3DPEHPK3PXP";
        when(twoFactor.beginSetup(playerUuid)).thenReturn(CompletableFuture.completedFuture(
                new TwoFactorService.Outcome(TwoFactorService.Status.OK, false, uri, "JBSWY3DPEHPK3PXP", List.of())));

        commandExecutor.executeTwoFactor(playerUuid, "Steve", new String[]{"enable"}, "127.0.0.1").join();

        verify(platform).sendCopyableMessage(eq(playerUuid), contains("phone:"), eq(uri));
    }

    @Test
    void delayedLogoutCannotRestrictReplacementConnection() {
        UUID uuid = UUID.randomUUID();
        when(restrictionAdapter.isAuthenticated(uuid)).thenReturn(true);
        var pending = new CompletableFuture<Void>();
        when(authService.revokeSavedSessions(uuid)).thenReturn(pending);
        var result = commandExecutor.executeLogout(uuid);
        when(platform.currentConnectionToken(uuid)).thenReturn(new Object());
        pending.complete(null);
        result.join();
        verify(restrictionAdapter, never()).setPlayerUnauthenticated(any(), any());
    }
}
