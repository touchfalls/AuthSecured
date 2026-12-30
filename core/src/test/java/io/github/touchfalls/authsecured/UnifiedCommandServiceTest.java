package io.github.touchfalls.authsecured;

import io.github.touchfalls.authsecured.application.AuthService;
import io.github.touchfalls.authsecured.application.AuthenticationTimeoutService;
import io.github.touchfalls.authsecured.application.LoginService;
import io.github.touchfalls.authsecured.application.SessionService;
import io.github.touchfalls.authsecured.application.TwoFactorService;
import io.github.touchfalls.authsecured.application.UnifiedCommandServiceImpl;
import io.github.touchfalls.authsecured.domain.auth.AuthResult;
import io.github.touchfalls.authsecured.domain.auth.AuthState;
import io.github.touchfalls.authsecured.domain.session.Session;
import io.github.touchfalls.authsecured.infrastructure.config.LocalizationManager;
import io.github.touchfalls.authsecured.infrastructure.security.IpHashService;
import io.github.touchfalls.authsecured.ports.AuthPlatform;
import io.github.touchfalls.authsecured.ports.PlatformLogger;
import io.github.touchfalls.authsecured.ports.PlayerRestrictionAdapter;
import io.github.touchfalls.authsecured.ports.SessionRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;

import java.io.File;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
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
        when(authService.getSessionService()).thenReturn(mock(SessionService.class));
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
        doAnswer(invocation -> {
            Runnable task = invocation.getArgument(1);
            task.run();
            return null;
        }).when(platform).runTaskForPlayer(any(), any(), any());

        localizationManager = new LocalizationManager(tempDir, "en", DUMMY_LOGGER);
        ipHashService = new IpHashService("test-secret");

        commandExecutor = new UnifiedCommandServiceImpl(authService, platform, localizationManager, ipHashService);
    }

    @Test
    @DisplayName("Execute register command success path triggers player authentication and message")
    void testExecuteRegisterSuccess() {
        UUID playerUuid = UUID.randomUUID();
        when(authService.registerWithDetails(eq(playerUuid), eq("TestPlayer"), any(), any()))
                .thenReturn(CompletableFuture.completedFuture(LoginService.LoginOutcome.of(AuthResult.SUCCESS)));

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

        verify(authService, never()).changePasswordWithDetails(any(), any(), any(), any(), any());
        verify(restrictionAdapter, never()).setPlayerAuthenticated(any());
        verify(platform).sendMessage(eq(playerUuid), contains("/login"));
    }

    @Test
    @DisplayName("Temporary-password state may finish the login with a password change")
    void changePasswordAfterTemporaryPasswordIsAllowed() {
        UUID playerUuid = UUID.randomUUID();
        when(restrictionAdapter.getAuthState(playerUuid)).thenReturn(AuthState.PASSWORD_CHANGE_REQUIRED);
        when(authService.changePasswordWithDetails(eq(playerUuid), eq("TestPlayer"), any(), any(), any()))
                .thenReturn(CompletableFuture.completedFuture(LoginService.LoginOutcome.of(AuthResult.SUCCESS)));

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

        verify(authService, never()).registerWithDetails(any(), any(), any(), any());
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
        when(twoFactor.verifyLogin(eq(playerUuid), eq("111111"), any(), any())).thenReturn(CompletableFuture.completedFuture(
                new TwoFactorService.Outcome(TwoFactorService.Status.INVALID_CODE, false, null, null, java.util.List.of())));
        when(twoFactor.verifyLogin(eq(playerUuid), eq("222222"), any(), any())).thenReturn(CompletableFuture.completedFuture(
                new TwoFactorService.Outcome(TwoFactorService.Status.OK, false, null, null, java.util.List.of(), -1, 2)));

        // A code before the password step has nothing to complete.
        commandExecutor.executeTwoFactor(playerUuid, "TestPlayer", new String[]{"222222"}, "127.0.0.1").join();
        verify(twoFactor, never()).verifyLogin(any(), any(), any(), any());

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

        verify(twoFactor, never()).verifyLogin(any(), any(), any(), any());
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
    void revokedAuthenticationDropsPendingTwoFactorSecretsOnTheSameConnection() {
        UUID uuid = UUID.randomUUID();
        when(platform.isPlayerOnline(uuid)).thenReturn(true);
        when(restrictionAdapter.isAuthenticated(uuid)).thenReturn(true);
        TwoFactorService twoFactor = mock(TwoFactorService.class);
        when(authService.getTwoFactorService()).thenReturn(twoFactor);
        var setup = new CompletableFuture<TwoFactorService.Outcome>();
        var backup = new CompletableFuture<TwoFactorService.Outcome>();
        when(twoFactor.beginSetup(uuid)).thenReturn(setup);
        when(twoFactor.regenerateBackupCodes(eq(uuid), eq("123456"), any())).thenReturn(backup);

        var enabling = commandExecutor.executeTwoFactor(uuid, "Steve", new String[]{"enable"}, "127.0.0.1");
        var regenerating = commandExecutor.executeTwoFactor(uuid, "Steve", new String[]{"regenerate", "123456"}, "127.0.0.1");
        commandExecutor.revokeAuthentication(uuid, "messages.account-changed", "changed");
        verify(restrictionAdapter).setPlayerUnauthenticated(uuid, null);
        clearInvocations(platform);

        setup.complete(new TwoFactorService.Outcome(TwoFactorService.Status.OK, false,
                "otpauth://totp/AuthSecured:Steve?secret=SETUP-SECRET", "SETUP-SECRET", List.of()));
        backup.complete(new TwoFactorService.Outcome(TwoFactorService.Status.OK, false,
                null, null, List.of("BACKUP-CODE")));
        CompletableFuture.allOf(enabling, regenerating).join();

        verify(platform, never()).sendCopyableMessage(eq(uuid), anyString(), anyString());
        verify(platform, never()).sendMessage(eq(uuid), anyString());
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
        when(twoFactor.verifyLogin(eq(playerUuid), eq("BACKUP-CODE"), any(), any())).thenReturn(CompletableFuture.completedFuture(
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
        verify(restrictionAdapter).setPlayerUnauthenticated(uuid, null);
        assertFalse(result.isDone());
        clearInvocations(restrictionAdapter, platform);
        when(platform.currentConnectionToken(uuid)).thenReturn(new Object());
        pending.complete(null);
        result.join();
        verify(restrictionAdapter, never()).setPlayerUnauthenticated(any(), any());
        verify(platform, never()).sendMessage(any(), anyString());
    }

    @Test
    void adminResetInvalidatesPendingLoginAndRestoreOnTheSameConnection() {
        var uuid = UUID.randomUUID();
        var pending = new CompletableFuture<LoginService.LoginOutcome>();
        when(authService.loginWithDetails(eq(uuid), any(), any(), any())).thenReturn(pending);
        when(authService.restoreWithDetails(eq(uuid), any(), any())).thenReturn(pending);
        when(platform.isPlayerOnline(uuid)).thenReturn(true);
        commandExecutor.restoreOnJoin(uuid, "Steve", new byte[]{1}, Runnable::run);
        var login = commandExecutor.executeLogin(uuid, "Steve", "password".toCharArray(), "127.0.0.1");
        commandExecutor.revokeAuthentication(uuid, "messages.account-changed", "changed");
        pending.complete(new LoginService.LoginOutcome(AuthResult.SUCCESS, 0));
        login.join();
        verify(restrictionAdapter, never()).setPlayerAuthenticated(uuid);
    }

    @Test
    void lateChangePasswordCannotUndoLogout() {
        var uuid = UUID.randomUUID();
        var pending = new CompletableFuture<LoginService.LoginOutcome>();
        when(restrictionAdapter.isAuthenticated(uuid)).thenReturn(true);
        when(restrictionAdapter.getAuthState(uuid)).thenReturn(AuthState.AUTHENTICATED);
        when(authService.changePasswordWithDetails(eq(uuid), any(), any(), any(), any())).thenReturn(pending);
        when(authService.revokeSavedSessions(uuid)).thenReturn(CompletableFuture.completedFuture(null));
        var change = commandExecutor.executeChangePassword(uuid, "Steve", "old".toCharArray(), "new".toCharArray(), "127.0.0.1");
        commandExecutor.executeLogout(uuid).join();
        pending.complete(new LoginService.LoginOutcome(AuthResult.SUCCESS, 0));
        change.join();
        verify(restrictionAdapter).setPlayerUnauthenticated(uuid, null);
        verify(restrictionAdapter, never()).setPlayerAuthenticated(uuid);
    }

    @Test
    void restoredSessionShowsFailureNotice() {
        var uuid = UUID.randomUUID();
        when(authService.restoreWithDetails(eq(uuid), any(), any())).thenReturn(
                CompletableFuture.completedFuture(new LoginService.LoginOutcome(AuthResult.SUCCESS, 3)));
        commandExecutor.restoreOnJoin(uuid, "Steve", new byte[]{1}, Runnable::run);
        verify(restrictionAdapter).setPlayerAuthenticated(uuid);
        verify(platform).sendMessage(eq(uuid), argThat(line -> line.contains("3") && line.contains("failed login")));
    }

    @Test
    void delayedRemoteRevocationDoesNotAffectTheNextLogin() {
        var uuid = UUID.randomUUID();
        var sessions = new SessionService(mock(io.github.touchfalls.authsecured.ports.SessionRepository.class), false, 30);
        when(authService.getSessionService()).thenReturn(sessions);
        when(platform.isPlayerOnline(uuid)).thenReturn(true);
        var previous = sessions.createSession(1L, uuid, new byte[]{1}, "server", Instant.now()).join();
        sessions.bind(previous);
        var next = sessions.createSession(1L, uuid, new byte[]{2}, "server", Instant.now()).join();
        sessions.bind(next);
        commandExecutor.revokeStaleConnection(previous);
        verify(restrictionAdapter, never()).setPlayerUnauthenticated(eq(uuid), any());
        commandExecutor.revokeStaleConnection(next);
        verify(restrictionAdapter).setPlayerUnauthenticated(uuid, null);
    }

    @Test
    void committedRegistrationWithoutSessionPromptsLoginWithoutGrantingAccess() {
        var uuid = UUID.randomUUID();
        when(authService.registerWithDetails(eq(uuid), any(), any(), any())).thenReturn(
                CompletableFuture.completedFuture(LoginService.LoginOutcome.of(AuthResult.REGISTERED_LOGIN_REQUIRED)));
        commandExecutor.executeRegister(uuid, "Steve", "password".toCharArray(), "password".toCharArray(), "127.0.0.1").join();
        verify(restrictionAdapter, never()).setPlayerAuthenticated(uuid);
        verify(platform).sendMessage(eq(uuid), contains("/login"));
        verify(platform, never()).sendMessage(eq(uuid), contains("logged in"));
    }

    @Test
    void logoutAndReloginOnSameConnectionDropsInFlightTwoFactorSecrets() {
        UUID uuid = UUID.randomUUID();
        Object sameConnection = new Object();
        when(platform.currentConnectionToken(uuid)).thenReturn(sameConnection);
        AtomicBoolean authenticated = new AtomicBoolean(true);
        when(restrictionAdapter.isAuthenticated(uuid)).thenAnswer(ignored -> authenticated.get());
        doAnswer(ignored -> {
            authenticated.set(true);
            return null;
        }).when(restrictionAdapter).setPlayerAuthenticated(uuid);
        doAnswer(ignored -> {
            authenticated.set(false);
            return null;
        }).when(restrictionAdapter).setPlayerUnauthenticated(eq(uuid), any());

        TwoFactorService twoFactor = mock(TwoFactorService.class);
        when(authService.getTwoFactorService()).thenReturn(twoFactor);
        var setup = new CompletableFuture<TwoFactorService.Outcome>();
        var confirm = new CompletableFuture<TwoFactorService.Outcome>();
        var regen = new CompletableFuture<TwoFactorService.Outcome>();
        when(twoFactor.beginSetup(uuid)).thenReturn(setup);
        when(twoFactor.confirmSetup(eq(uuid), eq("123456"), any())).thenReturn(confirm);
        when(twoFactor.regenerateBackupCodes(eq(uuid), eq("654321"), any())).thenReturn(regen);
        when(authService.revokeSavedSessions(uuid)).thenReturn(CompletableFuture.completedFuture(null));
        when(authService.loginWithDetails(eq(uuid), eq("Steve"), any(), any()))
                .thenReturn(CompletableFuture.completedFuture(LoginService.LoginOutcome.of(AuthResult.SUCCESS)));

        var enabling = commandExecutor.executeTwoFactor(uuid, "Steve", new String[]{"enable"}, "127.0.0.1");
        var confirming = commandExecutor.executeTwoFactor(uuid, "Steve", new String[]{"confirm", "123456"}, "127.0.0.1");
        var regenerating = commandExecutor.executeTwoFactor(uuid, "Steve", new String[]{"regenerate", "654321"}, "127.0.0.1");

        commandExecutor.executeLogout(uuid).join();
        assertFalse(authenticated.get());
        commandExecutor.executeLogin(uuid, "Steve", "Pass123456!".toCharArray(), "127.0.0.1").join();
        assertTrue(authenticated.get());
        clearInvocations(platform);

        setup.complete(new TwoFactorService.Outcome(TwoFactorService.Status.OK, false,
                "otpauth://totp/AuthSecured:Steve?secret=SETUP-SECRET", "SETUP-SECRET", List.of()));
        confirm.complete(new TwoFactorService.Outcome(TwoFactorService.Status.OK, false,
                null, null, List.of("CONFIRM-BACKUP-1")));
        regen.complete(new TwoFactorService.Outcome(TwoFactorService.Status.OK, false,
                null, null, List.of("REGEN-BACKUP-1"), 1));
        CompletableFuture.allOf(enabling, confirming, regenerating).join();

        verify(platform, never()).sendCopyableMessage(eq(uuid), anyString(), anyString());
        verify(platform, never()).sendMessage(eq(uuid), anyString());
    }

    @Test
    void twoFactorManagementPassesBoundSessionCredentialTime() {
        UUID uuid = UUID.randomUUID();
        Instant expectedCredentialTime = Instant.parse("2026-01-01T12:00:00Z");
        SessionService sessions = new SessionService(mock(SessionRepository.class), false, 30);
        sessions.bind(Session.create(1L, uuid, new byte[]{1}, "server", 600)
                .withCredentials(expectedCredentialTime, 0));
        when(authService.getSessionService()).thenReturn(sessions);
        when(restrictionAdapter.isAuthenticated(uuid)).thenReturn(true);
        TwoFactorService twoFactor = mock(TwoFactorService.class);
        when(authService.getTwoFactorService()).thenReturn(twoFactor);
        when(twoFactor.beginSetup(uuid, expectedCredentialTime)).thenReturn(CompletableFuture.completedFuture(
                new TwoFactorService.Outcome(TwoFactorService.Status.OK, false,
                        "otpauth://totp/AuthSecured:Steve?secret=ABC", "ABC", List.of())));
        when(twoFactor.confirmSetup(eq(uuid), eq("111111"), any(), eq(expectedCredentialTime)))
                .thenReturn(CompletableFuture.completedFuture(new TwoFactorService.Outcome(
                        TwoFactorService.Status.OK, false, null, null, List.of("CODE-1"))));
        when(twoFactor.regenerateBackupCodes(eq(uuid), eq("222222"), any(), eq(expectedCredentialTime)))
                .thenReturn(CompletableFuture.completedFuture(new TwoFactorService.Outcome(
                        TwoFactorService.Status.OK, false, null, null, List.of("CODE-2"), 1)));
        when(twoFactor.disable(eq(uuid), eq("333333"), any(), eq(expectedCredentialTime)))
                .thenReturn(CompletableFuture.completedFuture(new TwoFactorService.Outcome(
                        TwoFactorService.Status.OK, false, null, null, List.of())));

        commandExecutor.executeTwoFactor(uuid, "Steve", new String[]{"enable"}, "127.0.0.1").join();
        commandExecutor.executeTwoFactor(uuid, "Steve", new String[]{"confirm", "111111"}, "127.0.0.1").join();
        commandExecutor.executeTwoFactor(uuid, "Steve", new String[]{"regenerate", "222222"}, "127.0.0.1").join();
        commandExecutor.executeTwoFactor(uuid, "Steve", new String[]{"disable", "333333"}, "127.0.0.1").join();

        verify(twoFactor).beginSetup(uuid, expectedCredentialTime);
        verify(twoFactor).confirmSetup(eq(uuid), eq("111111"), any(), eq(expectedCredentialTime));
        verify(twoFactor).regenerateBackupCodes(eq(uuid), eq("222222"), any(), eq(expectedCredentialTime));
        verify(twoFactor).disable(eq(uuid), eq("333333"), any(), eq(expectedCredentialTime));
        verify(twoFactor, never()).beginSetup(uuid);
        verify(twoFactor, never()).confirmSetup(any(), any(), any());
        verify(twoFactor, never()).regenerateBackupCodes(any(), any(), any());
        verify(twoFactor, never()).disable(any(), any(), any());
    }

    @Test
    void logoutDatabaseFailureFinishesLocalLogoutAndReportsDeferredRevocation() {
        UUID uuid = UUID.randomUUID();
        PlatformLogger logger = mock(PlatformLogger.class);
        when(platform.getLogger()).thenReturn(logger);
        SessionService sessions = mock(SessionService.class);
        when(authService.getSessionService()).thenReturn(sessions);
        when(restrictionAdapter.isAuthenticated(uuid)).thenReturn(true);
        when(authService.revokeSavedSessions(uuid))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("db down")));
        AuthenticationTimeoutService timeouts = new AuthenticationTimeoutService(true, 5);
        UnifiedCommandServiceImpl executor = new UnifiedCommandServiceImpl(
                authService, platform, localizationManager, ipHashService, timeouts);

        executor.executeLogout(uuid).join();

        verify(sessions).forget(uuid);
        verify(restrictionAdapter).setPlayerUnauthenticated(uuid, null);
        assertEquals(List.of(uuid), timeouts.drainExpired(Instant.now().plusSeconds(6)));
        ArgumentCaptor<String> sent = ArgumentCaptor.forClass(String.class);
        verify(platform).sendMessage(eq(uuid), sent.capture());
        assertTrue(sent.getValue().contains("logged out on this server"));
        assertTrue(sent.getValue().contains("retry automatically"));
        assertFalse(sent.getValue().contains("internal error"));
    }

    @Test
    void sessionsRevokeDatabaseFailureKeepsPlayerLoggedInAndReportsDeferredRevocation() {
        UUID uuid = UUID.randomUUID();
        PlatformLogger logger = mock(PlatformLogger.class);
        when(platform.getLogger()).thenReturn(logger);
        when(restrictionAdapter.isAuthenticated(uuid)).thenReturn(true);
        when(authService.revokeSavedSessions(uuid))
                .thenReturn(CompletableFuture.failedFuture(new IllegalStateException("db down")));

        commandExecutor.executeSessions(uuid, true).join();

        verify(restrictionAdapter, never()).setPlayerUnauthenticated(any(), any());
        ArgumentCaptor<String> sent = ArgumentCaptor.forClass(String.class);
        verify(platform).sendMessage(eq(uuid), sent.capture());
        assertTrue(sent.getValue().contains("database could not be reached"));
        assertTrue(sent.getValue().contains("retry automatically"));
        assertFalse(sent.getValue().contains("internal error"));
    }

    @Test
    void sessionsRevokeDropsReplyWhenPlayerLogsOutWhileInFlight() {
        UUID uuid = UUID.randomUUID();
        CompletableFuture<Void> pending = new CompletableFuture<>();
        when(restrictionAdapter.isAuthenticated(uuid)).thenReturn(true, false);
        when(authService.revokeSavedSessions(uuid)).thenReturn(pending);

        CompletableFuture<Void> command = commandExecutor.executeSessions(uuid, true);
        pending.complete(null);
        command.join();

        verify(platform, never()).sendMessage(eq(uuid), anyString());
    }

    @Test
    void delayedLogoutCannotUndoAdminResetAndReloginOnSameConnection() {
        UUID uuid = UUID.randomUUID();
        Object sameConnection = new Object();
        when(platform.currentConnectionToken(uuid)).thenReturn(sameConnection);
        when(platform.isPlayerOnline(uuid)).thenReturn(true);
        AtomicBoolean authenticated = new AtomicBoolean(true);
        when(restrictionAdapter.isAuthenticated(uuid)).thenAnswer(ignored -> authenticated.get());
        doAnswer(ignored -> {
            authenticated.set(true);
            return null;
        }).when(restrictionAdapter).setPlayerAuthenticated(uuid);
        doAnswer(ignored -> {
            authenticated.set(false);
            return null;
        }).when(restrictionAdapter).setPlayerUnauthenticated(eq(uuid), any());

        var pendingLogout = new CompletableFuture<Void>();
        when(authService.revokeSavedSessions(uuid)).thenReturn(pendingLogout);
        when(authService.loginWithDetails(eq(uuid), eq("Steve"), any(), any()))
                .thenReturn(CompletableFuture.completedFuture(LoginService.LoginOutcome.of(AuthResult.SUCCESS)));

        CompletableFuture<Void> slowLogout = commandExecutor.executeLogout(uuid);
        // Admin resets the account and the player logs in again on the same network connection.
        commandExecutor.revokeAuthentication(uuid, "messages.admin-password-reset-notice", "reset");
        assertFalse(authenticated.get());
        commandExecutor.executeLogin(uuid, "Steve", "Pass123456!".toCharArray(), "127.0.0.1").join();
        assertTrue(authenticated.get());

        clearInvocations(restrictionAdapter, platform);
        pendingLogout.complete(null);
        slowLogout.join();

        assertTrue(authenticated.get());
        verify(restrictionAdapter, never()).setPlayerUnauthenticated(any(), any());
        verify(platform, never()).sendMessage(eq(uuid), anyString());
    }

    @Test
    void lateManualLoginStartedBeforeLogoutDoesNotSaveSessionAndNextLoginSucceeds() {
        UUID uuid = UUID.randomUUID();
        Object sameConnection = new Object();
        when(platform.currentConnectionToken(uuid)).thenReturn(sameConnection);
        AtomicBoolean authenticated = new AtomicBoolean(false);
        when(restrictionAdapter.isAuthenticated(uuid)).thenAnswer(ignored -> authenticated.get());
        doAnswer(ignored -> {
            authenticated.set(true);
            return null;
        }).when(restrictionAdapter).setPlayerAuthenticated(uuid);
        doAnswer(ignored -> {
            authenticated.set(false);
            return null;
        }).when(restrictionAdapter).setPlayerUnauthenticated(eq(uuid), any());

        var accountRepo = mock(io.github.touchfalls.authsecured.ports.AccountRepository.class);
        var passwordService = mock(io.github.touchfalls.authsecured.application.PasswordService.class);
        var rateLimits = mock(io.github.touchfalls.authsecured.application.RateLimitService.class);
        var security = mock(io.github.touchfalls.authsecured.application.SecurityService.class);
        var sessionRepo = mock(SessionRepository.class);
        var sessions = new SessionService(sessionRepo, true, true, 600, true);
        var loginService = new LoginService(accountRepo, passwordService, rateLimits, sessions, security, 5, 900);
        var realAuth = new AuthService(mock(io.github.touchfalls.authsecured.application.RegistrationService.class),
                loginService, passwordService, sessions, security, accountRepo);
        var executor = new UnifiedCommandServiceImpl(realAuth, platform, localizationManager, ipHashService);

        Instant now = Instant.now();
        var account = new io.github.touchfalls.authsecured.domain.account.Account(
                42L, uuid, "Steve", "steve", "hash",
                io.github.touchfalls.authsecured.domain.account.AccountStatus.ACTIVE,
                0, null, now, now, null, now);
        var slowArgon2 = new CompletableFuture<Boolean>();
        when(rateLimits.isIpRateLimited(any())).thenReturn(CompletableFuture.completedFuture(false));
        when(rateLimits.isAccountRateLimited(anyString())).thenReturn(CompletableFuture.completedFuture(false));
        when(rateLimits.recordSuccessfulLogin(anyString())).thenReturn(CompletableFuture.completedFuture(null));
        when(accountRepo.findByUuid(uuid)).thenReturn(CompletableFuture.completedFuture(java.util.Optional.of(account)));
        when(accountRepo.resetFailedAttemptsAtomic(eq(42L), any(), any())).thenReturn(CompletableFuture.completedFuture(true));
        when(accountRepo.exchangeLastLoginIpHash(eq(42L), any())).thenReturn(CompletableFuture.completedFuture(java.util.Optional.empty()));
        when(passwordService.verifyPasswordAsync(any(), eq("hash"))).thenReturn(slowArgon2, CompletableFuture.completedFuture(true));
        when(security.logLoginAttempt(any(), any(), anyBoolean(), anyString())).thenReturn(CompletableFuture.completedFuture(null));
        when(security.logSecurityEvent(any(), any(), any(), anyString())).thenReturn(CompletableFuture.completedFuture(null));
        when(sessionRepo.saveForDuration(any())).thenReturn(CompletableFuture.completedFuture(null));
        when(sessionRepo.findSavedSessionIds(uuid)).thenReturn(CompletableFuture.completedFuture(java.util.Set.of()));
        when(sessionRepo.findSavedSessionIdsByAccount(42L)).thenReturn(CompletableFuture.completedFuture(java.util.Set.of()));
        when(sessionRepo.revokeSavedSessions(eq(uuid), anySet())).thenReturn(CompletableFuture.completedFuture(java.util.Optional.empty()));

        // Manual login #1 starts before logout and stalls during Argon2 verification.
        CompletableFuture<Void> login1 = executor.executeLogin(uuid, "Steve", "Pass123456!".toCharArray(), "127.0.0.1");
        assertFalse(login1.isDone());

        // Logout invalidates the operation generation and takes its revocation snapshot.
        authenticated.set(true);
        executor.executeLogout(uuid).join();
        assertFalse(authenticated.get());

        // Login #1 finishes Argon2 after logout -> must not save a session, reset attempts, or authenticate.
        slowArgon2.complete(true);
        login1.join();
        assertFalse(authenticated.get());
        verify(sessionRepo, never()).saveForDuration(any());
        verify(accountRepo, never()).resetFailedAttemptsAtomic(any(), any(), any());

        // A new login #2 started AFTER logout gets a fresh operation generation and saves its session.
        executor.executeLogin(uuid, "Steve", "Pass123456!".toCharArray(), "127.0.0.1").join();
        assertTrue(authenticated.get());
        verify(sessionRepo, times(1)).saveForDuration(any());
    }

    @Test
    void droppedLoginCallbackRevokesAlreadyCreatedSession() {
        UUID uuid = UUID.randomUUID();
        SessionService sessions = mock(SessionService.class);
        when(authService.getSessionService()).thenReturn(sessions);
        Object oldConn = new Object();
        Object newConn = new Object();
        when(platform.currentConnectionToken(uuid)).thenReturn(oldConn, newConn);
        Session created = Session.create(1L, uuid, new byte[]{1}, "s1", 600);
        when(authService.loginWithDetails(eq(uuid), eq("Steve"), any(), any()))
                .thenReturn(CompletableFuture.completedFuture(new LoginService.LoginOutcome(AuthResult.SUCCESS, 0, created)));

        commandExecutor.executeLogin(uuid, "Steve", "Pass123456!".toCharArray(), "127.0.0.1").join();

        verify(sessions).revokeCancelledSession(created);
        verify(restrictionAdapter, never()).setPlayerAuthenticated(uuid);
    }

    @Test
    void restoreOnJoinRevokesAccessWhenSessionWasRevokedCrossServerBeforeGameThreadTaskRuns() {
        UUID uuid = UUID.randomUUID();
        SessionRepository repository = mock(SessionRepository.class);
        SessionService sessions = new SessionService(repository, true, true, 600, true);
        when(authService.getSessionService()).thenReturn(sessions);
        when(platform.isPlayerOnline(uuid)).thenReturn(true);

        Session candidate = Session.create(7L, uuid, new byte[]{1}, "serverA", 600).withCredentials(Instant.now(), 0);
        when(authService.restoreWithDetails(eq(uuid), eq("Steve"), any()))
                .thenReturn(CompletableFuture.completedFuture(new LoginService.LoginOutcome(AuthResult.SUCCESS, 0, candidate)));

        java.util.concurrent.atomic.AtomicReference<Runnable> gameThreadTask = new java.util.concurrent.atomic.AtomicReference<>();
        commandExecutor.restoreOnJoin(uuid, "Steve", new byte[]{1}, gameThreadTask::set);
        assertTrue(gameThreadTask.get() != null);

        // Before Server A's game-thread task runs, Server B commits revocation in DB.
        when(repository.isRestorable(candidate)).thenReturn(CompletableFuture.completedFuture(false));

        // Now Server A's game-thread task runs: post-bind confirmRestore observes revocation and revokes access.
        gameThreadTask.get().run();

        verify(restrictionAdapter).setPlayerAuthenticated(uuid);
        verify(restrictionAdapter).setPlayerUnauthenticated(uuid, null);
    }

    @Test
    void sessionsRevokeKeepsConnectionAuthenticatedDespitePostBindConfirmAndCredentialCheck() {
        UUID uuid = UUID.randomUUID();
        SessionRepository repository = mock(SessionRepository.class);
        SessionService sessions = new SessionService(repository, true, true, 600, true);
        when(authService.getSessionService()).thenReturn(sessions);
        when(platform.isPlayerOnline(uuid)).thenReturn(true);
        AtomicBoolean authenticated = new AtomicBoolean(false);
        when(restrictionAdapter.isAuthenticated(uuid)).thenAnswer(ignored -> authenticated.get());
        doAnswer(ignored -> {
            authenticated.set(true);
            return null;
        }).when(restrictionAdapter).setPlayerAuthenticated(uuid);

        Instant pwTime = Instant.now();
        Session restored = Session.create(7L, uuid, new byte[]{1}, "serverA", 600).withCredentials(pwTime, 0);
        when(authService.restoreWithDetails(eq(uuid), eq("Steve"), any()))
                .thenReturn(CompletableFuture.completedFuture(new LoginService.LoginOutcome(AuthResult.SUCCESS, 0, restored)));
        CompletableFuture<Boolean> postBindConfirm = new CompletableFuture<>();
        when(repository.isRestorable(restored)).thenReturn(postBindConfirm);
        when(repository.findSavedSessionIdsByAccount(7L))
                .thenReturn(CompletableFuture.completedFuture(java.util.Set.of(restored.getId())));
        when(repository.revokeSavedSessionsByAccount(7L, java.util.Set.of(restored.getId())))
                .thenReturn(CompletableFuture.completedFuture(java.util.Optional.of(7L)));
        when(authService.revokeSavedSessions(uuid))
                .thenAnswer(ignored -> sessions.revokeActiveSessionForPlayer(uuid).thenApply(id -> null));
        when(repository.credentialTimes(anyCollection()))
                .thenReturn(CompletableFuture.completedFuture(java.util.Map.of(7L, pwTime)));
        when(repository.findSessionStates(anyCollection()))
                .thenReturn(CompletableFuture.completedFuture(new io.github.touchfalls.authsecured.ports.SessionRepository.SessionStates(java.util.Set.of(restored.getId()), java.util.Set.of())));

        commandExecutor.restoreOnJoin(uuid, "Steve", new byte[]{1}, Runnable::run);
        assertTrue(authenticated.get());

        // Player runs /sessions revoke locally while post-bind confirm is still in flight.
        commandExecutor.executeSessions(uuid, true).join();
        // Post-bind confirm now sees the revoked row in DB, but unbindIfCurrent must not touch the revoking connection.
        postBindConfirm.complete(false);
        sessions.checkOnlineCredentials(commandExecutor::revokeStaleConnection).join();

        verify(restrictionAdapter, never()).setPlayerUnauthenticated(any(), any());
    }

    @Test
    void droppedPlayerTaskRevokesSavedSessionWhenPlayerDisconnectsBeforeTick() {
        UUID uuid = UUID.randomUUID();
        SessionService sessions = mock(SessionService.class);
        when(authService.getSessionService()).thenReturn(sessions);
        Session saved = Session.create(7L, uuid, new byte[]{1}, "server1", 600);
        when(authService.loginWithDetails(eq(uuid), eq("Steve"), any(), any()))
                .thenReturn(CompletableFuture.completedFuture(new LoginService.LoginOutcome(AuthResult.SUCCESS, 0, saved)));
        doAnswer(invocation -> {
            // Simulate Paper/Folia dropping the task because the player disconnected before the tick.
            invocation.<Runnable>getArgument(2).run();
            return null;
        }).when(platform).runTaskForPlayer(eq(uuid), any(), any());

        commandExecutor.executeLogin(uuid, "Steve", "Pass123456!".toCharArray(), "127.0.0.1").join();

        verify(restrictionAdapter, never()).setPlayerAuthenticated(any());
        verify(sessions).revokeCancelledSession(saved);
    }
}
