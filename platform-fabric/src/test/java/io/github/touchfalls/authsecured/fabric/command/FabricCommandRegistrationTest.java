package io.github.touchfalls.authsecured.fabric.command;

import io.github.touchfalls.authsecured.bootstrap.DependencyContainer;
import io.github.touchfalls.authsecured.fabric.adapter.FabricAuthPlatform;
import io.github.touchfalls.authsecured.fabric.adapter.FabricLogger;
import io.github.touchfalls.authsecured.util.SecretRedactor;
import net.minecraft.commands.Commands;
import org.junit.jupiter.api.io.TempDir;
import java.nio.file.Path;
import java.util.UUID;
import com.mojang.brigadier.CommandDispatcher;
import io.github.touchfalls.authsecured.fabric.AuthSecuredFabricMod;
import net.minecraft.SharedConstants;
import net.minecraft.commands.CommandSourceStack;
import net.minecraft.server.Bootstrap;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FabricCommandRegistrationTest {
    @Test
    void registersPlayerAndAdminArgumentsWithMinecraft() throws Exception {
        SharedConstants.tryDetectVersion();
        Bootstrap.bootStrap();
        var dispatcher = new CommandDispatcher<CommandSourceStack>();
        FabricCommandRegistration.registerCommands(dispatcher, new AuthSecuredFabricMod());
        assertNotNull(dispatcher.getRoot().getChild("register").getChild("passwords"));
        if (System.getProperty("authsecured.minecraftVersion").startsWith("26.4")) {
            var password = (com.mojang.brigadier.tree.ArgumentCommandNode<?, ?>)
                    dispatcher.getRoot().getChild("login").getChild("password");
            var limit = (com.mojang.brigadier.tree.ArgumentCommandNode<?, ?>)
                    dispatcher.getRoot().getChild("authadmin").getChild("audit").getChild("limit");
            Class<?> serializable = Class.forName("net.minecraft.commands.arguments.SerializableArgument$BrigadierWrapper");
            assertTrue(serializable.isInstance(password.getType()));
            assertTrue(serializable.isInstance(limit.getType()));
            assertEquals("a b", password.getType().parse(new com.mojang.brigadier.StringReader("a b")));
            assertEquals(5, limit.getType().parse(new com.mojang.brigadier.StringReader("5")));
        }
        assertNotNull(dispatcher.getRoot().getChild("authadmin").getChild("info").getChild("player"));
        assertNotNull(dispatcher.getRoot().getChild("authadmin").getChild("audit").getChild("limit"));
    }

    @Test
    void fabricPermissionsRespectsExplicitNodesAndFallsBackToVanillaLevel() {
        assertTrue(FabricPermissions.evaluate(
                node -> "authsecured.admin.status".equals(node) ? "TRUE" : "DEFAULT", () -> false, "status"));
        assertFalse(FabricPermissions.evaluate(
                node -> "authsecured.admin.unregister".equals(node) ? "FALSE" : "TRUE", () -> true, "unregister"));
        assertTrue(FabricPermissions.evaluate(
                node -> "authsecured.admin".equals(node) ? "TRUE" : "DEFAULT", () -> false, "doctor"));
        assertFalse(FabricPermissions.evaluate(node -> "DEFAULT", () -> false, "reload"));
        assertTrue(FabricPermissions.evaluate(node -> null, () -> true, "reload"));
    }

    @Test
    void createsClipboardComponentForCurrentMinecraftApi() {
        assertNotNull(FabricClipboardText.create("Temporary password: ", "SafePassword23"));
    }

    @Test
    void firstTokenMatchesPapersArgsZeroParsing() {
        assertEquals("pass", FabricCommandRegistration.firstToken("pass"));
        assertEquals("pass", FabricCommandRegistration.firstToken("pass word"));
        assertEquals("p@ss!word", FabricCommandRegistration.firstToken("p@ss!word"));
    }

    @Test
    void splitTokensMatchesPapersArgsZeroAndOneParsing() {
        assertArrayEquals(new String[]{"one", "two"}, FabricCommandRegistration.splitTokens("one two"));
        // A third token is silently ignored, exactly like Paper ignores args[2+].
        assertArrayEquals(new String[]{"one", "two"}, FabricCommandRegistration.splitTokens("one two three"));
        assertArrayEquals(new String[]{"p@ss!", "w0rd#"}, FabricCommandRegistration.splitTokens("p@ss! w0rd#"));
        assertNull(FabricCommandRegistration.splitTokens("onlyOneToken"));
    }

    @Test
    void initializedModHidesForeignAliasUntilLogin(@TempDir Path temp) throws Exception {
        SharedConstants.tryDetectVersion();
        Bootstrap.bootStrap();
        var mod = new AuthSecuredFabricMod();
        var dispatcher = new CommandDispatcher<CommandSourceStack>();
        dispatcher.register(Commands.literal("l").executes(context -> 1));
        FabricCommandRegistration.registerCommands(dispatcher, mod);
        var platform = new FabricAuthPlatform(new FabricLogger(org.slf4j.LoggerFactory.getLogger("test")),
                mod.getRestrictionAdapter(), temp);
        try (var container = new DependencyContainer(platform)) {
            container.init();
            var field = AuthSecuredFabricMod.class.getDeclaredField("container");
            field.setAccessible(true);
            field.set(mod, container);
            var initialized = AuthSecuredFabricMod.class.getDeclaredField("initialized");
            initialized.setAccessible(true);
            initialized.setBoolean(mod, true);
            var uuid = UUID.randomUUID();
            assertTrue(mod.isCommandBlocked(uuid, "l secret"));
            assertFalse(mod.isCommandBlocked(uuid, "login secret"));
            assertEquals("/l [REDACTED]", SecretRedactor.redactCommand("/l secret"));
            mod.filterCommands(uuid, dispatcher.getRoot());
            assertNull(dispatcher.getRoot().getChild("l"));
            assertNull(dispatcher.getRoot().getChild("authadmin"));
            assertNotNull(dispatcher.getRoot().getChild("login"));
            mod.getRestrictionAdapter().setPlayerAuthenticated(uuid);
            assertFalse(mod.isCommandBlocked(uuid, "l test"));
        }
    }

    @Test
    void temporaryPasswordNonDeliveryDestroysSecretLogsWithoutPasswordAndNotifiesSafely() {
        var warnings = new java.util.ArrayList<String>();
        var severes = new java.util.ArrayList<String>();
        io.github.touchfalls.authsecured.ports.PlatformLogger logger = new io.github.touchfalls.authsecured.ports.PlatformLogger() {
            @Override public void info(String message) {}
            @Override public void warning(String message) { warnings.add(message); }
            @Override public void severe(String message) { severes.add(message); }
        };
        UUID target = UUID.randomUUID();
        var revision = java.time.Instant.now();
        var expiry = revision.plusSeconds(600);
        String secretValue = "FabricTempSecret99";

        // 1. Disconnected / replaced recipient: secret is zeroed, warning logged without password, no chat sent.
        var disconnectedReset = new io.github.touchfalls.authsecured.domain.auth.TemporaryPasswordReset(
                target, 1L, revision, secretValue.toCharArray(), expiry);
        var undeliveredNotices = new java.util.concurrent.atomic.AtomicInteger();
        var deliveredSecrets = new java.util.ArrayList<String>();
        FabricCommandRegistration.deliverTemporaryPasswordDecision(false, true, true, disconnectedReset, null, logger,
                undeliveredNotices::incrementAndGet, () -> {}, () -> {}, deliveredSecrets::add);
        assertEquals(0, undeliveredNotices.get());
        assertTrue(deliveredSecrets.isEmpty());
        assertArrayEquals(new char[secretValue.length()], disconnectedReset.copyPassword());
        assertEquals(1, warnings.size());
        assertTrue(warnings.getFirst().contains(target.toString()));
        assertFalse(warnings.getFirst().contains(secretValue));

        // 2. Online admin lost permission/auth before delivery: secret zeroed, logged without password, safe notice sent.
        warnings.clear();
        var demotedReset = new io.github.touchfalls.authsecured.domain.auth.TemporaryPasswordReset(
                target, 1L, revision, secretValue.toCharArray(), expiry);
        FabricCommandRegistration.deliverTemporaryPasswordDecision(true, false, true, demotedReset, null, logger,
                undeliveredNotices::incrementAndGet, () -> {}, () -> {}, deliveredSecrets::add);
        assertEquals(1, undeliveredNotices.get());
        assertTrue(deliveredSecrets.isEmpty());
        assertArrayEquals(new char[secretValue.length()], demotedReset.copyPassword());
        assertEquals(1, warnings.size());
        assertFalse(warnings.getFirst().contains(secretValue));

        // 3. Console / uninitialized source passed to deliverTemporaryPassword destroys secret and never delivers.
        warnings.clear();
        var consoleReset = new io.github.touchfalls.authsecured.domain.auth.TemporaryPasswordReset(
                target, 1L, revision, secretValue.toCharArray(), expiry);
        FabricCommandRegistration.deliverTemporaryPassword(new AuthSecuredFabricMod(), null, "Steve", consoleReset, null, true, logger);
        assertArrayEquals(new char[secretValue.length()], consoleReset.copyPassword());
        assertEquals(1, warnings.size());
        assertFalse(warnings.getFirst().contains(secretValue));

        // 4. Stopped server / failed scheduling wipes secret, logs warning without password, and logs async error.
        warnings.clear();
        severes.clear();
        var stoppedReset = new io.github.touchfalls.authsecured.domain.auth.TemporaryPasswordReset(
                target, 1L, revision, secretValue.toCharArray(), expiry);
        var ran = new java.util.concurrent.atomic.AtomicBoolean();
        FabricCommandRegistration.scheduleTemporaryPasswordDelivery(null, stoppedReset,
                new IllegalStateException("db error"), logger, () -> ran.set(true));
        assertFalse(ran.get());
        assertArrayEquals(new char[secretValue.length()], stoppedReset.copyPassword());
        assertEquals(1, warnings.size());
        assertFalse(warnings.getFirst().contains(secretValue));
        assertEquals(1, severes.size());
        assertTrue(severes.getFirst().contains("IllegalStateException"));

        // 5. Successful delivery passes password once and wipes the reset object in finally.
        warnings.clear();
        var deliveredReset = new io.github.touchfalls.authsecured.domain.auth.TemporaryPasswordReset(
                target, 1L, revision, secretValue.toCharArray(), expiry);
        FabricCommandRegistration.deliverTemporaryPasswordDecision(true, true, true, deliveredReset, null, logger,
                undeliveredNotices::incrementAndGet, () -> {}, () -> {}, deliveredSecrets::add);
        assertEquals(java.util.List.of(secretValue), deliveredSecrets);
        assertArrayEquals(new char[secretValue.length()], deliveredReset.copyPassword());
        assertTrue(warnings.isEmpty());

        var supersededReset = new io.github.touchfalls.authsecured.domain.auth.TemporaryPasswordReset(
                target, 1L, revision, secretValue.toCharArray(), expiry);
        var expiredReset = new io.github.touchfalls.authsecured.domain.auth.TemporaryPasswordReset(
                target, 1L, revision.minusSeconds(600), secretValue.toCharArray(), revision);
        FabricCommandRegistration.deliverTemporaryPasswordDecision(true, true, false, supersededReset, null, logger,
                undeliveredNotices::incrementAndGet, () -> {}, () -> {}, deliveredSecrets::add);
        FabricCommandRegistration.deliverTemporaryPasswordDecision(true, true, true, expiredReset, null, logger,
                undeliveredNotices::incrementAndGet, () -> {}, () -> {}, deliveredSecrets::add);
        assertEquals(java.util.List.of(secretValue), deliveredSecrets);
        assertEquals(3, undeliveredNotices.get());
        assertArrayEquals(new char[secretValue.length()], supersededReset.copyPassword());
        assertArrayEquals(new char[secretValue.length()], expiredReset.copyPassword());
    }

    @Test
    void staleQueuedTemporaryPasswordIsNotDeliveredAfterSupersedingReset(@TempDir Path temp) throws Exception {
        var mod = new AuthSecuredFabricMod();
        var warnings = new java.util.ArrayList<String>();
        io.github.touchfalls.authsecured.ports.PlatformLogger logger = new io.github.touchfalls.authsecured.ports.PlatformLogger() {
            @Override public void info(String message) {}
            @Override public void warning(String message) { warnings.add(message); }
            @Override public void severe(String message) {}
        };
        var platform = new FabricAuthPlatform(new FabricLogger(org.slf4j.LoggerFactory.getLogger("test")),
                mod.getRestrictionAdapter(), temp);
        try (var container = new DependencyContainer(platform)) {
            container.init();
            var containerField = AuthSecuredFabricMod.class.getDeclaredField("container");
            containerField.setAccessible(true);
            containerField.set(mod, container);
            var initializedField = AuthSecuredFabricMod.class.getDeclaredField("initialized");
            initializedField.setAccessible(true);
            initializedField.setBoolean(mod, true);

            UUID targetId = UUID.randomUUID();
            UUID adminId = UUID.randomUUID();
            assertEquals(io.github.touchfalls.authsecured.domain.auth.AuthResult.SUCCESS,
                    container.getAuthService().register(targetId, "Steve", "InitialPass123!".toCharArray(), new byte[]{1}).join());

            var operations = new io.github.touchfalls.authsecured.bootstrap.AdminOperations(container);
            var serverQueue = new java.util.ArrayDeque<Runnable>();
            var deliveredSecrets = new java.util.ArrayList<String>();
            var undeliveredNotices = new java.util.concurrent.atomic.AtomicInteger();

            // Reset #1 commits and passes DB validation, leaving its delivery runnable queued on the server thread.
            var reset1 = operations.issueTemporaryPassword("Steve", adminId).join();
            String secret1 = new String(reset1.copyPassword());
            assertTrue(operations.isTemporaryPasswordCurrent(reset1).join());
            serverQueue.addLast(() -> FabricCommandRegistration.deliverTemporaryPasswordDecision(
                    mod, true, true, true, reset1, null, logger,
                    undeliveredNotices::incrementAndGet, () -> {}, () -> {}, deliveredSecrets::add));

            // Reset #2 commits before Reset #1's queued delivery runs.
            var reset2 = operations.issueTemporaryPassword("Steve", adminId).join();
            String secret2 = new String(reset2.copyPassword());
            assertTrue(operations.isTemporaryPasswordCurrent(reset2).join());
            serverQueue.addLast(() -> FabricCommandRegistration.deliverTemporaryPasswordDecision(
                    mod, true, true, true, reset2, null, logger,
                    undeliveredNotices::incrementAndGet, () -> {}, () -> {}, deliveredSecrets::add));

            // Execute queued deliveries in order: Reset #1 must be rejected and wiped; Reset #2 must succeed.
            while (!serverQueue.isEmpty()) {
                serverQueue.removeFirst().run();
            }

            assertEquals(java.util.List.of(secret2), deliveredSecrets);
            assertEquals(1, undeliveredNotices.get());
            assertArrayEquals(new char[secret1.length()], reset1.copyPassword());
            assertArrayEquals(new char[secret2.length()], reset2.copyPassword());
            assertEquals(1, warnings.size());
            assertTrue(warnings.getFirst().contains(targetId.toString()));
            assertFalse(warnings.getFirst().contains(secret1));
            assertFalse(warnings.getFirst().contains(secret2));
        }
    }
}
