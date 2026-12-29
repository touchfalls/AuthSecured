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
}
