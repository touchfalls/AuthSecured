package io.github.touchfalls.authsecured.fabric.mixin;

import io.github.touchfalls.authsecured.fabric.AuthSecuredFabricMod;
import io.github.touchfalls.authsecured.util.SecretRedactor;
import net.minecraft.commands.CommandSourceStack;
import net.minecraft.commands.Commands;
import net.minecraft.network.chat.Component;
import net.minecraft.server.level.ServerPlayer;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Coerce;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.ModifyVariable;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/**
 * {@code Commands.performCommand} hook for Minecraft 26.4+, where the method became static and
 * takes {@code (CommandSourceStack, ParseBox.Result, String)}. Uses {@link Coerce} so this class
 * compiles against 26.1 without referencing {@code ParseBox} at compile time.
 */
@Mixin(Commands.class)
public abstract class Commands264Mixin {

    @Inject(method = "performCommand", at = @At("HEAD"), cancellable = true)
    private static void authsecured$blockUnauthenticatedCommand(CommandSourceStack source,
                                                                @Coerce Object parseResult,
                                                                String command, CallbackInfo callback) {
        AuthSecuredFabricMod mod = AuthSecuredFabricMod.getInstance();
        ServerPlayer player = source.getPlayer();
        if (mod != null && player != null && mod.isCommandBlocked(player.getUUID(), command)) {
            callback.cancel();
            player.sendSystemMessage(Component.literal(mod.message(player, "messages.command-blocked",
                    "§cYou must authenticate before using this command!")));
        }
    }

    @ModifyVariable(method = "performCommand", at = @At("HEAD"), argsOnly = true)
    private static String authsecured$redactSensitiveArguments(String command) {
        return SecretRedactor.redactCommand(command);
    }
}
