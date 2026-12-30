package io.github.touchfalls.authsecured.fabric.mixin;

import com.mojang.brigadier.tree.RootCommandNode;
import org.spongepowered.asm.mixin.injection.callback.LocalCapture;
import java.util.Map;
import com.mojang.brigadier.ParseResults;
import io.github.touchfalls.authsecured.fabric.AuthSecuredFabricMod;
import io.github.touchfalls.authsecured.util.SecretRedactor;
import net.minecraft.commands.CommandSourceStack;
import net.minecraft.commands.Commands;
import net.minecraft.network.chat.Component;
import net.minecraft.server.level.ServerPlayer;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.ModifyVariable;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

/**
 * {@code Commands.performCommand} hook for Minecraft 1.21.x and 26.1–26.3, where the method is
 * non-static and takes {@code (ParseResults, String)}.
 */
@Mixin(Commands.class)
public abstract class CommandsLegacyMixin {

    @Inject(method = "performCommand", at = @At("HEAD"), cancellable = true)
    private void authsecured$blockUnauthenticatedCommand(ParseResults<CommandSourceStack> parseResults,
                                                         String command, CallbackInfo callback) {
        AuthSecuredFabricMod mod = AuthSecuredFabricMod.getInstance();
        ServerPlayer player = parseResults.getContext().getSource().getPlayer();
        if (mod != null && player != null
                && mod.isCommandBlocked(player.getUUID(), parseResults.getReader().getString())) {
            callback.cancel();
            player.sendSystemMessage(Component.literal(mod.message(player, "messages.command-blocked",
                    "§cYou must authenticate before using this command!")));
        }
    }

    @ModifyVariable(method = "performCommand", at = @At("HEAD"), argsOnly = true)
    private String authsecured$redactSensitiveArguments(String command) {
        return SecretRedactor.redactCommand(command);
    }

    @Inject(method = "sendCommands", locals = LocalCapture.CAPTURE_FAILHARD,
            at = @At(value = "NEW", target = "net/minecraft/network/protocol/game/ClientboundCommandsPacket"))
    private void authsecured$filterCommands(ServerPlayer player, CallbackInfo callback, Map<?, ?> nodes,
                                             RootCommandNode<?> root) {
        var mod = AuthSecuredFabricMod.getInstance();
        if (mod != null) mod.filterCommands(player.getUUID(), root);
    }
}
