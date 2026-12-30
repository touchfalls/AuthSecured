package io.github.touchfalls.authsecured.fabric.mixin;

import com.mojang.brigadier.tree.RootCommandNode;
import io.github.touchfalls.authsecured.fabric.AuthSecuredFabricMod;
import net.minecraft.network.protocol.game.ClientboundCommandsPacket;
import net.minecraft.server.level.ServerPlayer;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfoReturnable;
import org.spongepowered.asm.mixin.injection.callback.LocalCapture;

import java.util.Map;

@Mixin(targets = "net.minecraft.commands.SuggestionBox", remap = false)
public abstract class SuggestionBoxMixin {
    @Inject(method = "toPacket", locals = LocalCapture.CAPTURE_FAILHARD,
            at = @At(value = "NEW", target = "net/minecraft/network/protocol/game/ClientboundCommandsPacket"))
    private void authsecured$filterCommands(ServerPlayer player, CallbackInfoReturnable<ClientboundCommandsPacket> callback,
                                             Map<?, ?> nodes, RootCommandNode<?> root) {
        var mod = AuthSecuredFabricMod.getInstance();
        if (mod != null) mod.filterCommands(player.getUUID(), root);
    }
}
