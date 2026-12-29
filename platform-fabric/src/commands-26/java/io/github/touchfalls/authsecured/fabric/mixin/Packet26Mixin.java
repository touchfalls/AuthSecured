package io.github.touchfalls.authsecured.fabric.mixin;

import io.github.touchfalls.authsecured.fabric.AuthSecuredFabricMod;
import net.minecraft.server.network.ServerGamePacketListenerImpl;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

@Mixin(ServerGamePacketListenerImpl.class)
public abstract class Packet26Mixin {

    @Inject(method = {"handleAttack"},
            at = @At("HEAD"), cancellable = true, require = 1)
    private void authsecured$handleAttack(CallbackInfo callback) {
        var mod = AuthSecuredFabricMod.getInstance();
        var player = ((ServerGamePacketListenerImpl) (Object) this).getPlayer();
        if (mod != null && mod.isRestricted(player.getUUID(), "restrictions.block-damage-dealt", true)) callback.cancel();
    }

    @Inject(method = {"handleSetGameRule"},
            at = @At("HEAD"), cancellable = true, require = 1)
    private void authsecured$handleSetGameRule(CallbackInfo callback) {
        var mod = AuthSecuredFabricMod.getInstance();
        var player = ((ServerGamePacketListenerImpl) (Object) this).getPlayer();
        if (mod != null && mod.isRestricted(player.getUUID(), "restrictions.block-commands", true)) callback.cancel();
    }
}
