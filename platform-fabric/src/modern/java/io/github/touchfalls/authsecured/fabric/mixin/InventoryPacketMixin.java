package io.github.touchfalls.authsecured.fabric.mixin;

import io.github.touchfalls.authsecured.fabric.AuthSecuredFabricMod;
import net.minecraft.server.network.ServerGamePacketListenerImpl;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfo;

@Mixin(ServerGamePacketListenerImpl.class)
public abstract class InventoryPacketMixin {

    @Inject(method = {"handlePickItemFromBlock", "handlePickItemFromEntity", "handleBundleItemSelectedPacket"},
            at = @At("HEAD"), cancellable = true, require = 3)
    private void authsecured$handlePickItemFromBlock(CallbackInfo callback) {
        var mod = AuthSecuredFabricMod.getInstance();
        var player = ((ServerGamePacketListenerImpl) (Object) this).getPlayer();
        if (mod != null && mod.isRestricted(player.getUUID(), "restrictions.block-inventory", true)) callback.cancel();
    }

    @Inject(method = {"handleChangeGameMode"},
            at = @At("HEAD"), cancellable = true, require = 1)
    private void authsecured$handleChangeGameMode(CallbackInfo callback) {
        var mod = AuthSecuredFabricMod.getInstance();
        var player = ((ServerGamePacketListenerImpl) (Object) this).getPlayer();
        if (mod != null && mod.isRestricted(player.getUUID(), "restrictions.block-commands", true)) callback.cancel();
    }
}
