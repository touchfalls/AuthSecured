package io.github.touchfalls.authsecured.fabric.mixin;

import io.github.touchfalls.authsecured.fabric.AuthSecuredFabricMod;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.world.entity.Entity;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfoReturnable;

@Mixin(Entity.class)
public abstract class EntityMixin {
    @Inject(method = "canUsePortal", at = @At("HEAD"), cancellable = true)
    private void authsecured$blockPortal(boolean passengers, CallbackInfoReturnable<Boolean> callback) {
        var mod = AuthSecuredFabricMod.getInstance();
        if (mod != null && (Object) this instanceof ServerPlayer player
                && mod.isRestricted(player.getUUID(), "restrictions.freeze-player", true)) {
            callback.setReturnValue(false);
        }
    }
}
