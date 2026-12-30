package io.github.touchfalls.authsecured.fabric.mixin;

import io.github.touchfalls.authsecured.fabric.AuthSecuredFabricMod;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.world.InteractionResult;
import net.minecraft.world.item.BlockItem;
import net.minecraft.world.item.context.BlockPlaceContext;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.At;
import org.spongepowered.asm.mixin.injection.Inject;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfoReturnable;

@Mixin(BlockItem.class)
public abstract class BlockItemMixin {
    @Inject(method = "place", at = @At("HEAD"), cancellable = true)
    private void authsecured$blockPlacement(BlockPlaceContext context, CallbackInfoReturnable<InteractionResult> callback) {
        var mod = AuthSecuredFabricMod.getInstance();
        if (mod != null && context.getPlayer() instanceof ServerPlayer player
                && mod.isRestricted(player.getUUID(), "restrictions.block-block-place", true)) {
            // Re-sync the predicted held stack count after rejecting placement.
            if (player.containerMenu != null) {
                player.containerMenu.sendAllDataToRemote();
            }
            callback.setReturnValue(InteractionResult.FAIL);
        }
    }
}
