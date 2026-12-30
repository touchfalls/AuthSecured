package io.github.touchfalls.authsecured.fabric;

import net.minecraft.network.protocol.game.ServerboundInteractPacket;
import net.minecraft.world.InteractionHand;
import net.minecraft.world.phys.Vec3;

public final class EntityInteractionRestriction {
    private EntityInteractionRestriction() { }

    public static boolean blocked(ServerboundInteractPacket packet, boolean interactions, boolean damage) {
        if (!interactions && !damage) return false;
        if (interactions && damage) return true;
        boolean[] blocked = {false};
        packet.dispatch(new ServerboundInteractPacket.Handler() {
            public void onInteraction(InteractionHand hand) { blocked[0] = interactions; }
            public void onInteraction(InteractionHand hand, Vec3 position) { blocked[0] = interactions; }
            public void onAttack() { blocked[0] = damage; }
        });
        return blocked[0];
    }
}
