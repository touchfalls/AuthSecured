package io.github.touchfalls.authsecured.fabric;

import net.minecraft.network.protocol.game.ServerboundInteractPacket;

public final class EntityInteractionRestriction {
    private EntityInteractionRestriction() { }

    public static boolean blocked(ServerboundInteractPacket packet, boolean interactions, boolean damage) {
        return interactions;
    }
}
