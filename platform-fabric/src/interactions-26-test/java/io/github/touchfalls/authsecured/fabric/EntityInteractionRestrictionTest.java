package io.github.touchfalls.authsecured.fabric;

import net.minecraft.network.protocol.game.ServerboundAttackPacket;
import net.minecraft.network.protocol.game.ServerboundInteractPacket;
import net.minecraft.world.InteractionHand;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.UUID;

import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.bootstrap;
import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.installMod;
import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.listenerFor;
import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.wasPacketBlocked;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EntityInteractionRestrictionTest {

    @Test
    void interactionsAndAttacksUseIndependentSettings() throws Exception {
        bootstrap();
        var interact = new ServerboundInteractPacket(1, InteractionHand.MAIN_HAND, null, false);
        var attack = new ServerboundAttackPacket(1);

        assertFalse(EntityInteractionRestriction.blocked(interact, false, false));
        assertFalse(EntityInteractionRestriction.blocked(interact, false, true));
        assertTrue(EntityInteractionRestriction.blocked(interact, true, false));
        assertTrue(EntityInteractionRestriction.blocked(interact, true, true));

        UUID uuid = UUID.randomUUID();
        try (var ignored = installMod(Map.of(
                "restrictions.block-interactions", false,
                "restrictions.block-damage-dealt", true))) {
            assertFalse(wasPacketBlocked(() -> listenerFor(uuid).handleInteract(interact)));
            assertTrue(wasPacketBlocked(() -> listenerFor(uuid).handleAttack(attack)));
        }

        try (var ignored = installMod(Map.of(
                "restrictions.block-interactions", true,
                "restrictions.block-damage-dealt", false))) {
            assertTrue(wasPacketBlocked(() -> listenerFor(uuid).handleInteract(interact)));
            assertFalse(wasPacketBlocked(() -> listenerFor(uuid).handleAttack(attack)));
        }

        try (var ignored = installMod(Map.of(
                "restrictions.block-interactions", false,
                "restrictions.block-damage-dealt", false))) {
            assertFalse(wasPacketBlocked(() -> listenerFor(uuid).handleInteract(interact)));
            assertFalse(wasPacketBlocked(() -> listenerFor(uuid).handleAttack(attack)));
        }

        try (var ignored = installMod(Map.of(
                "restrictions.block-interactions", true,
                "restrictions.block-damage-dealt", true))) {
            assertTrue(wasPacketBlocked(() -> listenerFor(uuid).handleInteract(interact)));
            assertTrue(wasPacketBlocked(() -> listenerFor(uuid).handleAttack(attack)));
        }
    }
}
