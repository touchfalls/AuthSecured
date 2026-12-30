package io.github.touchfalls.authsecured.fabric;

import net.minecraft.network.protocol.game.ServerboundInteractPacket;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.world.InteractionHand;
import net.minecraft.world.entity.Entity;
import net.minecraft.world.phys.Vec3;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.UUID;

import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.allocate;
import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.bootstrap;
import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.installMod;
import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.listenerFor;
import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.wasPacketBlocked;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EntityInteractionRestrictionTest {

    @Test
    void attacksAndBothInteractionsUseIndependentSettings() throws Exception {
        bootstrap();
        Entity entity = allocate(ServerPlayer.class);
        var attack = ServerboundInteractPacket.createAttackPacket(entity, false);
        var interact = ServerboundInteractPacket.createInteractionPacket(entity, false, InteractionHand.MAIN_HAND);
        var interactAt = ServerboundInteractPacket.createInteractionPacket(entity, false, InteractionHand.MAIN_HAND, Vec3.ZERO);

        for (var packet : new ServerboundInteractPacket[]{interact, interactAt}) {
            assertFalse(EntityInteractionRestriction.blocked(packet, false, false));
            assertFalse(EntityInteractionRestriction.blocked(packet, false, true));
            assertTrue(EntityInteractionRestriction.blocked(packet, true, false));
            assertTrue(EntityInteractionRestriction.blocked(packet, true, true));
        }
        assertFalse(EntityInteractionRestriction.blocked(attack, false, false));
        assertTrue(EntityInteractionRestriction.blocked(attack, false, true));
        assertFalse(EntityInteractionRestriction.blocked(attack, true, false));
        assertTrue(EntityInteractionRestriction.blocked(attack, true, true));

        UUID uuid = UUID.randomUUID();
        try (var ignored = installMod(Map.of(
                "restrictions.block-interactions", false,
                "restrictions.block-damage-dealt", true))) {
            assertFalse(wasPacketBlocked(() -> listenerFor(uuid).handleInteract(interact)));
            assertFalse(wasPacketBlocked(() -> listenerFor(uuid).handleInteract(interactAt)));
            assertTrue(wasPacketBlocked(() -> listenerFor(uuid).handleInteract(attack)));
        }

        try (var ignored = installMod(Map.of(
                "restrictions.block-interactions", true,
                "restrictions.block-damage-dealt", false))) {
            assertTrue(wasPacketBlocked(() -> listenerFor(uuid).handleInteract(interact)));
            assertTrue(wasPacketBlocked(() -> listenerFor(uuid).handleInteract(interactAt)));
            assertFalse(wasPacketBlocked(() -> listenerFor(uuid).handleInteract(attack)));
        }

        try (var ignored = installMod(Map.of(
                "restrictions.block-interactions", false,
                "restrictions.block-damage-dealt", false))) {
            assertFalse(wasPacketBlocked(() -> listenerFor(uuid).handleInteract(interact)));
            assertFalse(wasPacketBlocked(() -> listenerFor(uuid).handleInteract(interactAt)));
            assertFalse(wasPacketBlocked(() -> listenerFor(uuid).handleInteract(attack)));
        }

        try (var ignored = installMod(Map.of(
                "restrictions.block-interactions", true,
                "restrictions.block-damage-dealt", true))) {
            assertTrue(wasPacketBlocked(() -> listenerFor(uuid).handleInteract(interact)));
            assertTrue(wasPacketBlocked(() -> listenerFor(uuid).handleInteract(interactAt)));
            assertTrue(wasPacketBlocked(() -> listenerFor(uuid).handleInteract(attack)));
        }
    }
}
