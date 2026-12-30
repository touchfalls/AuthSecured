package io.github.touchfalls.authsecured.fabric;

import net.minecraft.network.protocol.game.ServerboundUseItemOnPacket;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.world.InteractionHand;
import net.minecraft.world.InteractionResult;
import net.minecraft.world.item.BlockItem;
import net.minecraft.world.item.Items;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.UUID;

import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.bootstrap;
import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.installMod;
import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.isProceeded;
import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.listenerFor;
import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.placeContext;
import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.player;
import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.trackingMenu;
import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.wasPacketBlocked;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BlockPlacementRestrictionTest {

    @Test
    void placementIsBlockedUntilPlayerAuthenticates() throws Exception {
        bootstrap();
        try (var active = installMod(null)) {
            UUID uuid = UUID.randomUUID();
            boolean[] synced = {false};
            ServerPlayer player = player(uuid);
            player.containerMenu = trackingMenu(synced);
            BlockItem stone = (BlockItem) Items.STONE;

            assertTrue(wasPlacementBlocked(stone, player));
            assertTrue(synced[0]);

            synced[0] = false;
            active.mod().getRestrictionAdapter().setPlayerAuthenticated(uuid);
            assertFalse(wasPlacementBlocked(stone, player));
            assertFalse(synced[0]);
        }
    }

    @Test
    void interactionsAndBlockPlaceWorkIndependently() throws Exception {
        bootstrap();
        UUID uuid = UUID.randomUUID();
        var useItemOn = new ServerboundUseItemOnPacket(InteractionHand.MAIN_HAND, null, 0);
        BlockItem stone = (BlockItem) Items.STONE;

        // block-interactions=false, block-block-place=true: block interactions proceed, placement is blocked.
        try (var ignored = installMod(Map.of(
                "restrictions.block-interactions", false,
                "restrictions.block-block-place", true))) {
            assertFalse(wasPacketBlocked(() -> listenerFor(uuid).handleUseItemOn(useItemOn)));
            assertTrue(wasPlacementBlocked(stone, player(uuid)));
        }

        // block-interactions=true, block-block-place=false: packet interaction blocked, direct placement allowed.
        try (var ignored = installMod(Map.of(
                "restrictions.block-interactions", true,
                "restrictions.block-block-place", false))) {
            assertTrue(wasPacketBlocked(() -> listenerFor(uuid).handleUseItemOn(useItemOn)));
            assertFalse(wasPlacementBlocked(stone, player(uuid)));
        }

        // Both false: neither interaction nor placement is blocked.
        try (var ignored = installMod(Map.of(
                "restrictions.block-interactions", false,
                "restrictions.block-block-place", false))) {
            assertFalse(wasPacketBlocked(() -> listenerFor(uuid).handleUseItemOn(useItemOn)));
            assertFalse(wasPlacementBlocked(stone, player(uuid)));
        }

        // Both true: both interaction and placement are blocked, while non-player placement still proceeds.
        try (var ignored = installMod(Map.of(
                "restrictions.block-interactions", true,
                "restrictions.block-block-place", true))) {
            assertTrue(wasPacketBlocked(() -> listenerFor(uuid).handleUseItemOn(useItemOn)));
            assertTrue(wasPlacementBlocked(stone, player(uuid)));
            assertFalse(wasPlacementBlocked(stone, null));
        }
    }

    private static boolean wasPlacementBlocked(BlockItem item, ServerPlayer player) {
        try {
            assertEquals(InteractionResult.FAIL, item.place(placeContext(player)));
            return true;
        } catch (RuntimeException exception) {
            if (isProceeded(exception)) return false;
            throw exception;
        }
    }
}
