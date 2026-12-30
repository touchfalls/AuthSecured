package io.github.touchfalls.authsecured.fabric;

import net.minecraft.core.BlockPos;
import net.minecraft.core.Direction;
import net.minecraft.network.protocol.game.ServerboundPlayerActionPacket;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.UUID;

import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.bootstrap;
import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.installMod;
import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.listenerFor;
import static io.github.touchfalls.authsecured.fabric.FabricRestrictionTestSupport.wasPacketBlocked;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PlayerActionRestrictionTest {

    @Test
    void playerActionsUseTheirOwnRestrictions() {
        assertEquals("restrictions.block-inventory", PlayerActionRestriction.settingFor("SWAP_ITEM_WITH_OFFHAND"));
        assertEquals("restrictions.block-item-drop", PlayerActionRestriction.settingFor("DROP_ITEM"));
        assertEquals("restrictions.block-item-drop", PlayerActionRestriction.settingFor("DROP_ALL_ITEMS"));
        assertEquals("restrictions.block-block-break", PlayerActionRestriction.settingFor("START_DESTROY_BLOCK"));
        assertEquals("restrictions.block-block-break", PlayerActionRestriction.settingFor("ABORT_DESTROY_BLOCK"));
        assertEquals("restrictions.block-block-break", PlayerActionRestriction.settingFor("STOP_DESTROY_BLOCK"));
        assertEquals("restrictions.block-block-break", PlayerActionRestriction.settingFor("CHANGE_DESTROY_DIRECTION"));
        assertEquals("restrictions.block-damage-dealt", PlayerActionRestriction.settingFor("STAB"));
        assertNull(PlayerActionRestriction.settingFor("RELEASE_USE_ITEM"));
        assertNull(PlayerActionRestriction.settingFor("CANCEL_USE_ITEM"));
    }

    @Test
    void handlePlayerActionAppliesEachSettingIndependently() throws Exception {
        bootstrap();
        UUID uuid = UUID.randomUUID();
        var drop = new ServerboundPlayerActionPacket(
                ServerboundPlayerActionPacket.Action.DROP_ITEM, BlockPos.ZERO, Direction.UP);
        var destroy = new ServerboundPlayerActionPacket(
                ServerboundPlayerActionPacket.Action.START_DESTROY_BLOCK, BlockPos.ZERO, Direction.UP);
        var swap = new ServerboundPlayerActionPacket(
                ServerboundPlayerActionPacket.Action.SWAP_ITEM_WITH_OFFHAND, BlockPos.ZERO, Direction.UP);

        try (var ignored = installMod(Map.of(
                "restrictions.block-item-drop", true,
                "restrictions.block-block-break", false,
                "restrictions.block-inventory", false,
                "restrictions.block-interactions", true))) {
            assertTrue(wasPacketBlocked(() -> listenerFor(uuid).handlePlayerAction(drop)));
            assertFalse(wasPacketBlocked(() -> listenerFor(uuid).handlePlayerAction(destroy)));
            assertFalse(wasPacketBlocked(() -> listenerFor(uuid).handlePlayerAction(swap)));
        }

        try (var ignored = installMod(Map.of(
                "restrictions.block-item-drop", false,
                "restrictions.block-block-break", true,
                "restrictions.block-inventory", false,
                "restrictions.block-interactions", false))) {
            assertFalse(wasPacketBlocked(() -> listenerFor(uuid).handlePlayerAction(drop)));
            assertTrue(wasPacketBlocked(() -> listenerFor(uuid).handlePlayerAction(destroy)));
            assertFalse(wasPacketBlocked(() -> listenerFor(uuid).handlePlayerAction(swap)));
        }

        try (var ignored = installMod(Map.of(
                "restrictions.block-item-drop", false,
                "restrictions.block-block-break", false,
                "restrictions.block-inventory", true,
                "restrictions.block-interactions", false))) {
            assertFalse(wasPacketBlocked(() -> listenerFor(uuid).handlePlayerAction(drop)));
            assertFalse(wasPacketBlocked(() -> listenerFor(uuid).handlePlayerAction(destroy)));
            assertTrue(wasPacketBlocked(() -> listenerFor(uuid).handlePlayerAction(swap)));
        }
    }
}
