package io.github.touchfalls.authsecured.paper.listener;

import static org.mockito.Mockito.*;
import org.bukkit.entity.Player;
import io.github.touchfalls.authsecured.infrastructure.config.ConfigManager;
import io.github.touchfalls.authsecured.paper.player.PlayerRestrictionManager;
import io.github.touchfalls.authsecured.paper.player.PaperMovementLock;
import org.bukkit.event.EventHandler;
import org.bukkit.event.inventory.InventoryDragEvent;
import org.bukkit.event.player.PlayerArmorStandManipulateEvent;
import org.bukkit.event.player.PlayerInteractAtEntityEvent;
import org.bukkit.event.player.PlayerPortalEvent;
import org.junit.jupiter.api.Test;

import java.lang.reflect.Method;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertTrue;

/** These events extend a handled parent but have their own handler list, so each needs its own handler. */
class RestrictionEventCoverageTest {

    @Test
    void eventsWithTheirOwnHandlerListAreHandled() {
        Set<Class<?>> handled = new HashSet<>();
        for (Class<?> listener : new Class<?>[] {PlayerAuthRestrictionListener.class, PlayerInteractionListener.class}) {
            for (Method method : listener.getDeclaredMethods()) {
                if (method.isAnnotationPresent(EventHandler.class)) handled.add(method.getParameterTypes()[0]);
            }
        }
        for (Class<?> event : Set.of(PlayerPortalEvent.class, InventoryDragEvent.class,
                PlayerInteractAtEntityEvent.class, PlayerArmorStandManipulateEvent.class)) {
            assertTrue(handled.contains(event), event.getSimpleName() + " is not handled");
        }
    }

    @Test
    void logoutClosesInventoryAndBlocksVehicleDamageUntilLogin() {
        var config = mock(ConfigManager.class);
        when(config.getBoolean(anyString(), eq(true))).thenReturn(true);
        var player = mock(Player.class);
        var uuid = java.util.UUID.randomUUID();
        when(player.getUniqueId()).thenReturn(uuid);
        var restrictions = new PlayerRestrictionManager();
        var listener = new PlayerAuthRestrictionListener(restrictions, config);
        var event = mock(org.bukkit.event.vehicle.VehicleDamageEvent.class);
        when(event.getAttacker()).thenReturn(player);
        try (var bukkit = mockStatic(org.bukkit.Bukkit.class)) {
            bukkit.when(() -> org.bukkit.Bukkit.getPlayer(uuid)).thenReturn(player);
            restrictions.setMovementLock(new PaperMovementLock(config));
            restrictions.setPlayerUnauthenticated(uuid, null);
            verify(player).closeInventory();
            listener.onVehicleDamage(event);
            restrictions.setPlayerAuthenticated(uuid);
            listener.onVehicleDamage(event);
            verify(event, times(1)).setCancelled(true);
        }
    }
}
