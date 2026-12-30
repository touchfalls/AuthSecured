package io.github.touchfalls.authsecured.fabric;

import io.github.touchfalls.authsecured.bootstrap.DependencyContainer;
import io.github.touchfalls.authsecured.infrastructure.config.ConfigManager;
import net.minecraft.SharedConstants;
import net.minecraft.server.Bootstrap;
import net.minecraft.server.level.ServerPlayer;
import net.minecraft.server.network.ServerGamePacketListenerImpl;
import net.minecraft.world.InteractionHand;
import net.minecraft.world.entity.player.Player;
import net.minecraft.world.inventory.AbstractContainerMenu;
import net.minecraft.world.item.ItemStack;
import net.minecraft.world.item.context.BlockPlaceContext;
import net.minecraft.world.level.Level;
import net.minecraft.world.phys.BlockHitResult;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.Map;
import java.util.UUID;

final class FabricRestrictionTestSupport {

    private static final Object UNSAFE = loadUnsafe();
    private static final Method ALLOCATE = loadAllocate();
    private static final RuntimeException PROCEEDED = new RuntimeException("handler proceeded") {
        @Override
        public Throwable fillInStackTrace() {
            return this;
        }
    };

    private FabricRestrictionTestSupport() { }

    static void bootstrap() {
        SharedConstants.tryDetectVersion();
        Bootstrap.bootStrap();
    }

    @SuppressWarnings("unchecked")
    static <T> T allocate(Class<T> type) {
        try {
            return (T) ALLOCATE.invoke(UNSAFE, type);
        } catch (ReflectiveOperationException exception) {
            throw new RuntimeException(exception);
        }
    }

    static ActiveMod installMod(Map<String, Boolean> settings) throws Exception {
        Field instanceField = AuthSecuredFabricMod.class.getDeclaredField("instance");
        instanceField.setAccessible(true);
        Object previous = instanceField.get(null);
        AuthSecuredFabricMod mod = new AuthSecuredFabricMod();
        if (settings != null) {
            ConfigManager config = new ConfigManager(null, null);
            setField(config, "configValues", Map.<String, Object>copyOf(settings));
            DependencyContainer container = new DependencyContainer(null);
            setField(container, "configManager", config);
            setField(mod, "container", container);
            setField(mod, "initialized", true);
        }
        instanceField.set(null, mod);
        return new ActiveMod(mod, () -> {
            try {
                instanceField.set(null, previous);
            } catch (IllegalAccessException exception) {
                throw new RuntimeException(exception);
            }
        });
    }

    static ServerPlayer player(UUID uuid) {
        ServerPlayer player = allocate(ServerPlayer.class);
        player.setUUID(uuid);
        return player;
    }

    static ServerGamePacketListenerImpl listenerFor(UUID uuid) {
        ServerGamePacketListenerImpl listener = allocate(ServerGamePacketListenerImpl.class);
        listener.player = player(uuid);
        return listener;
    }

    static boolean wasPacketBlocked(Runnable packetCall) {
        try {
            packetCall.run();
            return true;
        } catch (NullPointerException exception) {
            // Uncancelled packet handlers proceed immediately to PacketUtils.ensureRunningOnSameThread,
            // which dereferences the uninitialized null ServerLevel.
            StackTraceElement[] trace = exception.getStackTrace();
            if (trace.length > 0 && trace[0].getClassName().endsWith(".PacketUtils")) {
                return false;
            }
            throw exception;
        }
    }

    static BlockPlaceContext placeContext(ServerPlayer player) {
        StubBlockPlaceContext context = allocate(StubBlockPlaceContext.class);
        context.stubPlayer = player;
        return context;
    }

    static boolean isProceeded(RuntimeException exception) {
        return exception == PROCEEDED;
    }

    static AbstractContainerMenu trackingMenu(boolean[] synced) {
        return new AbstractContainerMenu(null, 0) {
            @Override
            public ItemStack quickMoveStack(Player player, int index) {
                return ItemStack.EMPTY;
            }

            @Override
            public boolean stillValid(Player player) {
                return true;
            }

            @Override
            public void sendAllDataToRemote() {
                synced[0] = true;
            }
        };
    }

    private static void setField(Object target, String name, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }

    private static Object loadUnsafe() {
        try {
            Field field = Class.forName("sun.misc.Unsafe").getDeclaredField("theUnsafe");
            field.setAccessible(true);
            return field.get(null);
        } catch (ReflectiveOperationException exception) {
            throw new ExceptionInInitializerError(exception);
        }
    }

    private static Method loadAllocate() {
        try {
            return Class.forName("sun.misc.Unsafe").getMethod("allocateInstance", Class.class);
        } catch (ReflectiveOperationException exception) {
            throw new ExceptionInInitializerError(exception);
        }
    }

    private static final class StubBlockPlaceContext extends BlockPlaceContext {
        ServerPlayer stubPlayer;

        private StubBlockPlaceContext(Level level, Player player, InteractionHand hand, ItemStack stack, BlockHitResult hit) {
            super(level, player, hand, stack, hit);
        }

        @Override
        public Player getPlayer() {
            return stubPlayer;
        }

        @Override
        public Level getLevel() {
            throw PROCEEDED;
        }
    }

    record ActiveMod(AuthSecuredFabricMod mod, Runnable restore) implements AutoCloseable {
        @Override
        public void close() {
            restore.run();
        }
    }
}
