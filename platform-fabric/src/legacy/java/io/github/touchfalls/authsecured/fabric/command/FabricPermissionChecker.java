package io.github.touchfalls.authsecured.fabric.command;

import net.minecraft.commands.CommandSourceStack;
import net.minecraft.server.level.ServerPlayer;

final class FabricPermissionChecker {
    private FabricPermissionChecker() {}

    static CommandSourceStack currentPlayerSource(ServerPlayer player) {
        return player.createCommandSourceStack();
    }

    static boolean hasPermission(CommandSourceStack source, int level) {
        return source.hasPermission(Math.max(0, Math.min(level, 4)));
    }
}
