package io.github.touchfalls.authsecured.fabric;

import net.minecraft.server.MinecraftServer;
import net.minecraft.server.TickTask;

final class ServerTasks {
    private ServerTasks() {}

    static void enqueue(MinecraftServer server, Runnable task) {
        server.tell(new TickTask(server.getTickCount(), task));
    }
}
