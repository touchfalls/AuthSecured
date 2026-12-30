package io.github.touchfalls.authsecured.fabric.command;

import net.minecraft.ChatFormatting;
import net.minecraft.network.chat.ClickEvent;
import net.minecraft.network.chat.Component;

public final class FabricClipboardText {
    private FabricClipboardText() {}

    public static Component create(String prefix, String copyText) {
        return Component.literal(prefix).append(Component.literal(copyText).withStyle(style -> style
                .withColor(ChatFormatting.AQUA)
                .withUnderlined(true)
                .withClickEvent(new ClickEvent(ClickEvent.Action.COPY_TO_CLIPBOARD, copyText))));
    }
}
