package io.github.touchfalls.authsecured.fabric.mixin;

import org.objectweb.asm.tree.ClassNode;
import org.spongepowered.asm.mixin.extensibility.IMixinConfigPlugin;
import org.spongepowered.asm.mixin.extensibility.IMixinInfo;
import org.spongepowered.asm.service.MixinService;

import java.io.IOException;
import java.util.List;
import java.util.Set;

/**
 * Selects the {@code Commands.performCommand} mixin matching the running Minecraft release
 * so one Fabric 26.x JAR works across 26.1–26.3 and 26.4+.
 */
public final class AuthSecuredMixinPlugin implements IMixinConfigPlugin {

    private boolean parseBoxCommands;

    @Override
    public void onLoad(String mixinPackage) {
        this.parseBoxCommands = classExists("net/minecraft/commands/ParseBox$Result");
    }

    @Override
    public boolean shouldApplyMixin(String targetClassName, String mixinClassName) {
        if (mixinClassName.endsWith(".Commands264Mixin") || mixinClassName.endsWith(".SuggestionBoxMixin")) return parseBoxCommands;
        if (mixinClassName.endsWith(".CommandsLegacyMixin")) return !parseBoxCommands;
        return true;
    }

    private static boolean classExists(String internalName) {
        try {
            MixinService.getService().getBytecodeProvider().getClassNode(internalName);
            return true;
        } catch (ClassNotFoundException | IOException ignored) {
            return false;
        }
    }

    @Override public String getRefMapperConfig() { return null; }
    @Override public void acceptTargets(Set<String> myTargets, Set<String> otherTargets) { }
    @Override public List<String> getMixins() { return null; }
    @Override public void preApply(String targetClassName, ClassNode targetClass, String mixinClassName, IMixinInfo mixinInfo) { }
    @Override public void postApply(String targetClassName, ClassNode targetClass, String mixinClassName, IMixinInfo mixinInfo) { }
}
