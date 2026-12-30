package io.github.touchfalls.authsecured.fabric;

public final class PlayerActionRestriction {
    private PlayerActionRestriction() { }

    public static String settingFor(String action) {
        if (action.startsWith("DROP_")) return "restrictions.block-item-drop";
        if (action.contains("DESTROY")) return "restrictions.block-block-break";
        if ("STAB".equals(action)) return "restrictions.block-damage-dealt";
        if (action.startsWith("SWAP_ITEM")) return "restrictions.block-inventory";
        return null;
    }
}
