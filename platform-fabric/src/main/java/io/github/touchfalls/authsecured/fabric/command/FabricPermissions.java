package io.github.touchfalls.authsecured.fabric.command;

import net.minecraft.commands.CommandSourceStack;

import java.lang.reflect.Method;
import java.util.function.BooleanSupplier;
import java.util.function.Function;
import java.util.function.Predicate;

/**
 * Checks {@code authsecured.admin.<operation>} and {@code authsecured.admin} through
 * fabric-permissions-api (LuckPerms) when installed, falling back to vanilla OP levels.
 */
final class FabricPermissions {

    private static final Method GET_PERMISSION_VALUE = findApiMethod();

    private FabricPermissions() {}

    // Fabric 26.4 validates command predicates and supplies a PermissionContext instead of the source.
    @SuppressWarnings("unchecked")
    static Predicate<CommandSourceStack> requirement(Predicate<CommandSourceStack> check) {
        try {
            Class<?> predicates = Class.forName("net.fabricmc.fabric.api.permission.v1.PermissionPredicates");
            Method custom = predicates.getMethod("custom", Predicate.class, boolean.class);
            Class<?> context = Class.forName("net.fabricmc.fabric.api.permission.v1.PermissionContext");
            var key = context.getField("COMMAND_SOURCE_STACK");
            Object sourceKey = key.get(null);
            Method get = context.getMethod("get", key.getType());
            Predicate<Object> fromContext = value -> {
                try {
                    return get.invoke(value, sourceKey) instanceof CommandSourceStack source && check.test(source);
                } catch (ReflectiveOperationException error) {
                    throw new IllegalStateException("Cannot read Fabric command source", error);
                }
            };
            return (Predicate<CommandSourceStack>) custom.invoke(null, fromContext, false);
        } catch (ClassNotFoundException | NoSuchMethodException legacyVersion) {
            return check;
        } catch (ReflectiveOperationException error) {
            throw new IllegalStateException("Cannot create Fabric permission check", error);
        }
    }

    static boolean hasPermission(CommandSourceStack source, String operation, int level) {
        return evaluate(node -> queryApi(source, node),
                () -> FabricPermissionChecker.hasPermission(source, level), operation);
    }

    static boolean evaluate(Function<String, String> apiLookup, BooleanSupplier vanillaFallback, String operation) {
        String specific = apiLookup.apply("authsecured.admin." + operation);
        if ("TRUE".equals(specific)) return true;
        if ("FALSE".equals(specific)) return false;
        String parent = apiLookup.apply("authsecured.admin");
        if ("TRUE".equals(parent)) return true;
        if ("FALSE".equals(parent)) return false;
        return vanillaFallback.getAsBoolean();
    }

    private static String queryApi(CommandSourceStack source, String permission) {
        if (GET_PERMISSION_VALUE == null) return null;
        try {
            Object state = GET_PERMISSION_VALUE.invoke(null, source, permission);
            return state instanceof Enum<?> value ? value.name() : null;
        } catch (ReflectiveOperationException | RuntimeException ignored) {
            return null;
        }
    }

    private static Method findApiMethod() {
        try {
            Class<?> api = Class.forName("me.lucko.fabric.api.permissions.v0.Permissions");
            Method fallback = null;
            for (Method method : api.getMethods()) {
                if (!"getPermissionValue".equals(method.getName())) continue;
                Class<?>[] params = method.getParameterTypes();
                if (params.length != 2 || params[1] != String.class) continue;
                if (params[0] == CommandSourceStack.class) return method;
                if (params[0].isAssignableFrom(CommandSourceStack.class)) fallback = method;
            }
            return fallback;
        } catch (ClassNotFoundException | LinkageError ignored) {
            return null;
        }
    }
}
