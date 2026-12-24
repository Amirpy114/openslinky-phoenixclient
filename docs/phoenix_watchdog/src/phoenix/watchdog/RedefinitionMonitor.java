package phoenix.watchdog;

import sun.misc.Unsafe;

import java.lang.reflect.Field;
import java.util.List;

/**
 * Reconstructed from Phoenix 1.8.9 class {@code uCl}.
 *
 * <p>New in the 12/2026 watchdog: instead of only scanning native modules, the
 * watchdog also watches the JVM's own class-redefinition counter. The constructor
 * resolves {@code sun.misc.Unsafe.theUnsafe} and the field offset of
 * {@code java.lang.Class.classRedefinedCount}; {@link #anyClassRedefined()}
 * ({@code uCl.l6a()}) reads that counter through {@code Unsafe.getIntVolatile} for
 * each monitored class and its superclass, and returns {@code true} as soon as any
 * class has been redefined more often than its superclass.</p>
 *
 * <p>The 15 monitored classes in the decoded {@code uCl.<clinit>} are the Phoenix
 * remap of Minecraft and its render/entity classes:</p>
 * <pre>
 * Uj   JS   lVe  dOk  sId  MXe  qtl  Rja  CJb  j6a  syj  GTh  vTh  YDc  drm
 * </pre>
 * <p>({@code Uj} is Minecraft itself; {@code syj}/{@code GTh} are Entity and
 * EntityLivingBase; {@code dOk}/{@code sId} are RendererLivingEntity and
 * RenderPlayer; {@code Rja} is WorldClient.)</p>
 *
 * <p>{@code uCl.IJ()} returns {@code Uj.class.getName().equals("net.minecraft.client.Minecraft")};
 * when that is true the scheduler skips the monitor. In the obfuscated Phoenix jar
 * the class name is {@code Uj}, so {@code IJ()} is false and the monitor is active.</p>
 */
public final class RedefinitionMonitor {
    /** Decoded {@code uCl.qEj}: class name that suppresses the monitor when present. */
    private static final String VANILLA_MINECRAFT_NAME = "net.minecraft.client.Minecraft";

    /**
     * The 15 class names decoded from the {@code uCl.<clinit>} array. A standalone
     * build cannot reference the default-package obfuscated classes directly; the
     * real jar passes the resolved {@code Class<?>} objects to the constructor.
     */
    public static final List<String> MONITORED_CLASS_NAMES = List.of(
            "Uj", "JS", "lVe", "dOk", "sId", "MXe", "qtl", "Rja",
            "CJb", "j6a", "syj", "GTh", "vTh", "YDc", "drm");

    /**
     * The actual original list is {@code List.of(Uj.class, JS.class, lVe.class, ...)}.
     * The reconstruction keeps a list of Class objects so the class is compilable
     * without the game jar.
     */
    public static final List<Class<?>> MONITORED_CLASSES = loadPlaceholders();

    private final Class<?>[] classes;
    private final Unsafe unsafe;
    private final long redefinedCountOffset;

    public RedefinitionMonitor(List<Class<?>> classes) throws ReflectiveOperationException {
        Field unsafeField = Unsafe.class.getDeclaredField("theUnsafe");
        unsafeField.setAccessible(true);
        this.unsafe = (Unsafe) unsafeField.get(null);
        this.redefinedCountOffset = unsafe.objectFieldOffset(
                Class.class.getDeclaredField("classRedefinedCount"));
        this.classes = classes.toArray(new Class<?>[0]);
    }

    /** Obfuscated {@code uCl.IJ()}. */
    public static boolean isVanillaLayout() {
        return loadMinecraftClass().getName().equals(VANILLA_MINECRAFT_NAME);
    }

    /** Obfuscated {@code uCl.l6a()}: true when a monitored class was redefined. */
    public boolean anyClassRedefined() {
        for (Class<?> cls : classes) {
            int ownCount = unsafe.getIntVolatile(cls, redefinedCountOffset);
            int superCount = unsafe.getIntVolatile(cls.getSuperclass(), redefinedCountOffset);
            if (ownCount > superCount) {
                return true;
            }
        }
        return false;
    }

    private static Class<?> loadMinecraftClass() {
        try {
            return Class.forName("Uj");
        } catch (ClassNotFoundException e) {
            return RedefinitionMonitor.class;
        }
    }

    private static List<Class<?>> loadPlaceholders() {
        return List.of(RedefinitionMonitor.class);
    }
}
