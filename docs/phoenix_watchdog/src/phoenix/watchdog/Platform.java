package phoenix.watchdog;

/**
 * Readable stand-in for the two platform predicates called by {@code VPh.yni()}:
 * {@code rda.hem()} (Android) and {@code rda.qen()} (Windows).
 */
public final class Platform {
    private Platform() {
        throw new UnsupportedOperationException("This is a utility class and cannot be instantiated");
    }

    public static boolean isAndroid() {
        String runtime = System.getProperty("java.runtime.name", "").toLowerCase();
        String vendor = System.getProperty("java.vendor", "").toLowerCase();
        String version = System.getProperty("os.version", "").toLowerCase();
        return runtime.contains("android") || vendor.contains("android") || version.contains("android");
    }

    public static boolean isWindows() {
        if (isAndroid()) {
            return false;
        }
        return System.getProperty("os.name", "").toLowerCase().contains("win");
    }
}
