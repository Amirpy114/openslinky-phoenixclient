package phoenix.watchdog;

import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Reconstructed from Phoenix 1.8.9 v3.8.5-2652.beta class {@code DWa}.
 *
 * <p>Entry point is {@link #start()}, called from
 * {@code net.minecraft.client.main.Main.main(String[])} before the client boots.
 * It creates a single daemon thread named {@code Phoenix-Worker} and arms the
 * anti-injection watchdog.</p>
 */
public final class WatchdogScheduler {
    /** Scan interval in seconds (obfuscated field {@code DWa.A3a}). */
    public static final long SCAN_PERIOD_SECONDS = 5L;

    private WatchdogScheduler() {
        throw new UnsupportedOperationException("This is a utility class and cannot be instantiated");
    }

    public static void start() {
        // cEc.xtn()/cEc.xY() == platform is ANDROID: watchdog is skipped on Android.
        if (isAndroid()) {
            return;
        }
        try {
            // Original used Guava ThreadFactoryBuilder with setNameFormat("Phoenix-Worker")
            // and setDaemon(true); plain JDK equivalent:
            ThreadFactory threadFactory = runnable -> {
                Thread thread = new Thread(runnable, "Phoenix-Worker");
                thread.setDaemon(true);
                return thread;
            };
            ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(threadFactory);

            // DWa.Ot(): one-shot JVM argument / -javaagent check.
            scheduler.execute(WatchdogScheduler::checkLaunchArguments);

            // DWa.n0a(): only armed on Windows (cEc.mCj()).
            if (isWindows()) {
                ModuleScanner scanner = new ModuleScanner();
                AtomicReference<ScheduledFuture<?>> future = new AtomicReference<>();
                // Initial delay 0 => first module scan runs immediately on Phoenix-Worker,
                // then again every 5 seconds with a fixed delay.
                future.set(scheduler.scheduleWithFixedDelay(
                        () -> runScan(scanner, future), 0L, SCAN_PERIOD_SECONDS, TimeUnit.SECONDS));
            }
        } catch (Exception ignored) {
            // Watchdog failures are swallowed silently; the game keeps running.
        }
    }

    /** Obfuscated {@code DWa.Ot()}: halts if a suspicious -javaagent is present. */
    private static void checkLaunchArguments() {
        try {
            if (AgentArgumentCheck.findSuspiciousAgent() != null) {
                abort();
            }
        } catch (Exception ignored) {
        }
    }

    /** Obfuscated {@code DWa.uMf(xif, AtomicReference)}: scheduled scan task. */
    private static void runScan(ModuleScanner scanner, AtomicReference<ScheduledFuture<?>> future) {
        try {
            if (scanner.scanOnce() != null) {
                abort();
            }
        } catch (Exception e) {
            // Any failure while scanning disables the watchdog instead of retrying.
            try {
                ScheduledFuture<?> task = future.get();
                if (task != null) {
                    task.cancel(false);
                }
            } catch (Exception ignored) {
            }
        }
    }

    /** Obfuscated {@code DWa.PJj()}: immediate JVM termination, no shutdown hooks. */
    private static void abort() {
        Runtime.getRuntime().halt(1);
    }

    private static boolean isAndroid() {
        String runtime = System.getProperty("java.runtime.name", "").toLowerCase();
        String vendor = System.getProperty("java.vendor", "").toLowerCase();
        String version = System.getProperty("os.version", "").toLowerCase();
        return runtime.contains("android") || vendor.contains("android") || version.contains("android");
    }

    private static boolean isWindows() {
        if (isAndroid()) {
            return false;
        }
        return System.getProperty("os.name", "").toLowerCase().contains("win");
    }
}
