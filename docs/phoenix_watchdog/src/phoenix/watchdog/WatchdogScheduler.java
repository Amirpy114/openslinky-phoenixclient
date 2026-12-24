package phoenix.watchdog;

import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.function.BooleanSupplier;

/**
 * Reconstructed from Phoenix 1.8.9 class {@code VPh}.
 *
 * <p>Entry point is {@link #start()} ({@code VPh.yni()}), called from
 * {@code net.minecraft.client.main.Main.main(String[])} before the client boots.
 * It creates a single daemon thread named {@code Phoenix-Worker} and arms the
 * anti-injection watchdog:</p>
 *
 * <ol>
 *   <li>one-shot {@code -javaagent:} jar check ({@code UWb});</li>
 *   <li>class-redefinition monitor ({@code SZd(ScheduledExecutorService)} / {@code uCl});</li>
 *   <li>on Windows, a module scanner ({@code SZd(ScheduledExecutorService, bjl)} / {@code bjl}).</li>
 * </ol>
 *
 * <p>Both periodic checks run immediately once and, while they return
 * {@code true}, reschedule themselves after a random delay. A non-null result
 * calls {@link #haltJvmReflectively()} ({@code VPh.Sk()}), which invokes
 * {@code Runtime.getRuntime().halt(1)} through reflection.</p>
 */
public final class WatchdogScheduler {
    /** {@code VPh.E4m}: class monitor minimum reschedule delay (ms). */
    public static final long MONITOR_DELAY_MIN_MS = 5000L;
    /** {@code VPh.ihb}: class monitor maximum reschedule delay (ms). */
    public static final long MONITOR_DELAY_MAX_MS = 30000L;
    /** {@code VPh.ddh}: module scanner minimum reschedule delay (ms). */
    public static final long SCAN_DELAY_MIN_MS = 15000L;
    /** {@code VPh.YIl}: module scanner maximum reschedule delay (ms). */
    public static final long SCAN_DELAY_MAX_MS = 60000L;

    private WatchdogScheduler() {
        throw new UnsupportedOperationException("This is a utility class and cannot be instantiated");
    }

    /** Obfuscated {@code VPh.yni()}. */
    public static void start() {
        try {
            // Obfuscated rda.hem(): true on Android -> watchdog disabled.
            if (Platform.isAndroid()) {
                return;
            }
            ThreadFactory threadFactory = runnable -> {
                Thread thread = new Thread(runnable, "Phoenix-Worker");
                thread.setDaemon(true);
                return thread;
            };
            ScheduledExecutorService executor = Executors.newSingleThreadScheduledExecutor(threadFactory);

            // VPh.UWb(): checks RuntimeMXBean input arguments for -javaagent jars.
            executor.execute(WatchdogScheduler::checkLaunchArguments);

            // VPh.SZd(ScheduledExecutorService): installs the class-redefinition monitor.
            executor.execute(() -> startRedefinitionMonitor(executor));

            // Obfuscated rda.qen(): true on Windows. Module memory scanning is Windows-only.
            if (Platform.isWindows()) {
                ModuleScanner scanner = new ModuleScanner();
                executor.execute(() -> startModuleScanner(executor, scanner));
            }
        } catch (Throwable ignored) {
            // Watchdog startup failures are swallowed silently.
        }
    }

    /** Obfuscated {@code VPh.UWb()}. */
    private static void checkLaunchArguments() {
        try {
            if (AgentArgumentCheck.findSuspiciousAgent() != null) {
                haltJvmReflectively();
            }
        } catch (Throwable ignored) {
        }
    }

    /** Obfuscated {@code VPh.SZd(ScheduledExecutorService)}. */
    private static void startRedefinitionMonitor(ScheduledExecutorService executor) {
        try {
            // uCl.IJ() is true for an unobfuscated layout; the monitor only runs in the obfuscated Phoenix jar.
            if (RedefinitionMonitor.isVanillaLayout()) {
                return;
            }
            RedefinitionMonitor monitor = new RedefinitionMonitor(RedefinitionMonitor.MONITORED_CLASSES);
            scheduleLoop(executor, () -> checkRedefinitions(monitor),
                    MONITOR_DELAY_MIN_MS, MONITOR_DELAY_MAX_MS);
        } catch (Throwable ignored) {
        }
    }

    /** Obfuscated {@code VPh.SZd(uCl)}. */
    private static boolean checkRedefinitions(RedefinitionMonitor monitor) {
        if (monitor.anyClassRedefined()) {
            haltJvmReflectively();
        }
        return true;
    }

    /** Obfuscated {@code VPh.SZd(ScheduledExecutorService, bjl)}. */
    private static void startModuleScanner(ScheduledExecutorService executor, ModuleScanner scanner) {
        scheduleLoop(executor, () -> checkModules(scanner), SCAN_DELAY_MIN_MS, SCAN_DELAY_MAX_MS);
    }

    /** Obfuscated {@code VPh.SZd(bjl)}. */
    private static boolean checkModules(ModuleScanner scanner) {
        try {
            if (scanner.scanOnce() != null) {
                haltJvmReflectively();
            }
            return true;
        } catch (Error e) {
            // Original returns false for Error (stops rescheduling) and true for other Throwable.
            return false;
        } catch (Throwable e) {
            return true;
        }
    }

    /**
     * Obfuscated {@code VPh.SZd(ScheduledExecutorService, BooleanSupplier, long, long)}:
     * evaluates the check immediately; while it returns {@code true}, schedules the
     * next run after {@code random(minMs, maxMs + 1)} milliseconds.
     */
    private static void scheduleLoop(ScheduledExecutorService executor, BooleanSupplier check, long minMs, long maxMs) {
        if (!check.getAsBoolean()) {
            return;
        }
        long delay = ThreadLocalRandom.current().nextLong(minMs, maxMs + 1);
        executor.schedule(() -> scheduleLoop(executor, check, minMs, maxMs), delay, TimeUnit.MILLISECONDS);
    }

    /**
     * Obfuscated {@code VPh.Sk()}: reflection calls
     * {@code Class.forName("java.lang.Runtime").getMethod("getRuntime").invoke(null)}
     * followed by {@code getMethod("halt", Integer.TYPE).invoke(runtime, Integer.valueOf(1))}.
     * The decoded strings were {@code VvthOswt7BhImle8AKdz5Vk=},
     * {@code W/9jCZcv+R9C0Q==} and {@code VPt7Lw==}.
     */
    public static void haltJvmReflectively() {
        try {
            Class<?> runtimeClass = Class.forName("java.lang.Runtime");
            Object runtime = runtimeClass.getMethod("getRuntime").invoke(null);
            runtimeClass.getMethod("halt", Integer.TYPE).invoke(runtime, Integer.valueOf(1));
        } catch (Throwable t) {
            throw new RuntimeException(t);
        }
    }
}
