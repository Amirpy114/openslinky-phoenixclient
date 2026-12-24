package phoenix.watchdog;

import java.io.File;
import java.lang.management.ManagementFactory;

/**
 * Reconstructed from Phoenix 1.8.9 class {@code sec}.
 *
 * <p>Inspects JVM input arguments for {@code -javaagent:<path>} and scans the
 * referenced jar with {@link WatchdogSignatures#scanZip(File)}. The
 * {@code -javaagent:} prefix was stored encrypted in {@code sec.<clinit>}
 * ("EfB2LYMg6hNBwD8=", decoded by {@code yld.Aqa}).</p>
 */
public final class AgentArgumentCheck {
    private static final String JAVAAGENT_PREFIX = "-javaagent:";

    private AgentArgumentCheck() {
        throw new UnsupportedOperationException("This is a utility class and cannot be instantiated");
    }

    /**
     * Obfuscated {@code sec.Csa()}: returns "agent" when a -javaagent jar exists
     * and contains at least two watchdog signatures, otherwise null.
     */
    public static String findSuspiciousAgent() {
        for (String argument : ManagementFactory.getRuntimeMXBean().getInputArguments()) {
            if (argument.startsWith(JAVAAGENT_PREFIX)) {
                String path = stripAgentOptions(argument.substring(JAVAAGENT_PREFIX.length()));
                File file = new File(path);
                if (file.isFile() && !WatchdogSignatures.scanZip(file).isEmpty()) {
                    return "agent";
                }
            }
        }
        return null;
    }

    /** Obfuscated {@code sec.x1i(String)}: strips {@code =options} after the jar path. */
    private static String stripAgentOptions(String value) {
        int equals = value.indexOf('=');
        return equals >= 0 ? value.substring(0, equals) : value;
    }
}
