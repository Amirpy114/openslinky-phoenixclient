package phoenix.watchdog;

import com.sun.jna.Memory;

import java.io.File;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Reconstructed from Phoenix 1.8.9 class {@code bjl}.
 *
 * <p>Keeps a 64 KiB scratch buffer and checks loaded native modules. Two sets
 * ({@code TVj} and {@code wa}) track module lifetimes: a module is inspected on
 * its first two scans while loaded and skipped afterwards; unloaded modules are
 * dropped again through {@code retainAll}.</p>
 */
public final class ModuleScanner {
    private final Set<ProcessModule> firstPassSeen = new HashSet<>();
    private final Set<ProcessModule> secondPassSeen = new HashSet<>();
    private final Memory nativeBuffer = new Memory(WatchdogSignatures.SCAN_BUFFER_SIZE);
    private final byte[] buffer = new byte[WatchdogSignatures.SCAN_BUFFER_SIZE];

    /** Obfuscated {@code bjl.z7h()}. Returns a reason or {@code null}. */
    public String scanOnce() {
        List<ProcessModule> modules = ProcessModule.currentProcessModules();

        Set<ProcessModule> current = new HashSet<>(modules);
        firstPassSeen.retainAll(current);
        secondPassSeen.retainAll(current);

        String windowsDirectory = findWindowsDirectory(modules);
        for (ProcessModule module : modules) {
            if (firstPassSeen.add(module) || secondPassSeen.add(module)) {
                String reason = inspect(module, windowsDirectory);
                if (reason != null) {
                    return reason;
                }
            }
        }
        return null;
    }

    /** Obfuscated {@code bjl.SZd(Cjb, String)}: only "section" and "names" remain. */
    private String inspect(ProcessModule module, String ntDirectoryWithSeparator) {
        // Read the DOS/PE header and section table from the first 4 KiB.
        module.readChunk(0, WatchdogSignatures.PE_PROBE_SIZE, nativeBuffer, buffer);
        String section = WatchdogSignatures.findForbiddenSection(buffer, WatchdogSignatures.PE_PROBE_SIZE);
        if (section != null) {
            return "section";
        }

        // Modules located in the Windows system directory (same directory as ntdll.dll)
        // are trusted and skipped for the image string/content scan.
        if (ntDirectoryWithSeparator != null
                && module.path().regionMatches(true, 0, ntDirectoryWithSeparator, 0,
                        ntDirectoryWithSeparator.length())) {
            return null;
        }

        if (WatchdogSignatures.findImageSignatures(module, nativeBuffer, buffer)) {
            return "names";
        }
        return null;
    }

    /** Obfuscated {@code bjl.Jjg(List)}: finds ntdll.dll and returns its directory + separator. */
    private static String findWindowsDirectory(List<ProcessModule> modules) {
        for (ProcessModule module : modules) {
            File file = new File(module.path());
            if (file.getName().equalsIgnoreCase("ntdll.dll")) {
                return file.getParent() + File.separator;
            }
        }
        return null;
    }
}
