package phoenix.watchdog;

import com.sun.jna.Memory;

import java.io.File;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Reconstructed from Phoenix 1.8.9 v3.8.5-2652.beta class {@code xif}.
 *
 * <p>Keeps a 64 KiB scratch buffer and scans every loaded native module once per
 * lifetime. Already seen modules are remembered in {@code seen}; modules that
 * are unloaded are dropped again via {@code retainAll}.</p>
 */
public final class ModuleScanner {
    private final Set<ProcessModule> seen = new HashSet<>();
    private final Memory nativeBuffer = new Memory(WatchdogSignatures.SCAN_BUFFER_SIZE);
    private final byte[] buffer = new byte[WatchdogSignatures.SCAN_BUFFER_SIZE];

    /**
     * Returns a detection reason ({@code "file name"}, {@code "known file"},
     * {@code "section"}, {@code "names"}) for the first newly loaded module that
     * fails a check, or {@code null} when everything looks clean.
     */
    public String scanOnce() {
        List<ProcessModule> modules = ProcessModule.currentProcessModules();

        // Keep only modules that are still loaded.
        seen.retainAll(new HashSet<>(modules));

        String systemDirectory = findWindowsDirectory(modules);
        for (ProcessModule module : modules) {
            if (seen.add(module)) {
                String reason = inspect(module, systemDirectory);
                if (reason != null) {
                    return reason;
                }
            }
        }
        return null;
    }

    /** Obfuscated {@code xif.uMf(UVb, String)}. */
    private String inspect(ProcessModule module, String ntDirectoryWithSeparator) {
        File file = new File(module.path());
        try {
            if (WatchdogSignatures.hasForbiddenFileName(file)) {
                return "file name";
            }
            if (WatchdogSignatures.isKnownFile(file)) {
                return "known file";
            }
        } catch (Exception ignored) {
            // Unreadable/unstatable file: continue with the memory checks.
        }

        // Read just the first 4 KiB (DOS header, PE header, section table).
        module.readChunk(0, 4096, nativeBuffer, buffer);
        String section = WatchdogSignatures.findForbiddenSection(buffer, 4096);
        if (section != null) {
            return "section";
        }

        // Modules loaded from the same directory as ntdll.dll (Windows system
        // modules) are trusted and skipped for the byte-string scan.
        if (ntDirectoryWithSeparator != null
                && module.path().regionMatches(true, 0, ntDirectoryWithSeparator, 0,
                        ntDirectoryWithSeparator.length())) {
            return null;
        }

        if (!WatchdogSignatures.findImageSignatures(module, nativeBuffer, buffer).isEmpty()) {
            return "names";
        }
        return null;
    }

    /**
     * Obfuscated {@code xif.pTf(List)}: locates ntdll.dll among the loaded modules
     * and returns its parent directory including a trailing separator.
     */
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
