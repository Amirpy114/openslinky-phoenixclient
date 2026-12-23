package phoenix.watchdog;

import com.sun.jna.Memory;
import com.sun.jna.Pointer;
import com.sun.jna.platform.win32.Kernel32;
import com.sun.jna.platform.win32.Kernel32Util;
import com.sun.jna.platform.win32.Tlhelp32;
import com.sun.jna.platform.win32.WinNT;

import java.util.Arrays;
import java.util.List;

/**
 * Reconstructed from Phoenix 1.8.9 v3.8.5-2652.beta record {@code UVb}
 * ({@code path;base;size}). Wraps a loaded module of the current process and
 * exposes a safe ReadProcessMemory helper.
 */
public record ProcessModule(String path, long baseAddress, int size) {
    /** Obfuscated {@code UVb.SVd()}: enumerate modules of this PID via Toolhelp32. */
    public static List<ProcessModule> currentProcessModules() {
        int pid = Kernel32.INSTANCE.GetCurrentProcessId();
        return Kernel32Util.getModules(pid).stream()
                .map(ProcessModule::fromNative)
                .toList();
    }

    private static ProcessModule fromNative(Tlhelp32.MODULEENTRY32W entry) {
        return new ProcessModule(
                entry.szExePath(),
                Pointer.nativeValue(entry.modBaseAddr),
                entry.modBaseSize.intValue());
    }

    /**
     * Obfuscated {@code UVb.uMf(int offset, int length, Memory mem, byte[] out)}:
     * zero-fills {@code out[0..length)} and reads {@code length} bytes at
     * {@code baseAddress + offset} into it. If the bulk read fails, retries in
     * 4 KiB chunks and keeps whatever could be read.
     */
    public void readChunk(int offset, int length, Memory nativeBuffer, byte[] out) {
        Arrays.fill(out, 0, length, (byte) 0);
        if (readMemory(offset, nativeBuffer, length)) {
            nativeBuffer.read(0L, out, 0, length);
            return;
        }
        for (int done = 0; done < length; done += WatchdogSignatures.READ_CHUNK_SIZE) {
            int chunk = Math.min(WatchdogSignatures.READ_CHUNK_SIZE, length - done);
            if (readMemory(offset + done, nativeBuffer, chunk)) {
                nativeBuffer.read(0L, out, done, chunk);
            }
        }
    }

    /** Obfuscated {@code UVb.uMf(int, Memory, int)Z}. */
    private boolean readMemory(int relativeOffset, Memory destination, int length) {
        WinNT.HANDLE process = Kernel32.INSTANCE.GetCurrentProcess();
        Pointer address = new Pointer(baseAddress + relativeOffset);
        return Kernel32.INSTANCE.ReadProcessMemory(process, address, destination, length, null);
    }
}
