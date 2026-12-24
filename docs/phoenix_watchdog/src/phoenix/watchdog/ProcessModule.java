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
 * Reconstructed from Phoenix 1.8.9 record {@code Cjb}.
 *
 * <p>The record components are {@code path} ({@code J1g}), {@code baseAddress}
 * ({@code Ohf}) and {@code size} ({@code zRn}); {@code kph} is a static 4096
 * chunk constant used by the fallback read loop.</p>
 */
public record ProcessModule(String path, long baseAddress, int size) {
    /** Obfuscated {@code Cjb.Tfm()}: enumerate this process's modules via Toolhelp32. */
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
     * Obfuscated {@code Cjb.SZd(int offset, int length, Memory mem, byte[] out)}:
     * zero-fills {@code out[0..length)}, reads the requested range, and on failure
     * retries in 4 KiB chunks keeping whatever could be read.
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

    /** Obfuscated {@code Cjb.SZd(int, Memory, int)Z}. */
    private boolean readMemory(int relativeOffset, Memory destination, int length) {
        WinNT.HANDLE process = Kernel32.INSTANCE.GetCurrentProcess();
        Pointer address = new Pointer(baseAddress + relativeOffset);
        return Kernel32.INSTANCE.ReadProcessMemory(process, address, destination, length, null);
    }
}
