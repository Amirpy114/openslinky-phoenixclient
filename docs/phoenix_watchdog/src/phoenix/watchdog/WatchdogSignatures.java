package phoenix.watchdog;

import com.sun.jna.Memory;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Reconstructed from Phoenix 1.8.9 class {@code srg}.
 *
 * <p>All encrypted constants are decoded by {@code yld.Aqa(String)}: Base64 decode,
 * then XOR with the 16-byte key from {@code yld.<clinit>} (same key as the old
 * {@code oSc} class). This reconstruction keeps the decoded plain values.</p>
 *
 * <p>Changes from the older Phoenix watchdog: the filename marker, the known-file
 * SHA-256 table and the "file name"/"known file" reasons are gone. The image check
 * now also counts occurrences of a content marker ("net/minecraft/") and flags a
 * module when either at least 2 signatures or at least 20 marker occurrences are
 * found in the scanned windows.</p>
 */
public final class WatchdogSignatures {
    /** {@code srg.W4n}: PE section name field is 8 bytes. */
    public static final int SECTION_NAME_SIZE = 8;
    /** {@code srg.xvl}: IMAGE_SECTION_HEADER size. */
    public static final int SECTION_HEADER_SIZE = 40;
    /** {@code srg.slh}: minimum PE header window. */
    public static final int PE_HEADER_MIN_SIZE = 24;
    /** {@code srg.nui}: how many signature strings trigger "names". */
    public static final int MIN_SIGNATURE_MATCHES = 2;
    /** {@code srg.c3g}: how many "net/minecraft/" occurrences trigger "names". */
    public static final int CONTENT_MARKER_THRESHOLD = 20;
    /** {@code srg.Z4e}: read buffer / scan window size. */
    public static final int SCAN_BUFFER_SIZE = 65536;
    /** Inline constant in {@code srg.SZd(Cjb, Memory, byte[])}: 64 KiB window minus 4 KiB overlap. */
    public static final int SCAN_WINDOW_STEP = 61440;
    /** Inline constant in {@code bjl.SZd(Cjb, String)}: header probe size. */
    public static final int PE_PROBE_SIZE = 4096;
    /** Fallback ReadProcessMemory chunk size from {@code Cjb}. */
    public static final int READ_CHUNK_SIZE = 4096;

    /** Decoded {@code srg.iLf}: forbidden PE section prefix. */
    private static final String FORBIDDEN_SECTION_PREFIX = ".slinky";
    /** Decoded {@code srg.UWb}: content marker counted in module images. */
    private static final String CONTENT_MARKER = "net/minecraft/";

    /** Decoded {@code srg.hJj}: six byte-string fingerprints. */
    private static final List<String> SIGNATURES = List.of(
            "SlinkyHooks13",
            "SlinkyChannelHandler",
            "slinky_handler",
            "slinky_init",
            "dev/slinky/module/ModuleManager",
            "dev.slinky.inject.Bootstrap"
    );

    private WatchdogSignatures() {
        throw new UnsupportedOperationException("This is a utility class and cannot be instantiated");
    }

    /** Obfuscated {@code srg.SZd(byte[], int)}: returns the first forbidden PE section name. */
    public static String findForbiddenSection(byte[] image, int length) {
        if (length < PE_HEADER_MIN_SIZE) {
            return null;
        }
        ByteBuffer buf = ByteBuffer.wrap(image, 0, length).order(ByteOrder.LITTLE_ENDIAN);
        if (buf.getShort(0) != (short) 0x5A4D) { // "MZ", 23117
            return null;
        }
        int peOffset = buf.getInt(60);
        if (peOffset < 0 || peOffset > length - PE_HEADER_MIN_SIZE) {
            return null;
        }
        if (buf.getInt(peOffset) != 0x00004550) { // "PE\0\0", 17744
            return null;
        }
        int numberOfSections = Short.toUnsignedInt(buf.getShort(peOffset + 6));
        int optionalHeaderSize = Short.toUnsignedInt(buf.getShort(peOffset + 20));
        int sectionTable = peOffset + PE_HEADER_MIN_SIZE + optionalHeaderSize;
        for (int i = 0; i < numberOfSections; i++) {
            int nameOffset = sectionTable + i * SECTION_HEADER_SIZE;
            if (nameOffset < 0 || nameOffset > length - SECTION_HEADER_SIZE) {
                return null;
            }
            String name = new String(image, nameOffset, SECTION_NAME_SIZE,
                    StandardCharsets.ISO_8859_1).trim();
            if (name.startsWith(FORBIDDEN_SECTION_PREFIX)) {
                return name;
            }
        }
        return null;
    }

    /**
     * Obfuscated {@code srg.SZd(Cjb, Memory, byte[])}: scans the module image in
     * 64 KiB windows (step 61,440 bytes) and accumulates both matched signatures
     * and occurrences of {@code net/minecraft/}. Returns true as soon as the set
     * holds at least 2 signatures or the marker count reaches 20.
     */
    public static boolean findImageSignatures(ProcessModule module, Memory nativeBuffer, byte[] buffer) {
        Set<String> found = new HashSet<>();
        int markerCount = 0;
        for (int offset = 0; offset < module.size(); offset += SCAN_WINDOW_STEP) {
            int window = Math.min(SCAN_BUFFER_SIZE, module.size() - offset);
            module.readChunk(offset, window, nativeBuffer, buffer);
            String text = new String(buffer, 0, window, StandardCharsets.ISO_8859_1);
            collectSignatures(text, found);
            markerCount += countContentMarker(text);
            if (found.size() >= MIN_SIGNATURE_MATCHES || markerCount >= CONTENT_MARKER_THRESHOLD) {
                return true;
            }
        }
        return false;
    }

    /**
     * Obfuscated {@code srg.Jjg(String)}: non-overlapping count of
     * {@code net/minecraft/} using {@code indexOf(marker, index + marker.length())}.
     */
    public static int countContentMarker(String text) {
        int count = 0;
        int index = text.indexOf(CONTENT_MARKER);
        while (index >= 0) {
            count++;
            index = text.indexOf(CONTENT_MARKER, index + CONTENT_MARKER.length());
        }
        return count;
    }

    /** Obfuscated {@code srg.SZd(String, Set)}: adds every signature contained in the text. */
    public static void collectSignatures(String text, Set<String> found) {
        for (String signature : SIGNATURES) {
            if (text.contains(signature)) {
                found.add(signature);
            }
        }
    }

    /**
     * Obfuscated {@code srg.SZd(File)}: opens a jar/zip (an {@code -javaagent:}
     * file), checks entry names both raw ("/") and with '.' separators, and returns
     * the matched signatures once at least two are found (otherwise an empty set).
     */
    public static Set<String> scanZip(File file) {
        Set<String> found = new HashSet<>();
        try (ZipFile zip = new ZipFile(file)) {
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                String entryName = entries.nextElement().getName();
                String dottedName = entryName.replace('/', '.');
                for (String signature : SIGNATURES) {
                    if (entryName.contains(signature) || dottedName.contains(signature)) {
                        found.add(signature);
                    }
                }
                if (found.size() >= MIN_SIGNATURE_MATCHES) {
                    return found;
                }
            }
        } catch (IOException ignored) {
            return Set.of();
        }
        return found.size() >= MIN_SIGNATURE_MATCHES ? found : Set.of();
    }
}
