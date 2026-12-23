package phoenix.watchdog;

import com.sun.jna.Memory;

import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Reconstructed from Phoenix 1.8.9 v3.8.5-2652.beta class {@code Cck}.
 *
 * <p>All string constants were stored base64-encoded + XOR-encrypted (16-byte key,
 * class {@code oSc}) and decoded once in {@code Cck.<clinit>}. They are reproduced
 * here in plain text.</p>
 */
public final class WatchdogSignatures {
    /** {@code Cck.dab} — PE section name field is 8 bytes. */
    public static final int SECTION_NAME_SIZE = 8;
    /** {@code Cck.grc} — IMAGE_SECTION_HEADER size. */
    public static final int SECTION_HEADER_SIZE = 40;
    /** {@code Cck.aAl} — minimum PE header window (DOS + file header). */
    public static final int PE_HEADER_MIN_SIZE = 24;
    /** {@code Cck.DYb} — how many signatures must match before flagging. */
    public static final int MIN_SIGNATURE_MATCHES = 2;
    /** {@code Cck.Dtb} — read buffer / scan window size. */
    public static final int SCAN_BUFFER_SIZE = 65536;
    /** Step between memory scan windows: 64 KiB window minus 4 KiB overlap. */
    public static final int SCAN_WINDOW_STEP = 61440;
    /** {@code UVb.Wmg} — fallback ReadProcessMemory chunk size. */
    public static final int READ_CHUNK_SIZE = 4096;

    // Cck.f6f
    private static final String FORBIDDEN_FILE_NAME = "slinky";
    // Cck.at
    private static final String FORBIDDEN_SECTION_PREFIX = ".slinky";

    /**
     * Obfuscated {@code Cck.y_c} (Map&lt;Long, String&gt;): file size -> SHA-256 hex
     * of known Slinky binaries. Exact size and hash must both match.
     */
    private static final Map<Long, String> KNOWN_FILES = Map.of(
            46087920L, "cc96a657c49c9aac0da696c3c61cde1b44ec39a0ae08f9a1d2198dc16a13cf81",
            9497088L,  "5017c1c70874416396a5ade2b29852ea92c9cdb4c3801aa6ae0fa9f123f20934",
            3486692L,  "907d59a0b473c777b030fc5bd2edb778c90e7c8ca56fbd98fe2c5fd48ac85798",
            2464256L,  "47d00a4fb5b08701fc895ab62803ecbf68c5486fc41a721b51e13d060691a3c9"
    );

    /**
     * Obfuscated {@code Cck.y_c} (List&lt;String&gt;): byte-string fingerprints.
     * At least {@link #MIN_SIGNATURE_MATCHES} must occur in a module image, a
     * -javaagent jar, or its manifest-derived entry names to trigger detection.
     */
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

    /** Obfuscated {@code Cck.uMf(File)Z}: lower-cased file name contains "slinky". */
    public static boolean hasForbiddenFileName(File file) {
        return file.getName().toLowerCase(Locale.ROOT).contains(FORBIDDEN_FILE_NAME);
    }

    /** Obfuscated {@code Cck.Hyg(File)Z}: known file size + SHA-256 match. */
    public static boolean isKnownFile(File file) {
        String expected = KNOWN_FILES.get(file.length());
        if (expected == null) {
            return false;
        }
        try {
            return expected.equals(sha256Hex(file));
        } catch (Exception e) {
            return false;
        }
    }

    private static String sha256Hex(File file) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(Files.readAllBytes(file.toPath()));
        StringBuilder sb = new StringBuilder(hash.length * 2);
        for (byte b : hash) {
            sb.append(Character.forDigit((b >> 4) & 0xF, 16));
            sb.append(Character.forDigit(b & 0xF, 16));
        }
        return sb.toString();
    }

    /**
     * Obfuscated {@code Cck.uMf(byte[], int)String}: parses the first bytes of a
     * PE image and returns the name of the first section starting with ".slinky",
     * or {@code null}.
     */
    public static String findForbiddenSection(byte[] image, int length) {
        if (length < PE_HEADER_MIN_SIZE) {
            return null;
        }
        ByteBuffer buf = ByteBuffer.wrap(image, 0, length).order(ByteOrder.LITTLE_ENDIAN);
        if (buf.getShort(0) != (short) 0x5A4D) { // 23117, "MZ"
            return null;
        }
        int peOffset = buf.getInt(0x3C);
        if (peOffset < 0 || peOffset > length - PE_HEADER_MIN_SIZE) {
            return null;
        }
        if (buf.getInt(peOffset) != 0x00004550) { // 17744, "PE\0\0"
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
     * Obfuscated {@code Cck.uMf(UVb, Memory, byte[])Set}: reads the module image
     * in 64 KiB windows (4 KiB overlap) and returns the matched fingerprints as
     * soon as at least two are found.
     */
    public static Set<String> findImageSignatures(ProcessModule module, Memory nativeBuffer, byte[] buffer) {
        Set<String> found = new HashSet<>();
        for (int offset = 0; offset < module.size(); offset += SCAN_WINDOW_STEP) {
            int window = Math.min(SCAN_BUFFER_SIZE, module.size() - offset);
            module.readChunk(offset, window, nativeBuffer, buffer);
            collectSignatures(buffer, window, found);
            if (found.size() >= MIN_SIGNATURE_MATCHES) {
                return found;
            }
        }
        return Set.of();
    }

    /** Obfuscated {@code Cck.uMf([BI Set)V}: substring search over ISO-8859-1 bytes. */
    public static void collectSignatures(byte[] buffer, int length, Set<String> found) {
        String text = new String(buffer, 0, length, StandardCharsets.ISO_8859_1);
        for (String signature : SIGNATURES) {
            if (text.contains(signature)) {
                found.add(signature);
            }
        }
    }

    /**
     * Obfuscated {@code Cck.uMf(File)Set}: opens a jar/zip (used for -javaagent
     * files) and checks every entry name, both as-is ("/") and with '.' separators.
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
