package phoenix.watchdog;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Reconstructed from Phoenix 1.8.9 class {@code yld} (method {@code Aqa}).
 *
 * <p>Every obfuscated string in the watchdog was stored as standard Base64 of
 * {@code plainByte[i] XOR KEY[i % 16]}; the result is decoded as ISO-8859-1.
 * The key is byte-for-byte identical to the old {@code oSc.ykg} key.</p>
 */
public final class StringDecoder {
    public static final byte[] KEY = {
            60, (byte) 154, 23, 91, (byte) 226, 65, (byte) 141, 118,
            47, (byte) 180, 5, (byte) 201, 110, (byte) 211, 26, (byte) 136
    };

    private StringDecoder() {
        throw new UnsupportedOperationException("This is a utility class and cannot be instantiated");
    }

    /** Obfuscated {@code yld.Aqa(String)}. */
    public static String decode(String encoded) {
        byte[] data = Base64.getDecoder().decode(encoded);
        for (int i = 0; i < data.length; i++) {
            data[i] = (byte) (data[i] ^ KEY[i % KEY.length]);
        }
        return new String(data, StandardCharsets.ISO_8859_1);
    }
}
