package org.example.offlinelicense;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import java.security.Provider;

public final class OfflineLicense {
    private OfflineLicense() {}
    private static final Provider BC = new BouncyCastleProvider();
    private static final char[] HEX = "0123456789abcdef".toCharArray();
    private static String hex(byte[] bytes) {
        char[] out = new char[bytes.length * 2];
        for (int i=0; i<bytes.length; i++) { int v=bytes[i]&255; out[2*i]=HEX[v>>>4]; out[2*i+1]=HEX[v&15]; }
        return new String(out);
    }
    private static byte[] unhex(String text) {
        byte[] out=new byte[text.length()/2];
        for (int i=0; i<out.length; i++) out[i]=(byte)((Character.digit(text.charAt(2*i),16)<<4)|Character.digit(text.charAt(2*i+1),16));
        return out;
    }
    public enum Result { VALID, MALFORMED, INVALID_SIGNATURE, WRONG_DEVICE, NOT_YET_VALID, EXPIRED, CRYPTO_ERROR, STORAGE_ERROR }
    public static String fingerprint(String appScopedDeviceId) throws Exception {
        if (appScopedDeviceId == null || appScopedDeviceId.trim().isEmpty()) throw new IllegalArgumentException("missing device ID");
        return hex(MessageDigest.getInstance("SHA-256").digest(appScopedDeviceId.getBytes(StandardCharsets.UTF_8)));
    }
    private static byte[] decode(String s) {
        if (!s.matches("[A-Za-z0-9_-]+")) throw new IllegalArgumentException("invalid encoding");
        byte[] bytes = Base64.getUrlDecoder().decode(s);
        if (!Base64.getUrlEncoder().withoutPadding().encodeToString(bytes).equals(s)) throw new IllegalArgumentException("noncanonical encoding");
        return bytes;
    }
    public static Result verify(String token, String publicKeyBase64, String expectedDevice, long now) {
        if (token == null || token.length() > 256 || expectedDevice == null || !expectedDevice.matches("[0-9a-f]{64}") || now < 0) return Result.MALFORMED;
        byte[] payload, sig;
        try {
            String[] parts = token.split("\\.", -1);
            if (parts.length != 2) return Result.MALFORMED;
            payload = decode(parts[0]); sig = decode(parts[1]);
        } catch (IllegalArgumentException ex) { return Result.MALFORMED; }
        if (payload.length != 52 || sig.length != 64) return Result.MALFORMED;
        ByteBuffer b = ByteBuffer.wrap(payload);
        if (b.getInt() != 0x4c494331) return Result.MALFORMED;
        byte[] device = new byte[32]; b.get(device);
        long issued = b.getLong(), expiry = b.getLong();
        if (issued < 0 || expiry < 0 || (expiry != 0 && expiry <= issued)) return Result.MALFORMED;
        try {
            Signature verifier = Signature.getInstance("Ed25519", BC);
            verifier.initVerify(KeyFactory.getInstance("Ed25519", BC).generatePublic(new X509EncodedKeySpec(Base64.getDecoder().decode(publicKeyBase64.trim()))));
            verifier.update(payload);
            if (!verifier.verify(sig)) return Result.INVALID_SIGNATURE;
        } catch (Exception ex) { return Result.CRYPTO_ERROR; }
        if (!MessageDigest.isEqual(device, unhex(expectedDevice))) return Result.WRONG_DEVICE;
        if (now < issued) return Result.NOT_YET_VALID;
        if (expiry != 0 && now >= expiry) return Result.EXPIRED;
        return Result.VALID;
    }
    public static void main(String[] args) {
        if (args.length != 4) throw new IllegalArgumentException("token publicKey deviceFingerprint epochSeconds");
        System.out.println(verify(args[0], args[1], args[2], Long.parseLong(args[3])));
    }
}
