package org.example.offlinelicense;
import android.content.Context;
import android.content.SharedPreferences;
import android.provider.Settings;
import java.io.InputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
public final class LicenseStore {
    private final Context context;
    private final SharedPreferences prefs;
    public LicenseStore(Context context) {
        this.context = context.getApplicationContext();
        prefs = this.context.getSharedPreferences("signed_license", Context.MODE_PRIVATE);
    }
    public String deviceFingerprint() throws Exception {
        String id = Settings.Secure.getString(context.getContentResolver(), Settings.Secure.ANDROID_ID);
        if (id == null || !id.matches("[0-9a-fA-F]{1,16}")) throw new IllegalStateException("No Android ID");
        return OfflineLicense.fingerprint(context.getPackageName() + ":" + id.toLowerCase(java.util.Locale.ROOT));
    }
    private String publicKey() throws Exception {
        try (InputStream in = context.getAssets().open("public.b64"); ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[128]; int n;
            while ((n = in.read(buf)) != -1) { if (out.size()+n > 512) throw new IllegalStateException("Invalid key asset"); out.write(buf,0,n); }
            String key = new String(out.toByteArray(), StandardCharsets.US_ASCII).trim();
            if (key.isEmpty()) throw new IllegalStateException("Missing public key");
            return key;
        }
    }
    public OfflineLicense.Result check(String token) {
        try { return OfflineLicense.verify(token, publicKey(), deviceFingerprint(), System.currentTimeMillis()/1000L); }
        catch (Exception e) { return OfflineLicense.Result.CRYPTO_ERROR; }
    }
    public OfflineLicense.Result current() { return check(prefs.getString("token", null)); }
    public OfflineLicense.Result activate(String token) {
        OfflineLicense.Result r = check(token);
        if (r == OfflineLicense.Result.VALID && !prefs.edit().putString("token", token).commit()) return OfflineLicense.Result.STORAGE_ERROR;
        return r;
    }
    public boolean clear() { return prefs.edit().remove("token").commit(); }
}
