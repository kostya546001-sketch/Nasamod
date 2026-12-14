package org.example.offlinelicense;

import android.content.Context;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;
import org.junit.*;
import org.junit.runner.RunWith;
import static org.junit.Assert.*;
import static org.example.offlinelicense.OfflineLicense.Result.*;
import java.io.InputStream;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.*;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Base64;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

@RunWith(AndroidJUnit4.class)
public class LicenseAndroidTest {
    private Context context;
    private LicenseStore store;
    private PrivateKey privateKey;
    private String device;
    private long now;
    private final Provider bc = new BouncyCastleProvider();

    @Before public void setup() throws Exception {
        context = InstrumentationRegistry.getInstrumentation().getTargetContext();
        store = new LicenseStore(context);
        assertTrue(store.clear());
        device = store.deviceFingerprint();
        assertTrue(device.matches("[0-9a-f]{64}"));
        now = System.currentTimeMillis()/1000L;
        Context test = InstrumentationRegistry.getInstrumentation().getContext();
        try (InputStream in = test.getAssets().open("test-private.b64");
             ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[128];
            int n;
            while ((n = in.read(buf)) != -1) out.write(buf,0,n);
            privateKey = KeyFactory.getInstance("Ed25519",bc).generatePrivate(
                new PKCS8EncodedKeySpec(Base64.getDecoder().decode(new String(out.toByteArray(),StandardCharsets.US_ASCII).trim())));
        }
    }
    @After public void cleanup() { if (store != null) store.clear(); }
    private String token(String id,long issued,long expiry,PrivateKey key) throws Exception {
        ByteBuffer b=ByteBuffer.allocate(52).putInt(0x4c494331);
        for(int i=0;i<64;i+=2) b.put((byte)Integer.parseInt(id.substring(i,i+2),16));
        byte[] payload=b.putLong(issued).putLong(expiry).array();
        Signature s=Signature.getInstance("Ed25519",bc);
        s.initSign(key); s.update(payload);
        Base64.Encoder enc=Base64.getUrlEncoder().withoutPadding();
        return enc.encodeToString(payload)+"."+enc.encodeToString(s.sign());
    }
    @Test public void validAndPersisted() throws Exception {
        assertEquals(VALID,store.activate(token(device,now-30,now+3600,privateKey)));
        assertEquals(VALID,new LicenseStore(context).current());
    }
    @Test public void permanentAndClear() throws Exception {
        assertEquals(VALID,store.activate(token(device,now-30,0,privateKey)));
        assertTrue(store.clear());
        assertEquals(MALFORMED,new LicenseStore(context).current());
    }
    @Test public void expired() throws Exception {
        assertEquals(EXPIRED,store.activate(token(device,now-60,now-10,privateKey)));
        assertEquals(MALFORMED,store.current());
    }
    @Test public void wrongDevice() throws Exception {
        String other=OfflineLicense.fingerprint("another-test-device");
        assertEquals(WRONG_DEVICE,store.activate(token(other,now-30,0,privateKey)));
    }
    @Test public void wrongSignature() throws Exception {
        PrivateKey wrong=KeyPairGenerator.getInstance("Ed25519",bc).generateKeyPair().getPrivate();
        assertEquals(INVALID_SIGNATURE,store.activate(token(device,now-30,0,wrong)));
    }
    @Test public void futureAndMalformed() throws Exception {
        assertEquals(NOT_YET_VALID,store.activate(token(device,now+600,0,privateKey)));
        assertEquals(MALFORMED,store.activate("invalid"));
    }
    @Test public void noInternetPermission() {
        assertEquals(android.content.pm.PackageManager.PERMISSION_DENIED,
            context.checkCallingOrSelfPermission(android.Manifest.permission.INTERNET));
    }
}
