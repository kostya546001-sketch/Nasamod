package org.example.offlinelicense;
import android.app.Activity;
import android.os.Bundle;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.text.InputFilter;
import android.widget.*;
import android.view.View;
public final class MainActivity extends Activity {
    private LicenseStore store;
    private TextView status;
    private EditText token;
    @Override public void onCreate(Bundle saved) {
        super.onCreate(saved);
        store = new LicenseStore(this);
        ScrollView scroll = new ScrollView(this);
        LinearLayout root = new LinearLayout(this); root.setOrientation(LinearLayout.VERTICAL);
        int pad = (int)(20 * getResources().getDisplayMetrics().density); root.setPadding(pad,pad,pad,pad);
        scroll.addView(root); setContentView(scroll);
        TextView heading = new TextView(this); heading.setText("Локальная активация"); heading.setTextSize(24); root.addView(heading);
        TextView device = new TextView(this); device.setTextIsSelectable(true); root.addView(device);
        String fingerprint;
        try { fingerprint = store.deviceFingerprint(); } catch (Exception ex) { fingerprint = null; }
        final String id = fingerprint;
        device.setText(id == null ? "Идентификатор недоступен" : "Код устройства:\n" + id);
        Button copy = button(root,"Копировать код устройства",v -> {
            ClipboardManager manager = (ClipboardManager)getSystemService(Context.CLIPBOARD_SERVICE);
            if (id != null && manager != null) manager.setPrimaryClip(ClipData.newPlainText("Device fingerprint",id));
        }); copy.setEnabled(id != null);
        token = new EditText(this); token.setHint("Вставьте лицензионный ключ"); token.setFilters(new InputFilter[]{new InputFilter.LengthFilter(256)}); token.setSingleLine(true); token.setSaveEnabled(false); root.addView(token);
        status = new TextView(this); root.addView(status);
        button(root,"Активировать", v -> { OfflineLicense.Result r = store.activate(token.getText().toString().trim()); show(r); if (r == OfflineLicense.Result.VALID) token.setText(""); });
        button(root,"Проверить сохранённую лицензию", v -> show(store.current()));
        button(root,"Удалить лицензию", v -> { if (store.clear()) show(store.current()); else show(OfflineLicense.Result.STORAGE_ERROR); });
    }
    private Button button(LinearLayout root,String label,View.OnClickListener action) { Button b=new Button(this); b.setText(label); b.setOnClickListener(action); root.addView(b); return b; }
    @Override public void onResume() { super.onResume(); if (store != null) show(store.current()); }
    private void show(OfflineLicense.Result r) {
        String s;
        switch(r) {
            case VALID: s="Лицензия действительна"; break;
            case EXPIRED: s="Срок действия истёк"; break;
            case NOT_YET_VALID: s="Срок действия ещё не начался"; break;
            case WRONG_DEVICE: s="Лицензия другого устройства"; break;
            case INVALID_SIGNATURE: s="Недействительная подпись"; break;
            case CRYPTO_ERROR: s="Ошибка проверки или публичный ключ не настроен"; break;
            case STORAGE_ERROR: s="Ошибка сохранения"; break;
            default: s="Нет действительного ключа или неверный формат";
        }
        status.setText(s);
    }
}
