package com.ffimzo.app;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.res.ColorStateList;
import android.database.Cursor;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.provider.DocumentsContract;
import android.provider.OpenableColumns;
import android.text.InputType;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.Switch;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public class MainActivity extends Activity {

    // Nous Research palette tokens (matching crates/ffimzo-gui/src/theme.rs)
    private static final int BLUE = 0xFF0000F2;
    private static final int BLUE_CARD = 0xFF0000C2;
    private static final int BLUE_CHROME = 0xFF0000DA;
    private static final int PAPER = 0xFFF2F2F2;
    private static final int WHITE = 0xFFFFFFFF;
    private static final int ACCENT = 0xFFF2F200;
    private static final int MUTED_DARK = 0xFFC2C2F2;
    private static final int MUTED_LIGHT = 0xFF3C3CF2;
    private static final int STROKE_DARK = 0xFF6161F2;
    private static final int STROKE_LIGHT = 0xFFB0B0F2;
    private static final int GREEN_DARK = 0xFF00F279;
    private static final int GREEN_LIGHT = 0xFF006130;
    private static final int ERR_FILL_DARK = 0xFF910000;
    private static final int ERR_TEXT_LIGHT = 0xFFC20000;

    private static final int REQ_ENC_IN = 101;
    private static final int REQ_ENC_OUT = 102;
    private static final int REQ_DEC_IN = 103;
    private static final int REQ_DEC_OUT = 104;
    private static final int REQ_HASH_IN = 105;
    private static final int REQ_EXIF_IN = 106;
    private static final int REQ_EXIF_OUT = 107;
    private static final int REQ_EXIF_WRITE_OUT = 111;
    private static final int REQ_INFO_IN = 108;
    private static final int REQ_DELETE_IN = 109;
    private static final int REQ_SPLIT_IN = 110;

    private static final String PREFS = "ffimzo_prefs";
    private static final long CLIP_CLEAR_MS = 45_000L;

    private final ExecutorService executor = Executors.newSingleThreadExecutor();
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private Runnable pendingClipClear;

    // Settings
    private boolean darkMode = true;
    private boolean secureScreen = true;
    private boolean autoClearClipboard = true;
    private boolean appLockEnabled = false;
    private boolean unlocked = true;

    // Navigation: 0=Encrypt, 1=Decrypt, 2=PGP, 3=EXIF, 4=Tools, 5=Debloat, 6=Settings
    private int activeTab = 0;
    private int activeTool = 0; // 0=Hash, 1=Pass, 2=Randbytes, 3=Info, 4=Split, 5=True Delete
    private boolean pgpDecryptMode = false;
    private boolean busy = false;
    private boolean progressIndeterminate = true;
    private int progressPercent = 0;

    // File states
    private Uri encInputUri; private String encInputName = ""; private long encInputSize = -1;
    private Uri encOutputUri; private String encOutputName = "";

    private Uri decInputUri; private String decInputName = ""; private long decInputSize = -1;
    private Uri decOutputUri; private String decOutputName = "";

    private Uri exifInputUri; private String exifInputName = ""; private long exifInputSize = -1;
    private Uri exifSharedUri; private String exifOutputName = "";
    private boolean exifEditMode = false;
    private AndroidTools.ExifData exifData = new AndroidTools.ExifData();
    private String exifReadReport = "";

    private Uri hashInputUri; private String hashInputName = ""; private long hashInputSize = -1;
    private Uri infoInputUri; private String infoInputName = "";
    private Uri splitInputUri; private String splitInputName = ""; private long splitInputSize = -1;
    private Uri deleteInputUri; private String deleteInputName = ""; private long deleteInputSize = -1;
    private boolean deleteOverwriteZero = true;

    private String statusText = "Ready — offline Rust engine (libffimzo.so)";
    private int statusKind = 0; // 0=neutral, 1=ok, 2=err

    // Persisted field text
    private String encPassword = "";
    private int encCipherIdx = 0;
    private String decPassword = "";
    private String pgpKey = "";
    private String pgpPassphrase = "";
    private String pgpInput = "";
    private String pgpOutput = "";
    private int hashAlgoIdx = 0;
    private String hashOutput = "";
    private String passLength = "20";
    private int passCharsetIdx = 0;
    private String passOutput = "";
    private String randBytesCount = "32";
    private int randEncodingIdx = 0;
    private String randOutput = "";
    private String infoOutput = "";
    private String splitPartSize = "5M";
    private final List<Uri> splitOutputUris = new ArrayList<>();
    private final List<String> splitOutputNames = new ArrayList<>();

    // Debloater state
    private boolean debloatScanned = false;
    private boolean rootAvailable = false;
    private final List<AndroidTools.BloatPkg> debloatItems = new ArrayList<>();

    // Active handles
    private EditText curEncPass, curDecPass, curPgpKey, curPgpPass, curPgpIn;
    private EditText curPassLen, curRandCount, curSplitSize;
    private final java.util.LinkedHashMap<String, EditText> curExifFields = new java.util.LinkedHashMap<>();
    private Spinner curExifAddSpinner;
    private Spinner curEncCipher, curHashAlgo, curPassCharset, curRandEnc;
    private CheckBox curDeleteZero;
    private ProgressBar curProgressBar;
    private TextView curStatusView;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        loadPrefs();
        applySecureFlag();
        if (appLockEnabled) {
            unlocked = false;
            renderLockScreen();
            promptUnlock();
        } else {
            render();
            handleIncomingIntent(getIntent());
        }
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (unlocked) handleIncomingIntent(intent);
    }

    @Override
    protected void onDestroy() {
        super.onDestroy();
        if (pendingClipClear != null) mainHandler.removeCallbacks(pendingClipClear);
        executor.shutdownNow();
    }

    private void loadPrefs() {
        SharedPreferences sp = getSharedPreferences(PREFS, MODE_PRIVATE);
        darkMode = sp.getBoolean("dark", true);
        secureScreen = sp.getBoolean("secure_screen", true);
        autoClearClipboard = sp.getBoolean("auto_clear_clip", true);
        appLockEnabled = sp.getBoolean("app_lock", false);
    }

    private void savePrefs() {
        getSharedPreferences(PREFS, MODE_PRIVATE).edit()
                .putBoolean("dark", darkMode)
                .putBoolean("secure_screen", secureScreen)
                .putBoolean("auto_clear_clip", autoClearClipboard)
                .putBoolean("app_lock", appLockEnabled)
                .apply();
    }

    private void applySecureFlag() {
        if (secureScreen) {
            getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        } else {
            getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }
    }

    private void renderLockScreen() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setGravity(Gravity.CENTER);
        root.setBackgroundColor(cGround());
        root.setPadding(dp(24), dp(24), dp(24), dp(24));
        root.addView(heading("ffimzo locked"));
        root.addView(spacer(8));
        root.addView(subtitle("Authenticate with biometrics or device PIN to continue."));
        root.addView(spacer(20));
        Button btn = makePrimaryButton("Unlock");
        btn.setOnClickListener(v -> promptUnlock());
        root.addView(btn);
        setContentView(root);
    }

    private void promptUnlock() {
        if (Build.VERSION.SDK_INT < 28) {
            unlocked = true;
            render();
            handleIncomingIntent(getIntent());
            return;
        }
        BiometricPrompt.Builder b = new BiometricPrompt.Builder(this)
                .setTitle("Unlock ffimzo")
                .setSubtitle("Verify your identity to access encryption tools");
        if (Build.VERSION.SDK_INT >= 30) {
            b.setAllowedAuthenticators(
                    BiometricManager.Authenticators.BIOMETRIC_STRONG
                            | BiometricManager.Authenticators.DEVICE_CREDENTIAL);
        } else {
            //noinspection deprecation
            b.setDeviceCredentialAllowed(true);
        }
        b.build().authenticate(new CancellationSignal(), getMainExecutor(),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                        unlocked = true;
                        render();
                        handleIncomingIntent(getIntent());
                    }
                    @Override
                    public void onAuthenticationError(int errorCode, CharSequence errString) {
                        Toast.makeText(MainActivity.this, "Unlock cancelled: " + errString, Toast.LENGTH_SHORT).show();
                    }
                });
    }

    private int dp(int v) {
        return (int) TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics());
    }

    private int cGround() { return darkMode ? BLUE : PAPER; }
    private int cChrome() { return darkMode ? BLUE_CHROME : 0xFFE6E6E6; }
    private int cCard() { return darkMode ? BLUE_CARD : WHITE; }
    private int cText() { return darkMode ? PAPER : BLUE; }
    private int cMuted() { return darkMode ? MUTED_DARK : MUTED_LIGHT; }
    private int cStroke() { return darkMode ? STROKE_DARK : STROKE_LIGHT; }
    private int cPrimaryBg() { return darkMode ? ACCENT : BLUE; }
    private int cPrimaryFg() { return darkMode ? BLUE : PAPER; }

    // --- Share-in from other apps ---

    private void handleIncomingIntent(Intent intent) {
        if (intent == null) return;
        String action = intent.getAction();
        if (Intent.ACTION_SEND.equals(action)) {
            Uri streamUri = intent.getParcelableExtra(Intent.EXTRA_STREAM);
            String sharedText = intent.getStringExtra(Intent.EXTRA_TEXT);
            if (streamUri != null) {
                promptForSharedFile(streamUri, intent.getType());
            } else if (sharedText != null && !sharedText.isEmpty()) {
                promptForSharedText(sharedText);
            }
        } else if (Intent.ACTION_VIEW.equals(action) && intent.getData() != null) {
            promptForSharedFile(intent.getData(), intent.getType());
        }
    }

    private void promptForSharedFile(Uri uri, String mime) {
        String name = queryDisplayName(uri);
        long size = queryDisplaySize(uri);
        boolean looksEncrypted = name.endsWith(".ffimzo") || name.endsWith(".omziff");
        boolean looksImage = (mime != null && mime.startsWith("image/"))
                || name.toLowerCase(Locale.US).matches(".*\\.(jpg|jpeg|png|webp|heic)$");
        String sizeLabel = size >= 0 ? " (" + formatBytes(size) + ")" : "";

        List<String> labels = new ArrayList<>();
        List<Integer> codes = new ArrayList<>();
        if (looksImage) {
            labels.add("Strip EXIF / metadata  (" + name + " -> clean_" + name + ")"); codes.add(3);
        }
        if (looksEncrypted) {
            labels.add("Decrypt file  (" + name + " -> " + stripContainerExt(name) + ")"); codes.add(1);
            labels.add("Inspect container header  (ffimzo info)"); codes.add(4);
        }
        labels.add("Encrypt file  (" + name + " -> " + name + ".ffimzo)"); codes.add(0);
        if (!looksEncrypted) {
            labels.add("Decrypt file  (" + name + " -> " + stripContainerExt(name) + ")"); codes.add(1);
        }
        labels.add("Compute hash  (" + name + ")"); codes.add(2);
        if (!looksImage) {
            labels.add("Strip EXIF / metadata"); codes.add(3);
        }

        new AlertDialog.Builder(this)
                .setTitle("Shared to ffimzo: " + name + sizeLabel)
                .setItems(labels.toArray(new String[0]), (dialog, which) -> {
                    int c = codes.get(which);
                    if (c == 0) {
                        encInputUri = uri; encInputName = name; encInputSize = size;
                        encOutputUri = null; encOutputName = "";
                        activeTab = 0;
                        statusText = "Ready to encrypt: " + name + " -> " + name + ".ffimzo";
                    } else if (c == 1) {
                        decInputUri = uri; decInputName = name; decInputSize = size;
                        decOutputUri = null; decOutputName = "";
                        activeTab = 1;
                        statusText = "Ready to decrypt: " + name + " -> " + stripContainerExt(name);
                    } else if (c == 2) {
                        hashInputUri = uri; hashInputName = name; hashInputSize = size;
                        hashOutput = "";
                        activeTab = 4; activeTool = 0;
                        statusText = "Ready to hash: " + name;
                    } else if (c == 3) {
                        exifInputUri = uri; exifInputName = name; exifInputSize = size;
                        exifSharedUri = null; exifOutputName = ""; exifReadReport = "";
                        activeTab = 3;
                        runExifRead();
                        return;
                    } else if (c == 4) {
                        infoInputUri = uri; infoInputName = name; infoOutput = "";
                        activeTab = 4; activeTool = 3;
                        runInfo();
                        return;
                    }
                    statusKind = 0;
                    render();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void promptForSharedText(String text) {
        String trimmed = text.trim();
        String hint = trimmed.contains("BEGIN PGP MESSAGE") ? "Detected armored PGP message"
                : trimmed.contains("BEGIN PGP PUBLIC KEY") ? "Detected PGP public key"
                : trimmed.contains("BEGIN PGP PRIVATE KEY") ? "Detected PGP private key"
                : "Shared text (" + text.length() + " chars)";

        String[] options = {
                "PGP Encrypt (as plaintext message)",
                "PGP Decrypt (as armored message)",
                "Load as PGP Public Key",
                "Load as PGP Secret Key"
        };
        new AlertDialog.Builder(this)
                .setTitle(hint)
                .setItems(options, (dialog, which) -> {
                    activeTab = 2;
                    if (which == 0) { pgpDecryptMode = false; pgpInput = text; statusText = "Loaded plaintext for PGP Encrypt."; }
                    else if (which == 1) { pgpDecryptMode = true; pgpInput = text; statusText = "Loaded armored message for PGP Decrypt."; }
                    else if (which == 2) { pgpDecryptMode = false; pgpKey = text; statusText = "Loaded PGP public key."; }
                    else { pgpDecryptMode = true; pgpKey = text; statusText = "Loaded PGP secret key."; }
                    statusKind = 0;
                    render();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    // --- Share-out ---

    private void shareText(String subject, String text) {
        Intent send = new Intent(Intent.ACTION_SEND);
        send.setType("text/plain");
        send.putExtra(Intent.EXTRA_SUBJECT, subject);
        send.putExtra(Intent.EXTRA_TEXT, text);
        startActivity(Intent.createChooser(send, "Share " + subject));
    }

    private void shareFileUri(Uri uri, String displayName, String mimeType) {
        if (uri == null) {
            setStatus("No output file to share yet.", 2);
            return;
        }
        Intent send = new Intent(Intent.ACTION_SEND);
        send.setType(mimeType);
        send.putExtra(Intent.EXTRA_STREAM, uri);
        send.putExtra(Intent.EXTRA_SUBJECT, displayName);
        send.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        send.setClipData(ClipData.newRawUri(displayName, uri));
        startActivity(Intent.createChooser(send, "Share " + displayName));
    }

    private void saveActiveInputs() {
        if (curEncPass != null) encPassword = curEncPass.getText().toString();
        if (curEncCipher != null) encCipherIdx = curEncCipher.getSelectedItemPosition();
        if (curDecPass != null) decPassword = curDecPass.getText().toString();
        if (curPgpKey != null) pgpKey = curPgpKey.getText().toString();
        if (curPgpPass != null) pgpPassphrase = curPgpPass.getText().toString();
        if (curPgpIn != null) pgpInput = curPgpIn.getText().toString();
        if (curHashAlgo != null) hashAlgoIdx = curHashAlgo.getSelectedItemPosition();
        if (curPassLen != null) passLength = curPassLen.getText().toString();
        if (curPassCharset != null) passCharsetIdx = curPassCharset.getSelectedItemPosition();
        if (curRandCount != null) randBytesCount = curRandCount.getText().toString();
        if (curRandEnc != null) randEncodingIdx = curRandEnc.getSelectedItemPosition();
        if (curSplitSize != null) splitPartSize = curSplitSize.getText().toString();
        if (curDeleteZero != null) deleteOverwriteZero = curDeleteZero.isChecked();
        for (java.util.Map.Entry<String, EditText> e : curExifFields.entrySet()) {
            exifData.tags.put(e.getKey(), e.getValue().getText().toString());
        }
    }

    private void clearHandles() {
        curEncPass = curDecPass = curPgpKey = curPgpPass = curPgpIn = null;
        curPassLen = curRandCount = curSplitSize = null;
        curExifFields.clear();
        curExifAddSpinner = null;
        curEncCipher = curHashAlgo = curPassCharset = curRandEnc = null;
        curDeleteZero = null;
        curProgressBar = null;
        curStatusView = null;
    }

    private void render() {
        saveActiveInputs();
        clearHandles();

        Window w = getWindow();
        w.setStatusBarColor(cChrome());
        w.setNavigationBarColor(cGround());

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(cGround());

        // Top bar
        LinearLayout topBar = new LinearLayout(this);
        topBar.setOrientation(LinearLayout.HORIZONTAL);
        topBar.setGravity(Gravity.CENTER_VERTICAL);
        topBar.setBackgroundColor(cChrome());
        topBar.setPadding(dp(16), dp(10), dp(16), dp(10));

        TextView brand = new TextView(this);
        brand.setText("ffimzo");
        brand.setTextColor(cText());
        brand.setTextSize(22);
        brand.setTypeface(Typeface.DEFAULT_BOLD);
        topBar.addView(brand, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        Button themeBtn = makeSecondaryButton(darkMode ? "Light" : "Dark");
        themeBtn.setOnClickListener(v -> { darkMode = !darkMode; savePrefs(); render(); });
        topBar.addView(themeBtn);
        root.addView(topBar);

        // Scrollable horizontal nav bar
        HorizontalScrollView tabScroll = new HorizontalScrollView(this);
        tabScroll.setHorizontalScrollBarEnabled(false);
        tabScroll.setBackgroundColor(cChrome());
        LinearLayout tabs = new LinearLayout(this);
        tabs.setOrientation(LinearLayout.HORIZONTAL);
        tabs.setPadding(dp(8), 0, dp(8), dp(8));
        String[] labels = {"Encrypt", "Decrypt", "PGP", "EXIF", "Tools", "Debloat", "Settings"};
        for (int i = 0; i < labels.length; i++) {
            final int idx = i;
            Button tab = new Button(this);
            tab.setAllCaps(false);
            tab.setText(labels[i]);
            tab.setTextSize(13);
            tab.setPadding(dp(12), dp(8), dp(12), dp(8));
            boolean sel = (idx == activeTab);
            tab.setTextColor(sel ? cPrimaryFg() : cText());
            tab.setBackground(boxDrawable(sel ? cPrimaryBg() : 0x00000000, sel ? 0 : cStroke(), 4));
            tab.setOnClickListener(v -> {
                if (activeTab != idx) {
                    activeTab = idx;
                    render();
                }
            });
            LinearLayout.LayoutParams tlp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            tlp.setMargins(dp(3), 0, dp(3), 0);
            tabs.addView(tab, tlp);
        }
        tabScroll.addView(tabs);
        root.addView(tabScroll);

        View divider = new View(this);
        divider.setBackgroundColor(cStroke());
        root.addView(divider, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));

        // Content scroll
        ScrollView scroll = new ScrollView(this);
        LinearLayout body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        body.setPadding(dp(16), dp(16), dp(16), dp(24));

        switch (activeTab) {
            case 0: buildEncryptPane(body); break;
            case 1: buildDecryptPane(body); break;
            case 2: buildPgpPane(body); break;
            case 3: buildExifPane(body); break;
            case 4: buildToolsPane(body); break;
            case 5: buildDebloatPane(body); break;
            case 6: buildSettingsPane(body); break;
        }

        // Progress bar + Status banner
        body.addView(spacer(16));
        LinearLayout statusBox = new LinearLayout(this);
        statusBox.setOrientation(LinearLayout.VERTICAL);
        statusBox.setPadding(dp(12), dp(10), dp(12), dp(10));
        if (statusKind == 2) {
            statusBox.setBackground(boxDrawable(darkMode ? ERR_FILL_DARK : WHITE, ERR_TEXT_LIGHT, 4));
        } else if (statusKind == 1) {
            statusBox.setBackground(boxDrawable(cCard(), darkMode ? GREEN_DARK : GREEN_LIGHT, 4));
        } else {
            statusBox.setBackground(boxDrawable(0x00000000, cStroke(), 4));
        }

        curProgressBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        curProgressBar.setMax(100);
        curProgressBar.setIndeterminate(progressIndeterminate);
        curProgressBar.setProgress(progressPercent);
        ColorStateList barTint = ColorStateList.valueOf(cPrimaryBg());
        curProgressBar.setProgressTintList(barTint);
        curProgressBar.setIndeterminateTintList(barTint);
        curProgressBar.setProgressBackgroundTintList(ColorStateList.valueOf(cStroke()));
        curProgressBar.setVisibility(busy ? View.VISIBLE : View.GONE);
        LinearLayout.LayoutParams pbLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(10));
        pbLp.setMargins(0, 0, 0, dp(6));
        statusBox.addView(curProgressBar, pbLp);

        curStatusView = new TextView(this);
        curStatusView.setText(statusText);
        curStatusView.setTextSize(13);
        curStatusView.setTypeface(Typeface.MONOSPACE);
        curStatusView.setTextColor(statusKind == 2 ? (darkMode ? PAPER : ERR_TEXT_LIGHT)
                : statusKind == 1 ? (darkMode ? GREEN_DARK : GREEN_LIGHT) : cMuted());
        statusBox.addView(curStatusView);
        body.addView(statusBox);

        scroll.addView(body);
        root.addView(scroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        setContentView(root);
    }

    // --- 0. Encrypt ---

    private void buildEncryptPane(LinearLayout body) {
        body.addView(heading("Encrypt file"));
        body.addView(subtitle("Authenticated OMZIFF v1 container (AES-256-GCM or XChaCha20-Poly1305, Argon2id)."));
        body.addView(spacer(12));

        LinearLayout card = makeGroupCard();
        card.addView(label("File In -> Out"));
        String inDesc = encInputUri == null ? "No input selected"
                : encInputName + (encInputSize >= 0 ? " (" + formatBytes(encInputSize) + ")" : "");
        String outDesc = encOutputUri != null ? "Saved: " + encOutputName
                : (encInputUri == null ? "Output: <input>.ffimzo" : "Output: " + encInputName + ".ffimzo");
        card.addView(monoLine("In:  " + inDesc + "\nOut: " + outDesc));
        card.addView(spacer(8));
        Button pickBtn = makeSecondaryButton("Pick input file");
        pickBtn.setOnClickListener(v -> openFilePicker(REQ_ENC_IN, "*/*"));
        card.addView(pickBtn);

        card.addView(spacer(12));
        card.addView(label("Cipher"));
        curEncCipher = makeSpinner(new String[]{"aes256gcm", "xchacha20poly1305"}, encCipherIdx);
        card.addView(curEncCipher);

        card.addView(spacer(12));
        card.addView(label("Password"));
        curEncPass = makeEditText(encPassword, "Enter encryption password", true, false);
        card.addView(curEncPass);
        body.addView(card);

        body.addView(spacer(14));
        Button runBtn = makePrimaryButton(busy ? "Encrypting..." : "Encrypt & save as...");
        runBtn.setEnabled(!busy);
        runBtn.setOnClickListener(v -> {
            saveActiveInputs();
            if (encInputUri == null) { setStatus("Select an input file first.", 2); return; }
            if (encPassword.isEmpty()) { setStatus("Password cannot be empty.", 2); return; }
            createFilePicker(REQ_ENC_OUT, encInputName.isEmpty() ? "encrypted.ffimzo" : encInputName + ".ffimzo", "application/octet-stream");
        });
        body.addView(runBtn);

        if (encOutputUri != null) {
            body.addView(spacer(10));
            Button shareBtn = makeSecondaryButton("Share encrypted file (" + encOutputName + ")");
            shareBtn.setOnClickListener(v -> shareFileUri(encOutputUri, encOutputName, "application/octet-stream"));
            body.addView(shareBtn);
        }
    }

    // --- 1. Decrypt ---

    private void buildDecryptPane(LinearLayout body) {
        body.addView(heading("Decrypt file"));
        body.addView(subtitle("Verify and decrypt an OMZIFF v1 (.ffimzo / .omziff) container."));
        body.addView(spacer(12));

        LinearLayout card = makeGroupCard();
        card.addView(label("File In -> Out"));
        String inDesc = decInputUri == null ? "No container selected"
                : decInputName + (decInputSize >= 0 ? " (" + formatBytes(decInputSize) + ")" : "");
        String outDesc = decOutputUri != null ? "Saved: " + decOutputName
                : (decInputUri == null ? "Output: <original filename>" : "Output: " + stripContainerExt(decInputName));
        card.addView(monoLine("In:  " + inDesc + "\nOut: " + outDesc));
        card.addView(spacer(8));
        Button pickBtn = makeSecondaryButton("Pick .ffimzo file");
        pickBtn.setOnClickListener(v -> openFilePicker(REQ_DEC_IN, "*/*"));
        card.addView(pickBtn);

        card.addView(spacer(12));
        card.addView(label("Password"));
        curDecPass = makeEditText(decPassword, "Enter container password", true, false);
        card.addView(curDecPass);
        body.addView(card);

        body.addView(spacer(14));
        Button runBtn = makePrimaryButton(busy ? "Decrypting..." : "Decrypt & save as...");
        runBtn.setEnabled(!busy);
        runBtn.setOnClickListener(v -> {
            saveActiveInputs();
            if (decInputUri == null) { setStatus("Select an encrypted file first.", 2); return; }
            if (decPassword.isEmpty()) { setStatus("Password cannot be empty.", 2); return; }
            createFilePicker(REQ_DEC_OUT, stripContainerExt(decInputName), "application/octet-stream");
        });
        body.addView(runBtn);

        if (decOutputUri != null) {
            body.addView(spacer(10));
            Button shareBtn = makeSecondaryButton("Share decrypted file (" + decOutputName + ")");
            shareBtn.setOnClickListener(v -> shareFileUri(decOutputUri, decOutputName, "application/octet-stream"));
            body.addView(shareBtn);
        }
    }

    // --- 2. PGP ---

    private void buildPgpPane(LinearLayout body) {
        body.addView(heading("PGP text"));
        body.addView(subtitle("Offline OpenPGP armored text transform (no network, no key store)."));
        body.addView(spacer(10));

        LinearLayout modeRow = new LinearLayout(this);
        modeRow.setOrientation(LinearLayout.HORIZONTAL);
        Button encMode = makeToggleButton("Encrypt", !pgpDecryptMode);
        encMode.setOnClickListener(v -> { pgpDecryptMode = false; render(); });
        Button decMode = makeToggleButton("Decrypt", pgpDecryptMode);
        decMode.setOnClickListener(v -> { pgpDecryptMode = true; render(); });
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(0, 0, dp(6), 0);
        modeRow.addView(encMode, lp);
        modeRow.addView(decMode, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        body.addView(modeRow);
        body.addView(spacer(10));

        LinearLayout card = makeGroupCard();
        card.addView(label(pgpDecryptMode ? "Secret key (ASCII-armored)" : "Recipient public key (ASCII-armored)"));
        curPgpKey = makeEditText(pgpKey,
                pgpDecryptMode ? "-----BEGIN PGP PRIVATE KEY BLOCK-----" : "-----BEGIN PGP PUBLIC KEY BLOCK-----",
                false, true);
        card.addView(curPgpKey);
        if (pgpDecryptMode) {
            card.addView(spacer(10));
            card.addView(label("Key passphrase (optional)"));
            curPgpPass = makeEditText(pgpPassphrase, "Leave blank if key is unprotected", true, false);
            card.addView(curPgpPass);
        }
        card.addView(spacer(10));
        card.addView(label(pgpDecryptMode ? "Armored message" : "Plaintext message"));
        curPgpIn = makeEditText(pgpInput,
                pgpDecryptMode ? "-----BEGIN PGP MESSAGE-----" : "Paste text to encrypt",
                false, true);
        card.addView(curPgpIn);
        body.addView(card);

        body.addView(spacer(12));
        Button runBtn = makePrimaryButton(busy ? "Working..." : (pgpDecryptMode ? "Decrypt PGP" : "Encrypt PGP"));
        runBtn.setEnabled(!busy);
        runBtn.setOnClickListener(v -> runPgp());
        body.addView(runBtn);

        if (!pgpOutput.isEmpty()) {
            body.addView(spacer(12));
            LinearLayout outCard = makeGroupCard();
            outCard.addView(label("Output"));
            outCard.addView(monoLine(pgpOutput));
            outCard.addView(spacer(8));
            outCard.addView(makeActionPair(
                    "Copy", () -> copyText("ffimzo PGP output", pgpOutput),
                    "Share", () -> shareText(pgpDecryptMode ? "PGP decrypted text" : "PGP armored message", pgpOutput)
            ));
            body.addView(outCard);
        }
    }

    // --- 3. EXIF / Metadata Inspector, Editor & Stripper ---

    private void buildExifPane(LinearLayout body) {
        body.addView(heading("Photo EXIF"));
        body.addView(subtitle("Inspect, edit/write, or losslessly strip EXIF/GPS/XMP metadata offline."));
        body.addView(spacer(10));

        LinearLayout modeRow = new LinearLayout(this);
        modeRow.setOrientation(LinearLayout.HORIZONTAL);
        Button stripModeBtn = makeToggleButton("Strip all", !exifEditMode);
        stripModeBtn.setOnClickListener(v -> { exifEditMode = false; render(); });
        Button editModeBtn = makeToggleButton("Read & Edit", exifEditMode);
        editModeBtn.setOnClickListener(v -> { exifEditMode = true; render(); });
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(0, 0, dp(6), 0);
        modeRow.addView(stripModeBtn, lp);
        modeRow.addView(editModeBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        body.addView(modeRow);
        body.addView(spacer(10));

        LinearLayout card = makeGroupCard();
        card.addView(label("Image In -> Out"));
        String inDesc = exifInputUri == null ? "No image selected (or share a photo to ffimzo)"
                : exifInputName + (exifInputSize >= 0 ? " (" + formatBytes(exifInputSize) + ")" : "");
        String outPrefix = exifEditMode ? "edited_" : "clean_";
        String outDesc = exifSharedUri != null ? "Ready: " + exifOutputName
                : (exifInputUri == null ? "Output: " + outPrefix + "<photo>" : "Output: " + outPrefix + exifInputName);
        card.addView(monoLine("In:  " + inDesc + "\nOut: " + outDesc));
        card.addView(spacer(8));
        card.addView(makeActionPair(
                "Pick photo", () -> openFilePicker(REQ_EXIF_IN, "image/*"),
                "Read EXIF", this::runExifRead
        ));
        body.addView(card);

        if (!exifReadReport.isEmpty()) {
            body.addView(spacer(10));
            LinearLayout readCard = makeGroupCard();
            readCard.addView(label("Current EXIF metadata"));
            readCard.addView(monoLine(exifReadReport));
            readCard.addView(spacer(8));
            readCard.addView(makeActionPair(
                    "Copy report", () -> copyText("EXIF metadata", exifReadReport),
                    "Share report", () -> shareText("EXIF metadata (" + exifInputName + ")", exifReadReport)
            ));
            body.addView(readCard);
        }

        if (!exifEditMode) {
            body.addView(spacer(14));
            Button stripShareBtn = makePrimaryButton(busy ? "Stripping metadata..." : "Strip metadata & share");
            stripShareBtn.setEnabled(!busy);
            stripShareBtn.setOnClickListener(v -> {
                if (exifInputUri == null) { setStatus("Pick or share a photo first.", 2); return; }
                runExifStrip(null, true);
            });
            body.addView(stripShareBtn);

            body.addView(spacer(8));
            Button stripSaveBtn = makeSecondaryButton("Strip metadata & save to device...");
            stripSaveBtn.setEnabled(!busy);
            stripSaveBtn.setOnClickListener(v -> {
                if (exifInputUri == null) { setStatus("Pick or share a photo first.", 2); return; }
                String outName = "clean_" + (exifInputName.isEmpty() ? "photo.jpg" : exifInputName);
                createFilePicker(REQ_EXIF_OUT, outName, "image/*");
            });
            body.addView(stripSaveBtn);
        } else {
            body.addView(spacer(12));
            LinearLayout editCard = makeGroupCard();
            editCard.addView(label("All EXIF tags (" + exifData.tags.size() + " loaded — leave blank to clear)"));

            // Ensure common editable tags are always easy to add via dropdown
            List<String> allTags = AndroidTools.allStandardExifTags();
            String[] addChoices = allTags.toArray(new String[0]);
            editCard.addView(spacer(6));
            curExifAddSpinner = makeSpinner(addChoices, 0);
            editCard.addView(curExifAddSpinner);
            editCard.addView(spacer(6));
            Button addTagBtn = makeSecondaryButton("+ Add selected EXIF tag to editor");
            addTagBtn.setOnClickListener(v -> {
                saveActiveInputs();
                if (curExifAddSpinner != null) {
                    String chosen = (String) curExifAddSpinner.getSelectedItem();
                    if (chosen != null && !exifData.tags.containsKey(chosen)) {
                        exifData.tags.put(chosen, "");
                    }
                    render();
                }
            });
            editCard.addView(addTagBtn);

            if (exifData.tags.isEmpty()) {
                editCard.addView(spacer(10));
                editCard.addView(subtitle("No EXIF tags in this photo yet. Use '+ Add selected EXIF tag' above to write any tag."));
            } else {
                for (java.util.Map.Entry<String, String> entry : exifData.tags.entrySet()) {
                    String key = entry.getKey();
                    String val = entry.getValue() == null ? "" : entry.getValue();
                    editCard.addView(spacer(10));
                    editCard.addView(label(key));
                    EditText field = makeEditText(val, "Empty clears " + key, false, false);
                    curExifFields.put(key, field);
                    editCard.addView(field);
                }
            }
            body.addView(editCard);

            body.addView(spacer(14));
            Button writeShareBtn = makePrimaryButton(busy ? "Writing EXIF..." : "Write EXIF & share");
            writeShareBtn.setEnabled(!busy);
            writeShareBtn.setOnClickListener(v -> {
                saveActiveInputs();
                if (exifInputUri == null) { setStatus("Pick or share a photo first.", 2); return; }
                runExifWrite(null, true);
            });
            body.addView(writeShareBtn);

            body.addView(spacer(8));
            Button writeSaveBtn = makeSecondaryButton("Write EXIF & save to device...");
            writeSaveBtn.setEnabled(!busy);
            writeSaveBtn.setOnClickListener(v -> {
                saveActiveInputs();
                if (exifInputUri == null) { setStatus("Pick or share a photo first.", 2); return; }
                String outName = "edited_" + (exifInputName.isEmpty() ? "photo.jpg" : exifInputName);
                createFilePicker(REQ_EXIF_WRITE_OUT, outName, "image/*");
            });
            body.addView(writeSaveBtn);
        }

        if (exifSharedUri != null) {
            body.addView(spacer(8));
            Button reShareBtn = makeSecondaryButton("Share output photo (" + exifOutputName + ")");
            reShareBtn.setOnClickListener(v -> shareFileUri(exifSharedUri, exifOutputName, "image/*"));
            body.addView(reShareBtn);
        }
    }

    // --- 4. Tools (Hash, Pass, Randbytes, Info, Split, True Delete) ---

    private void buildToolsPane(LinearLayout body) {
        body.addView(heading("Tools"));
        body.addView(spacer(8));

        HorizontalScrollView subScroll = new HorizontalScrollView(this);
        subScroll.setHorizontalScrollBarEnabled(false);
        LinearLayout subRow = new LinearLayout(this);
        subRow.setOrientation(LinearLayout.HORIZONTAL);
        String[] subNames = {"Hash", "Pass", "Randbytes", "Info", "Split", "True Delete"};
        for (int i = 0; i < subNames.length; i++) {
            final int idx = i;
            Button b = makeToggleButton(subNames[i], activeTool == idx);
            b.setOnClickListener(v -> { activeTool = idx; render(); });
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            lp.setMargins(0, 0, dp(6), 0);
            subRow.addView(b, lp);
        }
        subScroll.addView(subRow);
        body.addView(subScroll);
        body.addView(spacer(12));

        switch (activeTool) {
            case 0: buildHashSub(body); break;
            case 1: buildPassSub(body); break;
            case 2: buildRandSub(body); break;
            case 3: buildInfoSub(body); break;
            case 4: buildSplitSub(body); break;
            case 5: buildTrueDeleteSub(body); break;
        }
    }

    private void buildHashSub(LinearLayout body) {
        LinearLayout card = makeGroupCard();
        card.addView(label("Input file"));
        card.addView(monoLine(hashInputUri == null ? "No file selected"
                : hashInputName + (hashInputSize >= 0 ? " (" + formatBytes(hashInputSize) + ")" : "")));
        card.addView(spacer(8));
        Button pickBtn = makeSecondaryButton("Pick file");
        pickBtn.setOnClickListener(v -> openFilePicker(REQ_HASH_IN, "*/*"));
        card.addView(pickBtn);
        card.addView(spacer(12));
        card.addView(label("Algorithm"));
        curHashAlgo = makeSpinner(new String[]{"sha256", "sha512", "blake3"}, hashAlgoIdx);
        card.addView(curHashAlgo);
        body.addView(card);

        body.addView(spacer(12));
        Button runBtn = makePrimaryButton(busy ? "Hashing..." : "Compute digest");
        runBtn.setEnabled(!busy);
        runBtn.setOnClickListener(v -> runHash());
        body.addView(runBtn);

        if (!hashOutput.isEmpty()) {
            body.addView(spacer(12));
            LinearLayout outCard = makeGroupCard();
            outCard.addView(label("Digest"));
            outCard.addView(monoLine(hashOutput));
            outCard.addView(spacer(8));
            outCard.addView(makeActionPair(
                    "Copy", () -> copyText("ffimzo digest", hashOutput),
                    "Share", () -> shareText("File digest (" + hashInputName + ")", hashInputName + "\n" + hashOutput)));
            body.addView(outCard);
        }
    }

    private void buildPassSub(LinearLayout body) {
        LinearLayout card = makeGroupCard();
        card.addView(label("Length"));
        curPassLen = makeEditText(passLength, "20", false, false);
        curPassLen.setInputType(InputType.TYPE_CLASS_NUMBER);
        card.addView(curPassLen);
        card.addView(spacer(12));
        card.addView(label("Charset"));
        curPassCharset = makeSpinner(
                new String[]{"alnum-symbols", "alnum", "alpha", "hex", "numeric", "full"}, passCharsetIdx);
        card.addView(curPassCharset);
        body.addView(card);

        body.addView(spacer(12));
        Button runBtn = makePrimaryButton(busy ? "Generating..." : "Generate password");
        runBtn.setEnabled(!busy);
        runBtn.setOnClickListener(v -> runGenpass());
        body.addView(runBtn);

        if (!passOutput.isEmpty()) {
            body.addView(spacer(12));
            LinearLayout outCard = makeGroupCard();
            outCard.addView(label("Generated"));
            outCard.addView(monoLine(passOutput));
            outCard.addView(spacer(8));
            outCard.addView(makeActionPair(
                    "Copy", () -> copyText("ffimzo password", passOutput),
                    "Share", () -> shareText("Generated password", passOutput)));
            body.addView(outCard);
        }
    }

    private void buildRandSub(LinearLayout body) {
        LinearLayout card = makeGroupCard();
        card.addView(label("Byte count (1..4096)"));
        curRandCount = makeEditText(randBytesCount, "32", false, false);
        curRandCount.setInputType(InputType.TYPE_CLASS_NUMBER);
        card.addView(curRandCount);
        card.addView(spacer(12));
        card.addView(label("Encoding"));
        curRandEnc = makeSpinner(new String[]{"hex", "base64"}, randEncodingIdx);
        card.addView(curRandEnc);
        body.addView(card);

        body.addView(spacer(12));
        Button runBtn = makePrimaryButton(busy ? "Generating..." : "Generate random bytes");
        runBtn.setEnabled(!busy);
        runBtn.setOnClickListener(v -> runRandbytes());
        body.addView(runBtn);

        if (!randOutput.isEmpty()) {
            body.addView(spacer(12));
            LinearLayout outCard = makeGroupCard();
            outCard.addView(label("Output"));
            outCard.addView(monoLine(randOutput));
            outCard.addView(spacer(8));
            outCard.addView(makeActionPair(
                    "Copy", () -> copyText("ffimzo randbytes", randOutput),
                    "Share", () -> shareText("Random bytes", randOutput)));
            body.addView(outCard);
        }
    }

    private void buildInfoSub(LinearLayout body) {
        LinearLayout card = makeGroupCard();
        card.addView(label("Container file (.ffimzo / .omziff)"));
        card.addView(monoLine(infoInputUri == null ? "No container selected" : infoInputName));
        card.addView(spacer(8));
        Button pickBtn = makeSecondaryButton("Pick container");
        pickBtn.setOnClickListener(v -> openFilePicker(REQ_INFO_IN, "*/*"));
        card.addView(pickBtn);
        body.addView(card);

        body.addView(spacer(12));
        Button runBtn = makePrimaryButton(busy ? "Inspecting..." : "Inspect header");
        runBtn.setEnabled(!busy);
        runBtn.setOnClickListener(v -> runInfo());
        body.addView(runBtn);

        if (!infoOutput.isEmpty()) {
            body.addView(spacer(12));
            LinearLayout outCard = makeGroupCard();
            outCard.addView(label("Header metadata"));
            outCard.addView(monoLine(infoOutput));
            outCard.addView(spacer(8));
            outCard.addView(makeActionPair(
                    "Copy", () -> copyText("ffimzo info", infoOutput),
                    "Share", () -> shareText("Container info (" + infoInputName + ")", infoOutput)));
            body.addView(outCard);
        }
    }

    private void buildSplitSub(LinearLayout body) {
        LinearLayout card = makeGroupCard();
        card.addView(label("File to split into hash-verified parts"));
        card.addView(monoLine(splitInputUri == null ? "No file selected"
                : splitInputName + (splitInputSize >= 0 ? " (" + formatBytes(splitInputSize) + ")" : "")));
        card.addView(spacer(8));
        Button pickBtn = makeSecondaryButton("Pick file");
        pickBtn.setOnClickListener(v -> openFilePicker(REQ_SPLIT_IN, "*/*"));
        card.addView(pickBtn);
        card.addView(spacer(12));
        card.addView(label("Part size (e.g. 5M, 10M, 512K)"));
        curSplitSize = makeEditText(splitPartSize, "5M", false, false);
        card.addView(curSplitSize);
        body.addView(card);

        body.addView(spacer(12));
        Button runBtn = makePrimaryButton(busy ? "Splitting..." : "Split file");
        runBtn.setEnabled(!busy);
        runBtn.setOnClickListener(v -> runSplit());
        body.addView(runBtn);

        if (!splitOutputUris.isEmpty()) {
            body.addView(spacer(12));
            LinearLayout outCard = makeGroupCard();
            outCard.addView(label("Generated parts (" + splitOutputUris.size() + " files)"));
            for (int i = 0; i < splitOutputUris.size(); i++) {
                final Uri u = splitOutputUris.get(i);
                final String n = splitOutputNames.get(i);
                Button sb = makeSecondaryButton("Share " + n);
                sb.setOnClickListener(v -> shareFileUri(u, n, "application/octet-stream"));
                outCard.addView(sb);
                if (i + 1 < splitOutputUris.size()) outCard.addView(spacer(6));
            }
            body.addView(outCard);
        }
    }

    private void buildTrueDeleteSub(LinearLayout body) {
        body.addView(subtitle("Permanently deletes a file via Android's Storage Access Framework (DocumentsContract.deleteDocument), bypassing Trash/Recycle Bin. Logical deletion only — flash/SSD wear-levelling can retain blocks."));
        body.addView(spacer(10));

        LinearLayout card = makeGroupCard();
        card.addView(label("Target file (via Android file browser)"));
        String desc = deleteInputUri == null ? "No file selected"
                : deleteInputName + (deleteInputSize >= 0 ? " (" + formatBytes(deleteInputSize) + ")" : "");
        card.addView(monoLine(desc));
        card.addView(spacer(8));
        Button pickBtn = makeSecondaryButton("Browse file to permanently delete");
        pickBtn.setOnClickListener(v -> openFilePicker(REQ_DELETE_IN, "*/*"));
        card.addView(pickBtn);

        card.addView(spacer(10));
        curDeleteZero = new CheckBox(this);
        curDeleteZero.setText("Best-effort overwrite with zeros before deleting");
        curDeleteZero.setTextColor(cText());
        curDeleteZero.setChecked(deleteOverwriteZero);
        curDeleteZero.setButtonTintList(ColorStateList.valueOf(cPrimaryBg()));
        card.addView(curDeleteZero);
        body.addView(card);

        body.addView(spacer(14));
        Button delBtn = new Button(this);
        delBtn.setAllCaps(false);
        delBtn.setText(busy ? "Deleting..." : "True Delete (bypass Trash)");
        delBtn.setTextSize(15);
        delBtn.setTypeface(Typeface.DEFAULT_BOLD);
        delBtn.setTextColor(PAPER);
        delBtn.setBackground(boxDrawable(ERR_FILL_DARK, 0, 4));
        delBtn.setPadding(dp(16), dp(12), dp(16), dp(12));
        delBtn.setEnabled(!busy);
        delBtn.setOnClickListener(v -> confirmTrueDelete());
        body.addView(delBtn);
    }

    // --- 5. Debloater (UAD-ng Recommended safe list via root su + ADB export) ---

    private void buildDebloatPane(LinearLayout body) {
        body.addView(heading("Debloater (UAD-ng safe list)"));
        body.addView(subtitle("Curated UAD-ng Recommended-tier bloatware only. Uses root (su) for reversible per-user removal, or exports exact ADB commands if unrooted."));
        body.addView(spacer(12));

        Button scanBtn = makePrimaryButton(busy ? "Scanning..." : "Scan installed bloatware");
        scanBtn.setEnabled(!busy);
        scanBtn.setOnClickListener(v -> runDebloatScan());
        body.addView(scanBtn);

        if (debloatScanned) {
            body.addView(spacer(10));
            body.addView(monoLine(rootAvailable
                    ? "Root (su) detected — one-tap remove & restore enabled."
                    : "Root (su) not available — showing UAD-ng list with ADB command copy."));
            body.addView(spacer(10));

            for (AndroidTools.BloatPkg item : debloatItems) {
                LinearLayout row = makeGroupCard();
                TextView title = new TextView(this);
                title.setText(item.label + (rootAvailable ? (item.installed ? "  [INSTALLED]" : "  [REMOVED]") : ""));
                title.setTextColor(cText());
                title.setTextSize(15);
                title.setTypeface(Typeface.DEFAULT_BOLD);
                row.addView(title);

                TextView meta = new TextView(this);
                meta.setText(item.pkg + " — " + item.note);
                meta.setTextColor(cMuted());
                meta.setTextSize(12);
                meta.setTypeface(Typeface.MONOSPACE);
                row.addView(meta);
                row.addView(spacer(8));

                if (rootAvailable) {
                    if (item.installed) {
                        Button rmBtn = makeSecondaryButton("Remove for user 0");
                        rmBtn.setEnabled(!busy);
                        rmBtn.setOnClickListener(v -> confirmDebloatAction(item, true));
                        row.addView(rmBtn);
                    } else {
                        Button resBtn = makeSecondaryButton("Restore package");
                        resBtn.setEnabled(!busy);
                        resBtn.setOnClickListener(v -> confirmDebloatAction(item, false));
                        row.addView(resBtn);
                    }
                } else {
                    String adbCmd = "adb shell pm uninstall -k --user 0 " + item.pkg;
                    row.addView(makeActionPair(
                            "Copy ADB cmd", () -> copyText("ADB debloat", adbCmd),
                            "Share", () -> shareText("ADB debloat command", adbCmd)));
                }
                body.addView(row);
                body.addView(spacer(8));
            }
        }
    }

    // --- 6. Settings (Privacy Hardening + App Lock) ---

    private void buildSettingsPane(LinearLayout body) {
        body.addView(heading("Privacy & settings"));
        body.addView(subtitle("Stored locally on device. Zero network permissions."));
        body.addView(spacer(12));

        LinearLayout card = makeGroupCard();
        card.addView(makeSettingSwitch("Dark mode (Nous ultramarine)", darkMode, checked -> {
            darkMode = checked;
            savePrefs();
            render();
        }));
        card.addView(spacer(12));
        card.addView(makeSettingSwitch("Block screenshots & recents preview (FLAG_SECURE)", secureScreen, checked -> {
            secureScreen = checked;
            applySecureFlag();
            savePrefs();
            setStatus(checked ? "Screenshots blocked (FLAG_SECURE)." : "Screenshots allowed.", 1);
        }));
        card.addView(spacer(12));
        card.addView(makeSettingSwitch("Auto-clear clipboard after 45 seconds", autoClearClipboard, checked -> {
            autoClearClipboard = checked;
            savePrefs();
            setStatus(checked ? "Clipboard auto-clear enabled (45s)." : "Clipboard auto-clear disabled.", 1);
        }));
        card.addView(spacer(12));
        card.addView(makeSettingSwitch("Biometric / Device PIN lock on launch", appLockEnabled, checked -> {
            appLockEnabled = checked;
            savePrefs();
            setStatus(checked ? "App lock enabled for next launch." : "App lock disabled.", 1);
        }));
        body.addView(card);
    }

    private LinearLayout makeSettingSwitch(String title, boolean initial, OnToggle cb) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        TextView tv = new TextView(this);
        tv.setText(title);
        tv.setTextColor(cText());
        tv.setTextSize(14);
        row.addView(tv, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        Switch sw = new Switch(this);
        sw.setChecked(initial);
        sw.setOnCheckedChangeListener((b, isChecked) -> cb.onToggle(isChecked));
        row.addView(sw);
        return row;
    }

    private interface OnToggle { void onToggle(boolean checked); }

    private LinearLayout makeActionPair(String leftLabel, Runnable leftAction, String rightLabel, Runnable rightAction) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        Button leftBtn = makeSecondaryButton(leftLabel);
        leftBtn.setOnClickListener(v -> leftAction.run());
        Button rightBtn = makeSecondaryButton(rightLabel);
        rightBtn.setOnClickListener(v -> rightAction.run());
        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp1.setMargins(0, 0, dp(6), 0);
        row.addView(leftBtn, lp1);
        row.addView(rightBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        return row;
    }

    // --- File pickers ---

    private void openFilePicker(int reqCode, String mime) {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType(mime);
        intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_GRANT_WRITE_URI_PERMISSION);
        startActivityForResult(intent, reqCode);
    }

    private void createFilePicker(int reqCode, String suggestedName, String mime) {
        Intent intent = new Intent(Intent.ACTION_CREATE_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType(mime);
        intent.putExtra(Intent.EXTRA_TITLE, suggestedName);
        startActivityForResult(intent, reqCode);
    }

    @Override
    protected void onActivityResult(int reqCode, int resultCode, Intent data) {
        super.onActivityResult(reqCode, resultCode, data);
        if (resultCode != RESULT_OK || data == null || data.getData() == null) return;
        Uri uri = data.getData();
        switch (reqCode) {
            case REQ_ENC_IN:
                encInputUri = uri; encInputName = queryDisplayName(uri); encInputSize = queryDisplaySize(uri);
                encOutputUri = null; encOutputName = ""; render(); break;
            case REQ_ENC_OUT:
                runFileCrypto(true, encInputUri, encInputSize, uri, queryDisplayName(uri), encPassword,
                        encCipherIdx == 1 ? "xchacha20poly1305" : "aes256gcm"); break;
            case REQ_DEC_IN:
                decInputUri = uri; decInputName = queryDisplayName(uri); decInputSize = queryDisplaySize(uri);
                decOutputUri = null; decOutputName = ""; render(); break;
            case REQ_DEC_OUT:
                runFileCrypto(false, decInputUri, decInputSize, uri, queryDisplayName(uri), decPassword, null); break;
            case REQ_HASH_IN:
                hashInputUri = uri; hashInputName = queryDisplayName(uri); hashInputSize = queryDisplaySize(uri);
                hashOutput = ""; render(); break;
            case REQ_EXIF_IN:
                exifInputUri = uri; exifInputName = queryDisplayName(uri); exifInputSize = queryDisplaySize(uri);
                exifSharedUri = null; exifOutputName = ""; exifReadReport = "";
                runExifRead(); break;
            case REQ_EXIF_OUT:
                runExifStrip(uri, false); break;
            case REQ_EXIF_WRITE_OUT:
                runExifWrite(uri, false); break;
            case REQ_INFO_IN:
                infoInputUri = uri; infoInputName = queryDisplayName(uri); infoOutput = ""; render(); break;
            case REQ_SPLIT_IN:
                splitInputUri = uri; splitInputName = queryDisplayName(uri); splitInputSize = queryDisplaySize(uri);
                splitOutputUris.clear(); splitOutputNames.clear(); render(); break;
            case REQ_DELETE_IN:
                deleteInputUri = uri; deleteInputName = queryDisplayName(uri); deleteInputSize = queryDisplaySize(uri);
                render(); break;
        }
    }

    // --- Background runners ---

    private String ffimzoBin() {
        return getApplicationInfo().nativeLibraryDir + "/libffimzo.so";
    }

    private void runFileCrypto(boolean encrypt, Uri inUri, long inSize, Uri outUri, String outName, String password, String cipher) {
        setBusy(true, false, 0, "Reading input file...");
        executor.execute(() -> {
            File tmpIn = null, tmpOut = null, tmpPw = null;
            try {
                tmpIn = File.createTempFile("ff_in_", ".tmp", getCacheDir());
                tmpOut = File.createTempFile("ff_out_", ".tmp", getCacheDir());
                tmpPw = File.createTempFile("ff_pw_", ".tmp", getCacheDir());
                copyUriToFile(inUri, tmpIn, inSize, pct ->
                        postProgress(false, pct / 3, "Reading input (" + pct + "%)..."));
                writeUtf8(tmpPw, password + "\n");
                postProgress(true, 35, encrypt ? "Encrypting (Argon2id + AEAD)..." : "Decrypting & verifying MAC...");

                List<String> cmd = new ArrayList<>();
                cmd.add(ffimzoBin());
                cmd.add(encrypt ? "encrypt" : "decrypt");
                if (encrypt && cipher != null) { cmd.add("--cipher"); cmd.add(cipher); }
                cmd.add("--password-file"); cmd.add(tmpPw.getAbsolutePath());
                cmd.add("--force");
                cmd.add("-o"); cmd.add(tmpOut.getAbsolutePath());
                cmd.add(tmpIn.getAbsolutePath());

                ExecResult res = runProcess(cmd, null);
                if (res.code == 0) {
                    long outLen = tmpOut.length();
                    copyFileToUri(tmpOut, outUri, outLen, pct ->
                            postProgress(false, 65 + (pct * 35 / 100), "Saving output (" + pct + "%)..."));
                    // Also stage a copy in sharedDir so any target app can read it via FfimzoFileProvider
                    String safeName = sanitizeFilename(outName);
                    File staged = new File(FfimzoFileProvider.sharedDir(this), safeName);
                    copyFileToFile(tmpOut, staged);
                    Uri shareUri = FfimzoFileProvider.uriForFile(safeName);
                    if (encrypt) { encOutputUri = shareUri; encOutputName = outName; }
                    else { decOutputUri = shareUri; decOutputName = outName; }
                    postDone((encrypt ? "Encrypted -> " : "Decrypted -> ") + outName + " (" + formatBytes(outLen) + ")", 1);
                } else {
                    postDone("Failed (exit " + res.code + "): " + res.errOrOut(), 2);
                }
            } catch (Exception e) {
                postDone("Error: " + e.getMessage(), 2);
            } finally {
                wipeAndDelete(tmpPw);
                deleteQuietly(tmpIn);
                deleteQuietly(tmpOut);
            }
        });
    }

    private void runPgp() {
        saveActiveInputs();
        if (pgpKey.trim().isEmpty()) { setStatus("Paste a PGP key first.", 2); return; }
        if (pgpInput.trim().isEmpty()) { setStatus("Paste a message first.", 2); return; }
        final boolean isDec = pgpDecryptMode;
        final String keyText = pgpKey, passText = pgpPassphrase, msgText = pgpInput;
        setBusy(true, true, 0, isDec ? "Decrypting PGP message..." : "Encrypting PGP message...");
        executor.execute(() -> {
            File tmpKey = null, tmpPass = null;
            try {
                tmpKey = File.createTempFile("ff_pgpk_", ".asc", getCacheDir());
                writeUtf8(tmpKey, keyText);
                List<String> cmd = new ArrayList<>();
                cmd.add(ffimzoBin()); cmd.add("pgp"); cmd.add(isDec ? "decrypt" : "encrypt");
                cmd.add(isDec ? "--key" : "--to-key"); cmd.add(tmpKey.getAbsolutePath());
                if (isDec && !passText.isEmpty()) {
                    tmpPass = File.createTempFile("ff_pgpp_", ".tmp", getCacheDir());
                    writeUtf8(tmpPass, passText + "\n");
                    cmd.add("--passphrase-file"); cmd.add(tmpPass.getAbsolutePath());
                }
                ExecResult res = runProcess(cmd, msgText.getBytes(StandardCharsets.UTF_8));
                if (res.code == 0) {
                    pgpOutput = res.stdout;
                    postDone(isDec ? "PGP decrypted." : "PGP armored output ready.", 1);
                } else {
                    postDone("PGP error (exit " + res.code + "): " + res.errOrOut(), 2);
                }
            } catch (Exception e) {
                postDone("Error: " + e.getMessage(), 2);
            } finally {
                wipeAndDelete(tmpKey);
                wipeAndDelete(tmpPass);
            }
        });
    }

    private void runExifStrip(Uri saveOutUri, boolean shareImmediately) {
        setBusy(true, false, 0, "Reading image...");
        executor.execute(() -> {
            File tmpIn = null;
            try {
                tmpIn = File.createTempFile("ff_exif_in_", ".img", getCacheDir());
                copyUriToFile(exifInputUri, tmpIn, exifInputSize, pct ->
                        postProgress(false, pct / 2, "Reading image (" + pct + "%)..."));
                postProgress(true, 55, "Stripping EXIF / GPS / XMP metadata...");

                String cleanName = sanitizeFilename("clean_" + (exifInputName.isEmpty() ? "photo.jpg" : exifInputName));
                File stagedOut = new File(FfimzoFileProvider.sharedDir(this), cleanName);
                AndroidTools.StripResult sr = AndroidTools.stripImageMetadata(tmpIn, stagedOut);
                if (saveOutUri != null) {
                    copyFileToUri(stagedOut, saveOutUri, stagedOut.length(), pct ->
                            postProgress(false, 65 + (pct * 35 / 100), "Saving clean image (" + pct + "%)..."));
                }
                exifSharedUri = FfimzoFileProvider.uriForFile(cleanName);
                exifOutputName = cleanName;
                String msg = "Stripped " + sr.segmentsRemoved + " metadata block(s) via " + sr.method
                        + " (" + formatBytes(sr.bytesBefore) + " -> " + formatBytes(sr.bytesAfter) + ").";
                mainHandler.post(() -> {
                    busy = false;
                    statusText = msg;
                    statusKind = 1;
                    render();
                    if (shareImmediately) shareFileUri(exifSharedUri, exifOutputName, "image/*");
                });
            } catch (Exception e) {
                postDone("EXIF strip error: " + e.getMessage(), 2);
            } finally {
                deleteQuietly(tmpIn);
            }
        });
    }

    private void runExifRead() {
        if (exifInputUri == null) { setStatus("Pick or share a photo first.", 2); return; }
        setBusy(true, true, 0, "Reading EXIF metadata...");
        executor.execute(() -> {
            File tmpIn = null;
            try {
                tmpIn = File.createTempFile("ff_exif_rd_", ".img", getCacheDir());
                copyUriToFile(exifInputUri, tmpIn, exifInputSize, null);
                AndroidTools.ExifData d = AndroidTools.readExif(tmpIn);
                exifData = d;
                exifReadReport = d.summary();
                postDone("EXIF metadata loaded for " + exifInputName + ".", 1);
            } catch (Exception e) {
                postDone("EXIF read error: " + e.getMessage(), 2);
            } finally {
                deleteQuietly(tmpIn);
            }
        });
    }

    private void runExifWrite(Uri saveOutUri, boolean shareImmediately) {
        final java.util.LinkedHashMap<String, String> snapshot = new java.util.LinkedHashMap<>(exifData.tags);
        setBusy(true, false, 0, "Reading image...");
        executor.execute(() -> {
            File tmpIn = null;
            try {
                tmpIn = File.createTempFile("ff_exif_wr_", ".img", getCacheDir());
                copyUriToFile(exifInputUri, tmpIn, exifInputSize, pct ->
                        postProgress(false, pct / 2, "Reading image (" + pct + "%)..."));
                postProgress(true, 55, "Writing " + snapshot.size() + " EXIF tag(s)...");
                String outName = sanitizeFilename("edited_" + (exifInputName.isEmpty() ? "photo.jpg" : exifInputName));
                File stagedOut = new File(FfimzoFileProvider.sharedDir(this), outName);
                AndroidTools.writeExif(tmpIn, stagedOut, snapshot);
                if (saveOutUri != null) {
                    copyFileToUri(stagedOut, saveOutUri, stagedOut.length(), pct ->
                            postProgress(false, 65 + (pct * 35 / 100), "Saving edited image (" + pct + "%)..."));
                }
                exifSharedUri = FfimzoFileProvider.uriForFile(outName);
                exifOutputName = outName;
                exifData = AndroidTools.readExif(stagedOut);
                exifReadReport = exifData.summary();
                String msg = "Wrote EXIF tags -> " + outName + " (" + formatBytes(stagedOut.length()) + ").";
                mainHandler.post(() -> {
                    busy = false;
                    statusText = msg;
                    statusKind = 1;
                    render();
                    if (shareImmediately) shareFileUri(exifSharedUri, exifOutputName, "image/*");
                });
            } catch (Exception e) {
                postDone("EXIF write error: " + e.getMessage(), 2);
            } finally {
                deleteQuietly(tmpIn);
            }
        });
    }

    private void runHash() {
        saveActiveInputs();
        if (hashInputUri == null) { setStatus("Pick a file to hash first.", 2); return; }
        String[] algos = {"sha256", "sha512", "blake3"};
        String algo = algos[Math.max(0, Math.min(hashAlgoIdx, algos.length - 1))];
        setBusy(true, false, 0, "Reading file for " + algo.toUpperCase(Locale.US) + "...");
        executor.execute(() -> {
            File tmpIn = null;
            try {
                tmpIn = File.createTempFile("ff_hash_", ".tmp", getCacheDir());
                copyUriToFile(hashInputUri, tmpIn, hashInputSize, pct ->
                        postProgress(false, pct / 2, "Reading file (" + pct + "%)..."));
                postProgress(true, 60, "Computing " + algo.toUpperCase(Locale.US) + " digest...");
                ExecResult res = runProcess(Arrays.asList(
                        ffimzoBin(), "hash", "--algorithm", algo, tmpIn.getAbsolutePath()), null);
                if (res.code == 0) { hashOutput = res.stdout.trim(); postDone("Computed " + algo.toUpperCase(Locale.US) + " digest.", 1); }
                else { postDone("Hash error: " + res.errOrOut(), 2); }
            } catch (Exception e) { postDone("Error: " + e.getMessage(), 2); }
            finally { deleteQuietly(tmpIn); }
        });
    }

    private void runGenpass() {
        saveActiveInputs();
        String len = passLength.trim().isEmpty() ? "20" : passLength.trim();
        String[] sets = {"alnum-symbols", "alnum", "alpha", "hex", "numeric", "full"};
        String charset = sets[Math.max(0, Math.min(passCharsetIdx, sets.length - 1))];
        setBusy(true, true, 0, "Generating CSPRNG password...");
        executor.execute(() -> {
            try {
                ExecResult res = runProcess(Arrays.asList(
                        ffimzoBin(), "genpass", "-l", len, "--charset", charset), null);
                if (res.code == 0) { passOutput = res.stdout.trim().split("\n")[0]; postDone("Generated " + len + "-char password.", 1); }
                else { postDone("Error: " + res.errOrOut(), 2); }
            } catch (Exception e) { postDone("Error: " + e.getMessage(), 2); }
        });
    }

    private void runRandbytes() {
        saveActiveInputs();
        String count = randBytesCount.trim().isEmpty() ? "32" : randBytesCount.trim();
        String enc = randEncodingIdx == 1 ? "base64" : "hex";
        setBusy(true, true, 0, "Generating random bytes...");
        executor.execute(() -> {
            try {
                ExecResult res = runProcess(Arrays.asList(
                        ffimzoBin(), "randbytes", "-n", count, "--encoding", enc), null);
                if (res.code == 0) { randOutput = res.stdout.trim(); postDone("Generated " + count + " random bytes (" + enc + ").", 1); }
                else { postDone("Error: " + res.errOrOut(), 2); }
            } catch (Exception e) { postDone("Error: " + e.getMessage(), 2); }
        });
    }

    private void runInfo() {
        if (infoInputUri == null) { setStatus("Pick a .ffimzo container first.", 2); return; }
        setBusy(true, true, 0, "Inspecting container header...");
        executor.execute(() -> {
            File tmpIn = null;
            try {
                tmpIn = File.createTempFile("ff_info_", ".ffimzo", getCacheDir());
                copyUriToFile(infoInputUri, tmpIn, -1, null);
                ExecResult res = runProcess(Arrays.asList(ffimzoBin(), "info", tmpIn.getAbsolutePath()), null);
                if (res.code == 0) { infoOutput = res.stdout.trim(); postDone("Header inspected.", 1); }
                else { postDone("Info error: " + res.errOrOut(), 2); }
            } catch (Exception e) { postDone("Error: " + e.getMessage(), 2); }
            finally { deleteQuietly(tmpIn); }
        });
    }

    private void runSplit() {
        saveActiveInputs();
        if (splitInputUri == null) { setStatus("Pick a file to split first.", 2); return; }
        String partSize = splitPartSize.trim().isEmpty() ? "5M" : splitPartSize.trim();
        setBusy(true, false, 0, "Reading file to split...");
        executor.execute(() -> {
            File tmpDir = null;
            try {
                tmpDir = new File(getCacheDir(), "split_" + System.currentTimeMillis());
                //noinspection ResultOfMethodCallIgnored
                tmpDir.mkdirs();
                String safeIn = sanitizeFilename(splitInputName.isEmpty() ? "input.bin" : splitInputName);
                File tmpIn = new File(tmpDir, safeIn);
                copyUriToFile(splitInputUri, tmpIn, splitInputSize, pct ->
                        postProgress(false, pct / 2, "Reading file (" + pct + "%)..."));
                postProgress(true, 60, "Splitting into " + partSize + " parts...");
                File outDir = new File(tmpDir, "out");
                //noinspection ResultOfMethodCallIgnored
                outDir.mkdirs();
                ExecResult res = runProcess(Arrays.asList(
                        ffimzoBin(), "split", "--part-size", partSize, "-o", outDir.getAbsolutePath(), tmpIn.getAbsolutePath()), null);
                if (res.code == 0) {
                    File[] parts = outDir.listFiles();
                    List<Uri> uris = new ArrayList<>();
                    List<String> names = new ArrayList<>();
                    if (parts != null) {
                        Arrays.sort(parts);
                        for (File part : parts) {
                            String sn = sanitizeFilename(part.getName());
                            File staged = new File(FfimzoFileProvider.sharedDir(this), sn);
                            copyFileToFile(part, staged);
                            uris.add(FfimzoFileProvider.uriForFile(sn));
                            names.add(sn);
                        }
                    }
                    splitOutputUris.clear(); splitOutputUris.addAll(uris);
                    splitOutputNames.clear(); splitOutputNames.addAll(names);
                    postDone("Split into " + uris.size() + " files (ready to share).", 1);
                } else {
                    postDone("Split error: " + res.errOrOut(), 2);
                }
            } catch (Exception e) { postDone("Error: " + e.getMessage(), 2); }
            finally { deleteRecursive(tmpDir); }
        });
    }

    private void confirmTrueDelete() {
        saveActiveInputs();
        if (deleteInputUri == null) { setStatus("Browse and pick a file first.", 2); return; }
        String sizeStr = deleteInputSize >= 0 ? " (" + formatBytes(deleteInputSize) + ")" : "";
        new AlertDialog.Builder(this)
                .setTitle("Permanently delete?")
                .setMessage("Delete " + deleteInputName + sizeStr + " directly via Android's document provider?\n\nThis bypasses Trash / Recycle Bin and cannot be undone.")
                .setPositiveButton("Delete permanently", (d, w) -> runTrueDelete())
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void runTrueDelete() {
        final Uri target = deleteInputUri;
        final String name = deleteInputName;
        final long size = deleteInputSize;
        final boolean zeroPass = deleteOverwriteZero;
        setBusy(true, false, 0, zeroPass ? "Overwriting with zeros..." : "Deleting via DocumentsContract...");
        executor.execute(() -> {
            try {
                if (zeroPass && size > 0) {
                    try (OutputStream os = getContentResolver().openOutputStream(target, "wt")) {
                        if (os != null) {
                            byte[] zeros = new byte[32768];
                            long rem = size;
                            int lastPct = -1;
                            while (rem > 0) {
                                int chunk = (int) Math.min(zeros.length, rem);
                                os.write(zeros, 0, chunk);
                                rem -= chunk;
                                int pct = (int) Math.min(100, ((size - rem) * 100) / size);
                                if (pct != lastPct) {
                                    lastPct = pct;
                                    postProgress(false, pct, "Overwriting (" + pct + "%)...");
                                }
                            }
                            os.flush();
                        }
                    } catch (Exception ignored) {
                        // Provider may deny write-truncate while still permitting deleteDocument
                    }
                }
                postProgress(true, 95, "Removing document entry (bypassing Trash)...");
                boolean deleted = DocumentsContract.deleteDocument(getContentResolver(), target);
                if (deleted) {
                    deleteInputUri = null;
                    deleteInputName = "";
                    deleteInputSize = -1;
                    postDone("Permanently deleted: " + name + " (bypassed Trash).", 1);
                } else {
                    postDone("Document provider refused deletion for: " + name, 2);
                }
            } catch (Exception e) {
                postDone("True delete error: " + e.getMessage(), 2);
            }
        });
    }

    private void runDebloatScan() {
        setBusy(true, true, 0, "Checking root (su) and scanning installed packages...");
        executor.execute(() -> {
            boolean hasRoot = AndroidTools.checkRootAvailable();
            List<AndroidTools.BloatPkg> catalog = AndroidTools.uadRecommendedCatalog();
            if (hasRoot) {
                Set<String> installed = AndroidTools.listInstalledPackagesViaSu();
                List<AndroidTools.BloatPkg> present = new ArrayList<>();
                for (AndroidTools.BloatPkg b : catalog) {
                    b.installed = installed.contains(b.pkg);
                    if (b.installed) present.add(b);
                }
                debloatItems.clear();
                debloatItems.addAll(present.isEmpty() ? catalog : present);
                rootAvailable = true;
                debloatScanned = true;
                postDone("Root active — found " + present.size() + " installed UAD-ng Recommended bloat package(s).", 1);
            } else {
                debloatItems.clear();
                debloatItems.addAll(catalog);
                rootAvailable = false;
                debloatScanned = true;
                postDone("No root (su) detected — showing " + catalog.size() + " UAD-ng Recommended packages with ADB commands.", 0);
            }
        });
    }

    private void confirmDebloatAction(AndroidTools.BloatPkg item, boolean remove) {
        new AlertDialog.Builder(this)
                .setTitle((remove ? "Remove " : "Restore ") + item.label + "?")
                .setMessage(item.pkg + "\n\n" + (remove
                        ? "Runs: pm uninstall -k --user 0 " + item.pkg + "\n(Reversible via Restore.)"
                        : "Runs: cmd package install-existing " + item.pkg))
                .setPositiveButton(remove ? "Remove" : "Restore", (d, w) -> {
                    setBusy(true, true, 0, (remove ? "Removing " : "Restoring ") + item.pkg + "...");
                    executor.execute(() -> {
                        AndroidTools.RootResult r = remove
                                ? AndroidTools.uninstallForUser0(item.pkg)
                                : AndroidTools.restoreForUser0(item.pkg);
                        if (r.ok) {
                            item.installed = !remove;
                            postDone((remove ? "Removed " : "Restored ") + item.pkg + ": " + r.output, 1);
                        } else {
                            postDone("Debloat error: " + r.output, 2);
                        }
                    });
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    // --- Process & I/O helpers ---

    private interface PercentCallback { void onPercent(int pct); }

    private static class ExecResult {
        final int code; final String stdout; final String stderr;
        ExecResult(int c, String o, String e) { code = c; stdout = o; stderr = e; }
        String errOrOut() { String s = stderr.trim(); return s.isEmpty() ? stdout.trim() : s; }
    }

    private ExecResult runProcess(List<String> cmd, byte[] stdinBytes) throws IOException, InterruptedException {
        Process p = new ProcessBuilder(cmd).start();
        if (stdinBytes != null) {
            try (OutputStream os = p.getOutputStream()) { os.write(stdinBytes); }
        } else {
            p.getOutputStream().close();
        }
        ByteArrayOutputStream outBuf = new ByteArrayOutputStream();
        ByteArrayOutputStream errBuf = new ByteArrayOutputStream();
        Thread tOut = new Thread(() -> pipeQuiet(p.getInputStream(), outBuf));
        Thread tErr = new Thread(() -> pipeQuiet(p.getErrorStream(), errBuf));
        tOut.start(); tErr.start();
        int code = p.waitFor();
        tOut.join(); tErr.join();
        return new ExecResult(code,
                new String(outBuf.toByteArray(), StandardCharsets.UTF_8),
                new String(errBuf.toByteArray(), StandardCharsets.UTF_8));
    }

    private static void pipeQuiet(InputStream is, OutputStream os) {
        try { byte[] b = new byte[8192]; int n; while ((n = is.read(b)) > 0) os.write(b, 0, n); }
        catch (IOException ignored) {}
    }

    private void copyUriToFile(Uri uri, File dst, long totalBytes, PercentCallback cb) throws IOException {
        try (InputStream is = getContentResolver().openInputStream(uri);
             FileOutputStream os = new FileOutputStream(dst)) {
            if (is == null) throw new IOException("Cannot open input file");
            copyStreamWithProgress(is, os, totalBytes, cb);
        }
    }

    private void copyFileToUri(File src, Uri uri, long totalBytes, PercentCallback cb) throws IOException {
        try (FileInputStream is = new FileInputStream(src);
             OutputStream os = getContentResolver().openOutputStream(uri, "wt")) {
            if (os == null) throw new IOException("Cannot open output file");
            copyStreamWithProgress(is, os, totalBytes, cb);
        }
    }

    private static void copyFileToFile(File src, File dst) throws IOException {
        try (FileInputStream is = new FileInputStream(src);
             FileOutputStream os = new FileOutputStream(dst)) {
            byte[] buf = new byte[32768];
            int n;
            while ((n = is.read(buf)) > 0) os.write(buf, 0, n);
        }
    }

    private static void copyStreamWithProgress(InputStream is, OutputStream os, long totalBytes, PercentCallback cb) throws IOException {
        byte[] buf = new byte[32768];
        long copied = 0;
        int lastPct = -1, n;
        while ((n = is.read(buf)) > 0) {
            os.write(buf, 0, n);
            copied += n;
            if (cb != null && totalBytes > 0) {
                int pct = (int) Math.min(100, (copied * 100) / totalBytes);
                if (pct != lastPct) { lastPct = pct; cb.onPercent(pct); }
            }
        }
        if (cb != null) cb.onPercent(100);
    }

    private static void writeUtf8(File f, String s) throws IOException {
        try (FileOutputStream os = new FileOutputStream(f)) { os.write(s.getBytes(StandardCharsets.UTF_8)); }
    }

    private static void wipeAndDelete(File f) {
        if (f == null || !f.exists()) return;
        try {
            long len = f.length();
            if (len > 0 && len < 16 * 1024 * 1024) {
                try (FileOutputStream os = new FileOutputStream(f)) { os.write(new byte[(int) len]); }
            }
        } catch (IOException ignored) {}
        //noinspection ResultOfMethodCallIgnored
        f.delete();
    }

    private static void deleteQuietly(File f) {
        if (f != null && f.exists()) {
            //noinspection ResultOfMethodCallIgnored
            f.delete();
        }
    }

    private static void deleteRecursive(File f) {
        if (f == null || !f.exists()) return;
        if (f.isDirectory()) {
            File[] kids = f.listFiles();
            if (kids != null) for (File k : kids) deleteRecursive(k);
        }
        //noinspection ResultOfMethodCallIgnored
        f.delete();
    }

    private static String sanitizeFilename(String name) {
        String clean = name.replaceAll("[^a-zA-Z0-9._-]", "_");
        return clean.isEmpty() ? "output.bin" : clean;
    }

    private String queryDisplayName(Uri uri) {
        try (Cursor c = getContentResolver().query(uri, null, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME);
                if (idx >= 0) return c.getString(idx);
            }
        } catch (Exception ignored) {}
        String last = uri.getLastPathSegment();
        return last == null ? "file" : last;
    }

    private long queryDisplaySize(Uri uri) {
        try (Cursor c = getContentResolver().query(uri, null, null, null, null)) {
            if (c != null && c.moveToFirst()) {
                int idx = c.getColumnIndex(OpenableColumns.SIZE);
                if (idx >= 0 && !c.isNull(idx)) return c.getLong(idx);
            }
        } catch (Exception ignored) {}
        return -1;
    }

    private static String formatBytes(long b) {
        if (b < 1024) return b + " B";
        if (b < 1024 * 1024) return String.format(Locale.US, "%.1f KiB", b / 1024.0);
        return String.format(Locale.US, "%.2f MiB", b / (1024.0 * 1024.0));
    }

    private static String stripContainerExt(String name) {
        if (name.endsWith(".ffimzo")) return name.substring(0, name.length() - 7);
        if (name.endsWith(".omziff")) return name.substring(0, name.length() - 7);
        return name.isEmpty() ? "decrypted.bin" : name + ".decrypted";
    }

    private void copyText(String label, String text) {
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm != null) {
            cm.setPrimaryClip(ClipData.newPlainText(label, text));
            if (autoClearClipboard) {
                if (pendingClipClear != null) mainHandler.removeCallbacks(pendingClipClear);
                pendingClipClear = () -> {
                    if (Build.VERSION.SDK_INT >= 28) cm.clearPrimaryClip();
                    else cm.setPrimaryClip(ClipData.newPlainText("", ""));
                };
                mainHandler.postDelayed(pendingClipClear, CLIP_CLEAR_MS);
                Toast.makeText(this, "Copied (auto-clears in 45s)", Toast.LENGTH_SHORT).show();
            } else {
                Toast.makeText(this, "Copied to clipboard", Toast.LENGTH_SHORT).show();
            }
        }
    }

    private void setBusy(boolean b, boolean indeterminate, int pct, String msg) {
        busy = b; progressIndeterminate = indeterminate; progressPercent = pct;
        statusText = msg; statusKind = 0; render();
    }

    private void postProgress(boolean indeterminate, int pct, String msg) {
        mainHandler.post(() -> {
            progressIndeterminate = indeterminate; progressPercent = pct; statusText = msg;
            if (curProgressBar != null) {
                curProgressBar.setVisibility(View.VISIBLE);
                curProgressBar.setIndeterminate(indeterminate);
                if (!indeterminate) curProgressBar.setProgress(pct);
            }
            if (curStatusView != null) curStatusView.setText(msg);
        });
    }

    private void setStatus(String msg, int kind) { statusText = msg; statusKind = kind; render(); }

    private void postDone(String msg, int kind) {
        mainHandler.post(() -> {
            busy = false; progressIndeterminate = false; progressPercent = 100;
            statusText = msg; statusKind = kind; render();
        });
    }

    // --- UI primitives ---

    private GradientDrawable boxDrawable(int fill, int stroke, int radiusDp) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fill);
        d.setCornerRadius(dp(radiusDp));
        if (stroke != 0) d.setStroke(dp(1), stroke);
        return d;
    }

    private LinearLayout makeGroupCard() {
        LinearLayout box = new LinearLayout(this);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setPadding(dp(14), dp(14), dp(14), dp(14));
        box.setBackground(boxDrawable(0x00000000, cStroke(), 6));
        return box;
    }

    private TextView heading(String t) {
        TextView tv = new TextView(this);
        tv.setText(t); tv.setTextColor(cText()); tv.setTextSize(22); tv.setTypeface(Typeface.DEFAULT_BOLD);
        return tv;
    }

    private TextView subtitle(String t) {
        TextView tv = new TextView(this);
        tv.setText(t); tv.setTextColor(cMuted()); tv.setTextSize(14);
        return tv;
    }

    private TextView label(String t) {
        TextView tv = new TextView(this);
        tv.setText(t); tv.setTextColor(cText()); tv.setTextSize(13); tv.setPadding(0, 0, 0, dp(4));
        return tv;
    }

    private TextView monoLine(String t) {
        TextView tv = new TextView(this);
        tv.setText(t); tv.setTextColor(cText()); tv.setTextSize(13); tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextIsSelectable(true); tv.setPadding(dp(10), dp(8), dp(10), dp(8));
        tv.setBackground(boxDrawable(cCard(), cStroke(), 4));
        return tv;
    }

    private EditText makeEditText(String value, String hint, boolean password, boolean multiline) {
        EditText et = new EditText(this);
        et.setText(value); et.setHint(hint); et.setTextColor(cText()); et.setHintTextColor(cMuted());
        et.setTextSize(14); et.setPadding(dp(10), dp(10), dp(10), dp(10));
        et.setBackground(boxDrawable(cCard(), cStroke(), 4));
        if (password) {
            et.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        } else if (multiline) {
            et.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE);
            et.setTypeface(Typeface.MONOSPACE); et.setMinLines(4); et.setMaxLines(8);
            et.setGravity(Gravity.TOP | Gravity.START);
        } else {
            et.setSingleLine(true);
        }
        return et;
    }

    private Spinner makeSpinner(String[] items, int selected) {
        Spinner sp = new Spinner(this);
        ArrayAdapter<String> adapter = new ArrayAdapter<String>(this, android.R.layout.simple_spinner_item, items) {
            @Override
            public View getView(int position, View convertView, ViewGroup parent) {
                TextView tv = (TextView) super.getView(position, convertView, parent);
                tv.setTextColor(cText()); tv.setTextSize(14); tv.setPadding(dp(10), dp(10), dp(10), dp(10));
                return tv;
            }
            @Override
            public View getDropDownView(int position, View convertView, ViewGroup parent) {
                TextView tv = (TextView) super.getDropDownView(position, convertView, parent);
                tv.setTextColor(cText()); tv.setBackgroundColor(cCard()); tv.setPadding(dp(12), dp(12), dp(12), dp(12));
                return tv;
            }
        };
        sp.setAdapter(adapter);
        sp.setSelection(Math.max(0, Math.min(selected, items.length - 1)));
        sp.setBackground(boxDrawable(cCard(), cStroke(), 4));
        return sp;
    }

    private Button makePrimaryButton(String text) {
        Button b = new Button(this);
        b.setAllCaps(false); b.setText(text); b.setTextSize(15); b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setTextColor(cPrimaryFg()); b.setBackground(boxDrawable(cPrimaryBg(), 0, 4));
        b.setPadding(dp(16), dp(12), dp(16), dp(12));
        return b;
    }

    private Button makeSecondaryButton(String text) {
        Button b = new Button(this);
        b.setAllCaps(false); b.setText(text); b.setTextSize(13); b.setTextColor(cText());
        b.setBackground(boxDrawable(cCard(), cStroke(), 4)); b.setPadding(dp(12), dp(8), dp(12), dp(8));
        return b;
    }

    private Button makeToggleButton(String text, boolean selected) {
        Button b = new Button(this);
        b.setAllCaps(false); b.setText(text); b.setTextSize(13);
        b.setTextColor(selected ? cPrimaryFg() : cText());
        b.setBackground(boxDrawable(selected ? cPrimaryBg() : cCard(), selected ? 0 : cStroke(), 4));
        b.setPadding(dp(10), dp(8), dp(10), dp(8));
        return b;
    }

    private View spacer(int heightDp) {
        View v = new View(this);
        v.setLayoutParams(new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(heightDp)));
        return v;
    }
}
