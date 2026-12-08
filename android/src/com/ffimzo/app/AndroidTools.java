package com.ffimzo.app;

import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.media.ExifInterface;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/** Offline helpers: lossless JPEG/PNG/WebP EXIF stripper and UAD-ng safe debloater. */
public final class AndroidTools {

    private AndroidTools() {}

    // --- 1. Offline Photo EXIF / Metadata Stripper ---

    public static final class StripResult {
        public final String method;
        public final int segmentsRemoved;
        public final long bytesBefore;
        public final long bytesAfter;

        StripResult(String method, int segmentsRemoved, long before, long after) {
            this.method = method;
            this.segmentsRemoved = segmentsRemoved;
            this.bytesBefore = before;
            this.bytesAfter = after;
        }
    }

    public static StripResult stripImageMetadata(File inFile, File outFile) throws IOException {
        long before = inFile.length();
        byte[] head = new byte[4];
        try (FileInputStream fis = new FileInputStream(inFile)) {
            int n = fis.read(head);
            if (n >= 2 && (head[0] & 0xFF) == 0xFF && (head[1] & 0xFF) == 0xD8) {
                int removed = stripJpegLossless(inFile, outFile);
                return new StripResult("lossless JPEG", removed, before, outFile.length());
            }
        }
        // Fallback for PNG / WebP / HEIC: decode pixels and re-encode without metadata chunks
        Bitmap bmp = BitmapFactory.decodeFile(inFile.getAbsolutePath());
        if (bmp == null) {
            throw new IOException("Unsupported or unreadable image format");
        }
        try (FileOutputStream fos = new FileOutputStream(outFile)) {
            String lower = outFile.getName().toLowerCase();
            Bitmap.CompressFormat fmt = lower.endsWith(".png")
                    ? Bitmap.CompressFormat.PNG : Bitmap.CompressFormat.JPEG;
            if (!bmp.compress(fmt, 95, fos)) {
                throw new IOException("Failed to write clean image");
            }
        } finally {
            bmp.recycle();
        }
        return new StripResult("re-encoded clean image", 1, before, outFile.length());
    }

    // --- 1b. Full EXIF Read & Write (all ExifInterface.TAG_* via reflection) ---

    public static final String KEY_GPS_LAT_LON = "GPS_LAT_LON (lat, lon)";

    private static List<String> cachedAllTags;

    /** Returns every TAG_* constant declared on android.media.ExifInterface, sorted. */
    public static List<String> allStandardExifTags() {
        if (cachedAllTags != null) return cachedAllTags;
        Set<String> seen = new java.util.TreeSet<>();
        for (java.lang.reflect.Field f : ExifInterface.class.getFields()) {
            if (f.getName().startsWith("TAG_") && f.getType() == String.class) {
                try {
                    String val = (String) f.get(null);
                    if (val != null && !val.isEmpty()) seen.add(val);
                } catch (IllegalAccessException ignored) {}
            }
        }
        List<String> list = new ArrayList<>();
        list.add(KEY_GPS_LAT_LON);
        list.addAll(seen);
        cachedAllTags = list;
        return list;
    }

    public static final class ExifData {
        public final java.util.LinkedHashMap<String, String> tags = new java.util.LinkedHashMap<>();
        public boolean hasThumbnail;

        public String summary() {
            if (tags.isEmpty() && !hasThumbnail) return "(No EXIF tags found)";
            StringBuilder sb = new StringBuilder();
            for (java.util.Map.Entry<String, String> e : tags.entrySet()) {
                if (e.getValue() != null && !e.getValue().trim().isEmpty()) {
                    sb.append(e.getKey()).append(": ").append(e.getValue().trim()).append('\n');
                }
            }
            if (hasThumbnail) sb.append("EmbeddedThumbnail: present\n");
            return sb.length() == 0 ? "(No EXIF tags found)" : sb.toString().trim();
        }
    }

    public static ExifData readExif(File imageFile) throws IOException {
        ExifInterface ex = new ExifInterface(imageFile.getAbsolutePath());
        ExifData d = new ExifData();
        d.hasThumbnail = ex.hasThumbnail();
        float[] latLon = new float[2];
        //noinspection deprecation
        if (ex.getLatLong(latLon)) {
            d.tags.put(KEY_GPS_LAT_LON, String.format(java.util.Locale.US, "%.6f, %.6f", latLon[0], latLon[1]));
        }
        for (String tag : allStandardExifTags()) {
            if (KEY_GPS_LAT_LON.equals(tag)) continue;
            String val = ex.getAttribute(tag);
            if (val != null && !val.isEmpty()) {
                d.tags.put(tag, val);
            }
        }
        return d;
    }

    public static void writeExif(File inFile, File outFile, java.util.Map<String, String> tags) throws IOException {
        try (FileInputStream is = new FileInputStream(inFile);
             FileOutputStream os = new FileOutputStream(outFile)) {
            byte[] buf = new byte[32768];
            int n;
            while ((n = is.read(buf)) > 0) os.write(buf, 0, n);
        }
        ExifInterface ex = new ExifInterface(outFile.getAbsolutePath());
        boolean hasExplicitGpsConvenience = tags.containsKey(KEY_GPS_LAT_LON);
        for (java.util.Map.Entry<String, String> e : tags.entrySet()) {
            String key = e.getKey();
            String raw = e.getValue() == null ? "" : e.getValue().trim();
            if (KEY_GPS_LAT_LON.equals(key)) {
                if (raw.isEmpty()) {
                    ex.setAttribute(ExifInterface.TAG_GPS_LATITUDE, null);
                    ex.setAttribute(ExifInterface.TAG_GPS_LATITUDE_REF, null);
                    ex.setAttribute(ExifInterface.TAG_GPS_LONGITUDE, null);
                    ex.setAttribute(ExifInterface.TAG_GPS_LONGITUDE_REF, null);
                } else {
                    String[] parts = raw.split(",");
                    if (parts.length != 2) throw new IOException("GPS must be 'lat, lon' (e.g. 25.7617, -80.1918)");
                    double lat = Double.parseDouble(parts[0].trim());
                    double lon = Double.parseDouble(parts[1].trim());
                    if (lat < -90 || lat > 90 || lon < -180 || lon > 180) {
                        throw new IOException("GPS coordinates out of range");
                    }
                    ex.setAttribute(ExifInterface.TAG_GPS_LATITUDE, toDmsRational(Math.abs(lat)));
                    ex.setAttribute(ExifInterface.TAG_GPS_LATITUDE_REF, lat >= 0 ? "N" : "S");
                    ex.setAttribute(ExifInterface.TAG_GPS_LONGITUDE, toDmsRational(Math.abs(lon)));
                    ex.setAttribute(ExifInterface.TAG_GPS_LONGITUDE_REF, lon >= 0 ? "E" : "W");
                }
            } else {
                // Avoid overwriting GPS DMS tags just written by GPS_LAT_LON unless user didn't use GPS_LAT_LON
                if (hasExplicitGpsConvenience && (ExifInterface.TAG_GPS_LATITUDE.equals(key)
                        || ExifInterface.TAG_GPS_LATITUDE_REF.equals(key)
                        || ExifInterface.TAG_GPS_LONGITUDE.equals(key)
                        || ExifInterface.TAG_GPS_LONGITUDE_REF.equals(key))) {
                    continue;
                }
                ex.setAttribute(key, raw.isEmpty() ? null : raw);
            }
        }
        ex.saveAttributes();
    }

    private static String toDmsRational(double coord) {
        int deg = (int) coord;
        double rem = (coord - deg) * 60.0;
        int min = (int) rem;
        long secScaled = Math.round((rem - min) * 60.0 * 10000.0);
        return deg + "/1," + min + "/1," + secScaled + "/10000";
    }

    /** Copies a JPEG byte-for-byte while dropping APP1..APP15 (EXIF/GPS/XMP/IPTC) and COM segments. */
    private static int stripJpegLossless(File inFile, File outFile) throws IOException {
        int removed = 0;
        try (FileInputStream is = new FileInputStream(inFile);
             FileOutputStream os = new FileOutputStream(outFile)) {
            int b0 = is.read();
            int b1 = is.read();
            if (b0 != 0xFF || b1 != 0xD8) throw new IOException("Not a valid JPEG");
            os.write(0xFF);
            os.write(0xD8);

            byte[] buf = new byte[32768];
            while (true) {
                int prefix = is.read();
                if (prefix == -1) break;
                if (prefix != 0xFF) {
                    throw new IOException("Malformed JPEG marker stream");
                }
                int marker = is.read();
                while (marker == 0xFF) marker = is.read();
                if (marker == -1) break;

                // Start of Scan (0xDA) or End of Image (0xD9): copy remaining payload verbatim
                if (marker == 0xDA || marker == 0xD9) {
                    os.write(0xFF);
                    os.write(marker);
                    int n;
                    while ((n = is.read(buf)) > 0) os.write(buf, 0, n);
                    break;
                }
                // Standalone markers without length (RST0..RST7, TEM)
                if ((marker >= 0xD0 && marker <= 0xD7) || marker == 0x01) {
                    os.write(0xFF);
                    os.write(marker);
                    continue;
                }
                int hi = is.read();
                int lo = is.read();
                if (hi == -1 || lo == -1) throw new IOException("Truncated JPEG segment");
                int segLen = ((hi & 0xFF) << 8) | (lo & 0xFF);
                if (segLen < 2) throw new IOException("Invalid JPEG segment length");
                int payloadLen = segLen - 2;

                // Drop APP1..APP15 (0xE1..0xEF: EXIF, XMP, ICC/IPTC/Adobe) and COM (0xFE)
                boolean drop = (marker >= 0xE1 && marker <= 0xEF) || marker == 0xFE;
                if (drop) {
                    skipFully(is, payloadLen);
                    removed++;
                } else {
                    os.write(0xFF);
                    os.write(marker);
                    os.write(hi);
                    os.write(lo);
                    copyExactly(is, os, payloadLen, buf);
                }
            }
        }
        return removed;
    }

    private static void skipFully(InputStream is, int count) throws IOException {
        int remaining = count;
        byte[] tmp = new byte[4096];
        while (remaining > 0) {
            int n = is.read(tmp, 0, Math.min(tmp.length, remaining));
            if (n <= 0) throw new IOException("Unexpected EOF skipping segment");
            remaining -= n;
        }
    }

    private static void copyExactly(InputStream is, OutputStream os, int count, byte[] buf) throws IOException {
        int remaining = count;
        while (remaining > 0) {
            int n = is.read(buf, 0, Math.min(buf.length, remaining));
            if (n <= 0) throw new IOException("Unexpected EOF copying segment");
            os.write(buf, 0, n);
            remaining -= n;
        }
    }

    // --- 2. Curated UAD-ng Recommended Safe Debloat Catalog ---

    public static final class BloatPkg {
        public final String pkg;
        public final String label;
        public final String note;
        public boolean installed;

        BloatPkg(String pkg, String label, String note) {
            this.pkg = pkg;
            this.label = label;
            this.note = note;
        }
    }

    /** Subset of UAD-ng "Recommended" safe-to-remove bloatware packages (never critical OS services). */
    public static List<BloatPkg> uadRecommendedCatalog() {
        List<BloatPkg> list = new ArrayList<>();
        // Meta / Facebook preinstalls
        list.add(new BloatPkg("com.facebook.katana", "Facebook", "Preinstalled social app"));
        list.add(new BloatPkg("com.facebook.system", "Meta App Installer", "Background Meta installer"));
        list.add(new BloatPkg("com.facebook.appmanager", "Meta App Manager", "Background Meta updater"));
        list.add(new BloatPkg("com.facebook.services", "Meta Services", "Background Meta telemetry"));
        // Microsoft preinstalls
        list.add(new BloatPkg("com.microsoft.appmanager", "Link to Windows", "Preinstalled Microsoft companion"));
        list.add(new BloatPkg("com.microsoft.skydrive", "OneDrive", "Preinstalled cloud storage"));
        list.add(new BloatPkg("com.linkedin.android", "LinkedIn", "Preinstalled social app"));
        // Carrier / OEM adware & telemetry
        list.add(new BloatPkg("com.aura.oobe.samsung", "AppCloud (ironSource)", "Carrier/OEM app recommendations"));
        list.add(new BloatPkg("com.dti.att", "AT&T Mobile Services", "Carrier app installer"));
        list.add(new BloatPkg("com.dti.tmobile", "T-Mobile AppSelector", "Carrier app installer"));
        list.add(new BloatPkg("com.ironsrc.aura.tmo", "T-Mobile AppManager", "Carrier app installer"));
        list.add(new BloatPkg("com.verizon.mips.services", "Verizon App Manager", "Carrier app installer"));
        // Samsung bloat (Recommended tier in UAD-ng)
        list.add(new BloatPkg("com.samsung.android.bixby.agent", "Bixby Voice", "Samsung voice assistant"));
        list.add(new BloatPkg("com.samsung.android.app.spage", "Samsung Free / O", "Home screen news feed"));
        list.add(new BloatPkg("com.samsung.android.game.gamehome", "Gaming Hub", "Samsung game launcher"));
        list.add(new BloatPkg("com.samsung.android.arzone", "AR Zone", "Samsung AR camera effects"));
        list.add(new BloatPkg("com.samsung.android.kidsinstaller", "Samsung Kids", "Kids mode installer"));
        list.add(new BloatPkg("com.samsung.android.scloud", "Samsung Cloud", "Samsung cloud sync"));
        list.add(new BloatPkg("com.sec.android.app.sbrowser", "Samsung Internet", "OEM browser"));
        // Google optional preinstalls (Recommended tier in UAD-ng)
        list.add(new BloatPkg("com.google.android.apps.tachyon", "Google Meet", "Video calling app"));
        list.add(new BloatPkg("com.google.android.videos", "Google TV", "Media store app"));
        list.add(new BloatPkg("com.google.android.apps.youtube.music", "YouTube Music", "Music streaming app"));
        list.add(new BloatPkg("com.google.android.apps.magazines", "Google News", "News aggregator"));
        list.add(new BloatPkg("com.google.android.apps.podcasts", "Google Podcasts", "Podcast app"));
        list.add(new BloatPkg("com.google.android.feedback", "Market Feedback Agent", "Google feedback telemetry"));
        // Streaming / misc preinstalls
        list.add(new BloatPkg("com.netflix.partner.activation", "Netflix Partner Activation", "OEM Netflix preinstall"));
        list.add(new BloatPkg("com.spotify.music", "Spotify", "Preinstalled streaming app"));
        return list;
    }

    public static final class RootResult {
        public final boolean ok;
        public final String output;
        RootResult(boolean ok, String output) { this.ok = ok; this.output = output; }
    }

    public static boolean checkRootAvailable() {
        RootResult r = runSu("id");
        return r.ok && r.output.contains("uid=0");
    }

    public static Set<String> listInstalledPackagesViaSu() {
        Set<String> set = new HashSet<>();
        RootResult r = runSu("pm list packages --user 0");
        if (!r.ok) return set;
        for (String line : r.output.split("\n")) {
            String t = line.trim();
            if (t.startsWith("package:")) set.add(t.substring(8).trim());
        }
        return set;
    }

    public static RootResult uninstallForUser0(String pkg) {
        if (!isSafePkgName(pkg)) return new RootResult(false, "Invalid package name");
        return runSu("pm uninstall -k --user 0 " + pkg);
    }

    public static RootResult restoreForUser0(String pkg) {
        if (!isSafePkgName(pkg)) return new RootResult(false, "Invalid package name");
        return runSu("cmd package install-existing " + pkg);
    }

    private static boolean isSafePkgName(String pkg) {
        return pkg != null && pkg.matches("[a-zA-Z0-9._]+");
    }

    private static RootResult runSu(String shellCmd) {
        try {
            Process p = new ProcessBuilder("su", "-c", shellCmd)
                    .redirectErrorStream(true)
                    .start();
            ByteArrayOutputStream buf = new ByteArrayOutputStream();
            try (InputStream is = p.getInputStream()) {
                byte[] b = new byte[4096];
                int n;
                while ((n = is.read(b)) > 0) buf.write(b, 0, n);
            }
            int code = p.waitFor();
            return new RootResult(code == 0, new String(buf.toByteArray(), StandardCharsets.UTF_8).trim());
        } catch (Exception e) {
            return new RootResult(false, e.getMessage() == null ? "su unavailable" : e.getMessage());
        }
    }
}
