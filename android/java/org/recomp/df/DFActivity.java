package org.recomp.df;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.Color;
import android.graphics.Paint;
import android.graphics.Rect;
import android.media.AudioAttributes;
import android.media.AudioFormat;
import android.media.AudioTrack;
import android.media.AudioManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.system.Os;
import android.text.InputType;
import android.util.Log;
import android.view.Gravity;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.View;
import android.view.ViewGroup;
import android.view.WindowManager;
import android.view.inputmethod.BaseInputConnection;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputConnection;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.RandomAccessFile;
import java.nio.ByteOrder;
import java.nio.IntBuffer;
import java.nio.MappedByteBuffer;
import java.nio.channels.FileChannel;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Dwarf Fortress Classic 53.17 recompiled from the shipped x86-64 binaries (projects/dwarf-fortress).
 * Exec'd-process model (CONVENTIONS 1, skill 07): dwarfort must sit at 0x400000..0x2fb7000, which ART occupies in an
 * app process, so the game runs as its own process started from nativeLibraryDir (libdwarfort_exe.so) with
 *   frames : RECOMP_FRAME_SHM file (64-byte header "1MFR", w, h, seq, pitch, changes + ARGB8888)  -> SurfaceView
 *   input  : RECOMP_INPUT_FIFO text commands (move/press/release/rclick/wheel/key/text/focus)  <- touch + keys
 *   audio  : RECOMP_AUDIO_FIFO s16le stereo 44100 PCM -> AudioTrack
 *   log    : stdout/stderr -> files/recomp.log (rotated to recomp.prev.log), "Log" button shows it.
 */
public class DFActivity extends Activity {
    static final String TAG = "DFRecomp";
    static final int PAYLOAD_VERSION = 1;
    File files, game, frameFile, inFifo, audioFifo, logFile;
    Process proc;
    volatile OutputStream input;
    volatile boolean running = true;
    GameView view;
    TextView status;
    final Handler ui = new Handler(Looper.getMainLooper());

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON | WindowManager.LayoutParams.FLAG_FULLSCREEN);
        files = getFilesDir();
        game = new File(files, "game");
        frameFile = new File(files, "frame.shm");
        inFifo = new File(files, "input.fifo");
        audioFifo = new File(files, "audio.fifo");
        logFile = new File(files, "recomp.log");
        // Layout: [left button column | game | right button column]. The columns sit in what would otherwise be
        // letterbox bars, so no button covers the game's own toolbar; the game area's aspect sets DF's window size.
        FrameLayout root = new FrameLayout(this);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setBackgroundColor(Color.BLACK);
        LinearLayout left = column(), right = column();
        String[][] lk = {{"Esc", "key Escape"}, {"Enter", "key Return"}, {"Pause", "key Space"}, {"Tab", "key Tab"},
                {"Z\u25b2", "key e"}, {"Z\u25bc", "key c"}};
        for (String[] k : lk) left.addView(button(k[0], v -> send(k[1])), vcell());
        // held keys: down on touch, up on release, so DF's own key repeat scrolls the view while the finger stays down
        // 3x3 pad: "Map" mode = W/A/S/D view scrolling (fortress), "Walk" mode = DF's adventure movement keys
        // (A_MOVE_* = Numpad 1-9, A_WAIT = '.'), so no on-screen keyboard is needed to walk
        walkMode = getPreferences(MODE_PRIVATE).getBoolean("walk", false);
        LinearLayout[] padRows = new LinearLayout[3];
        for (int r = 0; r < 3; r++) {
            padRows[r] = new LinearLayout(this);
            for (int c = 0; c < 3; c++) { Button pb = padButton(r * 3 + c); padRows[r].addView(pb, hcell()); pad[r * 3 + c] = pb; }
        }
        LinearLayout wRow = padRows[0], ad = padRows[1], sRow = padRows[2];
        relabelPad();
        LinearLayout zoom = new LinearLayout(this);
        zoom.addView(button("+", v -> send("key [")), hcell());         // ZOOM_IN  = [ (plain wheel = z-level in DF 53)
        zoom.addView(button("-", v -> send("key ]")), hcell());         // ZOOM_OUT = ]
        LinearLayout misc = new LinearLayout(this);
        modeBtn = button("", v -> { walkMode = !walkMode; getPreferences(MODE_PRIVATE).edit().putBoolean("walk", walkMode).apply(); relabelPad(); });
        misc.addView(modeBtn, hcell());
        relabelPad();
        misc.addView(button("Kbd", v -> toggleKeyboard()), hcell());
        misc.addView(button("Log", v -> showLog()), hcell());
        for (View v : new View[]{wRow, ad, sRow, zoom, misc}) right.addView(v, vcell());
        view = new GameView(this);
        int sideW = sideWidth();
        row.addView(left, new LinearLayout.LayoutParams(sideW, -1));
        row.addView(view, new LinearLayout.LayoutParams(0, -1, 1f));
        row.addView(right, new LinearLayout.LayoutParams(sideW, -1));
        root.addView(row, new FrameLayout.LayoutParams(-1, -1));
        status = new TextView(this);
        status.setTextColor(Color.WHITE);
        status.setText("Preparing Dwarf Fortress...");
        root.addView(status, new FrameLayout.LayoutParams(-2, -2, Gravity.CENTER));
        setContentView(root);
        new Thread(this::startGame, "df-start").start();
    }

    Button button(String t, View.OnClickListener l) {
        Button b = new Button(this);
        b.setText(t);
        b.setAllCaps(false);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setPadding(18, 0, 18, 0);
        b.setOnClickListener(l);
        b.setFocusable(false);
        return b;
    }

    LinearLayout column() {
        LinearLayout c = new LinearLayout(this);
        c.setOrientation(LinearLayout.VERTICAL);
        return c;
    }
    static LinearLayout.LayoutParams vcell() { return new LinearLayout.LayoutParams(-1, 0, 1f); }   // child of a column
    static LinearLayout.LayoutParams hcell() { return new LinearLayout.LayoutParams(0, -1, 1f); }   // child of a row

    int[] screenPx() {
        android.util.DisplayMetrics m = new android.util.DisplayMetrics();
        getWindowManager().getDefaultDisplay().getRealMetrics(m);
        return new int[]{Math.max(m.widthPixels, m.heightPixels), Math.min(m.widthPixels, m.heightPixels)};  // landscape
    }
    int sideWidth() { return screenPx()[0] * 12 / 100; }
    /** DF window size for the game area: 600 rows of pixels high, width from the area's aspect (multiple of 8). */
    int[] dfWindow() {
        int[] sc = screenPx();
        int gameW = sc[0] - 2 * sideWidth(), gameH = sc[1];
        int w = (int) (600.0 * gameW / gameH) / 8 * 8;
        return new int[]{Math.max(640, Math.min(w, 1600)), 600};
    }

    // ---------------------------------------------------------------- direction pad
    static final String[] PAD_MAP = {null, "w", null, "a", null, "d", null, "s", null};
    static final String[] PAD_WALK = {"Keypad 7", "Keypad 8", "Keypad 9", "Keypad 4", ".", "Keypad 6", "Keypad 1", "Keypad 2", "Keypad 3"};
    static final String[] LBL_MAP = {"", "W", "", "A", "", "D", "", "S", ""};
    static final String[] LBL_WALK = {"\u2196", "\u2191", "\u2197", "\u2190", "Wait", "\u2192", "\u2199", "\u2193", "\u2198"};
    final Button[] pad = new Button[9];
    Button modeBtn;
    boolean walkMode;
    void relabelPad() {
        for (int i = 0; i < 9; i++) {
            String k = (walkMode ? PAD_WALK : PAD_MAP)[i];
            pad[i].setText((walkMode ? LBL_WALK : LBL_MAP)[i]);
            pad[i].setEnabled(k != null);
            pad[i].setVisibility(k != null ? View.VISIBLE : View.INVISIBLE);
        }
        if (modeBtn != null) modeBtn.setText(walkMode ? "Walk" : "Map");
    }
    /** Held like holdButton; the key is chosen by the mode when the finger goes down and released with the same key. */
    Button padButton(int i) {
        Button b = button("", null);
        final String[] held = {null};
        b.setOnTouchListener((v, e) -> {
            switch (e.getActionMasked()) {
                case MotionEvent.ACTION_DOWN:
                    held[0] = (walkMode ? PAD_WALK : PAD_MAP)[i];
                    // A_WAIT is a [KEY:.] (character) binding: send a full keystroke incl. text, one wait per tap
                    if (".".equals(held[0])) { send("key ."); held[0] = null; v.setPressed(true); return true; }
                    if (held[0] != null) { send("down " + held[0]); v.setPressed(true); }
                    return true;
                case MotionEvent.ACTION_UP: case MotionEvent.ACTION_CANCEL:
                    if (held[0] != null) send("up " + held[0]);
                    held[0] = null; v.setPressed(false); return true;
            }
            return true;
        });
        return b;
    }

    Button holdButton(String label, String key) {
        Button b = button(label, null);
        b.setOnTouchListener((v, e) -> {
            switch (e.getActionMasked()) {
                case MotionEvent.ACTION_DOWN: send("down " + key); v.setPressed(true); return true;
                case MotionEvent.ACTION_UP: case MotionEvent.ACTION_CANCEL: send("up " + key); v.setPressed(false); return true;
            }
            return true;
        });
        return b;
    }

    // app-side log (audio path diagnostics), shown below the game log in the Log dialog
    final File appLogFile() { return new File(files, "app.log"); }
    synchronized void appLog(String m) {
        Log.i(TAG, m);
        try (FileOutputStream o = new FileOutputStream(appLogFile(), true)) {
            o.write((android.text.format.DateFormat.format("HH:mm:ss ", System.currentTimeMillis()) + m + "\n").getBytes());
        } catch (Exception ignored) {}
    }

    void setStatus(String s) { ui.post(() -> { status.setText(s); status.setVisibility(s == null ? View.GONE : View.VISIBLE); }); }

    // ---------------------------------------------------------------- setup + launch
    void startGame() {
        try {
            appLogFile().delete();
            File stamp = new File(files, "payload.version");
            if (!stamp.exists() || !readAll(stamp).trim().equals(String.valueOf(PAYLOAD_VERSION))) {
                setStatus("Unpacking game data (first start)...");
                unzipAsset("payload.zip", files);
                try (FileOutputStream o = new FileOutputStream(stamp)) { o.write(String.valueOf(PAYLOAD_VERSION).getBytes()); }
            }
            new File(game, "prefs").mkdirs();
            File init = new File(game, "prefs/init.txt");
            if (!init.exists()) copyFile(new File(files, "payload/init_play.txt"), init);
            int[] win = dfWindow();
            String it = readAll(init).replaceAll("\\[WINDOWEDX:\\d+\\]", "[WINDOWEDX:" + win[0] + "]")
                                     .replaceAll("\\[WINDOWEDY:\\d+\\]", "[WINDOWEDY:" + win[1] + "]");
            try (FileOutputStream o = new FileOutputStream(init)) { o.write(it.getBytes()); }
            appLog("display: screen " + screenPx()[0] + "x" + screenPx()[1] + ", DF window " + win[0] + "x" + win[1]);
            for (File f : new File[]{inFifo, audioFifo}) { f.delete(); Os.mkfifo(f.getPath(), 0600); }
            frameFile.delete();
            if (logFile.exists()) logFile.renameTo(new File(files, "recomp.prev.log"));
            appLog("start: app " + PAYLOAD_VERSION + ", device " + android.os.Build.MODEL + ", Android " + android.os.Build.VERSION.RELEASE);
            String lib = getApplicationInfo().nativeLibraryDir;
            ProcessBuilder pb = new ProcessBuilder(lib + "/libdwarfort_exe.so");
            pb.directory(game);
            java.util.Map<String, String> e = pb.environment();
            e.put("LD_LIBRARY_PATH", lib);
            e.put("HOME", game.getPath());
            e.put("RECOMP_IMG_DIR", new File(files, "payload/img").getPath());
            e.put("RECOMP_BASE_PATH", game.getPath());
            e.put("SDL_VIDEODRIVER", "dummy");
            e.put("SDL_AUDIODRIVER", "dummy");
            e.put("SDL_RENDER_DRIVER", "software");
            e.put("RECOMP_FRAME_SHM", frameFile.getPath());
            e.put("RECOMP_INPUT_FIFO", inFifo.getPath());
            e.put("RECOMP_AUDIO_FIFO", audioFifo.getPath());
            e.put("LANG", "C");
            e.put("RECOMP_INPUT_TRACE", "1");                        // key/text events in recomp.log (device triage)
            pb.redirectErrorStream(true);
            pb.redirectOutput(logFile);
            proc = pb.start();
            setStatus("Starting... (the first screen takes ~20 s)");
            new Thread(this::audioLoop, "df-audio").start();
            new Thread(() -> {                                       // input FIFO: blocks until the game opened it
                try { input = new FileOutputStream(inFifo); send("focus"); } catch (Exception ex) { Log.e(TAG, "fifo", ex); }
            }, "df-input").start();
            view.startRender();
            int rc = proc.waitFor();
            running = false;
            setStatus("Game exited (rc=" + rc + "). Tap Log.");
        } catch (Exception ex) {
            Log.e(TAG, "start", ex);
            setStatus("Start failed: " + ex);
        }
    }

    void unzipAsset(String name, File dst) throws Exception {
        try (ZipInputStream z = new ZipInputStream(getAssets().open(name))) {
            ZipEntry en;
            byte[] buf = new byte[1 << 16];
            while ((en = z.getNextEntry()) != null) {
                File out = new File(dst, en.getName());
                if (en.isDirectory()) { out.mkdirs(); continue; }
                out.getParentFile().mkdirs();
                try (FileOutputStream o = new FileOutputStream(out)) { int n; while ((n = z.read(buf)) > 0) o.write(buf, 0, n); }
            }
        }
        File data = new File(game, "data");
        if (!data.exists()) { game.mkdirs(); Os.symlink(new File(files, "payload/data").getPath(), data.getPath()); }
    }

    static String readAll(File f) throws Exception {
        try (InputStream i = new FileInputStream(f)) { return new String(i.readAllBytes()); }
    }
    static void copyFile(File a, File b) throws Exception {
        try (InputStream i = new FileInputStream(a); OutputStream o = new FileOutputStream(b)) { i.transferTo(o); }
    }

    // ---------------------------------------------------------------- input
    synchronized void send(String cmd) {
        OutputStream o = input;
        if (o == null) return;
        try { o.write((cmd + "\n").getBytes()); o.flush(); } catch (Exception ex) { Log.w(TAG, "send " + cmd, ex); }
    }

    void toggleKeyboard() {
        InputMethodManager im = (InputMethodManager) getSystemService(Context.INPUT_METHOD_SERVICE);
        view.requestFocus();
        im.toggleSoftInput(InputMethodManager.SHOW_FORCED, 0);
    }

    static String sdlKey(int code, KeyEvent ev) {
        switch (code) {
            case KeyEvent.KEYCODE_ENTER: return "Return";
            case KeyEvent.KEYCODE_ESCAPE: case KeyEvent.KEYCODE_BACK: return "Escape";
            case KeyEvent.KEYCODE_SPACE: return "Space";
            case KeyEvent.KEYCODE_DEL: return "Backspace";
            case KeyEvent.KEYCODE_TAB: return "Tab";
            case KeyEvent.KEYCODE_DPAD_UP: return "Up";
            case KeyEvent.KEYCODE_DPAD_DOWN: return "Down";
            case KeyEvent.KEYCODE_DPAD_LEFT: return "Left";
            case KeyEvent.KEYCODE_DPAD_RIGHT: return "Right";
            case KeyEvent.KEYCODE_PAGE_UP: return "PageUp";
            case KeyEvent.KEYCODE_PAGE_DOWN: return "PageDown";
        }
        int u = ev == null ? 0 : ev.getUnicodeChar(0);
        if (u > 32 && u < 127) return String.valueOf((char) u);
        return null;
    }

    @Override public boolean onKeyDown(int code, KeyEvent ev) {
        String k = sdlKey(code, ev);
        if (k == null) return super.onKeyDown(code, ev);
        if (ev.getRepeatCount() == 0) { send("down " + k); if (k.length() == 1) send("text " + k); }
        return true;
    }
    @Override public boolean onKeyUp(int code, KeyEvent ev) {
        String k = sdlKey(code, ev);
        if (k == null) return super.onKeyUp(code, ev);
        send("up " + k);
        return true;
    }

    // ---------------------------------------------------------------- audio
    void audioLoop() {
        int min = AudioTrack.getMinBufferSize(44100, AudioFormat.CHANNEL_OUT_STEREO, AudioFormat.ENCODING_PCM_16BIT);
        AudioTrack t = new AudioTrack.Builder()
                .setAudioAttributes(new AudioAttributes.Builder().setUsage(AudioAttributes.USAGE_GAME)
                        .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC).build())
                .setAudioFormat(new AudioFormat.Builder().setSampleRate(44100).setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                        .setChannelMask(AudioFormat.CHANNEL_OUT_STEREO).build())
                .setBufferSizeInBytes(Math.max(min, 16384)).setTransferMode(AudioTrack.MODE_STREAM).build();
        t.play();
        AudioManager am = (AudioManager) getSystemService(Context.AUDIO_SERVICE);
        appLog("audio: AudioTrack state=" + t.getState() + " play=" + t.getPlayState() + " min=" + min
                + " media volume " + am.getStreamVolume(AudioManager.STREAM_MUSIC) + "/" + am.getStreamMaxVolume(AudioManager.STREAM_MUSIC));
        byte[] buf = new byte[8192];
        try (FileInputStream in = new FileInputStream(audioFifo)) {           // blocks until the game starts audio
            appLog("audio: FIFO opened by the game");
            int n; long total = 0, last = System.currentTimeMillis(); int peak = 0, wr = 0;
            while (running && (n = in.read(buf)) > 0) {
                wr = t.write(buf, 0, n);
                total += n;
                for (int i = 0; i + 1 < n; i += 2) { int v = Math.abs((short) ((buf[i] & 0xff) | (buf[i + 1] << 8))); if (v > peak) peak = v; }
                long now = System.currentTimeMillis();
                if (now - last >= 10000) {
                    appLog("audio: " + total / 1024 + " KB from game, peak " + peak + "/32767, last write " + wr
                            + ", track play=" + t.getPlayState() + ", head " + t.getPlaybackHeadPosition());
                    last = now; peak = 0;
                }
            }
            appLog("audio: FIFO ended after " + total / 1024 + " KB");
        } catch (Exception ex) { appLog("audio: error " + ex); }
        t.stop();
        t.release();
    }

    // ---------------------------------------------------------------- log
    void showLog() {
        String txt;
        try {
            String s = readAll(logFile);
            txt = s.length() > 120000 ? s.substring(s.length() - 120000) : s;
            File al = appLogFile();
            if (al.exists()) { String a = readAll(al); txt += "\n---- app.log ----\n" + (a.length() > 20000 ? a.substring(a.length() - 20000) : a); }
        } catch (Exception ex) { txt = "no log: " + ex; }
        final String body = txt;
        ScrollView sv = new ScrollView(this);
        TextView tv = new TextView(this);
        tv.setTextIsSelectable(true);
        tv.setTextSize(10);
        tv.setText(body);
        sv.addView(tv);
        new android.app.AlertDialog.Builder(this).setTitle("recomp.log").setView(sv)
                .setPositiveButton("Share", (d, w) -> {
                    Intent i = new Intent(Intent.ACTION_SEND);
                    i.setType("text/plain");
                    i.putExtra(Intent.EXTRA_TEXT, body);
                    startActivity(Intent.createChooser(i, "Share recomp.log"));
                })
                .setNegativeButton("Close", null).show();
    }

    @Override protected void onDestroy() {
        running = false;
        if (proc != null) proc.destroy();
        super.onDestroy();
    }

    // ---------------------------------------------------------------- display + touch
    class GameView extends SurfaceView implements SurfaceHolder.Callback {
        volatile SurfaceHolder holder;
        Bitmap bmp;
        int[] pix;
        final Rect dst = new Rect();
        final Paint paint = new Paint();
        int gw = 912, gh = 600;
        long downAt; float downX, downY; boolean rightDone, moved;

        GameView(Context c) {
            super(c);
            getHolder().addCallback(this);
            setFocusable(true);
            setFocusableInTouchMode(true);
            paint.setFilterBitmap(false);
        }
        public void surfaceCreated(SurfaceHolder h) { holder = h; }
        public void surfaceChanged(SurfaceHolder h, int f, int w, int hh) { holder = h; }
        public void surfaceDestroyed(SurfaceHolder h) { holder = null; }

        void startRender() { new Thread(this::renderLoop, "df-render").start(); }

        void renderLoop() {
            MappedByteBuffer map = null;
            long mapSize = 0;
            int lastSeq = -1;
            while (running) {
                try {
                    Thread.sleep(16);
                    if (!frameFile.exists() || frameFile.length() < 64) continue;
                    if (map == null || frameFile.length() != mapSize) {
                        try (RandomAccessFile f = new RandomAccessFile(frameFile, "r")) {
                            mapSize = f.length();
                            map = f.getChannel().map(FileChannel.MapMode.READ_ONLY, 0, mapSize);
                            map.order(ByteOrder.LITTLE_ENDIAN);
                        }
                    }
                    if (map.getInt(0) != 0x52464d31) continue;
                    int seq = map.getInt(12);
                    if ((seq & 1) != 0 || seq == lastSeq) continue;
                    int w = map.getInt(4), h = map.getInt(8);
                    if (w <= 0 || h <= 0 || 64L + 4L * w * h > mapSize) continue;
                    if (bmp == null || bmp.getWidth() != w || bmp.getHeight() != h) {
                        bmp = Bitmap.createBitmap(w, h, Bitmap.Config.ARGB_8888);
                        pix = new int[w * h];
                    }
                    map.position(64);
                    IntBuffer ib = map.slice().order(ByteOrder.LITTLE_ENDIAN).asIntBuffer();
                    ib.get(pix, 0, w * h);
                    if (map.getInt(12) != seq) continue;                 // torn frame: try again
                    lastSeq = seq;
                    bmp.setPixels(pix, 0, w, 0, 0, w, h);
                    gw = w; gh = h;
                    if (status.getVisibility() == View.VISIBLE) setStatus(null);
                    SurfaceHolder hd = holder;
                    if (hd == null) continue;
                    Canvas c = hd.lockCanvas();
                    if (c == null) continue;
                    c.drawColor(Color.BLACK);
                    float s = Math.min((float) c.getWidth() / w, (float) c.getHeight() / h);
                    int dw = (int) (w * s), dh = (int) (h * s);
                    dst.set((c.getWidth() - dw) / 2, (c.getHeight() - dh) / 2, (c.getWidth() + dw) / 2, (c.getHeight() + dh) / 2);
                    c.drawBitmap(bmp, null, dst, paint);
                    hd.unlockCanvasAndPost(c);
                } catch (Exception ex) {
                    Log.w(TAG, "render", ex);
                    map = null;
                }
            }
        }

        int gx(float x) { return dst.width() == 0 ? (int) x : (int) ((x - dst.left) * gw / dst.width()); }
        int gy(float y) { return dst.height() == 0 ? (int) y : (int) ((y - dst.top) * gh / dst.height()); }

        float pinch0 = -1; boolean pinched;
        @Override public boolean onTouchEvent(MotionEvent e) {
            if (e.getPointerCount() == 2 && e.getActionMasked() == MotionEvent.ACTION_MOVE) {   // pinch = [ / ] (DF zoom)
                float d = (float) Math.hypot(e.getX(0) - e.getX(1), e.getY(0) - e.getY(1));
                if (pinch0 < 0) pinch0 = d;
                else if (d > pinch0 * 1.25f) { send("move " + gx((e.getX(0) + e.getX(1)) / 2) + " " + gy((e.getY(0) + e.getY(1)) / 2)); send("key ["); pinch0 = d; pinched = true; }
                else if (d < pinch0 / 1.25f) { send("move " + gx((e.getX(0) + e.getX(1)) / 2) + " " + gy((e.getY(0) + e.getY(1)) / 2)); send("key ]"); pinch0 = d; pinched = true; }
                return true;
            }
            if (e.getActionMasked() == MotionEvent.ACTION_DOWN || e.getActionMasked() == MotionEvent.ACTION_UP) pinch0 = -1;
            int x = gx(e.getX()), y = gy(e.getY());
            switch (e.getActionMasked()) {
                case MotionEvent.ACTION_DOWN:
                    downAt = e.getEventTime(); downX = e.getX(); downY = e.getY(); rightDone = false; moved = false;
                    send("move " + x + " " + y);
                    send("press " + x + " " + y);
                    break;
                case MotionEvent.ACTION_POINTER_DOWN:                         // second finger: right click unless it pinches
                    if (!rightDone) send("release " + x + " " + y);
                    rightDone = true; pinched = false; pinch0 = -1;
                    break;
                case MotionEvent.ACTION_POINTER_UP:
                    if (!pinched && e.getPointerCount() == 2) send("rclick " + x + " " + y);
                    pinched = true;                                           // one right click per two-finger touch
                    break;
                case MotionEvent.ACTION_MOVE:
                    if (Math.abs(e.getX() - downX) + Math.abs(e.getY() - downY) > 20) moved = true;
                    if (!rightDone) send("move " + x + " " + y);
                    if (!moved && !rightDone && e.getEventTime() - downAt > 700) { // long press: right click
                        send("release " + x + " " + y);
                        send("rclick " + x + " " + y);
                        rightDone = true;
                    }
                    break;
                case MotionEvent.ACTION_UP:
                    if (!rightDone) send("release " + x + " " + y);
                    break;
            }
            return true;
        }

        @Override public boolean onCheckIsTextEditor() { return true; }
        @Override public InputConnection onCreateInputConnection(EditorInfo info) {
            info.inputType = InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS;
            info.imeOptions = EditorInfo.IME_FLAG_NO_EXTRACT_UI;
            return new BaseInputConnection(this, false) {
                @Override public boolean commitText(CharSequence t, int pos) {
                    for (int i = 0; i < t.length(); i++) {
                        char ch = t.charAt(i);
                        if (ch == ' ') send("key Space");
                        else if (ch == '\n') send("key Return");
                        else send("key " + ch);
                    }
                    return true;
                }
                @Override public boolean deleteSurroundingText(int a, int b) { send("key Backspace"); return true; }
                @Override public boolean sendKeyEvent(KeyEvent ev) {
                    if (ev.getAction() == KeyEvent.ACTION_DOWN) { String k = sdlKey(ev.getKeyCode(), ev); if (k != null) send("key " + k); }
                    return true;
                }
            };
        }
    }
}
