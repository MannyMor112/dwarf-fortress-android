#!/usr/bin/env python3
"""emulate_app.py - stand-in for DFActivity (android/java/org/recomp/df/DFActivity.java) on this ARM64 Linux host.

Runs the Android (bionic) build exactly as the app launches it - same environment variables, FIFOs and frame file -
through Android 14's own linker64/libc from build/android/bionic-root (no emulator, native speed), then:
  * writes the same text commands the app's touch/key handlers write (input FIFO), from a timed script
  * reads frames from RECOMP_FRAME_SHM like the render thread (header "1MFR", seq even = complete) and saves PNGs
  * drains the audio FIFO like the AudioTrack thread and reports loudness per second
With APK=<path.apk> it reproduces the installed app instead: lib/arm64-v8a/* is extracted to <workdir>/lib (the
nativeLibraryDir) and assets/payload.zip into <workdir>/files like DFActivity.unzipAsset (img blobs, data, init) - so
nothing from build/run is used (that is how the S23 RECOMP_IMG_DIR bug of 2026-12-07 slipped through).
Usage: emulate_app.py <workdir> <seconds> <script.txt>   (script lines: "<ms> <command>", e.g. "13000 move 447 306";
       "<ms> shot <name>" saves the current shared frame)
"""
import math, mmap, os, struct, subprocess, sys, threading, time, zipfile, zlib

P = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
R = os.environ.get("BIONIC_ROOT", os.path.join(P, "build/android/bionic-root"))


def png(path, w, h, argb_le):
    raw = bytearray()
    for y in range(h):
        raw.append(0)
        row = argb_le[y * w * 4:(y + 1) * w * 4]
        rgb = bytearray(w * 3)
        rgb[0::3] = row[2::4]; rgb[1::3] = row[1::4]; rgb[2::3] = row[0::4]   # B,G,R,A bytes -> R,G,B
        raw += rgb
    def chunk(t, d):
        c = t + d
        return struct.pack(">I", len(d)) + c + struct.pack(">I", zlib.crc32(c) & 0xffffffff)
    open(path, "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0))
                           + chunk(b"IDAT", zlib.compress(bytes(raw), 6)) + chunk(b"IEND", b""))


def main():
    W, secs, script = sys.argv[1], float(sys.argv[2]), sys.argv[3]
    game = os.path.join(W, "files/game"); files = os.path.join(W, "files")
    os.makedirs(os.path.join(game, "prefs"), exist_ok=True); os.makedirs(os.path.join(W, "shots"), exist_ok=True)
    apk = os.environ.get("APK")
    exe, img, lib = os.path.join(P, "build/android/dwarfort-android"), os.path.join(P, "build/run"), f"{R}/data/app_libs"
    if apk:
        lib = os.path.join(W, "lib")
        if not os.path.exists(os.path.join(files, "payload/img/img_df.bin")):
            with zipfile.ZipFile(apk) as z:
                for n in z.namelist():
                    if n.startswith("lib/arm64-v8a/"):
                        os.makedirs(lib, exist_ok=True)
                        with open(os.path.join(lib, os.path.basename(n)), "wb") as o: o.write(z.read(n))
                z.extract("assets/payload.zip", W)
            zipfile.ZipFile(os.path.join(W, "assets/payload.zip")).extractall(files)
            os.chmod(os.path.join(lib, "libdwarfort_exe.so"), 0o755)
        exe, img = os.path.join(lib, "libdwarfort_exe.so"), os.path.join(files, "payload/img")
        if not os.path.exists(os.path.join(game, "data")):
            os.symlink(os.path.join(files, "payload/data"), os.path.join(game, "data"))
        init_src = os.path.join(files, "payload/init_play.txt")
    else:
        if not os.path.exists(os.path.join(game, "data")):
            os.symlink(os.path.join(P, "originals/df53/data"), os.path.join(game, "data"))
        init_src = os.path.join(P, "oracle/init_play.txt")
    init = os.path.join(game, "prefs/init.txt")
    if not os.path.exists(init):
        open(init, "w").write(open(init_src).read())
    frame, infifo, aufifo = (os.path.join(files, n) for n in ("frame.shm", "input.fifo", "audio.fifo"))
    for f in (infifo, aufifo, frame):
        if os.path.exists(f): os.unlink(f)
    os.mkfifo(infifo, 0o600); os.mkfifo(aufifo, 0o600)
    env = {"LD_LIBRARY_PATH": f"{R}/apex/com.android.runtime/lib64/bionic:{R}/system/lib64:{R}/apex/com.android.i18n/lib64:{lib}",
           "HOME": game, "RECOMP_IMG_DIR": img, "RECOMP_BASE_PATH": game,
           "SDL_VIDEODRIVER": "dummy", "SDL_AUDIODRIVER": "dummy", "SDL_RENDER_DRIVER": "software",
           "RECOMP_FRAME_SHM": frame, "RECOMP_INPUT_FIFO": infifo, "RECOMP_AUDIO_FIFO": aufifo, "LANG": "C"}
    for kv in os.environ.get("RUNENV", "").split():
        k, v = kv.split("=", 1); env[k] = v
    open(os.path.join(W, "recomp.log"), "w").close()        # O_APPEND: bionic stdio flushes at its own cached offset
    log = open(os.path.join(W, "recomp.log"), "a")
    proc = subprocess.Popen([f"{R}/apex/com.android.runtime/bin/linker64", exe],
                            cwd=game, env=env, stdout=log, stderr=subprocess.STDOUT)
    t0 = time.time()
    audio = {"bytes": 0, "rms": []}

    def audio_loop():                                   # = DFActivity.audioLoop (FileInputStream on the FIFO)
        with open(aufifo, "rb", buffering=0) as f:
            acc = b""
            while True:
                b = f.read(8192)
                if not b: break
                audio["bytes"] += len(b); acc += b
                if len(acc) >= 176400:                     # one second of s16le stereo 44100
                    n = len(acc) // 2; s = struct.unpack("<%dh" % n, acc[:n * 2])
                    audio["rms"].append(round(math.sqrt(sum(x * x for x in s) / n))); acc = b""
    threading.Thread(target=audio_loop, daemon=True).start()
    out = {"f": None}
    def input_open():                                   # = DFActivity df-input thread (blocks until the game opened it)
        out["f"] = open(infifo, "w", buffering=1); out["f"].write("focus\n")
    threading.Thread(target=input_open, daemon=True).start()

    events = []
    for l in open(script):
        l = l.strip()
        if l and not l.startswith("#"):
            t, cmd = l.split(" ", 1); events.append((int(t), cmd))
    nframes, last_seq = 0, -1
    while time.time() - t0 < secs and proc.poll() is None:
        now = (time.time() - t0) * 1000
        while events and events[0][0] <= now:
            t, cmd = events.pop(0)
            if cmd.startswith("shot "):
                save_shot(frame, os.path.join(W, "shots", cmd[5:] + ".png"))
            elif out["f"]:
                out["f"].write(cmd + "\n")
        if os.path.exists(frame) and os.path.getsize(frame) >= 64:
            with open(frame, "rb") as f:
                h = f.read(24)
            if h[:4] == b"1MFR":
                seq = struct.unpack_from("<I", h, 12)[0]
                if seq % 2 == 0 and seq != last_seq: nframes += 1; last_seq = seq
        time.sleep(0.02)
    rc = proc.poll()
    if rc is None: proc.kill(); rc = "killed(timeout)"
    print(f"rc={rc} secs={time.time() - t0:.0f} distinct_frames={nframes} audio_bytes={audio['bytes']} "
          f"audio_rms_per_s={audio['rms'][-20:]}")


def save_shot(frame, path):
    try:
        with open(frame, "rb") as f:
            d = f.read()
        w, h = struct.unpack_from("<II", d, 4)
        png(path, w, h, d[64:64 + w * h * 4])
    except Exception as e:
        print("shot failed", e)


if __name__ == "__main__":
    main()
