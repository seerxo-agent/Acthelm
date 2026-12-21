"""Run the signer integration rehearsal and watch every process in this container for libsqlite3 while it runs.

The rehearsal starts the real signer (python -m app.review_signer) as a subprocess. A watcher thread reads
/proc/<pid>/maps of every process every 10 ms. A shared library stays mapped until its process exits, so a signer
that ever loaded SQLite would be seen while it runs. Child executables (openssl, ssh-keygen) are checked with ldd.
"""
import os, runpy, shutil, subprocess, sys, threading, time

seen, mapped, stop = {}, set(), threading.Event()

def scan():
    for pid in os.listdir("/proc"):
        if not pid.isdigit() or int(pid) == os.getpid():
            continue
        try:
            cmd = open(f"/proc/{pid}/cmdline", "rb").read().replace(b"\0", b" ").decode(errors="replace").strip()
            maps = open(f"/proc/{pid}/maps").read()
        except OSError:
            continue
        seen.setdefault(pid, cmd)
        if "libsqlite3" in maps:
            mapped.add((pid, cmd))

def watch():
    while not stop.is_set():
        scan(); time.sleep(0.01)

print("IMAGE_SQLITE_FILES", subprocess.run(["sh", "-c", "ls /usr/lib/x86_64-linux-gnu/libsqlite3* "
      "/usr/local/lib/python3.12/lib-dynload/_sqlite3* 2>/dev/null"], capture_output=True, text=True).stdout.split())
for b in ["/usr/bin/openssl", shutil.which("ssh-keygen") or "", shutil.which("git") or "", sys.executable]:
    if b:
        print("LINKS_LIBSQLITE3", b, "libsqlite3" in subprocess.run(["ldd", b], capture_output=True, text=True).stdout)
print("GIT_IN_IMAGE", shutil.which("git") is not None)
t = threading.Thread(target=watch, daemon=True); t.start()
code = 0
try:
    runpy.run_path(sys.argv[1], run_name="__main__")
except SystemExit as e:
    code = e.code
finally:
    stop.set(); t.join(); scan()
    signers = sorted({c for c in seen.values() if "app.review_signer" in c})
    print("REHEARSAL_EXIT", code)
    print("PROCESSES_OBSERVED", len(seen))
    print("SIGNER_PROCESSES_OBSERVED", len([p for p, c in seen.items() if "app.review_signer" in c]), signers)
    print("PROBE_PROCESS_SQLITE_MODULES", sorted(m for m in sys.modules if "sqlite" in m),
          "MAPS", "libsqlite3" in open("/proc/self/maps").read())
    print("ANY_OTHER_PROCESS_MAPPED_LIBSQLITE3", sorted(mapped) or False)
    sys.stdout.flush()
