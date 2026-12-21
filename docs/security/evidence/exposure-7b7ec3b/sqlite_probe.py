import runpy, sys, os, subprocess, shutil
def maps(pid="self"):
    try: return "libsqlite3" in open(f"/proc/{pid}/maps").read()
    except OSError: return None
print("IMAGE_SQLITE_FILES", subprocess.run(["sh","-c","ls /usr/lib/x86_64-linux-gnu/libsqlite3* /usr/local/lib/python3.12/lib-dynload/_sqlite3* 2>/dev/null"],capture_output=True,text=True).stdout.split())
for b in ["/usr/bin/openssl", shutil.which("ssh-keygen") or "", shutil.which("git") or "", sys.executable]:
    if b:
        out = subprocess.run(["ldd", b], capture_output=True, text=True).stdout
        print("LINKS_LIBSQLITE3", b, "libsqlite3" in out)
import app.review_signer as rs
print("AFTER_IMPORT sqlite_modules", sorted(m for m in sys.modules if "sqlite" in m), "maps", maps())
code = 0
try:
    runpy.run_path(sys.argv[1], run_name="__main__")
except SystemExit as e:
    code = e.code
finally:
    print("AFTER_FULL_REVIEW_REHEARSAL exit", code, "sqlite_modules", sorted(m for m in sys.modules if "sqlite" in m), "maps", maps())
    sys.stdout.flush()
