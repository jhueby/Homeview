#!/usr/bin/env python3
"""Monthly refresh of the location database behind Homeview's Attack map tab.

Downloads DB-IP's free City Lite database (CC BY 4.0, https://db-ip.com/db/download/ip-to-city-lite) for the
current month, checks it, and swaps it in. Homeview notices the new file within five minutes. If this month's
file is not out yet or the download is bad, the existing database stays in place. Run by homeview-geo-update.timer.
"""
import datetime
import gzip
import os
import shutil
import sys
import tempfile
import urllib.error
import urllib.request

DEST = os.environ.get("GEO_DB", "/var/lib/homeview-geo/dbip-city-lite.mmdb")
URL = "https://download.db-ip.com/free/dbip-city-lite-{:%Y-%m}.mmdb.gz"
MARKER = b"\xab\xcd\xefMaxMind.com"


def main() -> int:
    today = datetime.date.today()
    os.makedirs(os.path.dirname(DEST), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(DEST), suffix=".part")
    os.close(fd)
    try:
        for month in (today, today.replace(day=1) - datetime.timedelta(days=1)):
            url = URL.format(month)
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "homeview-geo-update"})
                with urllib.request.urlopen(req, timeout=120) as r, gzip.GzipFile(fileobj=r) as gz, open(tmp, "wb") as out:
                    shutil.copyfileobj(gz, out, 1 << 20)
                break
            except urllib.error.HTTPError as e:
                if e.code != 404:
                    raise
                print(f"{url}: not published yet")
        else:
            print("no database to download; keeping the current one")
            return 1
        size = os.path.getsize(tmp)
        with open(tmp, "rb") as f:
            f.seek(max(0, size - 128 * 1024))
            tail = f.read()
        if size < 50 * 1024 * 1024 or MARKER not in tail or b"DBIP-City-Lite" not in tail:
            print(f"download does not look like the City Lite database ({size} bytes); keeping the current one")
            return 1
        os.chmod(tmp, 0o644)
        os.replace(tmp, DEST)
        print(f"installed {url} ({size // (1024 * 1024)} MB)")
        return 0
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


if __name__ == "__main__":
    sys.exit(main())
