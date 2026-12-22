"""Build static/world.json (country outlines as SVG paths) from world-atlas's countries-110m.json.

The source is https://cdn.jsdelivr.net/npm/world-atlas@2/countries-110m.json (Natural Earth 1:110m, public
domain). It is TopoJSON; this decodes it and projects it (Web Mercator) onto a 1000-wide canvas, so
the page needs no map library. Run once on the workstation; the result is committed.

    python -I deploy/geo/build_world.py <countries-110m.json> static/world.json
"""
import json
import math
import sys

W = 1000.0
SKIP = {"010"}          # Antarctica: nothing to see there, and Mercator stretches it across the bottom
VIEWBOX = [0, 141, 1000, 558]   # about 78 N .. 58 S
MAX_LAT = 85.0


def project(lon: float, lat: float) -> tuple[float, float]:
    """Web Mercator onto a 1000-wide canvas. static/attackmap.js (amXY) must match this."""
    lat = max(-MAX_LAT, min(MAX_LAT, lat))
    y = (1 - math.log(math.tan(math.pi / 4 + math.radians(lat) / 2)) / math.pi) / 2 * W
    return round((lon + 180.0) / 360.0 * W, 1), round(y, 1)


def main(src: str, dst: str) -> None:
    topo = json.load(open(src, encoding="utf-8"))
    sx, sy = topo["transform"]["scale"]
    tx, ty = topo["transform"]["translate"]
    arcs = []
    for arc in topo["arcs"]:                      # delta-encoded integer points
        x = y = 0
        pts = []
        for dx, dy in arc:
            x += dx
            y += dy
            pts.append(project(x * sx + tx, y * sy + ty))
        arcs.append(pts)

    def ring(idx: list[int]) -> str:
        pts: list[tuple[float, float]] = []
        for i in idx:
            seg = arcs[i] if i >= 0 else arcs[~i][::-1]
            for p in seg:
                if not pts or pts[-1] != p:
                    pts.append(p)
        if len(pts) > 1 and pts[0] == pts[-1]:
            pts.pop()
        if len(pts) < 3:
            return ""
        # A ring that crosses the date line jumps from one edge of the map to the other, which would draw a band
        # across the whole world. Unwrap it into one continuous shape, then draw it at both edges.
        flat = [pts[0]]
        for x, y in pts[1:]:
            while x - flat[-1][0] > W / 2:
                x -= W
            while x - flat[-1][0] < -W / 2:
                x += W
            flat.append((round(x, 1), y))
        fmt = lambda v: ("%.1f" % v).rstrip("0").rstrip(".")  # noqa: E731
        draw = lambda ring: ("M" + fmt(ring[0][0]) + " " + fmt(ring[0][1]) + "L"  # noqa: E731
                             + " ".join(fmt(a) + " " + fmt(b) for a, b in ring[1:]) + "Z")
        xs = [x for x, _ in flat]
        d = draw(flat)
        if min(xs) < 0:
            d += draw([(x + W, y) for x, y in flat])
        if max(xs) > W:
            d += draw([(x - W, y) for x, y in flat])
        return d

    out = []
    for g in topo["objects"]["countries"]["geometries"]:
        if g.get("id") in SKIP:
            continue
        polys = g["arcs"] if g["type"] == "MultiPolygon" else [g["arcs"]]
        d = "".join(ring(r) for poly in polys for r in poly)
        if d:
            out.append({"n": g.get("properties", {}).get("name", ""), "d": d})
    json.dump({"viewBox": VIEWBOX, "countries": out}, open(dst, "w", encoding="utf-8"), separators=(",", ":"))
    print(len(out), "countries ->", dst)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
