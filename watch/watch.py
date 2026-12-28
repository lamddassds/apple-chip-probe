"""Checks web addresses and the answers they must give. The checks come from the TARGETS environment variable.

Prints one line per check: its number, then OK, WARN or FAIL, then a short reason.
Exit code 1 when any check fails. Nothing from the configuration is printed.
"""
from __future__ import annotations

import base64
import json
import lzma
import os
import re
import socket
import sys
import urllib.error
import urllib.request

LIMIT = 2_000_000


class Stop(Exception):
    def __init__(self, reason: str, warn: bool = False):
        super().__init__(reason)
        self.warn = warn


def load() -> dict:
    raw = os.environ.get("TARGETS", "").strip()
    if not raw:
        print("TARGETS is not set")
        raise SystemExit(2)
    try:
        return json.loads(lzma.decompress(base64.b64decode(raw)).decode("utf-8"))
    except Exception:
        print("TARGETS cannot be read")
        raise SystemExit(2)


def get(url, method, ua, headers, body, rng):
    h = {"User-Agent": ua, **headers}
    if rng:
        h["Range"] = "bytes=0-0"
    req = urllib.request.Request(url, data=body, method=method, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            text = b"" if method == "HEAD" else r.read(1 if rng else LIMIT)
            return r.status, r.headers, text.decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.headers, ""
    except (TimeoutError, socket.timeout):
        raise Stop("timeout")
    except urllib.error.URLError as e:
        if isinstance(e.reason, (TimeoutError, socket.timeout)):
            raise Stop("timeout")
        raise Stop("connection error")
    except OSError:
        raise Stop("connection error")


def size_of(h) -> int:
    cr = h.get("Content-Range") or ""
    if "/" in cr and cr.rsplit("/", 1)[1].isdigit():
        return int(cr.rsplit("/", 1)[1])
    cl = h.get("Content-Length") or ""
    return int(cl) if cl.isdigit() else 0


def fmt(template: str, ctx: dict) -> str:
    try:
        return template.format_map(ctx)
    except (KeyError, IndexError, ValueError):
        raise Stop("no value")


def jget(obj, path: str):
    for part in path.split("."):
        if not isinstance(obj, dict) or part not in obj:
            return None
        obj = obj[part]
    return obj


def capture(c: dict, ctx: dict, text: str, url: str, data) -> None:
    src = url if c.get("from") == "url" else text
    if "regex" in c:
        found = re.findall(c["regex"], src, re.M if "m" in c.get("flags", "") else 0)
        val = found if c.get("all") else (found[0] if found else None)
    elif "json" in c:
        val = jget(data, c["json"])
    else:
        p = c["pick"]
        want = fmt(p["value"], ctx)
        items = jget(data, p["list"]) if isinstance(data, dict) else None
        val = None
        for item in items if isinstance(items, list) else []:
            if isinstance(item, dict) and str(item.get(p["key"])) == want:
                val = jget(item, p["get"])
                break
    if val in (None, "", []):
        if c.get("optional"):
            return
        raise Stop("no value")
    if c.get("int"):
        try:
            val = int(val)
        except (TypeError, ValueError):
            raise Stop("no value")
    if "contains" in c and c["contains"] not in str(val):
        raise Stop("wrong value")
    if "hasnot" in c and c["hasnot"] in str(val):
        raise Stop("wrong value")
    ctx[c["as"]] = val


def equal(e: dict, ctx: dict) -> None:
    try:
        a, b = fmt(e["a"], ctx), fmt(e["b"], ctx)
    except Stop:
        if e.get("optional"):
            return
        raise
    if a != b:
        raise Stop("wrong value", warn=bool(e.get("warn")))


def needs_json(s: dict) -> bool:
    return "json_true" in s or any("json" in c or "pick" in c for c in s.get("captures", []))


def step(s: dict, ctx: dict, alarm: bool) -> None:
    ua = s["ua_alarm"] if alarm and "ua_alarm" in s else s["ua"]
    url = fmt(s["url"], ctx)
    headers = s.get("headers", {})

    if s.get("both"):
        head, hh, _ = get(url, "HEAD", ua, headers, None, False)
        if head != 200:
            raise Stop(f"HTTP {head}")
        got, hg, _ = get(url, "GET", ua, headers, None, True)
        if got != 206:
            raise Stop(f"HTTP {got}")
        if "size_eq" in s and s["size_eq"] not in (size_of(hh), size_of(hg)):
            raise Stop("wrong size")
        return

    rng = bool(s.get("range"))
    body = s["body"].encode("utf-8") if "body" in s else None
    status, hd, text = get(url, s.get("method", "GET"), ua, headers, body, rng)
    if s.get("challenge_warn") and (hd.get("cf-mitigated") or "").lower() == "challenge":
        raise Stop("bot check", warn=True)
    if status not in s.get("ok", [200]):
        raise Stop(f"HTTP {status}")

    low = text.lower()
    if "min_len" in s and len(text) <= s["min_len"]:
        raise Stop("text too short")
    if any(x not in low for x in s.get("has", [])):
        raise Stop("text missing")
    if any(x in low for x in s.get("hasnot", [])):
        raise Stop("text forbidden")
    if "starts" in s and not text.strip().startswith(tuple(s["starts"])):
        raise Stop("text missing")

    data = None
    if needs_json(s) and text:
        try:
            data = json.loads(text)
        except ValueError:
            data = None
    if "json_true" in s and jget(data, s["json_true"]) is not True:
        raise Stop("wrong value")

    for c in s.get("captures", []):
        capture(c, ctx, text, url, data)
    for e in s.get("equal", []):
        equal(e, ctx)

    if "size_gt" in s and size_of(hd) <= s["size_gt"]:
        raise Stop("wrong size")
    if "size_eq" in s:
        want = s["size_eq"]
        try:
            want = int(fmt(want, ctx)) if isinstance(want, str) else want
        except (Stop, ValueError):
            want = None
        if want is None:
            if not s.get("size_optional"):
                raise Stop("no value")
        elif size_of(hd) != want:
            raise Stop("wrong size")


def run(c: dict, ctx: dict, alarm: bool) -> tuple[str, str]:
    try:
        for s in c["steps"]:
            step(s, ctx, alarm)
        return "OK", ""
    except Stop as e:
        return ("WARN" if e.warn else "FAIL"), str(e)
    except Exception:
        return "FAIL", "internal error"


def main(argv: list[str]) -> int:
    cfg = load()
    alarm = os.environ.get("ALARM") == "1"
    ctx: dict = {}
    counts = {"OK": 0, "WARN": 0, "FAIL": 0}
    failing: list[str] = []
    number = 0

    def report(state: str, reason: str, quiet: bool = False) -> None:
        nonlocal number
        if quiet:
            if state != "OK":
                counts[state] += 1
                failing.append(f"- {state} {reason}")
                print(f"#- {state} {reason}", flush=True)
            return
        number += 1
        counts[state] += 1
        if state != "OK":
            failing.append(f"#{number} {state} {reason}")
            print(f"#{number} {state} {reason}", flush=True)
        else:
            print(f"#{number} OK", flush=True)

    for c in cfg["checks"]:
        quiet = bool(c.get("quiet"))
        if "each" in c:
            items = ctx.get(c["each"]) or []
            if not items:
                report("FAIL", "no value")
            for item in items:
                state, reason = run(c, dict(ctx, item=item), alarm)
                report(state, reason)
            continue
        state, reason = run(c, ctx, alarm)
        report(state, reason, quiet)

    line = f"checks {number}: OK {counts['OK']}, WARN {counts['WARN']}, FAIL {counts['FAIL']}"
    print("\n" + line, flush=True)
    out = os.environ.get("GITHUB_STEP_SUMMARY")
    if out:
        with open(out, "a", encoding="utf-8") as f:
            f.write(f"## Watch: {line}\n\n")
            for row in failing:
                f.write(f"- {row}\n")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
