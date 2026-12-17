#!/usr/bin/env python3
"""
Builds feed/cve-feed.json: for every app in products.json, the version ranges that have a
High or Critical CVE (CVSS 7.0+), with the CVE IDs, score and publish date.

Sources (all public, no account needed):
  - NVD CVE API 2.0         analysed CVEs with CPE version ranges
  - CVE.org (cvelistV5)     the vendor's own "affected versions" for brand-new CVEs NVD hasn't analysed yet
  - CISA KEV                which CVEs are being actively exploited

Safety: if a product can't be fetched, its data from the previous feed is kept, so a temporary
NVD outage never empties the feed. Standard library only - nothing to install.

Usage:  python builder/build_feed.py            (set NVD_API_KEY for a ~10x faster run)
"""
import datetime as dt
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PRODUCTS_FILE = os.path.join(ROOT, "products.json")
FEED_DIR = os.path.join(ROOT, "feed")
FEED_FILE = os.path.join(FEED_DIR, "cve-feed.json")

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVELIST_RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}xxx/{cve}.json"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

MIN_SCORE = 7.0          # CE+ fails High (7.0-8.9) and Critical (9.0+)
MAX_AGE_YEARS = 8        # older CVEs are covered by newer ranges for any realistic install
RECENT_DAYS = 119        # NVD allows at most 120 days per date-range query
USER_AGENT = "ceplus-cve-feed-builder (+https://github.com)"
WINGET_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+_-]{1,100}$")

API_KEY = os.environ.get("NVD_API_KEY", "").strip()
NVD_DELAY = 0.7 if API_KEY else 6.5   # NVD: 50 requests / 30 s with a key, 5 / 30 s without


# --------------------------------------------------------------------------- helpers
def log(msg):
    print(msg, flush=True)


def ver_key(v):
    """Numeric sort key for a version string: '6.6.10 (12345)' -> (6, 6, 10, 12345)."""
    nums = [int(n[:15]) for n in re.findall(r"\d+", str(v or ""))[:4]]
    return tuple(nums + [0] * (4 - len(nums)))


def has_digit(v):
    return bool(v) and bool(re.search(r"\d", str(v)))


_PRERELEASE = re.compile(r"^(\d+(?:\.\d+)*)[._-]?(?:a|b|rc|alpha|beta|pre|preview|dev|qs)\d*$", re.I)


def clean_version(v):
    """Vendor free text -> (version, op). op is 'lt' / 'le' when the text says '< X' / 'X and earlier'.
    Returns (None, None) when there's no usable version (empty, '*', a commit hash, words only)."""
    if v is None:
        return None, None
    t = str(v).strip()
    op = None
    if t.startswith("<="):
        op, t = "le", t[2:]
    elif t.startswith("<"):
        op, t = "lt", t[1:]
    if re.search(r"\b(and|or) (earlier|prior|below|lower|older)\b|\band before\b", t, re.I):
        op = op or "le"
    t = re.sub(r"^[^\d]*", "", t)                 # 'Versions 13.2.7', 'v2.1', 'version 3'
    t = t.split()[0] if t.split() else ""          # drop '(Legacy version ...)', 'and earlier'
    m = _PRERELEASE.match(t)
    if m:
        t = m.group(1)                             # 3.14.0a1 -> 3.14.0, 2.7_alpha1 -> 2.7
    if not t or not t[0].isdigit():
        return None, None
    if re.fullmatch(r"[0-9a-f]{7,40}", t, re.I) and re.search(r"[a-f]", t, re.I):
        return None, None                          # a commit hash, not a version
    return t, op


def is_zero(v):
    return bool(v) and bool(re.fullmatch(r"0+(\.0+)*", str(v)))


def iso_date(s):
    try:
        return dt.datetime.fromisoformat(str(s).replace("Z", "+00:00")).date().isoformat()
    except ValueError:
        return None


_last_nvd = 0.0


def http_json(url, nvd=False, tries=5):
    """GET JSON with retries. Returns None for 404."""
    global _last_nvd
    for attempt in range(tries):
        if nvd:
            wait = NVD_DELAY - (time.time() - _last_nvd)
            if wait > 0:
                time.sleep(wait)
            _last_nvd = time.time()
        headers = {"User-Agent": USER_AGENT}
        if nvd and API_KEY:
            headers["apiKey"] = API_KEY
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=120) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            if e.code in (403, 429, 500, 502, 503, 504) and attempt < tries - 1:
                time.sleep(15 * (attempt + 1))
                continue
            raise
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
            if attempt < tries - 1:
                time.sleep(15 * (attempt + 1))
                continue
            raise


def nvd_query(params):
    """All CVEs for an NVD query, following pagination."""
    out, start = [], 0
    while True:
        q = dict(params, resultsPerPage=2000, startIndex=start)
        data = http_json(NVD_URL + "?" + urllib.parse.urlencode(q, safe=":*"), nvd=True)
        if not data:
            break
        vulns = data.get("vulnerabilities") or []
        out.extend(v["cve"] for v in vulns if "cve" in v)
        start += len(vulns)
        if not vulns or start >= int(data.get("totalResults") or 0):
            break
    return out


# --------------------------------------------------------------------------- scores
def _score_from(metric_lists):
    """Preference: CVSS v3.1 > v3.0 > v4.0 > v2 (CE+ is assessed on v3 base scores)."""
    for key in ("v31", "v30", "v40", "v2"):
        scores = [s for s in metric_lists.get(key, []) if isinstance(s, (int, float))]
        if scores:
            return float(max(scores))
    return None


def nvd_score(cve):
    m = cve.get("metrics") or {}
    pick = lambda k: [(x.get("cvssData") or {}).get("baseScore") for x in (m.get(k) or [])]
    return _score_from({"v31": pick("cvssMetricV31"), "v30": pick("cvssMetricV30"),
                        "v40": pick("cvssMetricV40"), "v2": pick("cvssMetricV2")})


def cna_record_score(rec):
    lists = {"v31": [], "v30": [], "v40": [], "v2": []}
    containers = [((rec.get("containers") or {}).get("cna") or {})] + list((rec.get("containers") or {}).get("adp") or [])
    for c in containers:
        for m in c.get("metrics") or []:
            for key, name in (("v31", "cvssV3_1"), ("v30", "cvssV3_0"), ("v40", "cvssV4_0"), ("v2", "cvssV2_0")):
                if isinstance(m.get(name), dict):
                    lists[key].append(m[name].get("baseScore"))
    return _score_from(lists)


# --------------------------------------------------------------------------- version ranges
def cpe_is_windows_or_any(criteria):
    """CPE field 10 (target_sw) says which platform an entry is for. Keep Windows and platform-neutral
    entries; drop android / iphone_os / macos / linux ones (their version numbers differ from Windows)."""
    parts = re.split(r"(?<!\\):", criteria or "")
    target = parts[10].lower() if len(parts) > 10 else "*"
    return target in ("*", "-", "") or "windows" in target


def split_cpe(criteria):
    """cpe:2.3:a:vendor:product:version:... -> (vendor, product, version), unescaped and lower-case."""
    parts = re.split(r"(?<!\\):", criteria)
    if len(parts) < 6:
        return None, None, None
    clean = lambda s: s.replace("\\", "").lower()
    return clean(parts[3]), clean(parts[4]), parts[5].replace("\\", "")


def norm_cpe_key(key):
    return key.replace("\\", "").lower()


def range_from_cpe_match(m):
    """NVD cpeMatch -> (start, startInclusive, end, endInclusive) or None when no fixed version is known."""
    s = si = e = ei = None
    if m.get("versionStartIncluding"):
        s, si = m["versionStartIncluding"], True
    elif m.get("versionStartExcluding"):
        s, si = m["versionStartExcluding"], False
    if m.get("versionEndExcluding"):
        e, ei = m["versionEndExcluding"], False
    elif m.get("versionEndIncluding"):
        e, ei = m["versionEndIncluding"], True
    if s is None and e is None:
        _, _, ver = split_cpe(m.get("criteria", ""))
        if has_digit(ver) and ver not in ("*", "-"):
            s, si, e, ei = ver, True, ver, True        # one exact vulnerable version
        else:
            return None                                # "every version" - no fix to point at
    e, _ = clean_version(e)
    s, _ = clean_version(s)
    if not e:
        return None                                    # open-ended or unusable: no fixed version to point at
    if not s or is_zero(s):
        s, si = None, None
    return (s, si, e, bool(ei))


def ranges_from_nvd_cve(cve, cpe_keys):
    out = []
    for conf in cve.get("configurations") or []:
        for node in conf.get("nodes") or []:
            for m in node.get("cpeMatch") or []:
                if not m.get("vulnerable"):
                    continue
                vendor, product, _ = split_cpe(m.get("criteria", ""))
                if f"{vendor}:{product}" not in cpe_keys or not cpe_is_windows_or_any(m.get("criteria", "")):
                    continue
                r = range_from_cpe_match(m)
                if r:
                    out.append(r)
    return out


def ranges_from_cna_record(rec, vendor_rx, product_rx):
    """The vendor's own affected-version data (CVE JSON 5 'affected' block), Windows builds only."""
    out = []
    cna = (rec.get("containers") or {}).get("cna") or {}
    for a in cna.get("affected") or []:
        if vendor_rx and not re.search(vendor_rx, a.get("vendor") or "", re.I):
            continue
        if not re.search(product_rx, a.get("product") or "", re.I):
            continue
        platforms = a.get("platforms") or []
        if platforms and not any(re.search(r"windows", p or "", re.I) for p in platforms):
            continue
        for v in a.get("versions") or []:
            if v.get("status") != "affected":
                continue
            s, s_op = clean_version(v.get("version"))
            if v.get("lessThan"):
                e, _ = clean_version(v["lessThan"])
                ei = False
            elif v.get("lessThanOrEqual"):
                e, e_op = clean_version(v["lessThanOrEqual"])
                ei = e_op != "lt"                      # some vendors put '< X' in lessThanOrEqual
            elif s and s_op:                           # 'version': '< 2.55.0' or '13.2.7 and earlier'
                e, ei, s = s, s_op == "le", None
            elif s:
                e, ei = s, True                        # one exact affected version
            else:
                continue
            if not e:
                continue
            if not s or is_zero(s) or s_op:
                s = None
            out.append((s, True if s else None, e, ei))
    return out


def cvelist_url(cve_id):
    _, year, num = cve_id.split("-")
    return CVELIST_RAW.format(year=year, bucket=int(num) // 1000, cve=cve_id)


# --------------------------------------------------------------------------- per product
def build_product(p, kev, now):
    cpe_keys = {norm_cpe_key(k) for k in p.get("cpe") or []}
    oldest = now - dt.timedelta(days=365 * MAX_AGE_YEARS)
    merged = {}      # (s, si, e, ei) -> entry
    seen_ids = set()

    def add(rng, cve_id, score, published):
        if score is None or score < MIN_SCORE or not published:
            return
        key = rng
        ent = merged.setdefault(key, {"s": rng[0], "si": rng[1], "e": rng[2], "ei": rng[3],
                                      "score": score, "pub": published, "cves": [], "kev": False})
        ent["score"] = max(ent["score"], score)
        ent["pub"] = min(ent["pub"], published)
        if cve_id not in ent["cves"]:
            ent["cves"].append(cve_id)
        ent["kev"] = ent["kev"] or cve_id in kev

    # 1. NVD: analysed CVEs with CPE ranges
    for key in sorted(cpe_keys):
        vendor, product = key.split(":", 1)
        cpe = f"cpe:2.3:a:{vendor}:{product}".replace("+", "\\+")
        for cve in nvd_query({"virtualMatchString": cpe}):
            pub = iso_date(cve.get("published"))
            if not pub or pub < oldest.date().isoformat():
                continue
            score = nvd_score(cve)
            for rng in ranges_from_nvd_cve(cve, cpe_keys):
                add(rng, cve["id"], score, pub)
                seen_ids.add(cve["id"])

    # 2. CVE.org: recent CVEs NVD hasn't added version data to yet
    cna = p.get("cna") or {}
    if cna.get("keyword") and cna.get("product"):
        end = now
        start = now - dt.timedelta(days=RECENT_DAYS)
        fmt = "%Y-%m-%dT%H:%M:%S.000"
        recent = nvd_query({"keywordSearch": cna["keyword"], "pubStartDate": start.strftime(fmt), "pubEndDate": end.strftime(fmt)})
        for cve in recent:
            if cve["id"] in seen_ids or cve.get("vulnStatus") in ("Rejected",):
                continue
            nscore = nvd_score(cve)
            if nscore is not None and nscore < MIN_SCORE:
                continue
            rec = http_json(cvelist_url(cve["id"]))
            if not rec:
                continue
            score = nscore if nscore is not None else cna_record_score(rec)
            pub = iso_date(cve.get("published"))
            for rng in ranges_from_cna_record(rec, cna.get("vendor"), cna["product"]):
                add(rng, cve["id"], score, pub)

    ranges = sorted(merged.values(), key=lambda r: (ver_key(r["e"]), r["pub"]))
    for r in ranges:
        r["cves"] = sorted(r["cves"])[:10]
    return ranges


def validate_products(products):
    errors = []
    ids = set()
    for p in products:
        pid = p.get("id")
        if not pid or pid in ids:
            errors.append(f"missing or duplicate id: {pid!r}")
        ids.add(pid)
        for field in ("name", "displayName", "cpe"):
            if not p.get(field):
                errors.append(f"{pid}: missing {field}")
        for field in ("displayName", "exclude"):
            if p.get(field):
                try:
                    re.compile(p[field])
                except re.error as e:
                    errors.append(f"{pid}: bad {field} regex ({e})")
        if p.get("winget") and not WINGET_ID.match(p["winget"]):
            errors.append(f"{pid}: winget id {p['winget']!r} is not a plain package id")
        if p.get("version", "DisplayVersion") not in ("DisplayVersion", "name"):
            errors.append(f"{pid}: version must be 'DisplayVersion' or 'name'")
    return errors


# --------------------------------------------------------------------------- main
def main():
    with open(PRODUCTS_FILE, encoding="utf-8") as f:
        products = json.load(f)["products"]
    errors = validate_products(products)
    if errors:
        log("products.json has problems:\n  " + "\n  ".join(errors))
        return 2

    previous = {}
    if os.path.exists(FEED_FILE):
        try:
            with open(FEED_FILE, encoding="utf-8") as f:
                previous = {p["id"]: p for p in json.load(f).get("products", [])}
        except (OSError, ValueError, KeyError):
            previous = {}

    kev = set()
    try:
        data = http_json(KEV_URL)
        kev = {v["cveID"] for v in (data or {}).get("vulnerabilities", [])}
        log(f"CISA KEV: {len(kev)} actively exploited CVEs")
    except Exception as e:  # KEV is a nice-to-have
        log(f"CISA KEV not available ({e}) - continuing without it")

    now = dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)
    out_products, problems = [], []
    for p in products:
        log(f"- {p['name']}")
        try:
            ranges = build_product(p, kev, now)
            status = "ok"
        except Exception as e:
            ranges = (previous.get(p["id"]) or {}).get("ranges", [])
            status = f"error: {e} - kept {len(ranges)} range(s) from the previous feed"
            problems.append(f"{p['name']}: {status}")
        log(f"    {len(ranges)} vulnerable range(s) - {status}")
        out_products.append({
            "id": p["id"], "name": p["name"], "displayName": p["displayName"],
            "exclude": p.get("exclude") or "", "version": p.get("version", "DisplayVersion"),
            "winget": p.get("winget") or "", "ranges": ranges,
        })

    feed = {
        "schema": 1,
        "generated": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "minScore": MIN_SCORE,
        "sources": ["NVD", "CVE.org", "CISA KEV"],
        "problems": problems,
        "products": out_products,
    }
    os.makedirs(FEED_DIR, exist_ok=True)
    body = json.dumps(feed, separators=(",", ":"), ensure_ascii=True)
    with open(FEED_FILE, "w", encoding="utf-8", newline="\n") as f:
        f.write(body)
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    with open(FEED_FILE + ".sha256", "w", encoding="utf-8", newline="\n") as f:
        f.write(f"{digest}  cve-feed.json\n")
    write_summary(feed)
    log(f"Wrote {FEED_FILE} ({len(body) // 1024} KB, sha256 {digest[:12]}...)")
    if problems:
        log("Problems:\n  " + "\n  ".join(problems))
    # Fail the run only if every product failed (so the old feed stays in place untouched)
    return 1 if problems and len(problems) == len(products) else 0


def write_summary(feed):
    lines = [
        "# CVE feed summary", "",
        f"Generated {feed['generated']} - High/Critical (CVSS {feed['minScore']}+) only.", "",
        "| App | Vulnerable ranges | Highest fixed version | Newest CVE | Actively exploited |",
        "|---|---|---|---|---|",
    ]
    for p in feed["products"]:
        rs = p["ranges"]
        if rs:
            top = max(rs, key=lambda r: ver_key(r["e"]))
            need = f"newer than {top['e']}" if top["ei"] else top["e"]
            newest = max(rs, key=lambda r: r["pub"])
            kev = "yes" if any(r["kev"] for r in rs) else ""
            lines.append(f"| {p['name']} | {len(rs)} | {need} | {newest['cves'][-1]} ({newest['pub']}) | {kev} |")
        else:
            lines.append(f"| {p['name']} | 0 | - | - | |")
    if feed["problems"]:
        lines += ["", "## Problems this run", ""] + [f"- {x}" for x in feed["problems"]]
    with open(os.path.join(FEED_DIR, "SUMMARY.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    sys.exit(main())
