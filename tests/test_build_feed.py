"""Offline tests for the feed builder (no network). Run: python -m unittest discover -s tests"""
import datetime as dt
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "builder"))
import build_feed as bf  # noqa: E402


def nvd_cve(cve_id, published, score, matches, status="Analyzed"):
    return {
        "id": cve_id, "published": published, "vulnStatus": status,
        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": score}}]} if score is not None else {},
        "configurations": [{"nodes": [{"cpeMatch": matches}]}] if matches else [],
    }


class VersionTests(unittest.TestCase):
    def test_ver_key(self):
        self.assertEqual(bf.ver_key("6.6.10 (12345)"), (6, 6, 10, 12345))
        self.assertEqual(bf.ver_key("ad 9.0.4"), (9, 0, 4, 0))
        self.assertLess(bf.ver_key("8.7.4"), bf.ver_key("8.8"))

    def test_split_cpe_escaped(self):
        v, p, ver = bf.split_cpe("cpe:2.3:a:notepad-plus-plus:notepad\\+\\+:8.6.2:*:*:*:*:*:*:*")
        self.assertEqual((v, p, ver), ("notepad-plus-plus", "notepad++", "8.6.2"))


class CleanVersionTests(unittest.TestCase):
    def test_vendor_wording(self):
        cv = bf.clean_version
        self.assertEqual(cv("Versions 2026.2.1 and earlier"), ("2026.2.1", "le"))
        self.assertEqual(cv("< 26.2.5"), ("26.2.5", "lt"))
        self.assertEqual(cv("<= 4.1"), ("4.1", "le"))
        self.assertEqual(cv("< 2.55.0.windows.4"), ("2.55.0.windows.4", "lt"))
        self.assertEqual(cv("24.12.5 (Legacy version for v14.7 client)"), ("24.12.5", None))
        self.assertEqual(cv("3.14.0a1"), ("3.14.0", None))
        self.assertEqual(cv("2.7_alpha1"), ("2.7", None))
        self.assertEqual(cv("2.1_rc10"), ("2.1", None))
        self.assertEqual(cv("5.0.8703_qs"), ("5.0.8703", None))
        self.assertEqual(cv("6.2.7-1077"), ("6.2.7-1077", None))
        self.assertEqual(cv("98.145(86)"), ("98.145(86)", None))
        self.assertEqual(cv("1f9753c"), (None, None))
        self.assertEqual(cv("*"), (None, None))
        self.assertEqual(cv("n/a"), (None, None))

    def test_cna_wording_becomes_ranges(self):
        rec = {"containers": {"cna": {"affected": [
            {"vendor": "Foxit", "product": "PDF Editor", "versions": [{"version": "Versions 2026.2.1 and earlier", "status": "affected"}]},
            {"vendor": "Git", "product": "git for windows", "versions": [{"version": "< 2.55.0.windows.4", "status": "affected"}]},
            {"vendor": "TDF", "product": "LibreOffice", "versions": [{"version": "26.8", "lessThan": "< 26.8.2", "status": "affected"}]},
            {"vendor": "X", "product": "Temurin", "versions": [{"version": "0", "lessThan": "1f9753c", "status": "affected"}]}]}}}
        self.assertEqual(bf.ranges_from_cna_record(rec, None, "pdf editor"), [(None, None, "2026.2.1", True)])
        self.assertEqual(bf.ranges_from_cna_record(rec, None, "^git"), [(None, None, "2.55.0.windows.4", False)])
        self.assertEqual(bf.ranges_from_cna_record(rec, None, "libreoffice"), [("26.8", True, "26.8.2", False)])
        self.assertEqual(bf.ranges_from_cna_record(rec, None, "temurin"), [])


class NvdRangeTests(unittest.TestCase):
    keys = {"7-zip:7-zip"}

    def test_end_excluding(self):
        cve = nvd_cve("CVE-2026-0001", "2026-11-20T10:00:00.000", 7.8, [
            {"vulnerable": True, "criteria": "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*", "versionEndExcluding": "25.01"}])
        self.assertEqual(bf.ranges_from_nvd_cve(cve, self.keys), [(None, None, "25.01", False)])

    def test_branch_range(self):
        cve = nvd_cve("CVE-2026-0002", "2026-11-20T10:00:00.000", 8.1, [
            {"vulnerable": True, "criteria": "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*",
             "versionStartIncluding": "24.0", "versionEndIncluding": "24.09"}])
        self.assertEqual(bf.ranges_from_nvd_cve(cve, self.keys), [("24.0", True, "24.09", True)])

    def test_exact_version_and_ignores_platform_and_other_products(self):
        cve = nvd_cve("CVE-2026-0003", "2026-11-20T10:00:00.000", 9.8, [
            {"vulnerable": True, "criteria": "cpe:2.3:a:7-zip:7-zip:23.01:*:*:*:*:*:*:*"},
            {"vulnerable": False, "criteria": "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"},
            {"vulnerable": True, "criteria": "cpe:2.3:a:other:thing:*:*:*:*:*:*:*:*", "versionEndExcluding": "9"}])
        self.assertEqual(bf.ranges_from_nvd_cve(cve, self.keys), [("23.01", True, "23.01", True)])

    def test_other_platforms_skipped(self):
        keys = {"adobe:acrobat_reader"}
        cve = nvd_cve("CVE-2026-48294", "2026-06-17T00:00:00.000", 7.8, [
            {"vulnerable": True, "criteria": "cpe:2.3:a:adobe:acrobat_reader:*:*:*:*:*:android:*:*", "versionEndIncluding": "26.5.2.2"},
            {"vulnerable": True, "criteria": "cpe:2.3:a:adobe:acrobat_reader:*:*:*:*:*:macos:*:*", "versionEndExcluding": "26.4"},
            {"vulnerable": True, "criteria": "cpe:2.3:a:adobe:acrobat_reader:*:*:*:*:*:windows:*:*", "versionEndExcluding": "26.003.22183"},
            {"vulnerable": True, "criteria": "cpe:2.3:a:adobe:acrobat_reader:*:*:*:*:*:*:*:*", "versionEndExcluding": "26.003.22183"}])
        self.assertEqual(bf.ranges_from_nvd_cve(cve, keys), [(None, None, "26.003.22183", False)] * 2)

    def test_open_ended_skipped(self):
        cve = nvd_cve("CVE-2026-0004", "2026-11-20T10:00:00.000", 9.8, [
            {"vulnerable": True, "criteria": "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*"},
            {"vulnerable": True, "criteria": "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*", "versionStartIncluding": "20.0"}])
        self.assertEqual(bf.ranges_from_nvd_cve(cve, self.keys), [])


class CnaTests(unittest.TestCase):
    rec = {"containers": {"cna": {
        "affected": [
            {"vendor": "Zoom Communications, Inc.", "product": "Zoom Workplace for Windows", "platforms": ["Windows"],
             "versions": [{"version": "0", "lessThan": "6.6.10", "status": "affected", "versionType": "custom"}]},
            {"vendor": "Zoom Communications, Inc.", "product": "Zoom Workplace for macOS", "platforms": ["macOS"],
             "versions": [{"version": "0", "lessThan": "6.6.12", "status": "affected"}]},
            {"vendor": "Zoom Communications, Inc.", "product": "Zoom Rooms", "versions": [{"version": "5.0", "lessThanOrEqual": "6.1", "status": "affected"}]},
        ],
        "metrics": [{"cvssV3_1": {"baseScore": 8.8}}]}}}

    def test_windows_only_and_product_filter(self):
        rs = bf.ranges_from_cna_record(self.rec, None, r"^zoom (workplace|meetings|client|app)")
        self.assertEqual(rs, [(None, None, "6.6.10", False)])

    def test_score(self):
        self.assertEqual(bf.cna_record_score(self.rec), 8.8)

    def test_cvelist_url(self):
        self.assertTrue(bf.cvelist_url("CVE-2026-12345").endswith("/cves/2026/12xxx/CVE-2026-12345.json"))
        self.assertTrue(bf.cvelist_url("CVE-2026-0042").endswith("/cves/2026/0xxx/CVE-2026-0042.json"))


class ScoreTests(unittest.TestCase):
    def test_prefers_v31(self):
        cve = {"metrics": {"cvssMetricV40": [{"cvssData": {"baseScore": 9.3}}],
                           "cvssMetricV31": [{"cvssData": {"baseScore": 6.5}}]}}
        self.assertEqual(bf.nvd_score(cve), 6.5)

    def test_falls_back_to_v40(self):
        cve = {"metrics": {"cvssMetricV40": [{"cvssData": {"baseScore": 8.7}}]}}
        self.assertEqual(bf.nvd_score(cve), 8.7)


class BuildProductTests(unittest.TestCase):
    def test_merge_filter_and_cna_fallback(self):
        product = {"id": "zoom", "name": "Zoom", "displayName": "^Zoom", "cpe": ["zoom:workplace"],
                   "cna": {"keyword": "Zoom Workplace", "product": "^zoom (workplace|meetings|client|app)"}}
        analysed = [
            nvd_cve("CVE-2026-1000", "2026-10-01T00:00:00.000", 8.8, [
                {"vulnerable": True, "criteria": "cpe:2.3:a:zoom:workplace:*:*:*:*:*:windows:*:*", "versionEndExcluding": "6.6.0"}]),
            nvd_cve("CVE-2026-1001", "2026-10-05T00:00:00.000", 7.5, [
                {"vulnerable": True, "criteria": "cpe:2.3:a:zoom:workplace:*:*:*:*:*:windows:*:*", "versionEndExcluding": "6.6.0"}]),
            nvd_cve("CVE-2026-1002", "2026-10-06T00:00:00.000", 5.3, [        # Medium - dropped
                {"vulnerable": True, "criteria": "cpe:2.3:a:zoom:workplace:*:*:*:*:*:windows:*:*", "versionEndExcluding": "6.6.5"}]),
        ]
        recent = [nvd_cve("CVE-2026-1003", "2026-12-09T00:00:00.000", None, [], status="Awaiting Analysis")]

        def fake_query(params):
            return analysed if "virtualMatchString" in params else recent

        with mock.patch.object(bf, "nvd_query", side_effect=fake_query), \
             mock.patch.object(bf, "http_json", return_value=CnaTests.rec):
            ranges = bf.build_product(product, {"CVE-2026-1003"}, dt.datetime(2026, 12, 17))
        self.assertEqual(len(ranges), 2)
        first, second = ranges
        self.assertEqual((first["e"], first["score"], first["pub"], first["cves"]), ("6.6.0", 8.8, "2026-10-01", ["CVE-2026-1000", "CVE-2026-1001"]))
        self.assertEqual((second["e"], second["score"], second["kev"]), ("6.6.10", 8.8, True))


class MainTests(unittest.TestCase):
    def test_failed_product_keeps_previous_ranges(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            feed_file = os.path.join(tmp, "cve-feed.json")
            prev_range = {"s": None, "si": None, "e": "25.01", "ei": False, "score": 7.8, "pub": "2026-11-20", "cves": ["CVE-2026-0001"], "kev": False}
            with open(feed_file, "w") as f:
                json.dump({"products": [{"id": "7zip", "ranges": [prev_range]}]}, f)

            def flaky(p, kev, now):
                if p["id"] == "7zip":
                    raise RuntimeError("NVD timeout")
                return []

            with mock.patch.object(bf, "FEED_DIR", tmp), mock.patch.object(bf, "FEED_FILE", feed_file), \
                 mock.patch.object(bf, "build_product", side_effect=flaky), mock.patch.object(bf, "http_json", return_value=None):
                rc = bf.main()
            self.assertEqual(rc, 0)
            with open(feed_file) as f:
                feed = json.load(f)
            seven = next(p for p in feed["products"] if p["id"] == "7zip")
            self.assertEqual(seven["ranges"], [prev_range])
            self.assertTrue(any("7-Zip" in x for x in feed["problems"]))
            with open(feed_file + ".sha256") as f:
                digest = f.read().split()[0]
            import hashlib
            with open(feed_file, "rb") as f:
                self.assertEqual(hashlib.sha256(f.read()).hexdigest(), digest)
            self.assertTrue(os.path.exists(os.path.join(tmp, "SUMMARY.md")))


class ProductsFileTests(unittest.TestCase):
    def test_products_json_is_valid(self):
        with open(bf.PRODUCTS_FILE, encoding="utf-8") as f:
            products = json.load(f)["products"]
        self.assertEqual(bf.validate_products(products), [])
        self.assertGreater(len(products), 30)


if __name__ == "__main__":
    unittest.main()
