# CE+ CVE feed

A daily-built list of common third-party Windows apps and the version ranges that have
**High or Critical CVEs (CVSS 7.0+)** - the findings that fail a Cyber Essentials Plus scan.
The MNB Computing CE+ preparation script (`CEPlus-Prep.ps1`, v3.5+) downloads it, compares it with
what's installed on each PC (machine-wide and in every user profile), grades anything vulnerable by the
CE+ 14-day rule, and upgrades it with winget where it can.

```
products.json            the apps tracked: how to recognise them on a PC, their NVD names, winget package
builder/build_feed.py    builds the feed (Python standard library only)
tests/                   offline tests for the builder
feed/cve-feed.json       the feed the script downloads (built automatically - don't edit)
feed/cve-feed.json.sha256  checksum the script verifies before using the feed
feed/SUMMARY.md          readable overview: each app, the version to be on, newest CVE
.github/workflows/       runs the builder every day at 03:23 UTC and commits the new feed
```

## Where the data comes from

| Source | Used for |
|---|---|
| [NVD](https://nvd.nist.gov/developers/vulnerabilities) | CVEs with analysed version ranges (CPE) and CVSS scores |
| [CVE.org](https://github.com/CVEProject/cvelistV5) | brand-new CVEs NVD hasn't analysed yet - the vendor's own "affected versions" (Windows builds only) |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | flags CVEs that are being actively exploited |

Windows, Office, .NET, Edge, Chrome and WebView2 aren't in the feed - the script checks those
directly against Microsoft's and Google's own release data.

## Setup

1. **Make the repo public** (Settings > General > Danger Zone > Change visibility). Client PCs download
   `feed/cve-feed.json` without logging in to GitHub, which only works for a public repo. Nothing in
   this repo is about your clients - only public CVE data and the build code.
2. **Optional: add an NVD API key** - free from https://nvd.nist.gov/developers/request-an-api-key.
   Add it as a repository secret named `NVD_API_KEY` (Settings > Secrets and variables > Actions).
   Without it the daily run still works, it just takes ~15 minutes instead of ~2.
3. **Run it once**: Actions tab > *Build CVE feed* > *Run workflow*. After that it runs daily on its own.
4. **Point the script at it** - NinjaOne script variable `cveFeedUrl` (Text), or `-CveFeedUrl`:
   `https://raw.githubusercontent.com/gguu12/CVE/main/feed/cve-feed.json`

## Adding an app

Add an entry to `products.json` - the Action rebuilds the feed straight away.

```json
{ "id": "7zip", "name": "7-Zip",
  "displayName": "^7-Zip\\b",
  "cpe": ["7-zip:7-zip"],
  "cna": { "keyword": "7-Zip", "product": "^7-?zip$" },
  "winget": "7zip.7zip" }
```

| Field | Meaning |
|---|---|
| `displayName` | regex for the name in Programs and Features (`exclude` for names to skip) |
| `version` | `DisplayVersion` (default) or `name` - take the version from the name when the registry number differs from the vendor's (e.g. Python) |
| `cpe` | NVD `vendor:product` names - look them up at https://nvd.nist.gov/products/cpe/search |
| `cna` | how to find the vendor's own records for brand-new CVEs: search keyword, product regex, optional vendor regex |
| `winget` | the winget package the script may **upgrade** (it never installs anything new). `null` = report only |

The quickest way to choose apps: export the software inventory from NinjaOne and add what appears
on your clients' PCs.

## Safety

- The feed is **data only**. The script never runs anything from it: the most it can do is ask winget
  to *upgrade* a package that is already installed. A winget id that isn't a plain package id is ignored.
- The script checks the feed against `cve-feed.json.sha256` and ignores it if they don't match, and
  warns if the feed is more than 3 days old (the daily run has stopped).
- If NVD or CVE.org can't be reached for an app, the builder keeps that app's data from the previous
  feed instead of emptying it.
- Anyone who can push to this repo decides what the script reports and upgrades on every client PC -
  protect the `main` branch and keep write access to people you trust.

## Limits

- Only the apps in `products.json` are checked. Everything else still relies on winget, NinjaOne
  patching and the script's other checks.
- Brand-new CVEs can take a day or two to appear (and longer if neither NVD nor the vendor has
  published version details). The CE+ 14-day rule allows for this.
- It isn't Tenable. It's a second line of defence that catches the common apps before the scan does.
