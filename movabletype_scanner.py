#!/usr/bin/env python3
"""Detection-only triage for Movable Type, December 2026 batches.

Two disclosures, three weeks apart, and the second one re-opens the
builds that fixed the first. That is the whole reason this scanner
grades per CVE and never with a single verdict.

1 Dec 2026: CVE-2026-125615 (MTC-31923, CWE-78), OS command
injection in the installation wizard mt-wizard.cgi, unauthenticated,
CVSS 3.0 9.8 / 4.0 9.3, attacks observed (Six Apart). Fixed in
9.3.2 / 9.0.12 / 8.8.8, Premium 2.20. Companion MTC-31919, no CVE.

22 Dec 2026 (JVN#87281170, JPCERT-AT-2026-0042): four more
unauthenticated flaws in the Listing Framework and Data API, every
version from 5.1 onward including end-of-life lines. Fixed in
9.3.3 / 9.0.13 / 8.8.9, Premium 9.3.3 / 9.0.13 / 2.21.
  CVE-2026-139968  CWE-94  Listing Framework code injection,
                   arbitrary Perl, CVSS 3.0 9.8 / 4.0 9.3.
                   No exploitation reported; not in CISA KEV.
  CVE-2026-144980  CWE-203 Data API list endpoints leak hidden
                   information, CVSS 3.0 7.5 / 4.0 8.7. Six Apart
                   says attacks have already been observed.
  CVE-2026-154040  CWE-89  SQL injection, content-field Listing
                   Framework, CVSS 3.0 7.3 / 4.0 6.9.
  CVE-2026-150519  CWE-116 arbitrary strings into password-reset
                   email body via Data API, CVSS 3.0 5.3 / 4.0 6.9.
Exploitation is scoped exactly: observed for CVE-2026-144980 only.
On 23 Dec 2026 CISA added CVE-2026-144980 and CVE-2026-125615 to
KEV (due 26 Dec 2026; forensic triage required for 125615, not for
144980). CVE-2026-139968 is not in KEV. No public exploit code was
found for the four 22 Dec flaws as of 24 Dec 2026 checks, and no
nuclei template exists for CVE-2026-139968 or CVE-2026-144980
(code search, 24 Dec 2026).

CORRECTION: v1 of this scanner graded 9.3.2 / 9.0.12 / 8.8.8 /
Premium 2.20 as PATCHED. Those builds close CVE-2026-125615 and
are vulnerable to all four 22 Dec flaws. v2 grades every CVE
separately; those builds now read PATCHED for the wizard flaw and
VULNERABLE for the rest, never clean overall.

Mitigation posture is separate from patch state and never reads as
PATCHED. Deleting mt-wizard.cgi mitigates only CVE-2026-125615.
Deleting mt-data-api.cgi (or RestrictedPSGIApp on PSGI, where
deleting the CGI file does nothing) mitigates the two Data API
flaws, never the Listing Framework pair, which also sits behind
mt.cgi. Switching the Data API off in the admin UI does not block
authenticated system administrators, so it mitigates nothing here.
Restricting mt.cgi to trusted IPs plus a deleted Data API closes
both entry points and grades MITIGATED, still not PATCHED. Cloud
Edition was patched by Six Apart in 22 Dec maintenance; --cloud
records that posture but never clears a version grade without
build confirmation.

Detection only: version grading, lib/MT.pm local read, generator
meta / Atom feed reads, plain GET presence checks for
mt-wizard.cgi and mt-data-api.cgi, access-log hunt for both.
Never a listing-framework or Data API payload, never a password
reset probe, never a POST.
"""

import argparse
import gzip
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

# ---------------------------------------------------------------------------
# The advisory table
# ---------------------------------------------------------------------------

CVE = "CVE-2026-125615"  # v1 headline CVE, kept for JSON compat
CVSS_30 = "9.8"
CVSS_40 = "9.3"
CWE = "CWE-78"
MTC_ID = "MTC-31923"
# Per-CVE fix tables. fixed_by_line keyed by (major, minor);
# premium_fixed is the Premium 2.x (MT8 series) fixed release;
# affected_from is the oldest affected non-Premium version.
_WIZARD_FIXED = {(9, 3): (9, 3, 2), (9, 0): (9, 0, 12), (8, 8): (8, 8, 8)}
_DEC_FIXED = {(9, 3): (9, 3, 3), (9, 0): (9, 0, 13), (8, 8): (8, 8, 9)}
CVES = [
    {"id": "CVE-2026-125615", "cvss_30": "9.8", "cvss_40": "9.3",
     "cwe": "CWE-78", "entry": "wizard",
     "what": "OS command injection in mt-wizard.cgi",
     "fixed_by_line": _WIZARD_FIXED, "premium_fixed": (2, 20, 0),
     "affected_from": (3, 3, 0),
     "status_note": "attacks observed; CISA KEV 2026-12-23, due "
                    "2026-12-26, forensic triage required"},
    {"id": "CVE-2026-139968", "cvss_30": "9.8", "cvss_40": "9.3",
     "cwe": "CWE-94", "entry": "listing",
     "what": "Listing Framework code injection, arbitrary Perl",
     "fixed_by_line": _DEC_FIXED, "premium_fixed": (2, 21, 0),
     "affected_from": (5, 1, 0),
     "status_note": "no exploitation reported; not in CISA KEV "
                    "as of 2026-12-24"},
    {"id": "CVE-2026-144980", "cvss_30": "7.5", "cvss_40": "8.7",
     "cwe": "CWE-203", "entry": "data-api",
     "what": "Data API list endpoints leak hidden information",
     "fixed_by_line": _DEC_FIXED, "premium_fixed": (2, 21, 0),
     "affected_from": (5, 1, 0),
     "status_note": "attacks observed (Six Apart); CISA KEV "
                    "2026-12-23, due 2026-12-26"},
    {"id": "CVE-2026-154040", "cvss_30": "7.3", "cvss_40": "6.9",
     "cwe": "CWE-89", "entry": "listing",
     "what": "SQL injection in content-field Listing Framework",
     "fixed_by_line": _DEC_FIXED, "premium_fixed": (2, 21, 0),
     "affected_from": (5, 1, 0),
     "status_note": "no exploitation reported"},
    {"id": "CVE-2026-150519", "cvss_30": "5.3", "cvss_40": "6.9",
     "cwe": "CWE-116", "entry": "data-api",
     "what": "arbitrary strings into password-reset email body "
             "via Data API",
     "fixed_by_line": _DEC_FIXED, "premium_fixed": (2, 21, 0),
     "affected_from": (5, 1, 0),
     "status_note": "no exploitation reported"},
]
FIXED_BY_LINE = _DEC_FIXED
PREMIUM_FIXED = (2, 21, 0)
CURRENT_STABLE = (9, 3, 3)  # newest release, 22 December 2026

USER_AGENT = "movabletype-scanner/2.0 (detection-only; CVE-2026-139968 CVE-2026-144980 CVE-2026-125615)"
WIZARD_FILE = "mt-wizard.cgi"
WIZARD_PATH = "/mt-wizard.cgi"
DATA_API_FILE = "mt-data-api.cgi"
DATA_API_PATH = "/mt-data-api.cgi"

VERSION_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")
# lib/MT.pm carries the version twice: $PRODUCT_VERSION is the
# dotted string ('9.3.2'), and $VERSION is packed ('9.003002' means
# 9.3.2: major, then minor and patch zero-padded to three digits).
PACKED_VERSION_RE = re.compile(r"^(\d+)\.(\d{3})(\d{3})$")
# The dotted version is the third value of the product tuple in
# lib/MT.pm:
#   ( $PRODUCT_NAME, $PRODUCT_CODE, $PRODUCT_VERSION, ... ) =
#   ( '__PRODUCT_NAME__', '__PRODUCT_CODE__',, '9.3.2', ... )
# The first two values are placeholders or names, so the version
# cannot be read as "the first quoted string after $PRODUCT_VERSION".
PRODUCT_TUPLE_RE = re.compile(
    r"\(\s*\$PRODUCT_NAME.*?\)\s*,\s*=\s*\(\s*(.*?)\)\s*;", re.DOTALL)
PACKED_MT_VERSION_RE = re.compile(
    r"\(\s*\$VERSION\s*,\s*\$SCHEMA_VERSION\s*\)\s*=\s*\(\s*['\"]([^'\"]+)['\"]")
# What a published Movable Type page emits (default_templates/
# html_head.mtml): <meta name="generator" content="Movable Type 9.3.1" />
GENERATOR_META_RE = re.compile(
    r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']"
    r"Movable Type(?: Premium)?\s+(\d+\.\d+(?:\.\d+)?)[\"']",
    re.IGNORECASE)
GENERATOR_META_RE_REVERSED = re.compile(
    r"<meta[^>]+content=[\"']Movable Type(?: Premium)?\s+"
    r"(\d+\.\d+(?:\.\d+)?)[\"'][^>]+name=[\"']generator[\"']",
    re.IGNORECASE)
# What an Atom feed emits (search_templates/results_feed.tmpl and
# the feed templates): <generator ...>Movable Type 9.3.1</generator>
FEED_GENERATOR_RE = re.compile(
    r"<generator[^>]*>Movable Type(?: Premium)?\s+"
    r"(\d+\.\d+(?:\.\d+)?)\s*</generator>",
    re.IGNORECASE)
# Fallback: any plain "Movable Type X.Y.Z" in a page (login page,
# footer, error page). Only used when the page already shows MT
# markers, so a passing mention on a non-MT page cannot grade.
PLAIN_VERSION_RE = re.compile(
    r"Movable Type(?: Premium)?\s+(\d+\.\d+\.\d+)", re.IGNORECASE)
FEED_LINK_RE = re.compile(
    r"<link[^>]+type=[\"']application/atom\+xml[\"'][^>]+href=[\"']([^\"']+)[\"']",
    re.IGNORECASE)
FEED_LINK_RE_REVERSED = re.compile(
    r"<link[^>]+href=[\"']([^\"']+)[\"'][^>]+type=[\"']application/atom\+xml[\"']",
    re.IGNORECASE)
LOG_TS_RE = re.compile(r"\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2})")


def parse_version(raw):
    """Parse a version string.

    Returns (version, premium, bare) where version is
    (major, minor, patch) or None, premium is True for Movable Type
    Premium strings, and bare is True when the string carried no
    patch number at all ("9.3" with no third component). A bare
    version cannot be graded: 9.3.0 is vulnerable and 9.3.2 is fixed,
    and the string does not say which it is. A packed lib/MT.pm
    $VERSION ("9.003002") is unpacked to (9, 3, 2).
    """
    if raw is None:
        return None, False, False
    text = str(raw).strip()
    premium = "premium" in text.lower()
    packed = PACKED_VERSION_RE.match(text)
    if packed:
        return (int(packed.group(1)), int(packed.group(2)),
                int(packed.group(3))), premium, False
    match = VERSION_RE.search(text)
    if not match:
        return None, premium, False
    major, minor = int(match.group(1)), int(match.group(2))
    if match.group(3) is None:
        # Movable Type Premium 2.x versions are two-part by design
        # (2.19, 2.20): a bare "2.19" with the Premium marker is a
        # complete version, not a missing patch number.
        if premium and major == 2:
            return (major, minor, 0), premium, False
        return None, premium, True
    return (major, minor, int(match.group(3))), premium, False


def fmt_version(version):
    if version is None:
        return "unknown"
    return "%d.%d.%d" % version


def _is_eol_line(version):
    major, minor, _patch = version
    return (major in (4, 5, 6, 7) or (major == 3 and minor >= 3)
            or (major, minor) in ((8, 0), (8, 4)))


def _grade_one(cve, version, premium=False):
    """Grade one CVE. Returns a per-CVE dict."""
    out = {"cve": cve["id"], "cvss_30": cve["cvss_30"],
           "cvss_40": cve["cvss_40"], "cwe": cve["cwe"],
           "entry": cve["entry"], "verdict": "UNKNOWN", "detail": ""}
    if version is None:
        out["detail"] = "no version to grade"
        return out
    major, minor, _patch = version
    if premium and major in (1, 2):
        fixed = cve["premium_fixed"]
        if major == 1:
            out["verdict"] = "VULNERABLE"
            out["detail"] = ("Premium 1.x is end of life, affected, "
                             "no fix on the line; move to Premium "
                             "%s or a supported line"
                             % fmt_version(fixed))
        elif version < fixed:
            out["verdict"] = "VULNERABLE"
            out["detail"] = ("Premium %s is before the fixed "
                             "release %s" % (fmt_version(version),
                                              fmt_version(fixed)))
        else:
            out["verdict"] = "PATCHED"
            out["detail"] = ("Premium %s is at or past %s"
                             % (fmt_version(version),
                                fmt_version(fixed)))
        return out
    line = (major, minor)
    if line in cve["fixed_by_line"]:
        fixed = cve["fixed_by_line"][line]
        if version < fixed:
            out["verdict"] = "VULNERABLE"
            out["detail"] = ("%s is before the fixed release %s "
                             "for its line" % (fmt_version(version),
                                                fmt_version(fixed)))
        else:
            out["verdict"] = "PATCHED"
            out["detail"] = ("%s is at or past %s for its line"
                             % (fmt_version(version),
                                fmt_version(fixed)))
        return out
    if _is_eol_line(version):
        if version < cve["affected_from"]:
            out["verdict"] = "NOT-AFFECTED"
            out["detail"] = ("%s predates this flaw's affected "
                             "range (%s onward)"
                             % (fmt_version(version),
                                fmt_version(cve["affected_from"])))
        else:
            out["verdict"] = "VULNERABLE"
            out["detail"] = ("%s is on an end-of-life branch with "
                             "no fix on its line; migrate to a "
                             "supported line (%s or later)"
                             % (fmt_version(version),
                                fmt_version(CURRENT_STABLE)))
        return out
    out["detail"] = ("%s falls outside the published fix table "
                     "for this CVE" % fmt_version(version))
    return out


def grade_per_cve(version, premium=False, posture=None):
    """Grade every CVE separately, then apply mitigation posture.

    posture keys: data_api (unknown|enabled|disabled-ui|deleted|
    psgi-restricted), admin_restricted (unknown|yes|no), cloud
    (unknown|yes|no). Posture can move VULNERABLE to MITIGATED; it
    can never produce PATCHED, and a Data-API-off posture never
    clears the Listing Framework pair.
    """
    posture = posture or {}
    rows = [_grade_one(cve, version, premium) for cve in CVES]
    data_api = posture.get("data_api", "unknown")
    admin = posture.get("admin_restricted", "unknown")
    for row in rows:
        if row["verdict"] != "VULNERABLE":
            continue
        if row["entry"] == "data-api" and data_api in (
                "deleted", "psgi-restricted"):
            row["verdict"] = "MITIGATED"
            row["detail"] += ("; Data API %s closes this entry "
                              "point, but the code is unpatched "
                              "and a redeploy can restore it"
                              % ("deleted" if data_api == "deleted"
                                 else "restricted via PSGI"))
        elif row["entry"] == "data-api" and data_api == "disabled-ui":
            row["detail"] += ("; Data API switched off in the "
                              "admin UI does not mitigate: "
                              "authenticated system administrators "
                              "can still reach it")
        elif row["entry"] == "listing":
            if admin == "yes" and data_api in (
                    "deleted", "psgi-restricted"):
                row["verdict"] = "MITIGATED"
                row["detail"] += ("; mt.cgi restricted to trusted "
                                  "IPs and the Data API is gone, "
                                  "so both Listing Framework entry "
                                  "points are closed; still "
                                  "unpatched")
            elif data_api in ("deleted", "psgi-restricted",
                              "disabled-ui"):
                row["detail"] += ("; Data-API posture does not "
                                  "clear this flaw: the Listing "
                                  "Framework also sits behind "
                                  "mt.cgi")
    return rows


def _overall(rows):
    verdicts = [r["verdict"] for r in rows]
    if "VULNERABLE" in verdicts:
        return "VULNERABLE"
    if "MITIGATED" in verdicts:
        return "MITIGATED"
    if "UNKNOWN" in verdicts:
        return "UNKNOWN"
    return "PATCHED"


def _summarise(rows, version, premium, posture=None):
    parts = ["%s %s" % (r["cve"], r["verdict"]) for r in rows]
    detail = ("Movable Type%s %s per-CVE: %s. Upgrade to 9.3.3 / "
              "9.0.13 / 8.8.9 (Premium 9.3.3 / 9.0.13 / 2.21); "
              "the 1 Dec builds 9.3.2 / 9.0.12 / 8.8.8 / Premium "
              "2.20 close only CVE-2026-125615"
              % (" Premium" if premium else "",
                 fmt_version(version), "; ".join(parts)))
    if posture and posture.get("cloud") == "yes":
        detail += ("; Cloud Edition was patched by Six Apart in "
                   "22 Dec 2026 maintenance, but that posture is "
                   "not proof of safety without build confirmation")
    return detail


def grade_version(version, premium=False, posture=None):
    """Overall grade. PATCHED only when every CVE is PATCHED or
    NOT-AFFECTED; a single VULNERABLE CVE makes the whole grade
    VULNERABLE, however many siblings are patched."""
    if version is None:
        return "UNKNOWN", "no version to grade"
    rows = grade_per_cve(version, premium, posture)
    return _overall(rows), _summarise(rows, version, premium, posture)


def combine_verdict(grade, wizard, per_cve=None, version=None,
                    premium=False, posture=None):
    """Combine the per-CVE grade with wizard presence.

    A deleted mt-wizard.cgi mitigates CVE-2026-125615 only. If
    the 22 Dec flaws are still open the overall verdict stays
    VULNERABLE and says so; MITIGATED overall only when nothing
    else is open.
    """
    verdict, detail = grade
    if per_cve is not None:
        rows = [dict(r) for r in per_cve]
        if wizard == "absent":
            for row in rows:
                if (row["cve"] == "CVE-2026-125615"
                        and row["verdict"] == "VULNERABLE"):
                    row["verdict"] = "MITIGATED"
                    row["detail"] += ("; mt-wizard.cgi deleted, "
                                      "Six Apart's workaround; "
                                      "redeploy can restore it")
            overall = _overall(rows)
            note = ("mt-wizard.cgi is deleted, which mitigates "
                    "CVE-2026-125615 only")
            if overall == "VULNERABLE":
                note += ("; the 22 Dec flaws remain open, so the "
                         "overall verdict stays VULNERABLE")
            return overall, detail + "; " + note
        if wizard == "present":
            return verdict, detail + ("; mt-wizard.cgi is present "
                                      "and reachable, delete it "
                                      "after setup")
        return verdict, detail + ("; wizard presence could not "
                                  "be confirmed, so the grade "
                                  "assumes the file is still in "
                                  "place: it ships with every "
                                  "install")
    # Legacy single-grade path.
    if verdict == "VULNERABLE" and wizard == "absent":
        return "MITIGATED", detail + ("; mt-wizard.cgi deleted "
                                      "(workaround, not a patch)")
    return verdict, detail


# ---------------------------------------------------------------------------
# HTTP helpers: plain GETs only, never a POST, never a payload
# ---------------------------------------------------------------------------

def _http_get(url):
    """One plain GET. Returns (status, headers, body, final_url)."""
    req = urllib.request.Request(url, method="GET")
    req.add_header("User-Agent", USER_AGENT)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.headers, resp.read(262144), resp.url
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(262144)
        except Exception:
            body = b""
        return exc.code, exc.headers, body, exc.url if hasattr(exc, "url") else url
    except Exception as exc:  # DNS failure, refused, timeout
        return None, {}, ("error: %s" % exc).encode(), url


def _version_from_html(text):
    """Pull a Movable Type version out of page HTML or a feed.

    Tries the generator meta tag first, then the Atom generator
    element, then any plain "Movable Type X.Y.Z" mention. Returns
    (version, premium, source) or (None, False, None).
    """
    for regex, source in (
            (GENERATOR_META_RE, "generator meta tag"),
            (GENERATOR_META_RE_REVERSED, "generator meta tag"),
            (FEED_GENERATOR_RE, "Atom feed generator element"),
            (PLAIN_VERSION_RE, "page text")):
        match = regex.search(text)
        if match:
            # Parse the whole match, not just the version number: the
            # Premium marker lives outside the captured number, and
            # Premium 2.x versions are two-part by design.
            version, premium, bare = parse_version(match.group(0))
            if version is not None:
                return version, premium, source
            # A bare two-part version still proves the product; the
            # caller grades it UNKNOWN rather than guessing.
            if bare:
                return None, premium, source + " (bare version)"
    return None, False, None


def _find_feed_url(html, base_url):
    """Find the Atom feed URL linked from a page, if any."""
    for regex in (FEED_LINK_RE, FEED_LINK_RE_REVERSED):
        match = regex.search(html)
        if match:
            return urllib.parse.urljoin(base_url, match.group(1))
    return None


def _looks_like_mt(text, server_header):
    """Movable Type markers in a page body or Server header."""
    markers = []
    if server_header and "movable type" in server_header.lower():
        markers.append("Server header %r" % server_header)
    if "Movable Type" in text:
        markers.append("Movable Type branding in the page")
    if "mt-static" in text:
        markers.append("mt-static asset path")
    if "mt.cgi" in text:
        markers.append("mt.cgi referenced in the page")
    if "mt-wizard.cgi" in text:
        markers.append("mt-wizard.cgi referenced in the page")
    return markers


def _wizard_status(status, headers, body):
    """Classify one plain GET of mt-wizard.cgi.

    Returns ("present" | "absent" | "unknown", detail). A 404 means
    the file is gone (the vendor workaround applied). A 200 that
    returns wizard content, a redirect back into the application, or
    a 403 (the file exists, access is restricted) means it is there.
    Anything else is inconclusive, and the version grade stands on
    its own.
    """
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body)
    if status == 404:
        return "absent", "mt-wizard.cgi answers 404: the file is gone"
    if status == 403:
        return ("present",
                "mt-wizard.cgi answers 403: the file exists, access is "
                "restricted (WAF, auth, or file permissions)")
    if status in (301, 302, 303, 307, 308):
        location = ""
        try:
            location = headers.get("Location", "") or ""
        except Exception:
            location = ""
        if "mt.cgi" in location or "mt-wizard.cgi" in location:
            return ("present",
                    "mt-wizard.cgi redirects to %s: the script exists "
                    "and runs" % location)
        return ("unknown",
                "mt-wizard.cgi redirects to %s, which does not prove the "
                "file is there" % (location or "an unknown location"))
    if status == 200:
        low = text.lower()
        if "wizard" in low or "movable type" in low or "configuration" in low:
            return ("present",
                    "mt-wizard.cgi answers 200 with wizard content: the "
                    "file is present and reachable")
        return ("unknown",
                "mt-wizard.cgi answers 200 but the body carries no "
                "wizard markers, so presence cannot be confirmed from "
                "the response alone")
    if status is None:
        return "unknown", "mt-wizard.cgi could not be reached (%s)" % text[:120]
    return ("unknown",
            "mt-wizard.cgi answers HTTP %s, which does not settle "
            "presence" % status)

def _data_api_status(status, headers, body):
    """Classify one plain GET of mt-data-api.cgi (presence only).

    404 means the file is gone. Anything that shows the script
    answering means present. On PSGI deployments the Data API can
    be served without the CGI file, so absent here is posture
    evidence, not proof; --data-api psgi-restricted is the
    operator-asserted form.
    """
    if status == 404:
        return "absent", ("mt-data-api.cgi answers 404: the file "
                          "is gone (PSGI deployments can still "
                          "serve the Data API without it)")
    if status in (200, 400, 401, 403, 405) or (
            status in (301, 302, 303, 307, 308)):
        return "present", ("mt-data-api.cgi answers HTTP %s: the "
                           "Data API script is present" % status)
    if status is None:
        return "unknown", "mt-data-api.cgi could not be reached"
    return "unknown", ("mt-data-api.cgi answers HTTP %s, which "
                       "does not settle presence" % status)


# ---------------------------------------------------------------------------
# Remote probe: public reads only
# ---------------------------------------------------------------------------

def probe_url(base_url, cgi_path="/mt", posture=None):
    """Probe a live site. Returns a result dict.

    Three plain GETs at most: the site front page, its Atom feed if
    the page links one, and the login page if the version is still
    hidden; then one plain GET of mt-wizard.cgi. No POST, no form
    submission, no crafted request.
    """
    base = base_url.rstrip("/")
    cgi = (cgi_path or "").rstrip("/")
    result = {"target": base_url, "mode": "url", "version": None,
              "premium": False, "version_source": None,
              "wizard": "unknown", "wizard_detail": "",
              "data_api": "unknown", "data_api_detail": "",
              "per_cve": [], "markers": [], "verdict": "UNKNOWN",
              "detail": ""}
    status, headers, body, _final = _http_get(base + "/")
    if status is None:
        result["detail"] = "could not reach %s (%s)" % (
            base_url, body.decode("utf-8", "replace")[:120])
        return result
    text = body.decode("utf-8", "replace")
    server = ""
    try:
        server = headers.get("Server", "") or ""
    except Exception:
        server = ""
    result["markers"] = _looks_like_mt(text, server)
    version, premium, source = _version_from_html(text)
    if version is None and source is None:
        feed_url = _find_feed_url(text, base + "/")
        if feed_url:
            _s, _h, feed_body, _f = _http_get(feed_url)
            feed_text = feed_body.decode("utf-8", "replace")
            version, premium, source = _version_from_html(feed_text)
            if version is not None:
                result["markers"].append("Atom feed at %s" % feed_url)
    if version is None and source is None:
        # Last resort for the version: the login page. It carries the
        # same generator tag when the install discloses it.
        _s, _h, login_body, _f = _http_get(base + cgi + "/mt.cgi")
        login_text = login_body.decode("utf-8", "replace")
        if "Movable Type" in login_text or "mt.cgi" in login_text:
            result["markers"].extend(
                m for m in _looks_like_mt(login_text, "") if m not in result["markers"])
        version, premium, source = _version_from_html(login_text)
    if version is not None:
        result["version"] = fmt_version(version)
        result["premium"] = premium
        result["version_source"] = source
    elif source:
        result["version_source"] = source
    wizard_url = base + cgi + WIZARD_PATH
    w_status, w_headers, w_body, _f = _http_get(wizard_url)
    wizard, wizard_detail = _wizard_status(w_status, w_headers, w_body)
    result["wizard"] = wizard
    result["wizard_detail"] = wizard_detail
    d_status, d_headers, d_body, _df = _http_get(
        base + cgi + DATA_API_PATH)
    data_api, data_api_detail = _data_api_status(
        d_status, d_headers, d_body)
    result["data_api"] = data_api
    result["data_api_detail"] = data_api_detail
    if version is None and not result["markers"]:
        result["verdict"] = "UNKNOWN"
        result["detail"] = (
            "this does not look like a Movable Type site: no generator "
            "tag, no MT markers, and the wizard probe says %s" % wizard)
        return result
    posture = dict(posture or {})
    if posture.get("data_api", "unknown") == "unknown" \
            and data_api == "absent":
        posture["data_api"] = "deleted"
    if version is not None:
        result["per_cve"] = grade_per_cve(version, premium, posture)
        grade = grade_version(version, premium, posture)
    else:
        grade = ("UNKNOWN", "no version disclosed by the site "
                 "(generator tag, Atom feed and login page all "
                 "silent) — check the admin panel or grade "
                 "locally from lib/MT.pm")
    if version is None and source:
        grade = ("UNKNOWN", "the site discloses only a bare version "
                 "(%s): it cannot be graded, because the patch "
                 "number is what decides vulnerable from fixed"
                 % source)
    verdict, detail = combine_verdict(
        grade, wizard, per_cve=result["per_cve"] or None)
    result["verdict"] = verdict
    result["detail"] = detail
    return result


# ---------------------------------------------------------------------------
# Local install: lib/MT.pm plus the wizard file on disk
# ---------------------------------------------------------------------------

def _version_from_mt_pm(path):
    """Read the version out of lib/MT.pm.

    Tries $PRODUCT_VERSION (the dotted string, '9.3.2') first, then
    the packed $VERSION ('9.003002' means 9.3.2). A build placeholder
    ('__PRODUCT_VERSION__') is skipped, not graded. Returns
    (version, premium, source) or (None, False, None).
    """
    try:
        text = Path(path).read_text(errors="replace")
    except Exception as exc:
        return None, False, "could not read %s: %s" % (path, exc)
    match = PRODUCT_TUPLE_RE.search(text)
    if match:
        values = re.findall(r"['\"]([^'\"]*)['\"]", match.group(1))
        if len(values) >= 3 and not values[2].startswith("__"):
            version, premium, _bare = parse_version(values[2])
            if version is not None:
                return version, premium, "lib/MT.pm $PRODUCT_VERSION"
    match = PACKED_MT_VERSION_RE.search(text)
    if match:
        version, premium, _bare = parse_version(match.group(1).strip())
        if version is not None:
            return version, premium, "lib/MT.pm packed $VERSION"
    return None, False, "no version found in lib/MT.pm"


def check_local(mt_home, posture=None):
    """Grade a local Movable Type install. Returns a result dict."""
    home = Path(mt_home)
    result = {"target": str(mt_home), "mode": "local", "version": None,
              "premium": False, "version_source": None,
              "wizard": "unknown", "wizard_detail": "",
              "data_api": "unknown", "data_api_detail": "",
              "per_cve": [], "verdict": "UNKNOWN", "detail": ""}
    if not home.is_dir():
        result["detail"] = "%s is not a directory" % mt_home
        return result
    mt_pm = home / "lib" / "MT.pm"
    if not mt_pm.is_file():
        # The caller may have passed the application directory's
        # parent, or a bare mt-static tree. Say so plainly.
        result["detail"] = ("no lib/MT.pm under %s: this does not look "
                            "like a Movable Type application directory "
                            "($MT_HOME, the one holding mt.cgi)"
                            % mt_home)
        return result
    version, premium, source = _version_from_mt_pm(mt_pm)
    wizard_file = home / WIZARD_FILE
    if wizard_file.is_file():
        result["wizard"] = "present"
        result["wizard_detail"] = (
            "mt-wizard.cgi is present in %s" % home)
    else:
        result["wizard"] = "absent"
        result["wizard_detail"] = (
            "mt-wizard.cgi is not in %s (deleted or never installed)"
            % home)
    if (home / DATA_API_FILE).is_file():
        result["data_api"] = "present"
        result["data_api_detail"] = (
            "mt-data-api.cgi is present in %s (on PSGI the Data "
            "API may be served without this file; check "
            "RestrictedPSGIApp)" % home)
    else:
        result["data_api"] = "absent"
        result["data_api_detail"] = (
            "mt-data-api.cgi is not in %s (deleted or never "
            "installed; PSGI can still serve the Data API)" % home)
    config_file = home / "mt-config.cgi"
    if config_file.is_file():
        result["wizard_detail"] += "; mt-config.cgi exists (configured install)"
    if version is None:
        result["detail"] = source if isinstance(source, str) else (
            "no version found in lib/MT.pm")
        return result
    result["version"] = fmt_version(version)
    result["premium"] = premium
    result["version_source"] = source
    posture = dict(posture or {})
    if posture.get("data_api", "unknown") == "unknown" \
            and result["data_api"] == "absent":
        posture["data_api"] = "deleted"
    result["per_cve"] = grade_per_cve(version, premium, posture)
    verdict, detail = combine_verdict(
        grade_version(version, premium, posture),
        result["wizard"], per_cve=result["per_cve"])
    result["verdict"] = verdict
    result["detail"] = detail
    return result


# ---------------------------------------------------------------------------
# Access-log hunt: any request to mt-wizard.cgi
# ---------------------------------------------------------------------------

def _open_log(path):
    """Open a plain or gzipped log for text reading."""
    if str(path).endswith(".gz"):
        return gzip.open(path, "rt", errors="replace")
    return open(path, "r", errors="replace")


def hunt_access_log(path, max_samples=5):
    """Hunt an access log for requests to mt-wizard.cgi.

    On a long-installed site such requests have no routine reason to
    occur: the wizard is only used during setup. Returns a dict with
    counts, distinct IPs, methods, date range and sample lines.
    """
    hits = {"log": str(path), "total": 0, "ips": Counter(),
            "methods": Counter(), "posts": 0, "first": None,
            "last": None, "samples": [], "error": None,
            "data_api_total": 0, "data_api_ips": Counter(),
            "data_api_samples": []}
    try:
        handle = _open_log(path)
    except Exception as exc:
        hits["error"] = "could not open %s: %s" % (path, exc)
        return hits
    with handle:
        for line in handle:
            if DATA_API_FILE in line:
                hits["data_api_total"] += 1
                parts = line.split()
                if parts:
                    hits["data_api_ips"][parts[0]] += 1
                if len(hits["data_api_samples"]) < max_samples:
                    hits["data_api_samples"].append(
                        line.rstrip("\n")[:200])
            if WIZARD_FILE not in line:
                continue
            hits["total"] += 1
            parts = line.split()
            if parts:
                hits["ips"][parts[0]] += 1
            method = "GET"
            if '"POST ' in line:
                method = "POST"
                hits["posts"] += 1
            elif '"HEAD ' in line:
                method = "HEAD"
            elif '"PUT ' in line:
                method = "PUT"
            hits["methods"][method] += 1
            ts = LOG_TS_RE.search(line)
            if ts:
                try:
                    when = datetime.strptime(ts.group(1), "%d/%b/%Y:%H:%M:%S")
                except ValueError:
                    when = None
                if when is not None:
                    if hits["first"] is None or when < hits["first"]:
                        hits["first"] = when
                    if hits["last"] is None or when > hits["last"]:
                        hits["last"] = when
            if len(hits["samples"]) < max_samples:
                hits["samples"].append(line.rstrip("\n")[:200])
    return hits


# ---------------------------------------------------------------------------
# Inventory mode
# ---------------------------------------------------------------------------

def run_inventory(entries):
    """Grade a fleet. Each entry: {name, url, version, local_dir,
    cgi_path}. Returns a list of result dicts."""
    results = []
    for entry in entries:
        name = entry.get("name") or entry.get("host") or "?"
        posture = {k: entry[k] for k in
                   ("data_api", "admin_restricted", "cloud")
                   if entry.get(k)}
        if entry.get("url"):
            result = probe_url(entry["url"],
                               entry.get("cgi_path", "/mt"),
                               posture=posture)
        elif entry.get("local_dir"):
            result = check_local(entry["local_dir"],
                                 posture=posture)
        elif entry.get("version"):
            version, premium, _bare = parse_version(entry["version"])
            per_cve = grade_per_cve(version, premium, posture)
            grade = grade_version(version, premium, posture)
            verdict, detail = combine_verdict(
                grade, "unknown", per_cve=per_cve)
            result = {"target": entry["version"], "mode": "version",
                      "version": fmt_version(version),
                      "premium": premium, "version_source": "inventory",
                      "wizard": "unknown", "wizard_detail": "",
                      "per_cve": per_cve,
                      "verdict": verdict, "detail": detail}
        else:
            result = {"target": name, "mode": "inventory",
                      "version": None, "premium": False,
                      "version_source": None, "wizard": "unknown",
                      "wizard_detail": "", "verdict": "UNKNOWN",
                      "detail": "inventory entry has no url, version "
                                "or local_dir"}
        result["name"] = name
        results.append(result)
    return results


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

ADVISORY_TABLE = """Movable Type, December 2026: two batches, graded per CVE.
The 1 Dec builds close the wizard flaw only; they are vulnerable
to all four 22 Dec flaws. Never read them as clean.

  CVE-2026-125615  CWE-78  mt-wizard.cgi OS command injection,
                   CVSS 3.0 9.8 / 4.0 9.3, attacks observed,
                   CISA KEV 2026-12-23 due 2026-12-26.
                   Fixed 9.3.2 / 9.0.12 / 8.8.8, Premium 2.20.
  CVE-2026-139968  CWE-94  Listing Framework code injection,
                   arbitrary Perl, CVSS 3.0 9.8 / 4.0 9.3.
                   No exploitation reported, not in KEV.
  CVE-2026-144980  CWE-203 Data API list-endpoint leak,
                   CVSS 3.0 7.5 / 4.0 8.7, attacks observed,
                   CISA KEV 2026-12-23 due 2026-12-26.
  CVE-2026-154040  CWE-89  SQL injection, CVSS 3.0 7.3 / 4.0 6.9.
  CVE-2026-150519  CWE-116 password-reset email injection,
                   CVSS 3.0 5.3 / 4.0 6.9.
  22 Dec four fixed in 9.3.3 / 9.0.13 / 8.8.9,
  Premium 9.3.3 / 9.0.13 / 2.21. Affected from 5.1 onward,
  end-of-life lines included (8.0.x EOL 2026-11-05, no fix).
  Cloud Edition patched by Six Apart 2026-12-22.

Workarounds, none of them a patch: delete mt-wizard.cgi; delete
mt-data-api.cgi or remove its execute permission (PSGI:
RestrictedPSGIApp data_api; deleting the CGI file alone does
nothing there); restrict mt.cgi and mt-data-api.cgi to trusted
IPs. Data API off in the admin UI still lets system
administrators reach it. Review access logs for mt-wizard.cgi
and mt-data-api.cgi requests even on a patched grade.
"""


def format_result(result):
    """One human-readable block for a result dict."""
    lines = []
    name = result.get("name")
    lines.append("[%s] %s" % (result["verdict"],
                              name or result["target"]))
    if result.get("version"):
        premium = " Premium" if result.get("premium") else ""
        lines.append("  version: Movable Type%s %s (from %s)"
                     % (premium, result["version"],
                        result.get("version_source") or "unknown source"))
    if result.get("wizard_detail"):
        lines.append("  wizard: %s — %s" % (result["wizard"],
                                            result["wizard_detail"]))
    for row in result.get("per_cve") or []:
        lines.append("  %s [%s] %s (CVSS 3.0 %s / 4.0 %s, %s)"
                     % (row["cve"], row["verdict"], row["detail"],
                        row["cvss_30"], row["cvss_40"], row["cwe"]))
    if result.get("data_api_detail"):
        lines.append("  data-api: %s — %s"
                     % (result.get("data_api"),
                        result["data_api_detail"]))
    if result.get("markers"):
        lines.append("  markers: %s" % "; ".join(result["markers"]))
    lines.append("  %s" % result["detail"])
    return "\n".join(lines)


def worst_verdict(results):
    order = {"VULNERABLE": 3, "MITIGATED": 2, "UNKNOWN": 1, "PATCHED": 0}
    worst = "PATCHED"
    for result in results:
        if order.get(result["verdict"], 1) > order[worst]:
            worst = result["verdict"]
    return worst


def exit_code_for(verdict):
    return {"PATCHED": 0, "VULNERABLE": 1, "MITIGATED": 1,
            "UNKNOWN": 2}.get(verdict, 2)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Detection-only per-CVE triage for Movable "
                    "Type December 2026 (CVE-2026-139968, "
                    "CVE-2026-144980, CVE-2026-154040, "
                    "CVE-2026-150519, CVE-2026-125615). Plain "
                    "reads only: no payloads, no POSTs.")
    parser.add_argument("--version", metavar="VERSION",
                        help="grade a version string, e.g. 9.3.1")
    parser.add_argument("--version-file", metavar="FILE",
                        help="grade one version per line (optionally "
                             "'name version')")
    parser.add_argument("--local-dir", metavar="DIR",
                        help="grade a local install ($MT_HOME, the "
                             "directory holding mt.cgi)")
    parser.add_argument("--url", metavar="URL",
                        help="probe a live site (front page, Atom feed, "
                             "login page, then one plain GET of "
                             "mt-wizard.cgi)")
    parser.add_argument("--cgi-path", metavar="PATH", default="/mt",
                        help="CGI path under the site base (default /mt; "
                             "use '' when the site base is the MT app dir)")
    parser.add_argument("--access-log", metavar="FILE", action="append",
                        default=[],
                        help="hunt an access log (plain or .gz) for "
                             "requests to mt-wizard.cgi; repeatable")
    parser.add_argument("--inventory-json", metavar="FILE",
                        help="grade a fleet from a JSON list")
    parser.add_argument("--data-api", default="unknown",
                        choices=["unknown", "enabled",
                                 "disabled-ui", "deleted",
                                 "psgi-restricted"],
                        help="Data API posture; disabled-ui "
                             "mitigates nothing (system "
                             "administrators can still reach it)")
    parser.add_argument("--admin-restricted", default="unknown",
                        choices=["unknown", "yes", "no"],
                        help="mt.cgi restricted to trusted IPs")
    parser.add_argument("--cloud", default="unknown",
                        choices=["unknown", "yes", "no"],
                        help="Cloud Edition posture (patched by "
                             "Six Apart 2026-12-22; never proof "
                             "without build confirmation)")
    parser.add_argument("--list", action="store_true",
                        help="print the advisory table and exit")
    parser.add_argument("--json", action="store_true",
                        help="machine-readable JSON output")
    args = parser.parse_args(argv)

    if args.list:
        print(ADVISORY_TABLE, end="")
        return 0

    results = []
    log_hits = []
    posture = {"data_api": args.data_api,
               "admin_restricted": args.admin_restricted,
               "cloud": args.cloud}
    if args.version:
        version, premium, bare = parse_version(args.version)
        if bare:
            grade = ("UNKNOWN",
                     "Movable Type %s carries no patch number: 9.3.0 is "
                     "vulnerable and 9.3.3 is fixed, and the string does "
                     "not say which it is" % args.version.strip())
            result = {"target": args.version, "mode": "version",
                      "version": None, "premium": premium,
                      "version_source": "command line",
                      "wizard": "unknown", "wizard_detail": "",
                      "verdict": "UNKNOWN", "detail": grade[1]}
        else:
            per_cve = grade_per_cve(version, premium, posture)
            verdict, detail = combine_verdict(
                grade_version(version, premium, posture),
                "unknown", per_cve=per_cve)
            result = {"target": args.version, "mode": "version",
                      "version": fmt_version(version),
                      "premium": premium,
                      "version_source": "command line",
                      "wizard": "unknown", "wizard_detail": "",
                      "per_cve": per_cve,
                      "verdict": verdict, "detail": detail}
        results.append(result)
    if args.version_file:
        try:
            lines = Path(args.version_file).read_text(
                errors="replace").splitlines()
        except Exception as exc:
            print("error: could not read %s: %s"
                  % (args.version_file, exc), file=sys.stderr)
            return 3
        for line in lines:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            fields = line.split()
            label = fields[0] if len(fields) > 1 else None
            raw = fields[-1]
            version, premium, bare = parse_version(raw)
            if bare:
                result = {"target": raw, "mode": "version",
                          "version": None, "premium": premium,
                          "version_source": args.version_file,
                          "wizard": "unknown", "wizard_detail": "",
                          "verdict": "UNKNOWN",
                          "detail": "bare version %s carries no patch "
                                    "number and cannot be graded" % raw}
            else:
                per_cve = grade_per_cve(version, premium, posture)
                verdict, detail = combine_verdict(
                    grade_version(version, premium, posture),
                    "unknown", per_cve=per_cve)
                result = {"target": raw, "mode": "version",
                          "version": fmt_version(version),
                          "premium": premium,
                          "version_source": args.version_file,
                          "wizard": "unknown", "wizard_detail": "",
                          "per_cve": per_cve,
                          "verdict": verdict, "detail": detail}
            if label:
                result["name"] = label
            results.append(result)
    if args.local_dir:
        results.append(check_local(args.local_dir, posture=posture))
    if args.url:
        results.append(probe_url(args.url, args.cgi_path, posture=posture))
    if args.inventory_json:
        try:
            entries = json.loads(Path(args.inventory_json).read_text())
        except Exception as exc:
            print("error: could not read %s: %s"
                  % (args.inventory_json, exc), file=sys.stderr)
            return 3
        results.extend(run_inventory(entries))
    for log_path in args.access_log:
        log_hits.append(hunt_access_log(log_path))

    if not results and not log_hits:
        parser.print_usage(sys.stderr)
        print("error: give one of --version, --version-file, "
              "--local-dir, --url, --inventory-json or --access-log",
              file=sys.stderr)
        return 3

    worst = worst_verdict(results) if results else "PATCHED"
    log_alarm = any(h["total"] > 0 for h in log_hits)
    if args.json:
        out = {"cve": CVE, "cves": [c["id"] for c in CVES],
               "cvss_30": CVSS_30, "cvss_40": CVSS_40,
               "results": results, "access_logs": [
                   {k: (v.isoformat() if isinstance(v, datetime) else
                        dict(v) if isinstance(v, Counter) else v)
                    for k, v in h.items()} for h in log_hits]}
        print(json.dumps(out, indent=2, default=str))
    else:
        for result in results:
            print(format_result(result))
            print()
        for hits in log_hits:
            if hits.get("error"):
                print("[UNKNOWN] access log %s: %s"
                      % (hits["log"], hits["error"]))
                continue
            if hits.get("data_api_total"):
                print("[REVIEW] access log %s: %d request(s) to "
                      "mt-data-api.cgi from %d IP(s). The Data "
                      "API leak CVE-2026-144980 was exploited "
                      "before the fix; review these even on a "
                      "patched grade, especially list-endpoint "
                      "requests from unfamiliar addresses."
                      % (hits["log"], hits["data_api_total"],
                         len(hits["data_api_ips"])))
            if hits["total"] == 0:
                print("[OK] access log %s: no requests to mt-wizard.cgi"
                      % hits["log"])
            else:
                print("[HITS] access log %s: %d request(s) to "
                      "mt-wizard.cgi from %d IP(s), %d POST(s)"
                      % (hits["log"], hits["total"], len(hits["ips"]),
                         hits["posts"]))
                if hits["first"] and hits["last"]:
                    print("  window: %s to %s"
                          % (hits["first"].strftime("%Y-%m-%d %H:%M:%S"),
                             hits["last"].strftime("%Y-%m-%d %H:%M:%S")))
                print("  top IPs: %s"
                      % ", ".join("%s (%d)" % (ip, n)
                                  for ip, n in hits["ips"].most_common(5)))
                print("  methods: %s"
                      % ", ".join("%s %d" % (m, n)
                                  for m, n in hits["methods"].most_common()))
                for sample in hits["samples"]:
                    print("  > %s" % sample)
                print("  Any request to mt-wizard.cgi on a long-installed "
                      "site has no routine reason to occur. Treat the "
                      "server as potentially compromised: preserve the "
                      "logs, patch to a fixed release, and hunt for "
                      "planted files, new admin accounts and unexpected "
                      "processes under the web server account.")
            print()
    code = exit_code_for(worst)
    if log_alarm:
        code = 1
    if any(h.get("error") for h in log_hits) and code == 0:
        code = 2
    return code


if __name__ == "__main__":
    sys.exit(main())
