#!/usr/bin/env python3
"""Detection-only triage for Movable Type CVE-2026-125615.

Six Apart's Movable Type installation wizard, mt-wizard.cgi, carries
an OS command injection flaw (MTC-31923, CWE-78). A remote,
unauthenticated attacker sends a specially crafted request to the
wizard and arbitrary OS commands run with the rights of the web
server account that runs Movable Type. The wizard is only needed
during the initial installation, but it ships with every release and
stays on the server afterwards, so a long-lived production site can
still be carrying an unauthenticated entry point it does not need.
Six Apart disclosed the flaw and shipped fixes on 1 December 2026
and says attacks exploiting it have already been observed. JVN
(JVN#73624238) and the CVE record published by JPCERT/CC as CNA
score it CVSS 3.0 9.8 (AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H) and
CVSS 4.0 9.3. NVD had received the record with status Received and
no NVD score yet at the time of writing, and the flaw was not in
CISA's Known Exploited Vulnerabilities catalog as of the 1 December
2026 checks. No public exploit code and no public indicators were
confirmed at the time of writing; Six Apart's advice is to check
access logs for requests to mt-wizard.cgi.

The same 1 December releases fix a second wizard issue, MTC-31919
(recursive requests during configuration validation), which carries
no CVE. A build that grades vulnerable for CVE-2026-125615 carries
that issue too.

Fixed releases, per Six Apart and JVN: 9.3.2 (9.3.x line), 9.0.12
(9.0.x line), 8.8.8 (8.8.x line); Movable Type Premium 9.3.2,
9.0.12 and 2.20 (the MT8 Premium line). Every version from 3.3
onward is affected, including end-of-life branches (3.3.x, 4.x,
5.x, 6.x, 7.x, 8.0.x, 8.4.x, Premium 1.x), and those have no fix on
their line: upgrade to a supported branch. Movable Type Cloud was
updated by Six Apart on 1 December 2026 in every customer
environment, including ones with automatic updates off;
MovableType.net is not affected.

Detection only. This scanner never sends a payload, never submits
the wizard form, never POSTs to mt-wizard.cgi, and never sends a
crafted request of any kind. It grades a version string against the
fix table, reads the version from a local install's lib/MT.pm,
fingerprints a live site from public reads (the generator meta tag
its default templates emit, and the Atom feed generator element),
and probes the wizard with a single plain GET to learn whether the
file is still present and reachable. A vulnerable version with the
wizard still in place grades VULNERABLE; the same version with the
wizard deleted grades MITIGATED, because deleting mt-wizard.cgi is
Six Apart's own workaround, though the upgrade is still required.
It also hunts access logs for any request to mt-wizard.cgi, which
on a long-installed site has no routine reason to occur. No public
version-grading scanner was indexed for this flaw when this tool was
written; the public detection coverage so far is Splunk/KQL/Sigma
log rules. That is the gap this scanner fills.

One caveat, stated plainly: the wizard probe is a presence check,
not a proof of exploitability. A plain GET that returns the wizard
page (or redirects to the application) shows the file is there and
reachable; it does not run the vulnerable code path, and it cannot
tell a patched wizard from a vulnerable one. The version grade is
what decides vulnerable from patched. When the version is hidden,
the scanner grades UNKNOWN and says to check the admin panel or
grade locally from lib/MT.pm.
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

CVE = "CVE-2026-125615"
CVSS_30 = "9.8"
CVSS_40 = "9.3"
CWE = "CWE-78"
MTC_ID = "MTC-31923"
# Fixed releases, per Six Apart (movabletype.org, 1 Dec 2026) and
# JVN#73624238. Keyed by (major, minor) line.
FIXED_BY_LINE = {
    (9, 3): (9, 3, 2),
    (9, 0): (9, 0, 12),
    (8, 8): (8, 8, 8),
}
# Movable Type Premium, MT8 series: fixed in Premium 2.20.
PREMIUM_FIXED = (2, 20, 0)
CURRENT_STABLE = (9, 3, 2)  # newest release, 1 December 2026

USER_AGENT = "movabletype-scanner/1.0 (detection-only; CVE-2026-125615)"
WIZARD_FILE = "mt-wizard.cgi"
WIZARD_PATH = "/mt-wizard.cgi"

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


def grade_version(version, premium=False):
    """Grade one version against the fix table.

    Returns (verdict, detail). Verdicts: PATCHED, VULNERABLE, UNKNOWN.
    Supported lines grade against their fixed release; end-of-life
    lines grade VULNERABLE with no fix on the line; Premium 2.x
    grades against 2.20; anything the advisory does not cover grades
    UNKNOWN rather than being guessed.
    """
    if version is None:
        return "UNKNOWN", "no version to grade"
    major, minor, patch = version
    if premium and major == 2:
        if version < PREMIUM_FIXED:
            return ("VULNERABLE",
                    "Movable Type Premium %s is vulnerable to %s (CVSS %s): "
                    "OS command injection in mt-wizard.cgi (CWE-78), "
                    "unauthenticated, exploited in the wild. Fixed in "
                    "Premium 2.20; upgrade to 2.20 or later (current "
                    "stable %s)"
                    % (fmt_version(version), CVE, CVSS_30,
                       fmt_version(CURRENT_STABLE)))
        return ("PATCHED",
                "Movable Type Premium %s is at or past the fixed release "
                "2.20" % fmt_version(version))
    line = (major, minor)
    if line in FIXED_BY_LINE:
        fixed = FIXED_BY_LINE[line]
        if version < fixed:
            return ("VULNERABLE",
                    "Movable Type %s is vulnerable to %s (CVSS %s): OS "
                    "command injection in mt-wizard.cgi (CWE-78), "
                    "unauthenticated, exploited in the wild — a crafted "
                    "request to the installation wizard runs arbitrary OS "
                    "commands as the web server account. Fixed in %s; "
                    "upgrade now (current stable %s). Until then, delete "
                    "mt-wizard.cgi: it is only needed during installation"
                    % (fmt_version(version), CVE, CVSS_30,
                       fmt_version(fixed), fmt_version(CURRENT_STABLE)))
        return ("PATCHED",
                "Movable Type %s is at or past the fixed release %s for "
                "its line" % (fmt_version(version), fmt_version(fixed)))
    # End-of-life lines with no fix on the line: every version from
    # 3.3 onward that is not on a supported line. 3.0-3.2 predate the
    # advisory's affected range and grade UNKNOWN below.
    if (major in (4, 5, 6, 7) or (major == 3 and minor >= 3)
            or line in ((8, 0), (8, 4))):
        return ("VULNERABLE",
                "Movable Type %s is on an end-of-life branch with no fix "
                "on its line: every version from 3.3 onward is affected "
                "by %s (CVSS %s), and the fix only ships on the 9.3, "
                "9.0 and 8.8 lines. Delete mt-wizard.cgi now, then "
                "upgrade to a supported branch (%s or later)"
                % (fmt_version(version), CVE, CVSS_30,
                   fmt_version(CURRENT_STABLE)))
    if major == 2 and not premium:
        return ("UNKNOWN",
                "Movable Type %s is below the advisory's affected range "
                "(3.3 onward) and is not a Premium 2.x version, so %s "
                "cannot be graded from the version alone. Check whether "
                "mt-wizard.cgi is present: the wizard file is the "
                "exposure, whatever the version"
                % (fmt_version(version), CVE))
    return ("UNKNOWN",
            "Movable Type %s falls outside the published fix table "
            "(9.3.x fixed in 9.3.2, 9.0.x in 9.0.12, 8.8.x in 8.8.8, "
            "Premium 2.x in 2.20, end-of-life lines 3.3-8.4 with no fix). "
            "Check the release notes for this line before trusting any "
            "grade" % fmt_version(version))


def combine_verdict(grade, wizard):
    """Combine a version grade with the wizard-presence check.

    wizard is "present", "absent" or "unknown". A vulnerable version
    with the wizard deleted grades MITIGATED: deleting
    mt-wizard.cgi is Six Apart's own workaround, but the code is
    still vulnerable and a redeploy brings the file back, so the
    upgrade is still required. A vulnerable version with the wizard
    state unknown grades VULNERABLE: the wizard ships with every
    install and is only gone if someone deleted it.
    """
    verdict, detail = grade
    if verdict == "PATCHED":
        note = {"present": "the wizard file is still in place, but the "
                           "code is fixed",
                "absent": "the wizard file is gone too",
                "unknown": "wizard presence could not be confirmed"}[wizard]
        return "PATCHED", detail + "; " + note
    if verdict == "VULNERABLE":
        if wizard == "absent":
            return ("MITIGATED",
                    detail + ". The wizard file mt-wizard.cgi has been "
                    "deleted, which is Six Apart's workaround and blocks "
                    "this flaw — but the installed code is still "
                    "vulnerable, and a redeploy or reinstall brings the "
                    "file back. Upgrade to a fixed release and check "
                    "after every deploy that the file has not returned")
        if wizard == "present":
            return "VULNERABLE", detail + "; mt-wizard.cgi is present and reachable"
        return ("VULNERABLE",
                detail + "; wizard presence could not be confirmed, so "
                "the grade assumes the file is still in place — it ships "
                "with every install")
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

# ---------------------------------------------------------------------------
# Remote probe: public reads only
# ---------------------------------------------------------------------------

def probe_url(base_url, cgi_path="/mt"):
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
              "markers": [], "verdict": "UNKNOWN", "detail": ""}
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
    if version is None and not result["markers"]:
        result["verdict"] = "UNKNOWN"
        result["detail"] = (
            "this does not look like a Movable Type site: no generator "
            "tag, no MT markers, and the wizard probe says %s" % wizard)
        return result
    grade = grade_version(version, premium) if version is not None else (
        "UNKNOWN", "no version disclosed by the site (generator tag, "
        "Atom feed and login page all silent) — check the admin panel "
        "or grade locally from lib/MT.pm")
    if version is None and source:
        grade = ("UNKNOWN", "the site discloses only a bare version "
                 "(%s): it cannot be graded, because the patch number "
                 "is what decides vulnerable from fixed" % source)
    verdict, detail = combine_verdict(grade, wizard)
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


def check_local(mt_home):
    """Grade a local Movable Type install. Returns a result dict."""
    home = Path(mt_home)
    result = {"target": str(mt_home), "mode": "local", "version": None,
              "premium": False, "version_source": None,
              "wizard": "unknown", "wizard_detail": "",
              "verdict": "UNKNOWN", "detail": ""}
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
    verdict, detail = combine_verdict(grade_version(version, premium),
                                      result["wizard"])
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
            "last": None, "samples": [], "error": None}
    try:
        handle = _open_log(path)
    except Exception as exc:
        hits["error"] = "could not open %s: %s" % (path, exc)
        return hits
    with handle:
        for line in handle:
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
        if entry.get("url"):
            result = probe_url(entry["url"],
                               entry.get("cgi_path", "/mt"))
        elif entry.get("local_dir"):
            result = check_local(entry["local_dir"])
        elif entry.get("version"):
            version, premium, _bare = parse_version(entry["version"])
            grade = grade_version(version, premium)
            verdict, detail = combine_verdict(grade, "unknown")
            result = {"target": entry["version"], "mode": "version",
                      "version": fmt_version(version),
                      "premium": premium, "version_source": "inventory",
                      "wizard": "unknown", "wizard_detail": "",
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

ADVISORY_TABLE = """Movable Type CVE-2026-125615 (MTC-31923, CWE-78) — OS command
injection in mt-wizard.cgi, unauthenticated, CVSS 3.0 9.8 / 4.0 9.3.
Disclosed and fixed 1 Dec 2026; attacks observed (Six Apart).
Not in CISA KEV as of 1 Dec 2026. Companion fix MTC-31919 (no CVE).

  line            fixed in        notes
  9.3.x           9.3.2           9.3.1 and earlier vulnerable
  9.0.x           9.0.12          9.0.11 and earlier vulnerable
  8.8.x           8.8.8           8.8.7 and earlier vulnerable
  Premium 2.x     2.20            2.19 and earlier vulnerable
  3.3.x-8.4.x     no fix          end of life: upgrade to a supported line
  Cloud           1 Dec 2026      updated by Six Apart in all environments

Workaround until you can upgrade: delete mt-wizard.cgi. It is only
needed during installation. Check access logs for any request to
mt-wizard.cgi, and check after every redeploy that it has not come back.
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
        description="Detection-only triage for Movable Type "
                    "CVE-2026-125615 (mt-wizard.cgi OS command "
                    "injection, CVSS 9.8). Plain reads only: no "
                    "payloads, no POSTs, no crafted requests.")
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
    if args.version:
        version, premium, bare = parse_version(args.version)
        if bare:
            grade = ("UNKNOWN",
                     "Movable Type %s carries no patch number: 9.3.0 is "
                     "vulnerable and 9.3.2 is fixed, and the string does "
                     "not say which it is" % args.version.strip())
            result = {"target": args.version, "mode": "version",
                      "version": None, "premium": premium,
                      "version_source": "command line",
                      "wizard": "unknown", "wizard_detail": "",
                      "verdict": "UNKNOWN", "detail": grade[1]}
        else:
            verdict, detail = combine_verdict(
                grade_version(version, premium), "unknown")
            result = {"target": args.version, "mode": "version",
                      "version": fmt_version(version),
                      "premium": premium,
                      "version_source": "command line",
                      "wizard": "unknown", "wizard_detail": "",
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
                verdict, detail = combine_verdict(
                    grade_version(version, premium), "unknown")
                result = {"target": raw, "mode": "version",
                          "version": fmt_version(version),
                          "premium": premium,
                          "version_source": args.version_file,
                          "wizard": "unknown", "wizard_detail": "",
                          "verdict": verdict, "detail": detail}
            if label:
                result["name"] = label
            results.append(result)
    if args.local_dir:
        results.append(check_local(args.local_dir))
    if args.url:
        results.append(probe_url(args.url, args.cgi_path))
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
        out = {"cve": CVE, "cvss_30": CVSS_30, "cvss_40": CVSS_40,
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
