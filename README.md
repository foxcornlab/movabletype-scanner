# `movabletype-scanner`

Detection-only per-`CVE` triage for `Movable Type`'s two December `2026` batches. `1 Dec`: `CVE-2026-125615`, unauthenticated `OS` command injection in the installation wizard `mt-wizard.cgi`, `CVSS 9.8`, attacks observed. `22 Dec`: four more unauthenticated flaws in the `Listing Framework` and `Data API`, including `CVE-2026-139968` (arbitrary `Perl` execution, `CVSS 9.8`) and `CVE-2026-144980` (`Data API` leak, attacks already observed). The trap is the overlap: the `1 Dec` fixed builds `9.3.2` / `9.0.12` / `8.8.8` / `Premium 2.20` are vulnerable to all four `22 Dec` flaws, so this scanner grades every `CVE` separately and never calls those builds clean. Nothing here sends a payload, a `Listing Framework` or `Data API` request, a password-reset probe, or a `POST` of any kind.

**Correction.** `v1` of this scanner graded `9.3.2` / `9.0.12` / `8.8.8` / `Premium 2.20` as `PATCHED` and told operators to upgrade to them. That was correct for `CVE-2026-125615` on `1 Dec` and wrong as an overall grade from `22 Dec` onward. `v2` grades per `CVE`: those builds now read `PATCHED` for the wizard flaw and `VULNERABLE` for the four newer ones. If you patched on `1 Dec` and stopped, you are still open.

## `What it checks`

| `CVE` | `Flaw` | `CVSS 3.0 / 4.0` | `Fixed` | `Status` |
| --- | --- | --- | --- | --- |
| `CVE-2026-125615` | `OS` command injection in `mt-wizard.cgi` (`CWE-78`, `MTC-31923`) | `9.8 / 9.3` | `9.3.2`, `9.0.12`, `8.8.8`, `Premium 2.20` (`1 Dec 2026`) | Attacks observed; `CISA KEV 2026-12-23`, due `2026-12-26`, forensic triage required |
| `CVE-2026-139968` | Code injection in the `Listing Framework`, arbitrary `Perl` (`CWE-94`) | `9.8 / 9.3` | `9.3.3`, `9.0.13`, `8.8.9`, `Premium 2.21` (`22 Dec 2026`) | Attacks observed, confirmed by `Six Apart` `24 Dec 2026`; not in `CISA KEV` as of `2026-12-26` |
| `CVE-2026-144980` | Observable discrepancy in `Data API` list endpoints, hidden information leaked (`CWE-203`) | `7.5 / 8.7` | same `22 Dec` builds | Attacks observed (`Six Apart`); `CISA KEV 2026-12-23`, due `2026-12-26` |
| `CVE-2026-154040` | `SQL` injection in the content-field `Listing Framework` (`CWE-89`) | `7.3 / 6.9` | same `22 Dec` builds | No exploitation reported |
| `CVE-2026-150519` | Arbitrary strings injected into password-reset email body via `Data API` (`CWE-116`) | `5.3 / 6.9` | same `22 Dec` builds | No exploitation reported |

Affected: the wizard flaw reaches every version from `3.3` onward; the `22 Dec` four reach every version from `5.1` onward, end-of-life lines included (`8.0.x` reached end of life `5 Nov 2026` and gets no fix; those grade `VULNERABLE` with migration as the remediation, never `UNKNOWN`-safe). `Premium 9.3.3` / `9.0.13` / `2.21` are the `22 Dec` `Premium` fixes. `Cloud Edition` was patched by `Six Apart` in `22 Dec` maintenance. Exploitation is scoped exactly: observed for `CVE-2026-144980`, the older wizard flaw, and since `24 Dec 2026` the `9.8` `Perl` `RCE` `CVE-2026-139968` (`Six Apart` advisory update, `JVN#87281170`). No public exploit code was found for the four `22 Dec` flaws as of `2026-12-24` checks, and no `nuclei` template exists for `CVE-2026-139968` or `CVE-2026-144980` (code search, `2026-12-24`).

## `Usage`

```bash
# grade a version string, per CVE
python3 movabletype_scanner.py --version "9.3.2"   # wizard PATCHED, 22 Dec four VULNERABLE
python3 movabletype_scanner.py --version "9.3.3"
python3 movabletype_scanner.py --version "Movable Type Premium 2.20"

# mitigation posture is a separate input, never a patch
python3 movabletype_scanner.py --version "9.3.2" --data-api deleted --admin-restricted yes
python3 movabletype_scanner.py --version "9.3.2" --data-api disabled-ui   # mitigates nothing
python3 movabletype_scanner.py --version "9.3.2" --cloud yes              # never clears the grade

# a local install: version from lib/MT.pm, wizard and Data API files on disk
python3 movabletype_scanner.py --local-dir /var/www/cgi-bin/mt

# a live site: front page, Atom feed, login page reads, then one plain
# GET each of mt-wizard.cgi and mt-data-api.cgi, no POST, no payloads
python3 movabletype_scanner.py --url https://blog.example.com --cgi-path /cgi-bin/mt

# hunt access logs for wizard and Data API requests
python3 movabletype_scanner.py --version "9.3.3" --access-log /var/log/apache2/access.log

# a whole fleet at once (entries may carry data_api / admin_restricted / cloud)
python3 movabletype_scanner.py --inventory-json fleet.json

python3 movabletype_scanner.py --version "9.3.2" --json
python3 movabletype_scanner.py --list
```

Exit codes: `0` patched / no hits, `1` vulnerable, mitigated, or hits found, `2` unknown, `3` usage error.

## `Traps`

* The patched-on-`1 Dec` trap. `9.3.2` / `9.0.12` / `8.8.8` / `Premium 2.20` close the `KEV`-listed wizard flaw and remain open to the `KEV`-listed `Data API` leak plus a `9.8` unauthenticated `Perl` `RCE`. A single verdict must never call them clean; that is why every grade here is per `CVE`.
* The `KEV` split trap. `CVE-2026-144980` and `CVE-2026-125615` entered `CISA KEV` on `2026-12-23` (due `2026-12-26`); `CVE-2026-139968`, the worst flaw in the batch, is not in `KEV` as of `2026-12-26` even though `Six Apart` confirmed attacks on `24 Dec`. `KEV` absence is not a severity ranking.
* The `Data-API`-off trap. Deleting `mt-data-api.cgi` mitigates the two `Data API` flaws and never the `Listing Framework` pair, which also sits behind `mt.cgi`. Switching the `Data API` off in the admin `UI` mitigates nothing here: authenticated system administrators can still reach it. On `PSGI` deployments deleting the `CGI` file does nothing at all; the restriction is `RestrictedPSGIApp data_api`, asserted with `--data-api psgi-restricted`.
* The posture-is-not-a-patch trap. `--data-api deleted --admin-restricted yes` closes both entry points and grades `MITIGATED`, never `PATCHED`: the code is still vulnerable and a redeploy restores the files. Same for a deleted wizard, which mitigates `CVE-2026-125615` only.
* The `Cloud` trap. `Cloud Edition` was patched by `Six Apart` on `22 Dec`, including sites with automatic updates off, and customers showing suspected attack activity were notified directly. Self-hosted operators were not. `--cloud yes` records the posture and never clears a version grade without build confirmation.
* The end-of-life trap. Everything from `5.1` onward is affected by the `22 Dec` batch and everything from `3.3` onward by the wizard flaw, including `Premium 1.x`. Pre-`5.1` builds grade `NOT-AFFECTED` for the `22 Dec` four and still `VULNERABLE` for the wizard. End-of-life lines have no fix; migrate.
* The hunt trap. The `Data API` leak was exploited before the fix, so a patched grade still needs access-log review for `mt-data-api.cgi` list-endpoint requests from unfamiliar addresses, and any `mt-wizard.cgi` request on a long-installed site has no routine reason to occur. The log hunt reports both; wizard hits alarm, `Data API` hits ask for review because legitimate use exists.
* The bare-version and `CGIPath` traps, carried from `v1`. `9.3` with no patch number grades `UNKNOWN`, and a `404` on the wizard or `Data API` probe under the wrong `--cgi-path` means nothing. Confirm the real `CGIPath` from `mt-config.cgi` before trusting a `MITIGATED` grade.

## `Tests`

```bash
python3 -m unittest discover -s tests -v
```

`47` tests: version parsing (packed `lib/MT.pm` `$VERSION`, `Premium` marker, bare-version trap), per-`CVE` grading on every band (the `1 Dec` builds never clean, pre-`5.1` `NOT-AFFECTED`, `Premium 1.x`/`2.x`, end-of-life, unknown lines), posture rules (`Data API` deleted vs `disabled-ui`, both entry points closed, `Cloud` never clearing), wizard combination, mock-server `--url` probes (vulnerable, patched, wizard and `Data API` deleted, hidden version, feed fallback, redirect, `Premium`, non-`MT`), local installs, access-log hunting including `Data API` counts (plain and gzipped), inventory, and `CLI` exit codes.

## `Sources`

* `Six Apart` / `MovableType.org`, "Movable Type 9.3.3 / 9.0.13 / 8.8.9 Released" (`22 Dec 2026`, primary: `Listing Framework` and `Data API` flaws, workarounds, `Cloud` patched, `8.0.x` end of life) and the `1 Dec 2026` `9.3.2` release notice
* `JVN#87281170` (`22 Dec 2026`, all four `CVE`s, `CWE`s, `CVSS 3.0`/`4.0` scores, affected and fixed versions, attacks observed for `CVE-2026-144980` only) and `JPCERT-AT-2026-0042`
* `CISA`, "Adds Four Known Exploited Vulnerabilities to Catalog" (`23 Dec 2026`, `CVE-2026-125615` and `CVE-2026-144980` in `KEV`, due `2026-12-26`)
* `Corgea`, `Reef Sentinel`, `Rescana` (`22-23 Dec 2026`, corroboration of fix table, `KEV` split, no public exploit code, `PSGI` and admin-`UI` workaround caveats)
* `Movable Type` source (`lib/MT.pm` version fields, generator meta tag, `Atom` feed generator element)

Where sources disagree, this scanner follows the vendor and `JVN` and says so. The live disagreements: scores (`CVSS 3.0` vs `4.0` rank the batch differently; both are printed), the exploitation statement (in `Six Apart`'s Japanese notice and `JVN`; the English notice names no `CVE`), and `Premium 2.20` (the `CVE` record for the wizard flaw listed it as affected while the vendor named it fixed; `22 Dec` made the question moot by superseding it with `2.21`).

## `Related work`

No `nuclei` template and no public version-grading scanner was found for the `22 Dec` batch as of `2026-12-24`; public coverage is vendor guidance and log-review advice. This scanner is the standalone counterpart: per-`CVE` version grading across both December batches, posture inputs that never read as patched, presence probes, and the log hunt, all without sending a payload.

## `Thanks to`

* `Six Apart` — for shipping fixes the same day as disclosure, twice in three weeks
* `JPCERT/CC` and `JVN` — for the clearest affected-version table in the batch
* `kta1kri` and `Ching-Yen Tseng` — credited reporters for `CVE-2026-144980` and `CVE-2026-154040`

Educational and defensive use only. This tool detects exposure, it does not exploit anything. If you are on `9.3.2`, `9.0.12`, `8.8.8`, or `Premium 2.20`, you patched December's first batch and are open to its second: upgrade to `9.3.3`, `9.0.13`, `8.8.9`, or `Premium 2.21` today, then review your `mt-data-api.cgi` and `mt-wizard.cgi` logs, because both exploited flaws were used before their fixes shipped.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.
