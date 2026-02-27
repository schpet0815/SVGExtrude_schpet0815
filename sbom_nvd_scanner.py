#!/usr/bin/env python3
"""
sbom_nvd_scanner.py — SBOM Vulnerability Scanner

Parses a Software Bill of Materials (SBOM) and checks every component
against the NIST National Vulnerability Database (NVD) CVE API v2.

Supported SBOM formats:
  - CycloneDX JSON  (1.x)
  - SPDX JSON       (2.x)

Usage:
  python sbom_nvd_scanner.py sbom.json [options]

NVD API key (free, recommended):
  https://nvd.nist.gov/developers/request-an-api-key
  Pass via --api-key or NVD_API_KEY environment variable.
  Without a key: 5 requests / 30 s.  With a key: 50 requests / 30 s.
"""

import argparse
import csv
import json
import os
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import quote

try:
    import requests
except ImportError:
    sys.exit("requests is not installed. Run:  pip install requests")

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

NVD_CVE_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# NVD rate limits (requests per 30-second window)
RATE_LIMIT_NO_KEY = 5
RATE_LIMIT_WITH_KEY = 50

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "NONE": 0, "UNKNOWN": -1}

SEVERITY_COLORS = {
    "CRITICAL": "\033[1;35m",   # bold magenta
    "HIGH":     "\033[1;31m",   # bold red
    "MEDIUM":   "\033[1;33m",   # bold yellow
    "LOW":      "\033[1;34m",   # bold blue
    "NONE":     "\033[0;32m",   # green
    "UNKNOWN":  "\033[0;37m",   # grey
}
RESET = "\033[0m"

# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

@dataclass
class Component:
    name: str
    version: str = "UNKNOWN"
    cpe: Optional[str] = None       # CPE 2.3 string, if present in SBOM
    purl: Optional[str] = None      # Package URL, if present
    supplier: Optional[str] = None

    def display_name(self) -> str:
        return f"{self.name}@{self.version}"


@dataclass
class CVEMatch:
    cve_id: str
    description: str
    cvss_score: Optional[float]
    cvss_version: Optional[str]
    severity: str
    published: str
    last_modified: str
    vector_string: Optional[str]
    component: Component

    def severity_rank(self) -> int:
        return SEVERITY_ORDER.get(self.severity.upper(), -1)


# ---------------------------------------------------------------------------
# SBOM Parsing
# ---------------------------------------------------------------------------

def load_sbom(path: str) -> list[Component]:
    """
    Auto-detect SBOM format and return a list of Component objects.
    Supported: CycloneDX JSON, CycloneDX XML, SPDX JSON.
    """
    p = Path(path)
    if not p.exists():
        sys.exit(f"Error: SBOM file not found: {path}")

    content = p.read_text(encoding="utf-8")

    # Try JSON first
    if p.suffix.lower() in (".json",) or content.lstrip().startswith("{"):
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            sys.exit(f"Error: Could not parse JSON SBOM: {exc}")
        return _parse_json_sbom(data, path)

    # Try XML (CycloneDX XML)
    if p.suffix.lower() in (".xml",) or content.lstrip().startswith("<"):
        return _parse_cyclonedx_xml(content, path)

    sys.exit(f"Error: Unrecognised SBOM format for {path}. Expected JSON or XML.")


def _parse_json_sbom(data: dict, path: str) -> list[Component]:
    """Dispatch to CycloneDX or SPDX JSON parser based on schema markers."""
    # CycloneDX JSON has a "bomFormat" key
    if data.get("bomFormat", "").lower() == "cyclonedx":
        return _parse_cyclonedx_json(data)

    # SPDX JSON has a "spdxVersion" key
    if "spdxVersion" in data:
        return _parse_spdx_json(data)

    # Fallback: try both heuristics
    if "components" in data:
        return _parse_cyclonedx_json(data)
    if "packages" in data:
        return _parse_spdx_json(data)

    sys.exit(f"Error: Cannot determine SBOM format from {path}. "
             "Expected CycloneDX (bomFormat key) or SPDX (spdxVersion key).")


def _parse_cyclonedx_json(data: dict) -> list[Component]:
    """Parse CycloneDX 1.x JSON SBOM."""
    components = []
    raw = data.get("components", [])

    # CycloneDX 1.4+ may nest components inside 'metadata.component' too
    metadata_component = data.get("metadata", {}).get("component")
    if metadata_component:
        raw = [metadata_component] + list(raw)

    for item in raw:
        name = item.get("name", "").strip()
        if not name:
            continue
        comp = Component(
            name=name,
            version=item.get("version", "UNKNOWN").strip(),
            cpe=item.get("cpe") or None,
            purl=item.get("purl") or None,
            supplier=_extract_cyclonedx_supplier(item),
        )
        # Recursively handle nested components
        components.append(comp)
        for nested in item.get("components", []):
            nested_name = nested.get("name", "").strip()
            if nested_name:
                components.append(Component(
                    name=nested_name,
                    version=nested.get("version", "UNKNOWN").strip(),
                    cpe=nested.get("cpe") or None,
                    purl=nested.get("purl") or None,
                ))

    return components


def _extract_cyclonedx_supplier(item: dict) -> Optional[str]:
    supplier = item.get("supplier") or item.get("author")
    if isinstance(supplier, dict):
        return supplier.get("name")
    return str(supplier) if supplier else None


def _parse_spdx_json(data: dict) -> list[Component]:
    """Parse SPDX 2.x JSON SBOM."""
    components = []
    for pkg in data.get("packages", []):
        name = pkg.get("name", "").strip()
        if not name:
            continue

        cpe = None
        purl = None
        for ref in pkg.get("externalRefs", []):
            ref_type = ref.get("referenceType", "").lower()
            locator = ref.get("referenceLocator", "")
            if ref_type == "cpe23type":
                cpe = locator
            elif ref_type == "purl":
                purl = locator

        components.append(Component(
            name=name,
            version=pkg.get("versionInfo", "UNKNOWN").strip(),
            cpe=cpe,
            purl=purl,
            supplier=pkg.get("supplier") or pkg.get("originator"),
        ))

    return components


def _parse_cyclonedx_xml(content: str, path: str) -> list[Component]:
    """Parse CycloneDX 1.x XML SBOM."""
    try:
        root = ET.fromstring(content)
    except ET.ParseError as exc:
        sys.exit(f"Error: Could not parse XML SBOM: {exc}")

    # CycloneDX XML namespaces vary by version; strip namespace for matching
    ns_map = {node[1]: node[0] for _, node in ET.iterparse(path, events=["start-ns"])}
    # Common CycloneDX XML namespaces
    cdx_ns = next(
        (v for v in ns_map.values() if "cyclonedx" in v.lower()),
        "http://cyclonedx.org/schema/bom/1.4",
    )

    def tag(local: str) -> str:
        return f"{{{cdx_ns}}}{local}"

    components = []
    components_el = root.find(tag("components"))
    if components_el is None:
        return components

    for comp_el in components_el.findall(tag("component")):
        name_el = comp_el.find(tag("name"))
        version_el = comp_el.find(tag("version"))
        cpe_el = comp_el.find(tag("cpe"))
        purl_el = comp_el.find(tag("purl"))

        name = (name_el.text or "").strip() if name_el is not None else ""
        if not name:
            continue

        components.append(Component(
            name=name,
            version=(version_el.text or "UNKNOWN").strip() if version_el is not None else "UNKNOWN",
            cpe=(cpe_el.text or "").strip() or None if cpe_el is not None else None,
            purl=(purl_el.text or "").strip() or None if purl_el is not None else None,
        ))

    return components


# ---------------------------------------------------------------------------
# NVD API Client
# ---------------------------------------------------------------------------

class NVDClient:
    """
    Thin wrapper around the NVD CVE API v2.

    Handles rate limiting, pagination, and retries.
    Docs: https://nvd.nist.gov/developers/vulnerabilities
    """

    def __init__(self, api_key: Optional[str] = None, delay: Optional[float] = None):
        self.api_key = api_key
        # Respect NVD rate limits; add a small safety margin
        if delay is not None:
            self.delay = delay
        else:
            self.delay = 30 / RATE_LIMIT_WITH_KEY if api_key else 30 / RATE_LIMIT_NO_KEY
        self._last_request_time: float = 0.0
        self.session = requests.Session()
        if api_key:
            self.session.headers.update({"apiKey": api_key})
        self.session.headers.update({
            "Accept": "application/json",
            "User-Agent": "sbom-nvd-scanner/1.0 (https://github.com/schpet0815/SVGExtrude_schpet0815)",
        })

    def _throttle(self) -> None:
        elapsed = time.monotonic() - self._last_request_time
        if elapsed < self.delay:
            time.sleep(self.delay - elapsed)

    def _get(self, params: dict, max_retries: int = 4) -> dict:
        self._throttle()
        backoff = 2.0
        last_exc: Optional[Exception] = None
        for attempt in range(max_retries + 1):
            try:
                resp = self.session.get(NVD_CVE_API, params=params, timeout=30)
                self._last_request_time = time.monotonic()
                if resp.status_code == 200:
                    return resp.json()
                if resp.status_code == 403:
                    # Rate limited — back off longer
                    wait = 30.0 if attempt == 0 else backoff
                    print(f"  [rate-limited] waiting {wait:.0f}s …", file=sys.stderr)
                    time.sleep(wait)
                    backoff *= 2
                    continue
                if resp.status_code == 404:
                    return {"totalResults": 0, "vulnerabilities": []}
                resp.raise_for_status()
            except requests.RequestException as exc:
                last_exc = exc
                if attempt < max_retries:
                    print(f"  [retry {attempt + 1}/{max_retries}] {exc}", file=sys.stderr)
                    time.sleep(backoff)
                    backoff *= 2

        if last_exc:
            raise last_exc
        return {"totalResults": 0, "vulnerabilities": []}

    def search_by_cpe(self, cpe: str) -> list[dict]:
        """Return all CVE items matching a CPE 2.3 string."""
        return self._paginate({"cpeName": cpe, "resultsPerPage": 2000})

    def search_by_keyword(self, name: str, version: str) -> list[dict]:
        """
        Keyword search on package name + version.
        Falls back to name-only if version is UNKNOWN.
        """
        keyword = f"{name} {version}" if version and version.upper() != "UNKNOWN" else name
        return self._paginate({"keywordSearch": keyword, "resultsPerPage": 2000})

    def _paginate(self, params: dict) -> list[dict]:
        """Transparently page through all NVD results."""
        items: list[dict] = []
        start = 0
        while True:
            data = self._get({**params, "startIndex": start})
            vulns = data.get("vulnerabilities", [])
            items.extend(vulns)
            total = data.get("totalResults", 0)
            start += len(vulns)
            if start >= total or not vulns:
                break
        return items


# ---------------------------------------------------------------------------
# CVE Parsing
# ---------------------------------------------------------------------------

def parse_cve_items(raw_items: list[dict], component: Component) -> list[CVEMatch]:
    """Convert raw NVD API vulnerability objects to CVEMatch records."""
    matches = []
    for item in raw_items:
        cve = item.get("cve", {})
        cve_id = cve.get("id", "UNKNOWN")

        # English description
        description = next(
            (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"),
            "No description available.",
        )

        # CVSS — prefer v3.1 > v3.0 > v2
        score, severity, vector, cvss_ver = _extract_cvss(cve.get("metrics", {}))

        matches.append(CVEMatch(
            cve_id=cve_id,
            description=description,
            cvss_score=score,
            cvss_version=cvss_ver,
            severity=severity,
            published=cve.get("published", "")[:10],
            last_modified=cve.get("lastModified", "")[:10],
            vector_string=vector,
            component=component,
        ))

    return matches


def _extract_cvss(metrics: dict) -> tuple[Optional[float], str, Optional[str], Optional[str]]:
    """
    Extract the primary CVSS score/severity from a CVE metrics block.
    Priority: CVSSv3.1 > CVSSv3.0 > CVSSv2.
    Returns (score, severity, vector_string, version_label).
    """
    for metric_key, version_label in [
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2",  "2.0"),
    ]:
        entries = metrics.get(metric_key, [])
        # Prefer "Primary" source
        primary = next((e for e in entries if e.get("type") == "Primary"), None)
        entry = primary or (entries[0] if entries else None)
        if entry:
            data = entry.get("cvssData", {})
            score = data.get("baseScore")
            vector = data.get("vectorString")
            severity = (
                data.get("baseSeverity")
                or entry.get("baseSeverity")
                or _score_to_severity(score, version_label)
            )
            return score, severity.upper() if severity else "UNKNOWN", vector, version_label

    return None, "UNKNOWN", None, None


def _score_to_severity(score: Optional[float], version: str) -> str:
    """Map a numeric CVSS base score to a severity label."""
    if score is None:
        return "UNKNOWN"
    if version == "2.0":
        if score >= 7.0:
            return "HIGH"
        if score >= 4.0:
            return "MEDIUM"
        return "LOW"
    # CVSS v3.x
    if score == 0.0:
        return "NONE"
    if score < 4.0:
        return "LOW"
    if score < 7.0:
        return "MEDIUM"
    if score < 9.0:
        return "HIGH"
    return "CRITICAL"


# ---------------------------------------------------------------------------
# Scanner
# ---------------------------------------------------------------------------

def scan(
    components: list[Component],
    client: NVDClient,
    min_severity: str = "LOW",
    keyword_fallback: bool = True,
    verbose: bool = False,
) -> list[CVEMatch]:
    """
    Query NVD for every component and return all matching CVEs above
    the specified minimum severity.
    """
    all_matches: list[CVEMatch] = []
    min_rank = SEVERITY_ORDER.get(min_severity.upper(), 1)
    total = len(components)

    for idx, comp in enumerate(components, start=1):
        label = f"[{idx}/{total}] {comp.display_name()}"
        print(f"  Scanning {label} …", end="\r", flush=True)

        raw_items: list[dict] = []
        search_method = ""

        if comp.cpe:
            search_method = "CPE"
            raw_items = client.search_by_cpe(comp.cpe)

        if not raw_items and keyword_fallback:
            search_method = "keyword"
            raw_items = client.search_by_keyword(comp.name, comp.version)

        cve_matches = parse_cve_items(raw_items, comp)
        filtered = [m for m in cve_matches if m.severity_rank() >= min_rank]
        filtered.sort(key=lambda m: m.severity_rank(), reverse=True)

        if filtered:
            status = (
                f"  {_color_severity('CRITICAL')} VULNERABLE {RESET}"
                f" {label} — {len(filtered)} CVE(s) via {search_method}"
            )
        else:
            status = f"  {_color_severity('NONE')}     CLEAN {RESET} {label}"

        print(f"{status:<80}")

        if verbose and filtered:
            for match in filtered[:5]:  # show up to 5 inline
                score_str = f"{match.cvss_score:.1f}" if match.cvss_score is not None else "N/A"
                print(f"      {match.cve_id}  [{match.severity}] score={score_str}  "
                      f"{match.description[:80]}…")

        all_matches.extend(filtered)

    print()  # newline after progress
    return all_matches


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------

def _color_severity(severity: str) -> str:
    color = SEVERITY_COLORS.get(severity.upper(), "")
    return f"{color}{severity.upper()}{RESET}"


def _supports_color() -> bool:
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def print_table(matches: list[CVEMatch], no_color: bool = False) -> None:
    """Print results as a human-readable table."""
    if not matches:
        print("No vulnerabilities found above the specified severity threshold.")
        return

    col_w = [20, 18, 10, 7, 10, 11, 60]
    headers = ["Component", "CVE ID", "Severity", "Score", "CVSS Ver", "Published", "Description"]
    sep = "  ".join("-" * w for w in col_w)

    def row(vals: list[str]) -> str:
        return "  ".join(str(v).ljust(w)[:w] for v, w in zip(vals, col_w))

    print()
    print(row(headers))
    print(sep)

    for m in sorted(matches, key=lambda x: x.severity_rank(), reverse=True):
        score_str = f"{m.cvss_score:.1f}" if m.cvss_score is not None else "N/A"
        sev = m.severity if no_color or not _supports_color() else _color_severity(m.severity)
        print(row([
            m.component.display_name(),
            m.cve_id,
            sev,
            score_str,
            m.cvss_version or "N/A",
            m.published,
            m.description,
        ]))


def print_summary(
    matches: list[CVEMatch],
    components: list[Component],
    elapsed: float,
) -> None:
    """Print a severity-bucketed summary."""
    counts: dict[str, int] = {s: 0 for s in SEVERITY_ORDER}
    for m in matches:
        counts[m.severity.upper()] = counts.get(m.severity.upper(), 0) + 1

    affected = len({id(m.component) for m in matches})

    print("=" * 60)
    print("SCAN SUMMARY")
    print("=" * 60)
    print(f"  Components scanned : {len(components)}")
    print(f"  Affected components: {affected}")
    print(f"  Total CVEs found   : {len(matches)}")
    print()
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]:
        n = counts.get(sev, 0)
        if n or sev in ("CRITICAL", "HIGH"):
            label = (
                _color_severity(sev) if _supports_color() else sev
            )
            print(f"  {label:<12}  {n}")
    print()
    print(f"  Scan completed in {elapsed:.1f}s")
    print("=" * 60)


def write_json(matches: list[CVEMatch], path: str) -> None:
    """Serialise results to JSON."""
    out = []
    for m in matches:
        out.append({
            "cve_id": m.cve_id,
            "severity": m.severity,
            "cvss_score": m.cvss_score,
            "cvss_version": m.cvss_version,
            "vector_string": m.vector_string,
            "published": m.published,
            "last_modified": m.last_modified,
            "description": m.description,
            "component": {
                "name": m.component.name,
                "version": m.component.version,
                "cpe": m.component.cpe,
                "purl": m.component.purl,
            },
        })
    Path(path).write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(f"JSON report written to: {path}")


def write_csv(matches: list[CVEMatch], path: str) -> None:
    """Serialise results to CSV."""
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=[
            "component", "version", "cpe", "purl",
            "cve_id", "severity", "cvss_score", "cvss_version",
            "vector_string", "published", "last_modified", "description",
        ])
        writer.writeheader()
        for m in sorted(matches, key=lambda x: x.severity_rank(), reverse=True):
            writer.writerow({
                "component": m.component.name,
                "version": m.component.version,
                "cpe": m.component.cpe or "",
                "purl": m.component.purl or "",
                "cve_id": m.cve_id,
                "severity": m.severity,
                "cvss_score": m.cvss_score if m.cvss_score is not None else "",
                "cvss_version": m.cvss_version or "",
                "vector_string": m.vector_string or "",
                "published": m.published,
                "last_modified": m.last_modified,
                "description": m.description,
            })
    print(f"CSV report written to: {path}")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sbom_nvd_scanner",
        description=(
            "Check every component in an SBOM against the NVD CVE database.\n"
            "Supports CycloneDX JSON, CycloneDX XML, and SPDX JSON."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
examples:
  # Basic scan (keyword search fallback, print table)
  python sbom_nvd_scanner.py sbom.cdx.json

  # Use NVD API key for higher rate limits
  python sbom_nvd_scanner.py sbom.json --api-key YOUR_KEY

  # Only report HIGH and CRITICAL, write JSON report
  python sbom_nvd_scanner.py sbom.json --min-severity HIGH --output-json results.json

  # Write CSV, no colour output
  python sbom_nvd_scanner.py sbom.spdx.json --output-csv results.csv --no-color

  # Set API key via environment variable
  NVD_API_KEY=abc123 python sbom_nvd_scanner.py sbom.json
        """,
    )
    p.add_argument("sbom", help="Path to SBOM file (CycloneDX JSON/XML or SPDX JSON)")
    p.add_argument(
        "--api-key",
        default=os.environ.get("NVD_API_KEY"),
        metavar="KEY",
        help="NVD API key (or set NVD_API_KEY env var). "
             "Raises rate limit from 5 to 50 req/30s.",
    )
    p.add_argument(
        "--min-severity",
        default="LOW",
        choices=["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
        help="Minimum CVSS severity to report (default: LOW)",
    )
    p.add_argument(
        "--no-keyword-fallback",
        action="store_true",
        help="Disable keyword search fallback when no CPE is available. "
             "Only query by CPE; components without CPE are skipped.",
    )
    p.add_argument(
        "--output-json",
        metavar="FILE",
        help="Also write results to a JSON file",
    )
    p.add_argument(
        "--output-csv",
        metavar="FILE",
        help="Also write results to a CSV file",
    )
    p.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colour output",
    )
    p.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Print top CVEs inline while scanning",
    )
    p.add_argument(
        "--delay",
        type=float,
        default=None,
        metavar="SECONDS",
        help="Override the inter-request delay in seconds "
             "(default: auto-computed from rate limit)",
    )
    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.no_color:
        # Monkey-patch colour helpers to be no-ops
        global SEVERITY_COLORS, RESET
        SEVERITY_COLORS = {k: "" for k in SEVERITY_COLORS}
        RESET = ""

    print(f"SBOM Vulnerability Scanner — NVD CVE API v2")
    print(f"SBOM file : {args.sbom}")
    print(f"API key   : {'set (higher rate limits)' if args.api_key else 'not set (5 req/30s)'}")
    print(f"Min sev.  : {args.min_severity}")
    print()

    # --- Load SBOM ---
    print("Loading SBOM …")
    components = load_sbom(args.sbom)
    if not components:
        sys.exit("Error: No components found in the SBOM.")

    with_cpe = sum(1 for c in components if c.cpe)
    print(f"  Found {len(components)} component(s), {with_cpe} with CPE identifiers.")

    if not args.api_key:
        print(
            "\n  Tip: Get a free NVD API key at https://nvd.nist.gov/developers/request-an-api-key\n"
            "       to raise the rate limit from 5 to 50 requests per 30 s.\n",
            file=sys.stderr,
        )

    # --- Scan ---
    client = NVDClient(api_key=args.api_key, delay=args.delay)
    start = time.monotonic()
    print("Scanning components …\n")
    matches = scan(
        components,
        client,
        min_severity=args.min_severity,
        keyword_fallback=not args.no_keyword_fallback,
        verbose=args.verbose,
    )
    elapsed = time.monotonic() - start

    # --- Output ---
    print_table(matches, no_color=args.no_color)
    print()
    print_summary(matches, components, elapsed)

    if args.output_json:
        write_json(matches, args.output_json)
    if args.output_csv:
        write_csv(matches, args.output_csv)

    # Exit code: 1 if any HIGH/CRITICAL found (useful in CI pipelines)
    critical_found = any(m.severity_rank() >= SEVERITY_ORDER["HIGH"] for m in matches)
    return 1 if critical_found else 0


if __name__ == "__main__":
    sys.exit(main())
