"""Checks tickets and documents: sections, header fields, links, pictures, defanging, alert searches. Standard library only."""
import ipaddress
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SECTIONS = ["Summary", "Timeline", "Evidence", "MITRE ATT&CK", "Verdict and reasoning", "Containment and escalation", "Lesson"]
FIELDS = ["Alert", "Severity", "Verdict", "Status", "Data source", "Event date"]
SAFE_HOSTS = {"github.com", "www.linkedin.com", "www.splunk.com"}


def without_code(text):
    """Queries keep real addresses on purpose, so code blocks are skipped."""
    return re.sub(r"```.*?```", "", text, flags=re.S)


def check(path):
    text = path.read_text(encoding="utf-8")
    prose = without_code(text)
    errors = []
    if path.name == "CASE.md" and path.parent.name != "_template":
        errors += [f"missing section: {s}" for s in SECTIONS if f"\n## {s}\n" not in text]
        errors += [f"missing field: {f}" for f in FIELDS if f"| **{f}** |" not in text]
    for target in re.findall(r"\]\(([^)#\s]+)", prose):
        if target.startswith("http"):
            if target.split("/")[2] not in SAFE_HOSTS:
                errors.append(f"unexpected outside link: {target}")
        elif not (path.parent / target).exists():
            errors.append(f"broken link: {target}")
    for ip in re.findall(r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.]*\d)", prose):
        try:
            if ipaddress.ip_address(ip).is_global:
                errors.append(f"address not defanged: {ip}")
        except ValueError:
            pass
    return errors


def check_alerts():
    """The searches shown in docs/ALERTS.md must be the ones that the Splunk app installs."""
    conf = (ROOT / "splunk/soc_casebook/default/savedsearches.conf").read_text(encoding="utf-8")
    shown = re.findall(r"```spl\n(.*?)\n```", (ROOT / "docs/ALERTS.md").read_text(encoding="utf-8"), flags=re.S)
    installed = re.findall(r"^search = (.*?)(?=\n\n|\Z)", conf, flags=re.S | re.M)
    installed = [s.replace(" \\\n", "\n").strip() for s in installed]
    return [] if shown and shown == installed else ["docs/ALERTS.md: searches differ from savedsearches.conf"]


def main():
    files = [p for p in ROOT.rglob("*.md") if "private" not in p.parts]
    cases = [p for p in files if p.parent.parent.name == "cases"]
    problems = [f"{p.relative_to(ROOT)}: {e}" for p in files for e in check(p)]
    used = "".join(p.read_text(encoding="utf-8") for p in files)
    problems += [f"unused picture: {i.name}" for i in (ROOT / "docs/screenshots").iterdir() if i.name not in used]
    problems += check_alerts()
    if not cases:
        problems.append("no tickets found")
    print("\n".join(problems) or f"OK: {len(cases)} tickets, {len(files)} documents")
    return bool(problems)


if __name__ == "__main__":
    sys.exit(main())
