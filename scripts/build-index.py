#!/usr/bin/env python3
"""Regenerate src/skills-index.json from a clone of the skills library.

Usage:
    python3 scripts/build-index.py /path/to/Anthropic-Cybersecurity-Skills

Reads every skills/*/SKILL.md, pulls the routing fields from the YAML
frontmatter, and writes the compact index the Worker bundles. Run it with
-I so a planted module in the library dir can't be imported.
"""
import os, re, json, sys

import yaml  # pip install pyyaml

# Merge subdomains that are the same subject under different upstream spellings,
# so list_subdomains and the site show one entry each. Canonical name on the
# right. Applied on extraction, so the whole pipeline (Worker, pages, discovery)
# sees the merged value.
SUBDOMAIN_ALIASES = {
    "identity-and-access-management": "identity-access-management",
    "identity-security": "identity-access-management",
    "zero-trust": "zero-trust-architecture",
    "ot-security": "ot-ics-security",
    "firmware-security": "hardware-firmware-security",
    "firmware-analysis": "hardware-firmware-security",
    "governance-risk-compliance": "compliance-governance",
    "red-team": "red-teaming",
}

def frontmatter(text):
    """Return the YAML frontmatter as a dict, or None if it can't be parsed."""
    m = re.match(r'^---\n(.*?)\n---', text, re.S)
    if not m:
        return None
    try:
        data = yaml.safe_load(m.group(1))
    except yaml.YAMLError:
        return None
    return data if isinstance(data, dict) else None

def scalar(fm, key):
    # Collapse folded and wrapped values to a single line.
    return " ".join(str(fm.get(key) or "").split())

def sequence(fm, key):
    value = fm.get(key) or []
    if not isinstance(value, list):
        value = [value]
    return [str(v).strip() for v in value if v is not None]

def main():
    if len(sys.argv) < 2:
        print(__doc__); sys.exit(1)
    lib = sys.argv[1]
    root = os.path.join(lib, "skills")
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    out_path = os.path.join(here, "src", "skills-index.json")
    skills, problems = [], []
    for name in sorted(os.listdir(root)):
        p = os.path.join(root, name, "SKILL.md")
        if not os.path.isfile(p):
            continue
        with open(p, encoding="utf-8") as f:
            fm = frontmatter(f.read())
        if fm is None or not scalar(fm, "description"):
            problems.append(name)
            continue
        subdomain = scalar(fm, "subdomain")
        subdomain = SUBDOMAIN_ALIASES.get(subdomain, subdomain)
        skills.append({
            "name": name,
            "description": scalar(fm, "description"),
            "subdomain": subdomain,
            "tags": sequence(fm, "tags"),
            "mitre_attack": sequence(fm, "mitre_attack"),
            "nist_csf": sequence(fm, "nist_csf"),
            "atlas_techniques": sequence(fm, "atlas_techniques"),
            "nist_ai_rmf": sequence(fm, "nist_ai_rmf"),
        })
    if problems:
        # Stop rather than publish an index with missing skills.
        sys.exit("unreadable frontmatter or no description: " + ", ".join(problems))
    json.dump({"version": "1.0", "total": len(skills), "skills": skills},
              open(out_path, "w", encoding="utf-8"), ensure_ascii=False)
    print(f"wrote {len(skills)} skills to {out_path} ({os.path.getsize(out_path)} bytes)")

if __name__ == "__main__":
    main()
