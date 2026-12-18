#!/usr/bin/env python3
"""Python runner and input validator for sec-email-phishing-dmarc-bimi."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
  "id": "170",
  "slug": "sec-email-phishing-dmarc-bimi",
  "title": "Domain Spoofing Defense with SPF, DKIM, DMARC, and BIMI",
  "description": "Configures and audits SPF, DKIM, DMARC, and BIMI DNS records to prevent domain spoofing, business email compromise (BEC), and phishing impersonating your organization's domains.",
  "category": "Cybersecurity & AppSec",
  "language": "en",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "Domain Inventory",
      "detail": "All active sending domains, subdomains, and parked/defensive domains."
    },
    {
      "field": "Authorized Senders",
      "detail": "Corporate mail (Google Workspace/M365), transactional ESPs, CRM, and ticketing senders."
    },
    {
      "field": "Current DNS Records",
      "detail": "Existing TXT records for SPF, DKIM selectors, and `_dmarc`."
    },
    {
      "field": "Reporting Mailbox",
      "detail": "Dedicated `rua`/`ruf` address or DMARC analytics service for aggregate XML reports."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Inventory All Legitimate Email Senders",
      "actions": [
        "List every SaaS tool and server authorized to send mail on behalf of the domain, including support desks and billing platforms.",
        "Configure custom return-path/envelope domains and dedicated subdomains (e.g., `mail.example.com`) for third-party marketing/transactional tools."
      ]
    },
    {
      "stepTitle": "Configure and Flatten SPF Records",
      "actions": [
        "Publish a single SPF TXT record per domain ending in `-all` (hard fail) or `~all` during transition.",
        "Count all `include:`, `a`, `mx`, `ptr`, and `redirect` mechanisms to guarantee total DNS lookups remain <= 10."
      ]
    },
    {
      "stepTitle": "Enable 2048-Bit DKIM Signing",
      "actions": [
        "Generate and publish 2048-bit RSA (or Ed25519 where supported) DKIM public keys under unique selectors per sender.",
        "Verify DKIM `d=` domain aligns with the visible `From:` header domain."
      ]
    },
    {
      "stepTitle": "Roll Out DMARC from Monitoring to Reject",
      "actions": [
        "Start with `v=DMARC1; p=none; rua=mailto:dmarc@example.com; fo=1;` and review 2-4 weeks of aggregate reports.",
        "Fix any unaligned legitimate senders, then step up `p=quarantine; pct=25` -> `pct=100` -> `p=reject` (with `sp=reject`)."
      ]
    },
    {
      "stepTitle": "Harden Parked Domains and Optional BIMI",
      "actions": [
        "Publish `v=spf1 -all` and `v=DMARC1; p=reject; sp=reject;` on all domains that do not send email.",
        "Once DMARC is at `p=reject` (or `p=quarantine; pct=100`), optionally publish a BIMI SVG Tiny PS record with a Verified Mark Certificate (VMC)."
      ]
    }
  ],
  "rules": [
    "SPF Lookup Cap: Maximum 10 DNS-querying mechanisms per SPF evaluation (RFC 7208).",
    "DMARC Alignment: At least one of SPF or DKIM must pass AND match the organizational domain of the `Header.From` address.",
    "Non-Sending Domain Rule: `TXT @ \"v=spf1 -all\"` and `TXT _dmarc \"v=DMARC1; p=reject; sp=reject;\"`."
  ],
  "pitfalls": [
    "Publishing two separate `v=spf1` TXT records on the same domain, which causes an immediate SPF `permerror`.",
    "Leaving DMARC permanently at `p=none`, which provides reporting but blocks zero spoofing attacks.",
    "Exceeding 10 SPF lookups by chaining multiple SaaS `include:` records."
  ],
  "checklist": [
    "Complete sender inventory with assigned subdomains and DKIM selectors.",
    "Validated SPF record with <= 10 DNS lookups and single TXT entry.",
    "2048-bit aligned DKIM keys active for all authorized senders.",
    "Enforced DMARC record (`p=reject; sp=reject`) and parked-domain lockdown."
  ]
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
