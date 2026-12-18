import fs from "node:fs";
import path from "node:path";

export interface SkillInputSpec {
  field: string;
  detail: string;
}

export interface WorkflowStepSpec {
  stepTitle: string;
  actions: string[];
}

export interface SkillSpecification {
  id: string;
  slug: string;
  title: string;
  description: string;
  category: string;
  language: string;
  inputsRequired: SkillInputSpec[];
  workflowSteps: WorkflowStepSpec[];
  rules: string[];
  pitfalls: string[];
  checklist: string[];
}

export interface ValidationSummary {
  slug: string;
  ready: boolean;
  readinessPercent: number;
  presentFields: string[];
  missingFields: string[];
}

export const SKILL_SPEC: SkillSpecification = {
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
};

export function createInputTemplate(): Record<string, string> {
  const template: Record<string, string> = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    template[item.field] = "";
  }
  return template;
}

export function validateSkillInput(payload: Record<string, unknown>): ValidationSummary {
  const presentFields: string[] = [];
  const missingFields: string[] = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const raw = payload[item.field];
    const hasValue = raw !== undefined && raw !== null && String(raw).trim().length > 0;
    if (hasValue) presentFields.push(item.field);
    else missingFields.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const readinessPercent = total > 0 ? Math.round((presentFields.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missingFields.length === 0, readinessPercent, presentFields, missingFields };
}

function runCli(): void {
  const args = process.argv.slice(2);
  if (args.includes("--checklist")) {
    console.log(SKILL_SPEC.checklist.map((item, idx) => `${idx + 1}. [ ] ${item}`).join("\n"));
    return;
  }
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const outPath = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(outPath, JSON.stringify(createInputTemplate(), null, 2) + "\n", "utf8");
    console.log("Wrote template:", outPath);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const parsed = JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")) as Record<string, unknown>;
    const result = validateSkillInput(parsed);
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    inputs: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (process.argv[1] && process.argv[1].endsWith("skill_runner.ts")) {
  runCli();
}
