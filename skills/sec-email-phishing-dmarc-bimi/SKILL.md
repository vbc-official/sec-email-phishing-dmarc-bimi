---
name: sec-email-phishing-dmarc-bimi
description: >-
  Use when: Protecting primary corporate domains and non-sending parked domains against email spoofing. Configures and audits SPF, DKIM, DMARC, and BIMI DNS records to prevent domain spoofing, business email compromise (BEC), and phishing impersonating your organization's domains. Produces: Complete sender inventory with assigned subdomains and DKIM selectors. | Kích hoạt khi cần: Chống giả mạo tên miền Email với SPF, DKIM, DMARC và BIMI - Cấu hình và kiểm toán bản ghi DNS SPF, DKIM, DMARC và BIMI để ngăn giả mạo tên miền, lừa đảo BEC và phishing mạo danh tổ chức của bạn..
---

# Domain Spoofing Defense with SPF, DKIM, DMARC, and BIMI (Chống giả mạo tên miền Email với SPF, DKIM, DMARC và BIMI)

> **Language Rule / Quy tắc ngôn ngữ:** Respond in the user's language (English or Vietnamese) or bilingually when requested.
> **Category / Danh mục:** Cybersecurity & AppSec | **Repository:** `vbc-official/sec-email-phishing-dmarc-bimi`
> **VI Summary:** Cấu hình và kiểm toán bản ghi DNS SPF, DKIM, DMARC và BIMI để ngăn giả mạo tên miền, lừa đảo BEC và phishing mạo danh tổ chức của bạn.

## 1. When to Use / Khi nào kích hoạt
- Protecting primary corporate domains and non-sending parked domains against email spoofing.
- Migrating DMARC from monitoring (`p=none`) to strict enforcement (`p=quarantine` -> `p=reject`).
- Onboarding a new transactional email provider (SES, SendGrid, Postmark) or marketing ESP without breaking deliverability.

## 2. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn
- Every legitimate sender must authenticate with both SPF and aligned DKIM; rely primarily on DKIM alignment because SPF breaks on email forwarding.
- Keep SPF records strictly within the 10-DNS-lookup limit to avoid `permerror` failures.
- Protect non-sending domains explicitly with `v=spf1 -all` and `v=DMARC1; p=reject;`.

## 3. Required Inputs / Dữ liệu đầu vào
| Input Field | Requirement & Format |
| :--- | :--- |
| **Domain Inventory** | All active sending domains, subdomains, and parked/defensive domains. |
| **Authorized Senders** | Corporate mail (Google Workspace/M365), transactional ESPs, CRM, and ticketing senders. |
| **Current DNS Records** | Existing TXT records for SPF, DKIM selectors, and `_dmarc`. |
| **Reporting Mailbox** | Dedicated `rua`/`ruf` address or DMARC analytics service for aggregate XML reports. |

## 4. Step-by-Step Workflow / Quy trình thực hiện
### Step 1: Inventory All Legitimate Email Senders
  - List every SaaS tool and server authorized to send mail on behalf of the domain, including support desks and billing platforms.
  - Configure custom return-path/envelope domains and dedicated subdomains (e.g., `mail.example.com`) for third-party marketing/transactional tools.

### Step 2: Configure and Flatten SPF Records
  - Publish a single SPF TXT record per domain ending in `-all` (hard fail) or `~all` during transition.
  - Count all `include:`, `a`, `mx`, `ptr`, and `redirect` mechanisms to guarantee total DNS lookups remain <= 10.

### Step 3: Enable 2048-Bit DKIM Signing
  - Generate and publish 2048-bit RSA (or Ed25519 where supported) DKIM public keys under unique selectors per sender.
  - Verify DKIM `d=` domain aligns with the visible `From:` header domain.

### Step 4: Roll Out DMARC from Monitoring to Reject
  - Start with `v=DMARC1; p=none; rua=mailto:dmarc@example.com; fo=1;` and review 2-4 weeks of aggregate reports.
  - Fix any unaligned legitimate senders, then step up `p=quarantine; pct=25` -> `pct=100` -> `p=reject` (with `sp=reject`).

### Step 5: Harden Parked Domains and Optional BIMI
  - Publish `v=spf1 -all` and `v=DMARC1; p=reject; sp=reject;` on all domains that do not send email.
  - Once DMARC is at `p=reject` (or `p=quarantine; pct=100`), optionally publish a BIMI SVG Tiny PS record with a Verified Mark Certificate (VMC).

## 5. Rules, Formulas & Guardrails / Quy tắc kiểm soát
- SPF Lookup Cap: Maximum 10 DNS-querying mechanisms per SPF evaluation (RFC 7208).
- DMARC Alignment: At least one of SPF or DKIM must pass AND match the organizational domain of the `Header.From` address.
- Non-Sending Domain Rule: `TXT @ "v=spf1 -all"` and `TXT _dmarc "v=DMARC1; p=reject; sp=reject;"`.

## 6. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu
### Common Pitfalls to Avoid
- [!] Publishing two separate `v=spf1` TXT records on the same domain, which causes an immediate SPF `permerror`.
- [!] Leaving DMARC permanently at `p=none`, which provides reporting but blocks zero spoofing attacks.
- [!] Exceeding 10 SPF lookups by chaining multiple SaaS `include:` records.

### Verification Checklist
- [ ] Complete sender inventory with assigned subdomains and DKIM selectors.
- [ ] Validated SPF record with <= 10 DNS lookups and single TXT entry.
- [ ] 2048-bit aligned DKIM keys active for all authorized senders.
- [ ] Enforced DMARC record (`p=reject; sp=reject`) and parked-domain lockdown.
