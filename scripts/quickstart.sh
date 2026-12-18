#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="170"
SKILL_SLUG="sec-email-phishing-dmarc-bimi"
REPO_URL="https://github.com/vbc-official/sec-email-phishing-dmarc-bimi.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "Domain Inventory" "All active sending domains, subdomains, and parked/defensive domains."
  printf '  - %s: %s\n' "Authorized Senders" "Corporate mail (Google Workspace/M365), transactional ESPs, CRM, and ticketing senders."
  printf '  - %s: %s\n' "Current DNS Records" "Existing TXT records for SPF, DKIM selectors, and `_dmarc`."
  printf '  - %s: %s\n' "Reporting Mailbox" "Dedicated `rua`/`ruf` address or DMARC analytics service for aggregate XML reports."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] Complete sender inventory with assigned subdomains and DKIM selectors."
  printf '%s\n' "2. [ ] Validated SPF record with <= 10 DNS lookups and single TXT entry."
  printf '%s\n' "3. [ ] 2048-bit aligned DKIM keys active for all authorized senders."
  printf '%s\n' "4. [ ] Enforced DMARC record (`p=reject; sp=reject`) and parked-domain lockdown."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac
