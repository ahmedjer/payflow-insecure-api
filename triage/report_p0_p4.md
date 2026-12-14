# PayFlow - Priorisation des vulnerabilites P0-P4

## 1. Synthese comparative

Score = contexte x severite x exploitabilite.

| Priorite | Score | SLA | Mock | Trivy |
|---|---:|---|---:|---:|
| P0 | 18-27 | < 24 heures | 2 | 0 |
| P1 | 12-17 | 7 jours | 2 | 0 |
| P2 | 6-11 | 30 jours | 2 | 12 |
| P3 | 2-5 | 90 jours | 3 | 16 |
| P4 | 0-1 | Cloture apres qualification | 3 | 0 |
| Total | - | - | 12 | 28 |

## 2. Classement - jeu Mock enrichi

Les informations du scenario pedagogique sont conservees sans verification externe.

| Rank | CVE | Package | Version | Asset | Severity | CVSS | Context | Exploitability | Calculation | Priority | SLA | Action | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | CVE-2024-24762 | python-multipart | 0.0.6 | payflow-auth-gateway | CRITICAL | 9.1 | INTERNET_FACING_CRITICAL | CISA_KEV_EXPLOITED | 3 x 3 x 3 = 27 | P0 | < 24 hours | Immediate remediation | Direct dependency — ReDoS on Content-Type header parsing on public auth endpoint. |
| 2 | CVE-2024-47874 | starlette | 0.35.1 | payflow-insecure-api | HIGH | 8.7 | INTERNET_FACING_CRITICAL | CISA_KEV_EXPLOITED | 3 x 2 x 3 = 18 | P0 | < 24 hours | Immediate remediation | Transitive dependency via fastapi==0.109.0 — Multipart DoS actively exploited. |
| 3 | CVE-2024-37891 | urllib3 | 1.26.16 | payflow-backoffice-intranet | CRITICAL | 9.0 | INTERNAL_SENSITIVE | PUBLIC_POC | 2 x 3 x 2 = 12 | P1 | 7 days | Urgent remediation | Proxy-Authorization header leak across redirects. |
| 4 | CVE-2024-34064 | jinja2 | 3.1.2 | payflow-insecure-api | HIGH | 7.5 | INTERNET_FACING_CRITICAL | PUBLIC_POC | 3 x 2 x 2 = 12 | P1 | 7 days | Urgent remediation | XSS via xmlattr filter when rendering merchant templates. |
| 5 | CVE-2023-45803 | urllib3 | 1.26.16 | payflow-backoffice-intranet | HIGH | 7.1 | INTERNAL_SENSITIVE | PUBLIC_POC | 2 x 2 x 2 = 8 | P2 | 30 days | Planned remediation | Request body not stripped on HTTP 303 redirect. |
| 6 | CVE-2024-35195 | requests | 2.31.0 | payflow-insecure-api | HIGH | 7.4 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 days | Planned remediation | TLS certificate verification bypass when reusing session with verify=False. |
| 7 | CVE-2024-22195 | jinja2 | 3.1.2 | payflow-billing-batch | HIGH | 7.2 | INTERNAL_BATCH | PUBLIC_POC | 1 x 2 x 2 = 4 | P3 | 90 days | Scheduled remediation | Used only in offline nightly PDF invoice export batch. |
| 8 | CVE-2024-53981 | python-multipart | 0.0.6 | payflow-backoffice-intranet | MEDIUM | 5.3 | INTERNAL_SENSITIVE | PUBLIC_POC | 2 x 1 x 2 = 4 | P3 | 90 days | Scheduled remediation | Excessive logging DoS on malformed multipart boundary. |
| 9 | CVE-2023-43804 | urllib3 | 1.26.16 | payflow-billing-batch | HIGH | 7.5 | INTERNAL_BATCH | NO_KNOWN_EXPLOIT | 1 x 2 x 1 = 2 | P3 | 90 days | Scheduled remediation | Cookie header not stripped on cross-origin redirect in internal batch script. |
| 10 | CVE-2024-47081 | requests | 2.31.0 | payflow-billing-batch | LOW | 3.7 | INTERNAL_BATCH | NO_KNOWN_EXPLOIT | 1 x 1 x 1 = 1 | P4 | Closure after review | Review low risk before closure or acceptance | Netrc credential leak edge case — no .netrc file present in batch container. |
| 11 | CVE-2024-3094 | xz-utils | 5.6.0 | payflow-insecure-api | CRITICAL | 10.0 | INTERNET_FACING_CRITICAL | UNREACHABLE | 3 x 3 x 0 = 0 | P4 | Closure after review | Close only after validating unreachability evidence | SSH backdoor library present in base OS image, but sshd is never installed or executed in container. |
| 12 | CVE-2023-35116 | jackson-databind | 2.14.0 | payflow-backoffice-intranet | CRITICAL | 9.8 | INTERNAL_SENSITIVE | UNREACHABLE | 2 x 3 x 0 = 0 | P4 | Closure after review | Close only after validating unreachability evidence | Vulnerable deserialization gadget not reachable in application call graph. |

## 3. Classement - rapport Trivy initial

Le rapport correspond a l'etat vulnerable avant remediation C3.

| Rank | CVE | Package | Version | Asset | Severity | CVSS | Context | Exploitability | Calculation | Priority | SLA | Action | Notes |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | CVE-2026-24486 | python-multipart | 0.0.6 | payflow-insecure-api | HIGH | 8.6 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 days | Planned remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 2 | CVE-2026-97687 | urllib3 | 1.26.16 | payflow-insecure-api | HIGH | 8.1 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 days | Planned remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 3 | CVE-2024-24762 | python-multipart | 0.0.6 | payflow-insecure-api | HIGH | 7.5 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 days | Planned remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 4 | CVE-2024-53981 | python-multipart | 0.0.6 | payflow-insecure-api | HIGH | 7.5 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 days | Planned remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 5 | CVE-2026-42561 | python-multipart | 0.0.6 | payflow-insecure-api | HIGH | 7.5 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 days | Planned remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 6 | CVE-2026-53539 | python-multipart | 0.0.6 | payflow-insecure-api | HIGH | 7.5 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 days | Planned remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 7 | CVE-2025-66418 | urllib3 | 1.26.16 | payflow-insecure-api | HIGH | 7.5 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 days | Planned remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 8 | CVE-2025-66471 | urllib3 | 1.26.16 | payflow-insecure-api | HIGH | 7.5 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 days | Planned remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 9 | CVE-2026-21441 | urllib3 | 1.26.16 | payflow-insecure-api | HIGH | 7.5 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 days | Planned remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 10 | CVE-2026-97689 | urllib3 | 1.26.16 | payflow-insecure-api | HIGH | 7.5 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 days | Planned remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 11 | CVE-2023-43804 | urllib3 | 1.26.16 | payflow-insecure-api | HIGH | 5.9 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 days | Planned remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 12 | CVE-2026-44431 | urllib3 | 1.26.16 | payflow-insecure-api | HIGH | 5.3 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 2 x 1 = 6 | P2 | 30 days | Planned remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 13 | CVE-2024-56201 | jinja2 | 3.1.2 | payflow-insecure-api | MEDIUM | 8.8 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 days | Scheduled remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 14 | CVE-2025-27516 | jinja2 | 3.1.2 | payflow-insecure-api | MEDIUM | 8.8 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 days | Scheduled remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 15 | CVE-2024-56326 | jinja2 | 3.1.2 | payflow-insecure-api | MEDIUM | 7.8 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 days | Scheduled remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 16 | CVE-2025-71176 | pytest | 8.0.0 | payflow-insecure-api | MEDIUM | 6.8 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 days | Scheduled remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 17 | CVE-2024-35195 | requests | 2.31.0 | payflow-insecure-api | MEDIUM | 5.6 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 days | Scheduled remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 18 | CVE-2024-22195 | jinja2 | 3.1.2 | payflow-insecure-api | MEDIUM | 5.4 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 days | Scheduled remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 19 | CVE-2024-34064 | jinja2 | 3.1.2 | payflow-insecure-api | MEDIUM | 5.4 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 days | Scheduled remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 20 | CVE-2026-40347 | python-multipart | 0.0.6 | payflow-insecure-api | MEDIUM | 5.3 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 days | Scheduled remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 21 | CVE-2024-47081 | requests | 2.31.0 | payflow-insecure-api | MEDIUM | 5.3 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 days | Scheduled remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 22 | CVE-2025-50181 | urllib3 | 1.26.16 | payflow-insecure-api | MEDIUM | 5.3 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 days | Scheduled remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 23 | CVE-2026-25645 | requests | 2.31.0 | payflow-insecure-api | MEDIUM | 4.4 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 days | Scheduled remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 24 | CVE-2024-37891 | urllib3 | 1.26.16 | payflow-insecure-api | MEDIUM | 4.4 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 days | Scheduled remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 25 | CVE-2023-45803 | urllib3 | 1.26.16 | payflow-insecure-api | MEDIUM | 4.2 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 days | Scheduled remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 26 | CVE-2026-53537 | python-multipart | 0.0.6 | payflow-insecure-api | LOW | 3.7 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 days | Scheduled remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 27 | CVE-2026-53538 | python-multipart | 0.0.6 | payflow-insecure-api | LOW | 3.7 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 days | Scheduled remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |
| 28 | CVE-2026-53540 | python-multipart | 0.0.6 | payflow-insecure-api | LOW | 3.7 | INTERNET_FACING_CRITICAL | NO_KNOWN_EXPLOIT | 3 x 1 x 1 = 3 | P3 | 90 days | Scheduled remediation; validate exploitability | Provisional scoring: asset context and exploitability require validation. |

## 4. Analyse des limites

- Le jeu Mock contient des informations de criticite et d'exploitabilite enrichies.
- Trivy fournit les informations techniques mais pas le contexte metier reel.
- Le contexte INTERNET_FACING_CRITICAL est une hypothese de prudence pour PayFlow.
- NO_KNOWN_EXPLOIT est la valeur provisoire prevue par le squelette du projet.
- Cette valeur ne prouve pas l'absence d'exploitation publique ou active.
- Les donnees KEV, EPSS et reachability necessitent un enrichissement complementaire.
- L'absence d'import direct ne suffit pas pour prouver la non-atteignabilite.
- Une priorite P4 exige une qualification avant cloture ou acceptation du risque.
- Le CVSS est conserve pour le classement secondaire. La severite alimente le score.
- Les scores CVSS Trivy privilegient la source de severite, puis NVD.

## 5. Conclusion

Le CVSS seul ne determine pas la priorite. Dans le scenario Mock, une vulnerabilite HIGH sur un actif critique avec exploitation active peut devenir P0. Une vulnerabilite CRITICAL non atteignable peut obtenir un score nul, sous reserve de validation de cette hypothese.

L'absence de P0 dans le rapport Trivy non enrichi ne constitue pas une preuve d'absence de risque urgent.

Les alertes Trivy de cette analyse sont historiques. Le scan realise apres C3 n'a detecte aucune vulnerabilite SCA.
