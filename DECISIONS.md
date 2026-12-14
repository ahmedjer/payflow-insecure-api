# PayFlow — Décisions de sécurité

## C1 — Secret Management
J'ai externalisé les secrets avec os.getenv et purgé
l'historique Git avec git-filter-repo. Gitleaks : 5
détections historiques avant, 0 après. L'allowlist
est limitée à la clé Stripe factice des tests.
Un PAT GitHub temporaire a été vérifié localement
par TruffleHog (code 183), puis révoqué (code 0).

## C2 — SAST
J'ai corrigé l'injection SQL par paramétrage,
supprimé l'appel shell et sécurisé la désérialisation
avec yaml.safe_load. MD5 est conservé uniquement
pour le contrat ETag du CDN, avec usedforsecurity=False
et une exception Semgrep ciblée. Résultat : 5 alertes
avant, 0 après.

## C3 — Supply Chain Security
J'ai actualisé et épinglé les dépendances avec uv.
Trivy : 28 détections initiales, 35 avec les
transitives analysées, 0 après correction.
La Quality Gate bloque les HIGH/CRITICAL corrigibles.
Aucune exception CVE active. Le rapport initial
est conservé pour C6.

## C4 — Container Security
J'ai adopté une image multi-stage non-root (UID 10001),
sans outils de debug ciblés, avec 15 dépendances runtime.
Taille : 1801,38 vers 245 Mo. Détections : 4545 vers 192.
HIGH/CRITICAL corrigibles : 183 vers 0.
Les protections read-only, tmpfs, drop ALL, seccomp
et no-new-privileges ont été testées.
Les 47 occurrences HIGH sans correctif restent à surveiller.

## C5 — Infrastructure as Code
J'ai sécurisé le stockage, IAM, les flux réseau,
Cloud SQL et les manifestes Kubernetes.
Checkov : 94 PASS/42 FAIL vers 142 PASS/0 FAIL/3 SKIP.
Exceptions : CKV_K8S_15 et CKV_K8S_43 (image locale),
CKV_GCP_62 (configuration Cloud Audit Logs).
Revue : 15/01/2027. Infrastructure non déployée.
Un test négatif confirme le blocage des conteneurs privilégiés.

## C6 — Priorisation des risques
J'ai implémenté le scoring contexte x sévérité x
exploitabilité et les SLA P0-P4.
Mock : 2 P0, 2 P1, 2 P2, 3 P3, 3 P4.
Trivy initial : 12 P2, 16 P3.
Les métadonnées métier et d'exploitabilité manquantes
imposent des hypothèses provisoires, non des conclusions
définitives de non-exploitabilité.

## Validation
35 tests Python réussis. Sept workflows dédiés avec
Quality Gates et rapports de sécurité.
