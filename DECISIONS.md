# PayFlow - Decisions de securite

## C1 - Secret Management et hygiene Git

L'audit initial a identifie 3 detections Gitleaks
dans le code actif, 5 dans l'historique Git et
2 secrets non verifies par TruffleHog.

J'ai externalise JWT_SIGNING_KEY et STRIPE_WEBHOOK_SECRET
avec os.getenv(), puis utilise git-filter-repo pour
supprimer .env de l'historique et remplacer les anciennes
valeurs sensibles.

L'allowlist Gitleaks est limitee a la valeur factice
TEST_WEBHOOK_SIGNATURE_KEY de tests/test_api.py, avec
une condition AND combinant la regle, le chemin et
la valeur exacte.

Apres remediation : 0 detection Gitleaks, 0 detection
TruffleHog et 6/6 tests pytest reussis.

Le 14/12/2026, un PAT GitHub temporaire sans scope a
ete teste dans un depot local isole. TruffleHog a
confirme Verified=true (code 183). Apres revocation,
le second scan a retourne 0 secret verifie (code 0).
Aucun token n'a ete publie.

Les workflows utilisent fetch-depth: 0. Le filtre
--results=verified remplace --only-verified et le
parametre --fail est gere automatiquement par l'action
TruffleHog, evitant sa duplication.

## C2 - Static Application Security Testing

Semgrep a identifie 5 alertes correspondant a
3 vulnerabilites reelles et 1 faux positif contextuel.

J'ai corrige l'injection SQL par une requete parametree,
supprime l'appel subprocess inutile et remplace
yaml.Loader par yaml.safe_load avec gestion des erreurs.

MD5 est conserve uniquement pour le cache HTTP ETag.
Le contrat CDN impose exactement le hash MD5 attendu.
L'exception nosemgrep cible uniquement la regle concernee,
avec usedforsecurity=False.

Resultats : 5 alertes avant, 0 apres, 323 regles
executees et 12/12 tests reussis dont 6 tests de securite.

Le workflow Semgrep utilise p/default, p/owasp-top-ten,
une Quality Gate --error et un export SARIF.

## C3 - Software Composition Analysis

L'audit initial Trivy a identifie 28 vulnerabilites
dans les dependances declarees et 35 en incluant
les dependances transitives, dont 15 HIGH.

J'ai utilise uv pour resoudre 29 packages compatibles
et generer un requirements.txt avec versions epinglees.
Le fichier requirements.in conserve les dependances directes.

Les composants non directement utilises ont ete
identifies lors de l'analyse de reachability, sans
considerer leur absence d'import comme une preuve
formelle de non-exploitabilite.

Apres mise a jour : 0 vulnerabilite detectee,
aucun conflit de dependances et 12/12 tests reussis.

Aucune exception CVE active dans .trivyignore.
La Quality Gate bloque les HIGH/CRITICAL corrigeables.
Les rapports JSON et SARIF sont conserves.

Le rapport initial est preserve dans
triage/trivy_initial_report.json pour C6.

## C4 - Container Security

J'ai remplace le Dockerfile single-stage par une
architecture multi-stage Python 3.12 slim.

Les dependances runtime ont ete reduites de 29 a
15 packages. Le conteneur utilise UID/GID 10001,
sans outils de debug ni pip. Le .dockerignore exclut
l'historique Git, les secrets, les tests et les rapports.

Les permissions du code permettent la lecture mais
interdisent sa modification par l'utilisateur applicatif.
Six packages Debian ont ete mis a jour.

Resultats :
- Taille : 1801,38 Mo vers 245 Mo (-86,40 %).
- Detections Trivy : 4545 vers 192 (-95,78 %).
- HIGH/CRITICAL corrigeables : 183 vers 0.
- Tests fonctionnels du conteneur : 5/5.

Le runtime est valide en read-only, avec tmpfs,
cap-drop ALL, no-new-privileges et seccomp actif.

Les 47 detections HIGH sans correctif restent
des risques residuels a surveiller.

Le workflow Trivy Image construit et teste l'image,
exporte les rapports JSON/SARIF et applique une
Quality Gate bloquante.

## C5 - Infrastructure as Code Security

J'ai securise les configurations Terraform et Kubernetes
avec Checkov 3.4.15.

GCP : buckets prives, versioning, IAM restrictif,
VPC dedie, Cloud SQL sans IP publique, PostgreSQL 18,
TLS obligatoire, sauvegardes et journalisation.

Kubernetes : non-root, read-only, drop ALL, seccomp,
probes, limites CPU/RAM et NetworkPolicy restrictive.

Resultats :
- Initial : 94 PASS, 42 FAIL.
- Final : 142 PASS, 0 FAIL, 3 SKIP.
- Aucune erreur de parsing.

Exceptions temporaires :
- CKV_K8S_15 : image locale sans registre.
- CKV_K8S_43 : digest de registre indisponible.
- CKV_GCP_62 : bucket de logs couvert par la
  configuration Cloud Audit Logs.

Revue des exceptions : 15/01/2027.
Ces configurations restent non deployees.

Le test negatif CKV_K8S_16 confirme le blocage
d'un conteneur privilegie avec un code retour 1.

Le workflow Checkov applique une Quality Gate
bloquante et exporte les rapports JSON et SARIF.
