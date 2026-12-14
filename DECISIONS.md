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
