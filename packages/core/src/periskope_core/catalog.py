"""The 74 retained checks, from the spec tables "Les preuves retenues"."""
import hashlib
import json
from importlib.resources import files

from periskope_core.models import Check, Kind

CHECKS: tuple[Check, ...] = (
    Check('gitlab.version_control', 'Le code est versionné dans GitLab', 'API projet', 'Version control', 1, Kind.PROOF),
    Check('gitlab.visibility', 'Projet non public', 'API projet', 'Simple access control for systems', 1, Kind.PROOF),
    Check('gitlab.ci_defined', 'Pipeline CI défini', 'API pipelines', 'Defined build process', 1, Kind.PROOF),
    Check('gitlab.ci_recent_success', 'Pipeline réussi récemment sur la branche', 'API pipelines', 'Defined build process', 1, Kind.PROOF),
    Check('gitlab.renovate', 'MR automatiques de mise à jour (Renovate/Dependabot)', 'API MR', 'Automated PRs for patches', 1, Kind.PROOF),
    Check('repo.patch_policy', 'Politique de patch documentée', 'Dépôt', 'A patch policy is defined', 1, Kind.HINT),
    Check('gitlab.xss_open', 'Aucune vulnérabilité XSS ouverte', 'Rapport vuln.', 'Context-aware output encoding', 1, Kind.PROOF),
    Check('gitlab.injection_open', 'Aucune injection SQL/commande ouverte', 'Rapport vuln.', 'Parametrization', 1, Kind.PROOF),
    Check('gitlab.secret_detection', 'Détection de secrets dans la CI', 'CI fusionnée', 'Test for stored secrets in code', 1, Kind.PROOF),
    Check('gitlab.image_secret_scan', 'Scan de secrets des images', 'CI fusionnée', 'Test for stored secrets in build artifacts', 1, Kind.HINT),
    Check('dt.prod_component', 'Version en production suivie dans Dependency-Track', 'Dependency-Track', 'Inventory of production components', 1, Kind.PROOF),
    Check('sonar.false_positive', 'Faux positifs et hotspots triés', 'SonarQube', 'Simple false positive treatment', 1, Kind.PROOF),
    Check('sonar.security_gate', 'Quality gate avec condition de sécurité', 'SonarQube', 'Treatment of defects with high or critical severity', 1, Kind.HINT),
    Check('repo.lockfiles', 'Fichiers de verrouillage présents', 'Dépôt', 'Pinning of artifacts', 2, Kind.PROOF),
    Check('repo.pinning_images', 'Images de base épinglées (tag ou digest)', 'Dépôt', 'Pinning of artifacts', 2, Kind.PROOF),
    Check('gitlab.sbom_artifact', 'SBOM CycloneDX produit par le pipeline ou présent dans Dependency-Track', 'Artefacts', 'SBOM of components', 2, Kind.PROOF),
    Check('dt.prod_artifact', 'Version de chaque brique en production connue', 'Dependency-Track', 'Inventory of production artifacts', 2, Kind.PROOF),
    Check('dt.sca', 'Dépendances analysées (Dependency-Track ou Dependency Scanning)', 'Dependency-Track', 'Software Composition Analysis (server side)', 2, Kind.PROOF),
    Check('gitlab.masked_secrets', 'Variables sensibles masquées', 'API variables', 'Environment depending configuration parameters (secrets)', 2, Kind.PROOF),
    Check('gitlab.automerge', 'Merge automatique des MR de dépendances', 'API MR', 'Automated merge of automated PRs', 2, Kind.HINT),
    Check('gitlab.nightly_schedule', 'Pipeline planifié quotidien actif', 'API schedules', 'Nightly build of images (base images)', 2, Kind.PROOF),
    Check('repo.security_champion', 'CODEOWNERS désignant un référent sécurité', 'Dépôt', 'Each team has a security champion', 2, Kind.HINT),
    Check('sonar.hotspots_reviewed', 'Security hotspots revus', 'SonarQube', 'Security code review', 2, Kind.PROOF),
    Check('gitlab.protection_requirement', 'Classification du projet (framework / topic)', 'API projet', 'Determining the protection requirement', 2, Kind.HINT),
    Check('gitlab.approvals_required', 'Au moins une approbation, auteur exclu', 'API approvals', 'Require a PR before merging', 2, Kind.PROOF),
    Check('gitlab.protected_branch_no_push', 'Branche par défaut protégée, push direct interdit', 'API branches', 'Require a PR before merging', 2, Kind.PROOF),
    Check('gitlab.account_inventory', 'Tokens nommés et à durée limitée', 'API tokens', 'Account inventory', 2, Kind.PROOF),
    Check('gitlab.least_privilege', 'Peu de comptes à privilèges élevés', 'API membres', 'Least-privilege access baseline', 2, Kind.PROOF),
    Check('gitlab.vuln_layers', 'Vulnérabilités mesurées sur plusieurs couches', 'Rapport vuln.', 'Number of vulnerabilities/severity/layer', 2, Kind.PROOF),
    Check('sonar.metrics', 'Vulnérabilités de code mesurées', 'SonarQube', 'Number of vulnerabilities/severity', 2, Kind.PROOF),
    Check('gitlab.patch_mttr', 'Délai médian de merge des MR de dépendances', 'API MR', 'Patching mean time to resolution via PR', 2, Kind.PROOF),
    Check('gitlab.tests_run', 'Rapport de tests publié par le pipeline', 'Artefacts', 'Security unit tests for important components', 2, Kind.PROOF),
    Check('repo.security_unit_tests', 'Tests unitaires sur les composants de sécurité', 'Dépôt', 'Security unit tests for important components', 2, Kind.HINT),
    Check('gitlab.dockerfile_lint', 'Analyse des Dockerfile', 'CI fusionnée', 'Test the definition of virtualized environments', 2, Kind.PROOF),
    Check('gitlab.secure_headers', "DAST sans alerte d'en-têtes", 'Rapport vuln.', 'Secure headers', 3, Kind.PROOF),
    Check('gitlab.no_force_push', 'Force push interdit', 'API branches', 'Block force pushes', 3, Kind.PROOF),
    Check('gitlab.secret_push_protection', 'Secret push protection activée', 'API projet', 'Block pushes containing secrets', 3, Kind.PROOF),
    Check('gitlab.reset_approvals_on_push', 'Approbations réinitialisées à chaque push', 'API approvals', 'Dismiss stale PR approvals', 3, Kind.PROOF),
    Check('gitlab.pipeline_must_succeed', 'Merge uniquement si le pipeline réussit', 'API projet', 'Require status checks to pass', 3, Kind.PROOF),
    Check('gitlab.approved_mrs', 'MR récentes approuvées par un tiers', 'API MR', 'Approval by reviewing any new version', 3, Kind.PROOF),
    Check('gitlab.integration_suite', "Suite d'intégration dans le rapport de tests", 'Artefacts', 'Security integration tests for important components', 3, Kind.PROOF),
    Check('repo.security_integration_tests', "Tests d'intégration de sécurité", 'Dépôt', 'Security integration tests for important components', 3, Kind.HINT),
    Check('gitlab.sast', 'Analyse statique dans la CI', 'CI fusionnée', 'Static analysis for important server side components', 3, Kind.PROOF),
    Check('sonar.recent_analysis', 'Analyse SonarQube récente', 'SonarQube', 'Static analysis for important server side components', 3, Kind.PROOF),
    Check('dt.prod_dependencies', 'SBOM de chaque version en production', 'Dependency-Track', 'Inventory of production dependencies', 3, Kind.PROOF),
    Check('ledger.sla', 'Aucune vulnérabilité ouverte hors délai', 'Registre des vuln.', 'SLA per criticality', 3, Kind.PROOF),
    Check('ledger.fix_rate', 'Taux de correction des vulnérabilités mesuré', 'Registre des vuln.', 'Fix rate per repo/product', 3, Kind.HINT),
    Check('repo.precommit_security', 'Hooks pre-commit de sécurité', 'Dépôt', 'Local development security checks performed', 3, Kind.HINT),
    Check('repo.gitignore', 'Fichier .gitignore présent', 'Dépôt', '.gitignore', 4, Kind.PROOF),
    Check('dt.same_artifact', 'Version en production déjà déployée en test ou dev (même numéro de version)', 'Dependency-Track', 'Same artifact for environments', 4, Kind.HINT),
    Check('sonar.all_components', 'Lignes de code analysées', 'SonarQube', 'Static analysis for all components/libraries', 4, Kind.PROOF),
    Check('repo.precommit_lint', 'Linting local (pre-commit, editorconfig)', 'Dépôt', 'Local development linting & style checks performed', 5, Kind.HINT),
    Check('gitlab.dead_code', 'Détection de code mort', 'CI fusionnée', 'Dead code elimination', 5, Kind.HINT),
    Check('sonar.duplication', 'Duplication mesurée et sous le seuil', 'SonarQube', 'Exclusion of source code duplicates', 5, Kind.PROOF),
    # Supply chain: facts read where they happen (commit signatures, runners, archived reports, Argo CD, the registry), never a job's presence.
    Check('deploy.gitops_journal', 'Journal GitOps : révision, digest, date et acteur de chaque déploiement', 'Argo CD', 'Defined deployment process', 1, Kind.PROOF),
    Check('gitlab.ephemeral_build', 'Construction dans un pod neuf par job', 'API jobs', 'Building and testing of artifacts in virtualized environments', 2, Kind.PROOF),
    Check('gitlab.ephemeral_test', 'Tests dans un pod neuf par job', 'API jobs', 'Building and testing of artifacts in virtualized environments', 2, Kind.PROOF),
    Check('org.security_attestation', 'Organisation de la sécurité attestée (désignation, périmètre, rôles)', 'Dépôt du groupe', 'Each team has a security champion', 2, Kind.HINT),
    Check('gitlab.signed_commits', 'Commits signés, signature vérifiée par GitLab', 'API commits', 'Signing of code', 3, Kind.PROOF),
    Check('ci.antivirus_dependencies', 'Rapport ClamAV archivé sur les binaires des dépendances', 'Artefacts', 'Test for malware', 3, Kind.PROOF),
    Check('ci.antivirus_deliverables', 'Rapport ClamAV archivé sur les artefacts livrés', 'Artefacts', 'Test for malware', 3, Kind.PROOF),
    Check('ci.sandbox_detonation', 'Détonation des binaires des dépendances en bac à sable', 'Artefacts', 'Test for malware', 3, Kind.PROOF),
    Check('deploy.signature_verified', 'Signature cosign du digest déployé vérifiée par Periskope', 'Argo CD et registre', 'Signing of artifacts', 5, Kind.PROOF),
    # Organisation and evidence the audit asks for: people and roles, incidents, indicators held to targets, sources, storage, rebuild.
    Check('gitlab.role_attribution', 'Chaque Maintainer ou Owner a un rôle dans l\'organisation approuvée', 'API membres + dépôt du groupe', 'Account inventory', 2, Kind.PROOF),
    Check('gitlab.tests_archived', 'Campagne de tests de la version archivée au moins un an', 'Artefacts', 'Archived test campaigns', 2, Kind.PROOF),
    Check('org.incident_register', 'Registre des incidents alimenté et qualifié (incidents GitLab)', 'Incidents GitLab', 'Security-Lessoned-Learned', 3, Kind.PROOF),
    Check('repo.allowed_sources', 'Dépendances et images tirées des seules sources autorisées', 'Dépôt', 'Evaluation of the trust of used components', 2, Kind.PROOF),
    Check('org.incident_analysis', 'Chaque incident clos porte son analyse', 'Incidents GitLab', 'Security-Lessoned-Learned', 3, Kind.PROOF),
    Check('org.annual_review', 'Revue annuelle approuvée avec cartographie des zones à risque', 'Dépôt du groupe', 'Security-Lessoned-Learned', 3, Kind.HINT),
    Check('ledger.kpi_targets', 'Indicateurs de correction tenus à leur cible', 'Registre des vuln.', 'Generation of response statistics', 3, Kind.PROOF),
    Check('gitlab.sast_incremental', 'Analyse statique du nouveau code avant chaque merge', 'API MR + SonarQube', 'Static analysis for important server side components', 3, Kind.PROOF),
    Check('deploy.immutable_storage', 'Versions livrées immuables dans Harbor et Nexus, push au journal', 'Harbor et Nexus', 'Immutable artifact repository', 3, Kind.PROOF),
    Check('ci.reproducible_build', 'Version livrée reconstruite à l\'identique par un tiers', 'Projet sécurité du groupe', 'Reproducible build of delivered versions', 4, Kind.PROOF),
    Check('deploy.same_digest', 'Le digest en prod a d\'abord tourné en test', 'Argo CD', 'Same artifact for environments', 4, Kind.PROOF),
)

# What a score is computed from: each check, the practice it proves and how. A run records it, so a trend or a diff can tell two scores
# computed on different catalogues (54 checks before 1.10.0, 74 after) from a real change. Titles and wording do not count.
CATALOG_VERSION = hashlib.sha256(json.dumps(sorted((c.id, c.activity, c.level, str(c.kind)) for c in CHECKS)).encode()).hexdigest()[:12]

# How to fix each check: steps, an optional snippet and official docs. Served with the catalogue, never stored with runs.
FIXES: dict[str, dict] = json.loads(files("periskope_core").joinpath("data/fixes.json").read_text())
