# Spécifications — Periskope

Oct 16, 2026

## Objectif

Periskope mesure, sans rien demander aux équipes, 70 preuves DSOMM sur les projets de plusieurs instances GitLab (jusqu'à \~1 000 projets chacune), dit lesquelles manquent et comment les obtenir. Il s'adresse aux équipes qui utilisent la plateforme (GitLab, runners, Harbor, Dependency-Track, SonarQube, cluster) : les preuves qui portent sur cette infrastructure sont hors périmètre, c'est nous qui la tenons.

Trois usages, dans cet ordre :

1. **Une équipe** ouvre son projet, voit ce qui manque et la marche à suivre, relance une analyse sur sa branche.
2. **Un responsable** voit son périmètre d'équipes, les écarts, l'évolution depuis un mois ; pour les CVE, ce qui arrive, ce qui est corrigé, qui est en retard et qui s'en occupe.
3. **Nous** cadrons le référentiel : quelles preuves comptent, lesquelles sont écartées et pourquoi.

Ce que l'outil ne fait pas : corriger de lui-même (une correction n'a lieu que sur le clic d'un mainteneur, avec son propre compte GitLab), remplacer les scanners (il lit leurs résultats), noter l'infrastructure de la plateforme, ni servir d'inventaire applicatif — GitLab reste la source des projets.

Le mot **preuve** (ou *check*) désigne une vérification élémentaire sur une source : `gitlab.no_force_push` par exemple. Le mot **activité** désigne une activité du référentiel OWASP DSOMM 5.0.2, mesurée par une ou plusieurs preuves. 70 preuves couvrent 56 activités.

## Les preuves retenues

La liste transmise comptait 53 identifiants (annoncée à 54) dont deux coquilles corrigées ici : `gitlab.version_ccontrol` → `gitlab.version_control`, `gitlab.test_run` → `gitlab.tests_run`. À confirmer si une 54ᵉ preuve manque.

Répartition : 31 GitLab API, 9 fichiers du dépôt, 7 SonarQube, 6 OpenSSF Scorecard. Par niveau DSOMM : 14 en N1, 21 en N2, 13 en N3, 2 en N4, 3 en N5. 11 preuves sont des **indices** (un motif dans un fichier, pas une réponse d'API) : elles marquent l'activité « à confirmer » au lieu de la valider seules. 6 preuves Scorecard sont **secondaires** : elles ne sont évaluées que si la preuve principale de la même activité n'a rien pu conclure.

**47 preuves réellement collectées.** Les 6 preuves Scorecard sont écartées dès le départ : Scorecard interroge des services externes et les collecteurs n'ont pas d'accès Internet. Elles restent au catalogue, écartées au cadrage avec ce motif ; comme ce sont des preuves secondaires, aucune activité ne perd sa preuve principale. Toutes les instances étant en Ultimate, les 47 autres sont mesurables partout.

**54 preuves, 48 activités après la 1.4.1.** Sept preuves s'ajoutent aux 47, lues dans ce que Periskope stocke déjà : les arbres Dependency-Track et le registre des vulnérabilités. Aucun nouvel accès, aucune écriture.

| Id | Ce qui est vérifié | Source | Activité DSOMM | Niv. | Nature |
| --- | --- | --- | --- | --- | --- |
| `dt.prod_component` | Version en production suivie dans Dependency-Track | Dependency-Track | Inventory of production components | 1 | preuve |
| `dt.sca` | Dépendances analysées (Dependency-Track ou Dependency Scanning) | Dependency-Track | Software Composition Analysis (server side) | 2 | preuve |
| `dt.prod_artifact` | Version de chaque brique en production connue | Dependency-Track | Inventory of production artifacts | 2 | preuve |
| `dt.prod_dependencies` | SBOM de chaque version en production | Dependency-Track | Inventory of production dependencies | 3 | preuve |
| `ledger.sla` | Aucune vulnérabilité ouverte hors délai | Registre des vuln. | SLA per criticality | 3 | preuve |
| `ledger.fix_rate` | Taux de correction mesuré, sans seuil | Registre des vuln. | Fix rate per repo/product | 3 | indice |
| `dt.same_artifact` | Version en production déjà vue en test ou dev, pas déployée par tag | Dependency-Track | Same artifact for environments | 4 | indice |

Les trois inventaires et « même artefact » demandent que Dependency-Track soit relié à l'instance : sinon ils sont « non mesuré ». Sans version du projet dans une version livrée, l'inventaire suit le topic GitLab : `prod` échoue, `test` ou `dev` est non applicable, aucun topic reste non mesuré. « Même artefact » compare des versions, pas des digests : c'est un indice.

**Versions livrées dans Dependency-Track.** Chaque dépôt envoie à chaque tag son SBOM et son VEX dans son propre projet DT : nom = chemin GitLab complet, version = tag. Le template GitOps construit un projet DT par version livrée, au nom du CMS, à la version de la livraison et avec l'étiquette `version-livree`. Pour chaque brique choisie, il fusionne d'abord le SBOM du code, exporté de DT, et le SBOM CycloneDX que Trivy génère pour l'image OCI prise dans Harbor au digest déployé, sous le nom et la version de la brique, et renvoie le tout dans le projet DT de la brique : ses CVE couvrent alors le code et l'image, et ses décisions VEX restent. Il fusionne ensuite les SBOM des versions de briques choisies, chaque brique devenant un composant nommé et versionné comme son projet, puis renvoie le VEX de chaque brique. Un VEX doit lister lui-même les composants qu'il concerne (purl, nom, version) et y renvoyer par leur `bom-ref` : DT accepte sans erreur un VEX qui ne renvoie qu'aux références du SBOM, mais ne l'applique pas. Une même version de brique peut ainsi entrer dans plusieurs versions livrées, d'un même CMS ou de plusieurs, et chaque version livrée se lit d'un bloc dans DT. Periskope reconnaît les briques d'une version livrée à leur projet DT de même nom et de même version, et lit leurs CVE et leurs analyses une seule fois, sur ce projet. Les décisions VEX se prennent dans le fichier VEX du dépôt, jamais à la main dans DT : une décision prise à la main sur une version livrée ne vaudrait que pour elle. Une version livrée désactivée dans DT est retirée : ni ses CVE ni ses exceptions ne comptent.

**Mises à jour à faire.** La vue « À corriger », première de la page Vulnérabilités (les trois premières lignes aussi sur le tableau de bord et dans « À faire » d'un projet), regroupe les CVE ouvertes de ce qui tourne par version de dépendance : une ligne par mise à jour, la plus urgente d'abord (réponse SSVC, échéance, CVE exploitée, gravité, puis la plus répandue), avec ses 50 projets les plus urgents et leur nombre total. La version proposée sort des avis GitHub (GHSA) que DT nomme, lus dans le miroir GitHub ou OSV de DT, donc sans Internet : la plage qui contient la version en usage donne la version corrigée de chaque CVE ; la cible est la plus haute, remontée tant qu'un de ces avis la couvre encore (spring-web 6.0.0 corrige une CVE et en rouvre deux). Une CVE est dite retirée quand un de ses avis couvre la version en usage et qu'aucun ne couvre plus la cible ; une cible qui n'en retire aucune n'est pas proposée. Quand tout ne se corrige pas sans changer de version majeure, la cible reste sur la majeure en usage et l'écran nomme la majeure à planifier pour le reste ; si rien n'est corrigé sur la majeure en usage, la cible est marquée « majeure ». Sur la fiche d'une CVE, la cible est la version qui retire cette CVE-là, même majeure, avec l'échéance et les projets de cette CVE seule. Un avis qui dit seulement jusqu'où va la faille (`<= 2.13.2.0`) donne « version corrigée inconnue », jamais « aucun correctif ». La version s'écrit comme le projet écrit les siennes (`v` de Go, variante `-jre`, `.Final` ou `.RELEASE` tant que la lignée est la même). Un avis est relu chaque semaine, chaque jour tant qu'il ne nomme aucune version corrigée. L'ordre des versions est commun à tous les écosystèmes (nombres, pré-versions avant la version), pas la règle exacte de chacun.

**Les commandes d'une mise à jour.** « Comment corriger » donne les commandes à copier, tirées du purl : qui apporte la dépendance, le changement si le projet la déclare ou si une autre l'apporte, puis la branche, le commit et le `git push -o merge_request.create` qui ouvre la merge request (GitLab 12.2, git 2.18). Le purl nomme le registre, pas l'outil : npm, pnpm, Yarn ; Maven, Gradle ; pip, uv, Poetry sont proposés et le choix est retenu. Go, NuGet, Bundler, Cargo et Composer ont le leur ; un paquet système (deb, apk, rpm) se corrige par l'image, reconstruite sur une base à jour. Les noms viennent des SBOM et finissent dans un terminal : un nom ou une version qui contient autre chose que les caractères d'un paquet ne donne aucune commande. Periskope ne sait pas encore si une dépendance est directe ou transitive : la première commande le dit.

**Issue de correction.** Chaque mise à jour offre « Créer l'issue » par projet : une issue GitLab confidentielle, ouverte avec le compte GitLab de la personne (la connexion de « Corriger dans GitLab », instance où elle est activée), étiquetée `sécurité` et `CVE`, à la première échéance des CVE concernées, avec la même version cible et les mêmes commandes que l'écran, et le lien vers la fiche. Elle vaut pour toutes les CVE que la mise à jour retire ; une CVE qu'elle laisse garde droit à la sienne, qui demande la version majeure. Toute personne qui voit le projet peut l'ouvrir ; GitLab décide avec ses propres droits. Une seule par projet et par mise à jour : ensuite, les listes montrent son numéro. Une faille sans composant connu de Dependency-Track garde le bouton dans l'historique de sa fiche. C'est la deuxième écriture de Periskope dans GitLab, et comme la première, elle est faite au nom de la personne et inscrite au journal (`cve.issue`).

**Un scanner compte quand il a tourné.** Les cinq preuves lues dans la CI fusionnée (secrets, secrets des images, Dockerfile, analyse statique, code mort) demandent un job déclaré et réellement exécuté, réussi ou en échec, dans les derniers pipelines : 10 du projet, 10 de la branche, 5 des tags. Un job déclaré mais jamais lancé échoue ; il est rejugé à chaque analyse jusqu'à sa première exécution, même sans nouveau commit.

**Ce que les administrateurs imposent compte.** Sur GitLab Ultimate, Periskope lit les politiques de sécurité qui s'appliquent au projet, les siennes et celles de ses groupes (une politique centralisée vient du groupe que l'instance désigne). Un scan imposé par une politique d'exécution de scan (secret detection, SAST, container scanning…) compte comme déclaré, même absent du `.gitlab-ci.yml`, et passe dès que son job a tourné ; un job injecté par une politique d'exécution de pipeline compte de même. Les réglages d'une politique d'approbation des MR (auteur exclu, push et force push interdits, approbations retirées à chaque commit, approbations requises sur toute MR) s'appliquent quels que soient ceux du projet. Le message de la preuve nomme la politique et le groupe qui l'impose. Une politique ajoutée ou retirée fait rejuger les scanners au même commit. Les protections de branche de groupe et la secret push protection activée pour tout un groupe se lisent déjà sur le projet.

**Dependency-Track compte dans les preuves existantes.** Un SBOM présent dans Dependency-Track valide `gitlab.sbom_artifact` (SBOM of components) et fournit la couche dépendances de `gitlab.vuln_layers`.

**Effet sur le socle N1.** « Inventory of production components » est de niveau 1. Sur une instance sans Dependency-Track relié, l'activité est non mesurée et le projet ne compte plus dans le socle N1, sauf à écarter l'activité au cadrage — même règle que pour les activités SonarQube de niveau 1.

| Id | Ce qui est vérifié | Source | Activité DSOMM | Niv. | Nature |
| --- | --- | --- | --- | --- | --- |
| `gitlab.version_control` | Le code est versionné dans GitLab | API projet | Version control | 1 | preuve |
| `gitlab.visibility` | Projet non public | API projet | Simple access control for systems | 1 | preuve |
| `gitlab.ci_defined` | Pipeline CI défini | API pipelines | Defined build process | 1 | preuve |
| `gitlab.ci_recent_success` | Pipeline réussi récemment sur la branche | API pipelines | Defined build process | 1 | preuve |
| `gitlab.renovate` | MR automatiques de mise à jour (Renovate/Dependabot) | API MR | Automated PRs for patches | 1 | preuve |
| `scorecard.dependency_update_tool` | Scorecard : Dependency-Update-Tool | Scorecard | Automated PRs for patches | 1 | secondaire |
| `repo.patch_policy` | Politique de patch documentée | Dépôt | A patch policy is defined | 1 | indice |
| `gitlab.xss_open` | Aucune vulnérabilité XSS ouverte | Rapport vuln. | Context-aware output encoding | 1 | preuve |
| `gitlab.injection_open` | Aucune injection SQL/commande ouverte | Rapport vuln. | Parametrization | 1 | preuve |
| `gitlab.secret_detection` | Détection de secrets dans la CI | CI fusionnée | Test for stored secrets in code | 1 | preuve |
| `gitlab.image_secret_scan` | Scan de secrets des images | CI fusionnée | Test for stored secrets in build artifacts | 1 | indice |
| `sonar.false_positive` | Faux positifs et hotspots triés | SonarQube | Simple false positive treatment | 1 | preuve |
| `sonar.security_gate` | Quality gate avec condition de sécurité | SonarQube | Treatment of defects high/critical | 1 | indice |
| `scorecard.vulnerabilities` | Scorecard : Vulnerabilities | Scorecard | Treatment of defects high/critical | 1 | secondaire |
| `repo.lockfiles` | Fichiers de verrouillage présents | Dépôt | Pinning of artifacts | 2 | preuve |
| `repo.pinning_images` | Images de base épinglées (tag ou digest) | Dépôt | Pinning of artifacts | 2 | preuve |
| `scorecard.pinned_dependencies` | Scorecard : Pinned-Dependencies | Scorecard | Pinning of artifacts | 2 | secondaire |
| `gitlab.sbom_artifact` | Artefact CycloneDX produit par le pipeline | Artefacts | SBOM of components | 2 | preuve |
| `gitlab.masked_secrets` | Variables sensibles masquées | API variables | Environment depending configuration parameters | 2 | preuve |
| `gitlab.automerge` | Merge automatique des MR de dépendances | API MR | Automated merge of automated PRs | 2 | indice |
| `gitlab.nightly_schedule` | Pipeline planifié quotidien actif | API schedules | Nightly build of images | 2 | preuve |
| `repo.security_champion` | CODEOWNERS désignant un référent sécurité | Dépôt | Each team has a security champion | 2 | indice |
| `sonar.hotspots_reviewed` | Security hotspots revus | SonarQube | Security code review | 2 | preuve |
| `gitlab.protection_requirement` | Classification du projet (framework / topic) | API projet | Determining the protection requirement | 2 | indice |
| `gitlab.approvals_required` | Au moins une approbation, auteur exclu | API approvals | Require a PR before merging | 2 | preuve |
| `gitlab.protected_branch_no_push` | Branche par défaut protégée, push direct interdit | API branches | Require a PR before merging | 2 | preuve |
| `scorecard.branch_protection` | Scorecard : Branch-Protection | Scorecard | Require a PR before merging | 2 | secondaire |
| `gitlab.account_inventory` | Tokens nommés et à durée limitée | API tokens | Account inventory | 2 | preuve |
| `gitlab.least_privilege` | Peu de comptes à privilèges élevés | API membres | Least-privilege access baseline | 2 | preuve |
| `gitlab.vuln_layers` | Vulnérabilités mesurées sur plusieurs couches | Rapport vuln. | Number of vulnerabilities/severity/layer | 2 | preuve |
| `sonar.metrics` | Vulnérabilités de code mesurées | SonarQube | Number of vulnerabilities/severity | 2 | preuve |
| `gitlab.patch_mttr` | Délai médian de merge des MR de dépendances | API MR | Patching MTTR via PR | 2 | preuve |
| `gitlab.tests_run` | Rapport de tests publié par le pipeline | Artefacts | Security unit tests | 2 | preuve |
| `repo.security_unit_tests` | Tests unitaires sur les composants de sécurité | Dépôt | Security unit tests | 2 | indice |
| `gitlab.dockerfile_lint` | Analyse des Dockerfile | CI fusionnée | Test the definition of virtualized environments | 2 | preuve |
| `gitlab.secure_headers` | DAST sans alerte d'en-têtes | Rapport vuln. | Secure headers | 3 | preuve |
| `gitlab.no_force_push` | Force push interdit | API branches | Block force pushes | 3 | preuve |
| `gitlab.secret_push_protection` | Secret push protection activée | API projet | Block pushes containing secrets | 3 | preuve |
| `gitlab.reset_approvals_on_push` | Approbations réinitialisées à chaque push | API approvals | Dismiss stale PR approvals | 3 | preuve |
| `gitlab.pipeline_must_succeed` | Merge uniquement si le pipeline réussit | API projet | Require status checks to pass | 3 | preuve |
| `scorecard.ci_tests` | Scorecard : CI-Tests | Scorecard | Require status checks to pass | 3 | secondaire |
| `gitlab.approved_mrs` | MR récentes approuvées par un tiers | API MR | Approval by reviewing any new version | 3 | preuve |
| `scorecard.code_review` | Scorecard : Code-Review | Scorecard | Approval by reviewing any new version | 3 | secondaire |
| `gitlab.integration_suite` | Suite d'intégration dans le rapport de tests | Artefacts | Security integration tests | 3 | preuve |
| `repo.security_integration_tests` | Tests d'intégration de sécurité | Dépôt | Security integration tests | 3 | indice |
| `gitlab.sast` | Analyse statique dans la CI | CI fusionnée | Static analysis for server side components | 3 | preuve |
| `sonar.recent_analysis` | Analyse SonarQube récente | SonarQube | Static analysis for server side components | 3 | preuve |
| `repo.precommit_security` | Hooks pre-commit de sécurité | Dépôt | Local development security checks | 3 | indice |
| `repo.gitignore` | Fichier .gitignore présent | Dépôt | .gitignore | 4 | preuve |
| `sonar.all_components` | Lignes de code analysées | SonarQube | Static analysis for all components | 4 | preuve |
| `repo.precommit_lint` | Linting local (pre-commit, editorconfig) | Dépôt | Local development linting | 5 | indice |
| `gitlab.dead_code` | Détection de code mort | CI fusionnée | Dead code elimination | 5 | indice |
| `sonar.duplication` | Duplication mesurée et sous le seuil | SonarQube | Exclusion of source code duplicates | 5 | preuve |

**La chaîne d'approvisionnement (1.9).** Sept preuves lisent un fait là où il se produit, jamais la présence d'un job qui le prétend.

| Id | Ce qui est vérifié | Source | Activité DSOMM | Niv. | Nature |
| --- | --- | --- | --- | --- | --- |
| `gitlab.ephemeral_build` | Chaque job de l'étape de construction a tourné dans un pod Kubernetes neuf (exécuteur du runner lu job par job) | API jobs | Building and testing of artifacts in virtualized environments | 2 | preuve |
| `gitlab.ephemeral_test` | Même capteur, à l'étape de test | API jobs | Building and testing of artifacts in virtualized environments | 2 | preuve |
| `org.security_attestation` | Organisation de la sécurité approuvée, datée de moins d'un an : responsable, périmètre, rôles, approbateur, référence du dossier | Dépôt du groupe | Each team has a security champion | 2 | indice |
| `gitlab.signed_commits` | Les 20 derniers commits de la branche portent une signature vérifiée par GitLab (`verificationStatus`) | API commits | Signing of code | 3 | preuve |
| `ci.antivirus_dependencies` | Rapport ClamAV lu et jugé sur les binaires des dépendances : fichiers analysés, aucune détection, base du jour, moins de 30 jours, gardé un an | Artefacts | Test for malware | 3 | preuve |
| `ci.antivirus_deliverables` | Même rapport sur les artefacts livrés, dans le pipeline de tag | Artefacts | Test for malware | 3 | preuve |
| `ci.sandbox_detonation` | Trace de détonation des binaires des dépendances : chaque binaire exécuté, isolation mesurée (runtime de bac à sable, aucun réseau), aucun comportement suspect, gardée un an | Artefacts | Test for malware | 3 | preuve |

**Argo CD, Harbor et Nexus : retirés.** Quatre preuves lisaient leurs API (journal GitOps, signature cosign du digest déployé, immuabilité du stockage, même digest du test à la prod). Elles demandaient trois Secrets pour des réglages de plateforme, les mêmes pour tous les projets. Harbor et Nexus ne sont plus que des adresses, celles des sources autorisées (`repo.allowed_sources`). « Defined deployment process », « Signing of artifacts » et « Immutable artifact repository » ne sont donc plus mesurées ; « Same artifact for environments » l'est par Dependency-Track (`dt.same_artifact`, un indice).

**Ce qui fait foi.** La signature d'un commit est celle que GitLab vérifie (VERIFIED, VERIFIED_SYSTEM pour un commit fait dans l'interface, VERIFIED_CA), pas un commit « signé » d'une clé inconnue. L'isolation d'un build est l'exécuteur du runner qui a pris chaque job (`kubernetes` : un pod créé pour le job et détruit après) ; shell et docker réutilisent leur machine et échouent ; docker-autoscaler et instance ne sont éphémères qu'avec `max_use_count = 1`, à confirmer.

**Les rapports de la CI, un contrat.** Les composants `ci/preuves/antivirus.yml` (portée `dependances` ou `livrables`) et `ci/preuves/detonation.yml` produisent les rapports que Periskope lit dans les artefacts du dernier job réussi de ce nom : `periskope/antivirus-dependances.json`, `periskope/antivirus-livrables.json` (pipeline de tag d'abord) et `periskope/detonation.json`. Un autre outil convient s'il écrit le même rapport. Le bac à sable de détonation est un runner dédié (tag `bac-a-sable` : exécuteur Kubernetes, RuntimeClass gVisor, NetworkPolicy sans sortie) ; le job mesure lui-même ce qu'il affirme (gVisor vu par le noyau, une connexion sortante qui échoue) et l'écrit dans le rapport.

**L'organisation, un indice.** La désignation, le périmètre et les rôles sont un dossier approuvé, pas un fait technique. Periskope relève l'attestation datée publiée dans le projet `securite` du groupe le plus proche (`organisation.yaml`) et la traite en indice : l'activité reste « à confirmer » sur le dossier lui-même. Seules les fonctions sont gardées dans la preuve, pas les noms.

**70 preuves, 56 activités : ce que l'audit demande en plus (1.9).** Neuf preuves pour les exigences que les preuves existantes ne couvraient qu'en apparence (un CODEOWNERS n'est pas une désignation, un nombre d'admins n'attribue pas de rôle).

| Id | Ce qui est vérifié | Source | Activité DSOMM | Niv. | Nature |
| --- | --- | --- | --- | --- | --- |
| `gitlab.role_attribution` | Chaque Maintainer ou Owner humain du projet a un rôle (compte GitLab) dans l'organisation approuvée du groupe | API membres + dépôt du groupe | Account inventory | 2 | preuve |
| `gitlab.tests_archived` | Le rapport JUnit du pipeline de tag (sinon de la branche) est gardé au moins un an | Artefacts | Archived test campaigns ¹ | 2 | preuve |
| `repo.allowed_sources` | Lock files, réglages des gestionnaires de paquets, `FROM` et `image:` de la CI ne tirent que des sources autorisées : le Harbor et le Nexus du workspace du projet (`harborHosts`, `nexusUrl`, à défaut `signing.harborHosts`, `signing.nexusUrl`), plus `supply.allowedSources` | Dépôt | Evaluation of the trust of used components | 2 | preuve |
| `org.incident_register` | Registre des incidents (incidents GitLab du projet `securite`) : entrée de moins de 100 jours, une période sans incident déclarée `incident::neant`, chaque incident qualifié (sévérité) | Incidents GitLab | Security-Lessoned-Learned | 3 | preuve |
| `org.incident_analysis` | Chaque incident clos sur un an porte sa section « ## Analyse » | Incidents GitLab | Security-Lessoned-Learned | 3 | preuve |
| `org.annual_review` | Revue annuelle approuvée (`securite/revue-annuelle.yaml`) avec la cartographie des zones à risque, de moins d'un an | Dépôt du groupe | Security-Lessoned-Learned | 3 | indice |
| `ledger.kpi_targets` | Sur 90 jours, au moins 90 % des CVE critiques et élevées corrigées dans les délais, critiques en 7 jours en moyenne | Registre des vuln. | Generation of response statistics | 3 | preuve |
| `gitlab.sast_incremental` | Chaque MR humaine fusionnée a eu son analyse statique dans son propre pipeline, et la quality gate SonarQube juge le nouveau code | API MR + SonarQube | Static analysis for important server side components | 3 | preuve |
| `ci.reproducible_build` | Le job « reconstruction » du projet `securite` a reconstruit la version livrée aux mêmes digests, il y a moins de 90 jours | Projet sécurité du groupe | Reproducible build of delivered versions ¹ | 4 | preuve |

¹ Activité propre à Periskope (`local`) : le texte complet de DSOMM 5.0.2 (251 activités, description, risque, mesure, évaluation) a été parcouru sans qu'aucune ne couvre la reconstruction à l'identique ni l'archivage des campagnes de tests. Les autres suivent le texte de DSOMM : « Account inventory » (« chaque compte correspond à une personne responsable et à un usage »), « Security-Lessoned-Learned » (retour d'expérience après incident), « Evaluation of the trust of used components » (liste blanche des sources), « Building and testing… » (« chaque étape dans un environnement séparé, détruit après »). DSOMM ne distingue pas l'analyse du nouveau code : `gitlab.sast_incremental` renforce l'activité d'analyse statique existante.

**Budget d'appels.** Une analyse fait au plus 17 appels GitLab (8 avant la 1.9) ; une analyse au même commit en refait au plus 12, les signatures des commits étant reprises. Les rapports de la CI et de reconstruction ne sont lus que si le job existe.

Trois accès suffisent aux 54 premières preuves : l'API GitLab (projet, branches, MR, pipelines, artefacts, variables, tokens, membres, rapport de vulnérabilités), les fichiers du dépôt, et l'API du SonarQube de l'instance. Dependency-Track s'y ajoute en lecture seule depuis la 1.4.0 ; il est obligatoire sur chaque workspace (chacun peut avoir le sien depuis la 1.15) : sans lui, l'activité de niveau 1 « Inventory of production components » reste indéterminée et aucun projet n'atteint le socle N1 ; pas d'appel vers Internet, ni vers Argo CD, Harbor ou Nexus.

## Architecture

*Schéma d'architecture (7 composants, 3 sources) : non repris dans cette version Markdown.*

Trois services Python, une base, et **tout ce qui touche une instance GitLab est partitionné par instance** : sa file, son quota, ses identifiants et son déploiement de collecteurs. Une instance en panne, lente ou en maintenance ne retarde que ses propres projets. L'API ne lit que PostgreSQL ; seuls les collecteurs parlent aux sources.

| Service | Rôle | Instances |
| --- | --- | --- |
| `api` | FastAPI : lecture sur PostgreSQL, écritures limitées au cadrage, aux lancements et au registre des instances | 2, derrière l'ingress |
| `scheduler` | Reçoit les webhooks de toutes les instances, décide quoi analyser, porte les tâches planifiées | 1 active |
| `collector-<instance>` | Dépile la file de **son** instance et exécute les preuves, en asyncio | 1 par instance GitLab, 2 pendant une analyse complète |

Ajouter une instance GitLab = une entrée dans les values du chart Helm. Le chart génère le collecteur (même image, variable `PERISKOPE_INSTANCE`), sa règle de mise à l'échelle, et les claims Crossplane qui créent son jeton et son webhook. Aucun code applicatif ne change.

**Workspace et tenant (1.15).** Dans l'interface, une instance s'appelle un **workspace** : un GitLab avec son SonarQube, son Dependency-Track, son Harbor et son Nexus. Le **tenant** est l'ensemble des workspaces (son nom : `tenant.name`). Chaque workspace peut nommer ses propres outils (`dtUrl`, `dtApiKeySecret`, par défaut le Secret `dtrack-<slug>`, `harborHosts`, `nexusUrl`) ; un champ vide reprend l'outil global (`dependencyTrack`, `signing`), et le Dependency-Track global appartient à `dependencyTrack.instance`. Chaque Dependency-Track est lu pour son workspace seul : sa synchronisation n'efface jamais ce qu'un autre a apporté, et un Dependency-Track en panne laisse lire les autres. L'administration liste, par workspace, les outils reliés et l'état de leur clé ; un workspace sans SonarQube ou sans Dependency-Track y est « non relié ». Cette spécification garde le mot « instance » pour le GitLab lui-même.

**Les choix et leur raison :**

- **Python 3.14 (3.12 au minimum), sans Django.** Sans écrans d'administration et avec Keycloak pour l'identité, l'admin et l'authentification de Django ne servent pas. Le travail est dominé par l'attente réseau : 600 000 réponses à \~2 ms de CPU chacune, c'est 20 minutes de calcul cumulées sur une nuit.
- **FastAPI + Pydantic v2** pour l'API : async de bout en bout, schéma OpenAPI natif, entrées et sorties validées par les mêmes modèles.
- **asyncio + httpx** dans le collecteur : 200 à 500 appels en vol dans un seul process. Règle absolue : aucune bibliothèque bloquante dans le chemin d'une analyse (ni `requests`, ni `python-gitlab` synchrone) — un seul appel bloquant fait chuter le débit de tout le process.
- **ARQ sur Valkey** pour la file : async-natif, reprises, priorités par file, tâches planifiées intégrées. Celery est écarté : son pool prefork veut un process par appel simultané. Valkey est le fork open source (BSD) de Redis porté par la Linux Foundation : même protocole, mêmes clients.
- **PostgreSQL via asyncpg**, schéma versionné par Alembic. Les documents (résultats, preuves brutes) sont en JSONB, ce qu'on filtre et trie est en colonnes. Licence PostgreSQL, permissive ; opéré par CloudNativePG.
- **React + Vite** en frontend, client de la même API publique.
- **Keycloak** pour l'identité : aucune gestion de compte dans l'outil.

Un seul dépôt et un paquet `core` (modèles Pydantic, registre des preuves, calcul du score) importé par les trois services : la règle de calcul d'un score n'existe qu'à un endroit.

## Découpage en projets

**Deux projets GitLab** : un monorepo qui contient tout le code et le chart, et un projet qui ne contient que la configuration de déploiement.

```
periskope/                        groupe GitLab
├── periskope                     monorepo applicatif
│   ├── packages/
│   │   ├── core/                 modèles Pydantic, scoring, cadrage, statuts
│   │   ├── checks/               les preuves (registre @check)
│   │   └── clients/              GitLab REST + GraphQL, SonarQube, quota Valkey
│   ├── services/
│   │   ├── api/                  FastAPI
│   │   ├── scheduler/            webhooks, revue nocturne, synchro des projets
│   │   └── collector/            worker ARQ
│   ├── migrations/               Alembic
│   ├── frontend/                 React + Vite
│   ├── chart/periskope/          chart Helm
│   ├── tests/fixtures/           réponses GitLab/SonarQube enregistrées
│   ├── data/dsomm-5.0.2.yaml     référentiel
│   ├── docs/                     spec, décisions d'architecture
│   └── .opencode/                agents, skills, commandes
└── periskope-deploy              values par environnement + liste des instances
```

**Pourquoi un monorepo pour le code.** `core` est partagé par les trois services : une règle de calcul du score doit partir en même temps dans l'API et dans les collecteurs. Des dépôts séparés obligeraient à publier `core` comme paquet et à synchroniser des versions, sans aucun gain pour une seule équipe. Une seule version, une seule CI, une merge request couvre tout un changement.

**Pourquoi `checks` à part de `core`.** `core` doit rester petit et stable, `checks` va grossir de 53 preuves à plus d'une centaine. On relit une merge request « nouvelle preuve » sans se demander si elle touche au calcul du score.

**Pourquoi un projet de déploiement séparé.** Ajouter une instance GitLab ou changer un quota ne doit pas relancer le build de l'application. `periskope-deploy` ne contient que des values, avec la version du chart et des images épinglée. L'équipe plateforme peut y modifier les instances sans avoir la main sur le code.

**Des frontières vérifiées par la CI.** Un workspace uv (`packages/*`, `services/*`) et des contrats import-linter :

- `core` n'importe rien d'autre du dépôt ;
- `checks` n'importe que `core` et `clients` ;
- `api` n'importe jamais `collector` ni `clients` — la règle « l'API ne touche jamais aux sources » est garantie par le code.

**Ce que produit la CI du monorepo** : une image Python pour les trois services (le point d'entrée choisit le rôle), une image statique pour le frontend, et le chart Helm publié en OCI. Les jobs ne tournent que sur ce qui a changé (`rules:changes`) ; un tag publie les deux images et le chart à la même version.

## Modèle de données PostgreSQL

Les tables principales. **Ce qu'on filtre, trie ou joint est en colonnes ; ce qui est document est en JSONB** — les 70 résultats d'une analyse, les preuves brutes, les scores par dimension. On garde la souplesse du JSON là où elle sert, et les index, contraintes et jointures là où ils servent. Accès par asyncpg, schéma versionné par Alembic, JSONB (dé)sérialisé par les modèles Pydantic du paquet `core`.

Trois principes : un projet est identifié par son instance et son id GitLab, jamais par son seul id ; les preuves brutes vivent à part, dans une table partitionnée par jour ; l'état courant d'un projet est tenu à jour à chaque analyse au lieu d'être recalculé à l'affichage.

| Table | Une ligne = | Colonnes principales | JSONB | Index et contraintes |
| --- | --- | --- | --- | --- |
| `gitlab_instances` | une instance GitLab | `slug` (clé), `name`, `url`, `rate_per_min`, `sonar_url`, `enabled`, `last_sync_at` | `tracked_namespaces`, `excluded_namespaces` | Reflet des values Helm, réécrit au démarrage |
| `projects` | un projet suivi | `id`, `instance`, `gitlab_id`, `path`, `namespace_path`, `namespace_kind`, `default_branch`, `archived`, `enabled`, `excluded_reason`, `target_level`, `sonar_key`, `last_activity_at` | — | unique `(instance, gitlab_id)` ; unique `(instance, path)` ; `(instance, namespace_path)` |
| `project_state` | l'état courant d'un projet | `project_id` (clé), `score`, `coverage`, `last_run_id`, `last_success_at`, `last_error`, `next_due_at`, `fingerprint` | `by_dimension`, `statuses` | `(score)` ; `(next_due_at)` partiel sur les projets actifs |
| `runs` | une analyse datée | `id`, `project_id`, `branch`, `commit_sha`, `trigger`, `requested_by`, `status`, `started_at`, `finished_at`, `error`, `score`, `coverage`, `reused_from` | `results`, `by_dimension` | `(project_id, branch, started_at desc)` ; unique partiel `(project_id, branch)` quand `status` vaut `queued` ou `running` |
| `run_evidence` | les preuves brutes d'une analyse | `run_id`, `created_at` | `evidence` | Partitionnée par jour ; la partition de J-15 est supprimée d'un coup |
| `fingerprints` | ce qui permet de réutiliser un résultat | `project_id`, `commit_sha`, `settings_hash`, `sonar_analysis_id`, `created_at` | `results` | unique `(project_id, commit_sha, settings_hash)` |
| `history_monthly` | un point par projet et par mois | `project_id`, `month`, `score`, `coverage` | `by_dimension` | clé `(project_id, month)` |
| `activities` | une activité DSOMM importée | `uuid`, `referential_version`, `name`, `dimension`, `subdimension`, `level`, `usefulness` | `depends_on` | clé `(uuid, referential_version)` |
| `scope_decisions` | une décision de périmètre | `target`, `target_id`, `instance`, `project_id`, `decision`, `reason`, `author`, `updated_at` | — | unique `(target, target_id, instance, project_id)` en `NULLS NOT DISTINCT` |
| `vuln_ledger` | une CVE suivie dans un projet | `project_id`, `key`, `opened_at`, `seen_at`, `response`, `response_at`, `deadline_at`, `severity`, `title`, `kev`, `closed_at`, `fixed` | — | unique `(project_id, key)` tant qu'elle est ouverte |
| `cve_issues` | l'issue GitLab d'une CVE dans un projet | `project_id`, `key`, `iid`, `url`, `state`, `assignees`, `mrs`, `read_at` | — | unique `(project_id, key)` |
| `dt_parts` et `dt_components` | les composants d'une version en service, et chaque composant une fois | `project`, `components` (identifiants) ; `ref`, `name`, `version` | — | GIN sur `components` : où est utilisé un composant se lit sur l'index |
| `users` | identités vues | `sub`, `username`, `last_login` | `roles`, `groups` | unique `sub` |
| `audit_log` | une action écrivante | `at`, `actor`, `action`, `target` | `before`, `after` | Partitionnée par mois |

**Ce que PostgreSQL apporte ici, au-delà du stockage de JSON** : la règle « une seule analyse active par projet et par branche » est un index unique partiel garanti par la base ; l'écriture du `run` et la mise à jour de `project_state` se font dans une même transaction ; le portefeuille, les tendances par namespace et les comparaisons s'écrivent en SQL ; la purge des preuves brutes est la suppression d'une partition, instantanée, et non des millions de suppressions de lignes.

Le cadrage gagne un niveau : une décision peut valoir pour toute l'organisation, pour une instance, ou pour un projet ; la plus précise l'emporte.

Règles d'écriture :

- Un `run` n'est jamais modifié après `finished_at`. C'est ce qui rend l'historique opposable.
- `project_state` n'est mis à jour que par une analyse **réussie sur la branche par défaut** ; un échec remplit `last_error` sans toucher au score.
- Un seul `run` actif par couple projet + branche, garanti par l'index unique partiel. Un second lancement renvoie 409 et l'analyse en cours.
- Une analyse dont l'empreinte est identique à la précédente (même commit, même hash de configuration, même analyse SonarQube) est enregistrée avec `reused: true` et sans `run_evidence` : on garde la trace qu'elle a eu lieu, pas une copie des preuves.
- Les identifiants de connexion aux outils ne sont **pas** en base : Secrets Kubernetes créés par Crossplane et montés en fichiers. Aucun jeton utilisateur n'est stocké.

## SSO Keycloak et droits

Aucun mot de passe dans l'outil : l'authentification passe entièrement par le Keycloak interne.

**Flux.** Le frontend React fait un *Authorization Code + PKCE* sur le realm Keycloak, reçoit un jeton d'accès court et un jeton de rafraîchissement, et présente le jeton d'accès en `Authorization: Bearer` à l'API. L'API **ne crée pas de session** : il valide le jeton à chaque appel (signature contre le JWKS mis en cache 5 min, `iss`, `aud`, `exp`, `azp`). Un utilisateur inconnu est créé en base à la volée depuis les claims (`sub`, `preferred_username`, `email`, `groups`). Le `sub` est la clé, jamais le login — un login peut changer.

**Rôles.** Le rôle Keycloak (recopié à chaque connexion) ne décide que de l'administration ; lancer et cadrer suivent GitLab :

| Qui | Voit | Peut lancer une analyse | Peut cadrer le périmètre | Administre |
| --- | --- | --- | --- | --- |
| Developer GitLab du groupe ou du projet | son périmètre | non | non | non |
| Maintainer ou Owner GitLab du groupe ou du projet | son périmètre | sur ces projets | dérogation projet uniquement | non |
| rôle Keycloak `auditor` | tout, y compris la file « À arbitrer », les profils et le journal d'audit, en lecture seule | non | non | non |
| rôle Keycloak `cert` (cellule cyber) | tout | non | non | décisions sur les CVE, profils d'environnement |
| rôle Keycloak `admin` | tout | partout | organisation et projet | réglages, synchronisation, purge, et ce que fait `cert` |

Le rôle Keycloak `maintainer` ne donne plus le lancement (audit de sécurité de la v1) : un mainteneur Keycloak qui n'est que Developer dans GitLab est refusé.

**Périmètre visible : l'appartenance GitLab fait foi.** Un utilisateur non-admin voit exactement les projets dont il est membre dans GitLab au niveau **Developer ou plus** (Developer, Maintainer, Owner), sur chaque instance, directement ou par un groupe, quel que soit son rôle Keycloak. Guest et Reporter ne voient rien : les preuves, les branches et les composants vulnérables en disent plus que ce que GitLab leur montre d'un projet privé. Aucune table de correspondance à maintenir : qui développe un projet dans GitLab le voit dans Periskope, et perd l'accès le jour où il quitte le groupe ou y descend sous Developer.

1. **Identification sur chaque instance.** Le `preferred_username` Keycloak est cherché dans les utilisateurs de l'instance (`/users?username=`), avec l'e-mail en repli si les noms diffèrent. Un utilisateur absent d'une instance n'y voit rien.
2. **Appartenances, calculées par le collecteur.** L'API ne parle jamais à GitLab : c'est un job `resolve_memberships` du collecteur de l'instance qui, avec le jeton de service, récupère les appartenances de l'utilisateur (`/users/:id/memberships`), groupes et projets. Un groupe donne accès à tous les projets suivis sous son chemin.
3. **Cache.** Le résultat — la liste des `(instance, namespace)` et `(instance, projet)` visibles — est gardé 15 minutes dans Valkey. L'API lit ce cache ; s'il manque ou a expiré, elle met le job en file en priorité haute et attend jusqu'à 2 secondes. Si le collecteur n'a pas répondu, l'API ne confond pas « pas encore lu » et « aucun droit » : `/me` nomme les instances dont les droits sont encore en lecture, et l'interface attend en l'affichant (« Lecture de vos droits GitLab ») puis s'ouvre d'elle-même ; après 15 secondes elle s'ouvre avec un bandeau et se recharge dès que les droits sont lus. Une entrée encore utilisée est relue avant d'expirer : une personne au travail ne retombe pas sur un cache vide. Un ajout, un retrait ou un changement de rôle dans GitLab (groupe ou projet) arrive par le hook système : le cache de cette personne est effacé, et sa page suivante relit ses droits, en moins d'une minute (le périmètre calculé est gardé une minute par jeton). Un groupe renommé ou supprimé efface le cache de toute l'instance, car un chemin libéré peut revenir sous un autre groupe. Sans hook, ou si un événement se perd, un changement est effectif en 15 minutes au plus.
4. **Pas de droit à la main.** GitLab est la seule source : aucun écran ne donne un projet à quelqu'un qui n'en est pas Developer. Le rôle Keycloak `admin` (ou un login listé dans `admins`) voit tout, les rôles `auditor` et `cert` lisent tout ; pour qu'un RSSI suive une équipe, on lui donne le niveau Developer sur son groupe dans GitLab, ou l'un de ces rôles.

Un filtre de périmètre est appliqué dans la couche d'accès aux données, pas dans les vues : toute requête sur `projects` et `runs` passe par un `visible_to(user)` qui ajoute la condition. Une ressource hors périmètre renvoie **404**, pas 403 — l'existence d'un projet est elle-même une information.

**Plusieurs instances.** Un namespace n'a de sens que dans son instance : chaque droit porte l'instance (`gl-prod:plateforme/equipe-a`). Un admin l'est de toutes les instances. Un utilisateur présent sur deux instances voit les deux sous une seule identité, celle de Keycloak, quels que soient ses comptes GitLab. L'appartenance GitLab, qui fait foi pour les droits, est interrogée instance par instance, avec le jeton de service de chacune.

**Traçabilité.** Toute écriture (lancement, décision de périmètre, changement de réglage, octroi de droit) part dans `audit_log` avec l'auteur réel, jamais « système ».

## Projets suivis et exclusion des projets personnels

L'inventaire n'est pas saisi à la main : une synchronisation nocturne parcourt l'API GitLab et tient `projects` à jour. Elle ajoute les nouveaux projets, désactive ceux qui ont été archivés ou supprimés (sans effacer leur historique) et rafraîchit le nom, le chemin et la branche par défaut.

**Un projet personnel est exclu**, c'est-à-dire tout projet dont le namespace n'est pas un groupe. Le critère est donné par l'API GitLab elle-même : `namespace.kind == "user"`. C'est le seul critère fiable — pas le nom du chemin, qu'un groupe peut imiter. Sont également écartés à la synchronisation :

- les projets archivés (`archived: true`) ;
- les forks, sauf si le fork est lui-même dans un groupe suivi (`forked_from_project` renseigné et namespace utilisateur → exclu) ;
- les projets vides, sans branche par défaut (`default_branch: null`) : rien à mesurer ;
- les namespaces listés dans le réglage `excluded_namespaces` (bacs à sable, formations, archives).

Un projet exclu reste visible pour un admin, avec son motif d'exclusion affiché, et peut être réintégré à la main : la règle automatique ne doit pas empêcher un cas particulier légitime.

**Portes d'entrée.** Soit on suit des groupes racines entiers (réglage `tracked_namespaces`, mode nominal pour une plateforme ; `["*"]` suit tous les groupes racines de l'instance, relus à chaque synchronisation, si bien qu'un groupe racine créé après le déploiement entre de lui-même, sauf s'il est dans `excluded_namespaces`), soit un admin importe un groupe depuis l'interface avec un aperçu avant création. Dans les deux cas la liste résultante est la même collection.

**Ce que la synchronisation n'efface jamais** : les décisions de périmètre, les analyses passées, le niveau cible et les correspondances saisies à la main (clé SonarQube notamment, si elle ne suit pas la convention de nommage).

**Une synchronisation par instance.** Chaque instance du registre est parcourue séparément, avec son propre jeton et son propre quota : par groupe racine (`/groups/:id/projects?include_subgroups=true`), en pagination keyset de 100, sans requête par projet — une dizaine d'appels pour 1 000 projets. Ensuite, le hook système de chaque instance signale en continu les créations, renommages, transferts et suppressions (`project_create`, `project_rename`, `project_transfer`, `project_destroy`, et pour les groupes `group_create`, `group_rename`, `group_destroy`, puisqu'un groupe renommé ou supprimé déplace ou retire ses projets sans événement de projet) : la synchronisation nocturne ne fait plus que rattraper ce qui a pu être manqué. Les règles d'exclusion (personnels, archivés, vides, namespaces exclus) s'appliquent à l'identique sur chaque instance ; les namespaces suivis et exclus sont réglés par instance.

**SonarQube.** Chaque instance GitLab a son SonarQube (`sonarUrl` dans les values), et la clé de projet SonarQube se déduit du chemin GitLab selon la convention de la plateforme. La synchronisation remplit `sonar_key` ; un projet qui fait exception se corrige à la main sur sa fiche, et la synchronisation ne l'écrase plus ensuite.

## Moteur de collecte

**Une preuve est une fonction async déclarée dans un registre**, pas une ligne de code noyée dans un service. Signature unique :

```python
@check(
    id="gitlab.no_force_push",
    activity="a1b2...",            # uuid DSOMM
    source="gitlab",
    group="branch_protection",     # preuves équivalentes : une suffit
    depends_on="settings",         # "settings" | "commit" | "sonar" | "live" : ce qui invalide le résultat
    semi=False,                    # True = indice, pas preuve directe
    fallback=False,                # True = évaluée seulement si le groupe n'a rien conclu
)
async def no_force_push(ctx: Context) -> Outcome:
    branch = await ctx.protected_branch(ctx.branch)
    if branch is None:
        return Outcome.unknown("branche non protégée ou illisible")
    if branch.allow_force_push:
        return Outcome.fail("force push autorisé")
    return Outcome.ok("force push interdit", allow_force_push=False)
```

Ajouter une preuve = ajouter une fonction décorée, rien d'autre : ni migration, ni écran, ni route.

**Ce qui évite de refaire le travail.** Le champ `depends_on` dit de quoi dépend le résultat d'une preuve. Avant d'exécuter quoi que ce soit, le collecteur calcule l'empreinte du projet : SHA du dernier commit, hash des paramètres du projet (protections, approbations, variables, membres), identifiant de la dernière analyse SonarQube. Toute preuve dont la dépendance n'a pas bougé reprend son résultat précédent depuis `fingerprints`. Les 9 preuves de dépôt ne dépendent que du commit ; seules les preuves `live` (MR des 90 derniers jours, pipelines récents, vulnérabilités ouvertes) sont toujours réévaluées. Exception : une preuve de scanner CI dont le job déclaré n'a pas encore tourné reste « en attente » et est rejugée au même commit ; son nouveau résultat devient la référence de ce commit.

**Le contexte est chargé une fois par analyse, en lots.** `Context` expose des accesseurs async mémorisés. Les paramètres du projet, les branches protégées, les règles d'approbation et les variables sont lus par **une seule requête GraphQL** ; les MR, pipelines et vulnérabilités par deux ou trois appels paginés ; les types de rapports des 5 derniers pipelines par une requête à part, car un gros monorepo en liste des milliers par pipeline (si elle échoue, seules les preuves qui en ont besoin sont indéterminées) ; les fichiers du dépôt par l'arborescence puis les seuls fichiers utiles. Cible : **5 appels GitLab par analyse** en moyenne, 15 au pire, contre \~20 sans regroupement.

**La CI est nettoyée avant lecture** : `.gitlab-ci.yml` est récupéré fusionné, les commentaires sont retirés et les scanners désactivés par variable (`SAST_DISABLED: "true"`) ignorés. Quand c'est possible, on préfère la preuve d'exécution — un job réellement lancé et son artefact de rapport — au texte de la CI.

**Quatre statuts par preuve**, jamais trois : `pass`, `fail`, `unknown` (outil injoignable, droit manquant, donnée absente), `not_applicable`. Confondre `unknown` et `fail` fausse le score et fait perdre la confiance des équipes.

**Règles d'erreur.** Une preuve qui lève une exception vaut `unknown` et n'arrête pas l'analyse. Si la source elle-même est injoignable (GitLab en panne, jeton révoqué), l'analyse est marquée `failed` et le dernier résultat valide reste affiché : un score à zéro pour une mauvaise raison est pire que pas de score.

**Exécution et débit : un collecteur par instance.** Chaque instance GitLab a sa file ARQ (`collect:gl-prod`, `collect:gl-dev`…) et son déploiement `collector-<instance>`, qui ne dépile que cette file. Un collecteur traite jusqu'à 20 analyses en parallèle dans une seule boucle asyncio, avec un `httpx.AsyncClient` partagé (HTTP/2, pool de connexions) vers son instance uniquement.

**Le quota est par instance**, pas global : un seau à jetons dans Valkey par instance (`rate:gl-prod`), réglé sur la limite de son jeton de service (`rate_per_min` dans le registre). Si une instance a plusieurs réplicas de collecteur, ils consomment le même seau. Sur 429, le collecteur lit `Retry-After`, recule et redistribue.

Ce découpage donne trois garanties : une instance saturée ou en panne ne ralentit pas les autres ; un jeton révoqué ne fait échouer que les analyses de son instance ; une instance qu'on ajoute n'a aucun effet sur les autres. Le collecteur d'une instance appelle aussi le SonarQube de cette instance. Délai maximal de 5 minutes par analyse.

**Idée directrice** : une analyse ne doit jamais écrire dans GitLab. Le jeton de service est un jeton de lecture (`read_api`, `read_repository`).

## Ordonnancement : webhooks, rattrapage et branches

**Chaque nuit, tout le parc est revu ; en journée, ce qui bouge est réanalysé dans les 20 minutes.** Le partitionnement par instance rend la nuit complète possible : une instance de 1 000 projets coûte \~5 000 appels regroupés, soit \~8 min à 600 requêtes/min, et les instances avancent en parallèle chacune sur son quota. Les webhooks servent la fraîcheur, la réutilisation par empreinte épargne les instances GitLab.

**La référence reste la branche par défaut.** Le score affiché, les comparaisons, les tendances et les exports portent sur elle seule. Toute autre branche est une analyse d'appoint, conservée mais jamais prise pour la note du projet.

**Trois déclencheurs**, tous traités par le service `scheduler` :

| Déclencheur | Quand | Ce qu'il met en file |
| --- | --- | --- |
| Webhook GitLab | Push ou merge sur la branche par défaut, pipeline terminé, changement de paramètres du projet | Le projet concerné, dans la file de son instance, après 10 min de calme pour absorber une rafale de pushs |
| Revue nocturne | Chaque nuit à 01 h 00, instance par instance | Tous les projets actifs de l'instance dont l'empreinte n'a pas déjà été vérifiée dans la journée |
| Mainteneur, depuis la fiche projet | À la demande | Le projet et la branche choisis, priorité haute, dans la file de son instance |

Les webhooks sont reçus sur `POST /hooks/gitlab/{instance}` — une URL par instance, chacune avec son secret vérifié par `X-Gitlab-Token` — dédupliqués dans Valkey et jamais traités dans la requête : le `scheduler` répond 202 et met en file. Un webhook manqué n'est pas grave, la revue nocturne le compense.

**`next_due_at`** reste un réglage de secours : par défaut tous les projets sont dus chaque nuit, mais une instance contrainte en charge peut espacer ses projets dormants (hebdomadaire sans activité depuis 7 jours, mensuel au-delà de 6 mois). Les preuves `live` (MR et vulnérabilités ouvertes) vieillissent même sans commit : c'est la raison du plancher à 30 jours.

**Trois tâches planifiées** (cron ARQ, heures et fuseau réglables, `Europe/Paris` par défaut) : `sync_projects` à 00 h 30, `catch_up` à 01 h 00, `rollup_history` à 05 h 00. Un bilan est écrit chaque matin : analyses faites, réutilisées, en échec et leur cause, appels GitLab consommés.

**Analyse à la demande.** Sur la fiche projet, l'utilisateur choisit une branche dans la liste réelle du dépôt et lance. Règles :

- La branche doit exister dans GitLab au moment du lancement, sinon 422.
- Une seule analyse active par couple projet + branche ; un second lancement renvoie 409 et l'analyse en cours.
- Quota de 10 analyses à la demande par utilisateur et par heure.
- Le résultat porte un bandeau « branche `feat/x`, pas la référence du projet » et une comparaison en un clic avec la branche par défaut : c'est l'usage le plus utile avant une merge request.

## Historisation

Chaque analyse est conservée comme une photo datée : le commit, la branche, les 70 statuts et leurs messages, le score et qui l'a demandée. On doit pouvoir rouvrir l'état d'un projet six mois plus tard et montrer sur quoi la note reposait. Un document `runs` n'est jamais réécrit.

**Le volume impose de séparer ce qu'on garde longtemps de ce qu'on garde peu.** Avec \~30 000 projets revus chaque nuit, dont environ un tiers avec une empreinte nouvelle, garder les preuves brutes 90 jours coûterait \~45 Go. Un `run` sans preuve brute pèse \~3 Ko, et une analyse réutilisée ne stocke qu'un pointeur de \~300 octets vers l'analyse d'origine : \~13 Go par an pour tout le parc.

| Âge | Ce qui est gardé | Où |
| --- | --- | --- |
| 0 – 14 jours | Tout, preuves brutes comprises | `runs` + `run_evidence` (partitions journalières) |
| 14 jours – 2 ans | Statuts, messages, score, couverture | `runs` |
| Au-delà de 2 ans | Un point par mois et par projet : score, couverture, maturité par dimension | `history_monthly` |

Les seuils sont des réglages. Les analyses de branches autres que la branche par défaut sont supprimées à 30 jours : ce sont des vérifications avant merge, pas un historique. Une analyse réutilisée (empreinte identique) ne stocke aucune preuve brute : elle pointe l'analyse d'origine.

**Ce que l'historique sert à produire :**

1. **La courbe du score** d'un projet ; chaque point rouvre l'analyse correspondante.
2. **Le journal des changements** entre deux analyses : preuves gagnées, preuves perdues, et la valeur constatée qui a changé. C'est la vue qui répond à « qu'est-ce qui a cassé cette nuit ? ».
3. **La tendance** à 7 et 30 jours sur un périmètre, et la liste des projets en baisse. Deux scores ne se comparent que s'ils viennent du même catalogue de preuves : ajouter ou retirer une preuve ne fait ni progrès ni recul.
4. **La comparaison branche / référence**, avant une merge request.

**Deux garde-fous.** Un changement de périmètre (une preuve écartée) ne modifie pas les analyses passées : il change le score affiché à partir de sa date, et le journal d'audit garde la date du changement pour expliquer la marche d'escalier. Et un import d'une nouvelle version du référentiel DSOMM crée une nouvelle `referential_version` : les analyses gardent celle sous laquelle elles ont été faites.

## Score, statuts et cadrage du périmètre

**D'une preuve à une activité.** Les preuves d'une activité sont groupées : à l'intérieur d'un groupe, **une seule suffit** (`gitlab.protected_branch_no_push` OU `scorecard.branch_protection`) ; entre groupes, **toutes** doivent passer. Règles dérivées :

- Toutes les preuves décisives passent → `implemented`.
- Une partie passe, ou le prérequis DSOMM de l'activité manque → `partial`.
- Toutes échouent → `not_implemented`.
- Rien de concluant (sources indisponibles) → `unknown`.
- Une preuve d'applicabilité dit que ça ne s'applique pas → `not_applicable`.
- Activité écartée au cadrage → `out_of_scope`.

Si la preuve qui a tranché est un **indice** (`semi`), l'activité est marquée « à confirmer ». C'est une file de relecture, pas un statut : ni le score ni la couverture n'en dépendent.

**Score.** Sur les activités retenues, jusqu'au niveau cible du projet : `implemented` = 1 point, `partial` = 0,5, `not_applicable` et `out_of_scope` exclues du dénominateur. Le score est accompagné d'une **couverture** — la part d'activités réellement mesurées — et les deux s'affichent toujours ensemble : 40/100 avec 95 % de couverture et 40/100 avec 50 % ne se traitent pas pareil. Le score existe aussi par dimension DSOMM.

**Cadrage.** Une preuve ou une activité peut être écartée : elle disparaît du score, de la couverture et de la feuille de route, et n'est plus comptée comme un manque. Chaque décision porte un motif, un auteur et une date. Une décision prise pour l'organisation s'applique à tous les projets ; une décision projet la surcharge. Par défaut tout ce qui est dans les 53 preuves est retenu.

Les 174 preuves non retenues au départ restent dans le catalogue, écartées avec le motif « hors périmètre initial » ou « plateforme » : les réintégrer un jour est un clic, pas un développement.

**Et la marche à suivre.** Chaque preuve porte, en plus de son message, une action rédigée une fois pour toutes (« activer la protection de la branche par défaut », « publier un rapport CycloneDX dans les artefacts du pipeline ») et, quand il existe, le lien vers le composant CI ou la documentation maison. La feuille de route d'un projet, c'est la liste des activités retenues non en place, triée par niveau, prérequis satisfaits et utilité DSOMM.

## Vulnérabilités dans notre contexte : la politique et la cellule cyber

La politique automatique traite la masse ; la cellule cyber (rôle Keycloak `cert`) ajuste ce qu'elle ne peut pas savoir. Dans le produit, elle s'appelle « cellule cyber » ; CERT-FR désigne seulement le flux national. L'urgence et l'échéance n'ont qu'une définition, dans `periskope_db.vulns`, pour le registre, l'API et les alertes.

**Exploitation.** Une CVE est exploitée si elle est au catalogue KEV de la CISA ou dans une alerte CERT-FR (`vulnFeeds.certfrUrl`, miroir interne au format JSON du CERT-FR). Liée à une campagne de rançongiciel (KEV), elle passe en Immédiat même hors prod. L'EPSS retenu est le plus haut des 30 derniers jours : la réponse ne change pas tous les jours. Il n'y a qu'une échelle d'urgence, la réponse SSVC : elle fixe le délai, trie les listes, et c'est elle que comptent les indicateurs, l'alerte (« Immédiat ») et les preuves du registre ; à côté, la sévérité dit la gravité technique.

**Délai.** Il part de la date la plus récente entre la première détection, l'entrée dans KEV ou CERT-FR, le passage du seuil EPSS et la décision de la cellule qui baisse ou monte la réponse (l'équipe travaille au nouveau délai à partir du jour où il est décidé). Une CVE déjà au-dessus du seuil au premier relevé garde sa date de détection. Les listes, la fiche et l'export affichent la date calculée ainsi par le serveur (`deadline_at`), jamais la détection plus le délai : une CVE entrée dans KEV après sa détection aurait paru en retard trop tôt.

**Livrer de nouveau avec la faille ne remet pas le délai à zéro.** Dependency-Track a un projet par version et date une CVE de la version où il la trouve : une équipe qui livre chaque semaine n'aurait jamais été en retard. Le registre garde la première détection dans le projet, quelle que soit la version, et c'est d'elle que part le délai.

**Une correction qui tient.** Une CVE est corrigée quand elle n'est plus dans aucune version qui tourne. Si elle revient dans le même projet dans les sept jours, ce n'était pas une correction (une version lue avant que ses CVE soient trouvées, un scan absent une nuit) : sa ligne du registre reprend, avec sa première date et son échéance, et elle ne compte pas comme corrigée. Une CVE qui sort des listes parce que le risque est accepté, ou qu'elle est déclarée non concernée, alors que la version qui tourne la porte encore n'est pas corrigée non plus : le registre le note à la fermeture (`vuln_ledger.fixed`).

**Le registre** (`vuln_ledger`) a une ligne par CVE et par projet : première détection, depuis quand elle a son urgence, échéance, titre, sévérité, exploitée ou non, puis sa fermeture et si c'était une correction. Il est repris après chaque analyse, chaque lecture de Dependency-Track ou des flux et chaque décision de la cellule cyber, et toutes les 5 minutes ; il n'écrit que ce qui change. Les listes, le tableau de bord, le rapport et le suivi comptent ses lignes au lieu de rejuger chaque CVE à chaque lecture : ils donnent les mêmes chiffres, et vite (10 000 projets, 200 000 CVE ouvertes : la liste passe de 14 s à 0,2 s). Seules la fiche d'une CVE et la prévision d'une décision ou d'un profil, avant de l'enregistrer, recalculent à la lecture.

**Suivre.** La vue « Suivi » de la page Vulnérabilités sert à qui répond des CVE d'un périmètre. Elle dit en une phrase ce qui est arrivé, ce qui a été corrigé et ce qui reste en 30 jours ; puis quatre chiffres : à corriger tout de suite, hors délai (et depuis quand la plus ancienne), urgentes sans responsable, corrigées à temps sur 90 jours pour une cible de 90 % ; puis mois par mois ; puis par workspace, par équipe et jusqu'au projet, les chiffres des équipes s'additionnant à celui du niveau. Une CVE encore ouverte après son échéance compte comme manquée dans « à temps » : un retard ne donne jamais 100 %. Aucune évolution n'est affichée avant un mois de suivi. La vue dit ce que ses chiffres ne voient pas : projets dont les CVE ne sont pas connues, briques livrées sans SBOM, risques acceptés dont la date est passée, source plus à jour. Elle s'imprime ; le menu la rouvre pour qui l'a ouverte en dernier.

**Qui s'en occupe.** Le collecteur relit chaque heure, avec le jeton de service, les issues ouvertes depuis Periskope : ouverte ou fermée, personnes assignées, merge requests liées. « À relancer » donne pour chaque CVE Immédiat ou hors délai : personne (aucune issue, ou une issue que nul n'a prise), prise en charge, merge request en cours, ou issue fermée trop tôt, quand la version qui tourne porte toujours la CVE. Une issue confidentielle que le jeton ne voit pas (il faut être Reporter du projet) s'affiche ouverte, sans responsable connu, et n'entre pas dans « sans responsable ».

**Le registre exporté** (`GET /tracking/register.csv`) est la pièce à remettre à un auditeur : toutes les CVE suivies du périmètre, ouvertes ou fermées, avec leurs dates, leur échéance, leur sévérité, leur issue et son responsable.

**Où est utilisé ce composant ?** Le jour où une faille est annoncée, avant même qu'une CVE existe, la vue « Composants » (et la recherche de l'en-tête) donne les projets et les versions en service qui contiennent un composant, d'après les SBOM que Dependency-Track garde. Trois réponses, jamais confondues : oui, non (aucune des versions lues), ou on ne sait pas. Une absence est toujours donnée avec le nombre de projets sans SBOM lu.

**Peut-on livrer cette version ?** La vue « Versions » répond pour chaque version livrée : oui si aucune CVE n'est à corriger tout de suite, aucune n'a dépassé son échéance, aucun risque accepté n'a sa date passée et si chaque brique a un SBOM ; sinon, ce qui l'empêche. Une version qui contient des briques hors de ce que le lecteur voit, ou du périmètre choisi, n'est jamais dite prête : l'écran le dit. C'est un avis tiré de la politique et des décisions de la cellule cyber, pas un blocage : Periskope n'arrête aucune livraison.

**Alertes** (webhook entrant, Mattermost). Une CVE qui passe en Immédiat, nouvelle ou connue de longue date et exploitée depuis ; une CVE Immédiat qui dépasse son échéance, avec qui la tient ; un message par CVE quel que soit le nombre de projets, un seul au-delà de dix CVE d'un coup. Le lundi à 8 h, le point de la semaine : ce qui est ouvert, hors délai, corrigé, sans responsable, et les trois équipes les plus en retard. S'y ajoutent la baisse de score, une source de CVE qui n'est plus à jour, les analyses de la nuit en échec et un jeton refusé.

**Ce qui n'a pas été lu n'est pas une bonne nouvelle.** Un Dependency-Track configuré qui n'a encore rien transmis rend ses preuves « indéterminée », et les pages qui le lisent disent « n'a encore rien transmis » (ou depuis quand il n'a pas été lu) au lieu d'afficher des zéros verts. La fiche d'une CVE dit quand le flux KEV ou CERT-FR n'est pas configuré.

**Le score reçu.** Periskope garde le vecteur CVSS de chaque source que Dependency-Track rapproche (NVD, GitHub, OSV) et retient le plus haut. Deux sources à 2 points ou plus l'une de l'autre : la CVE est « score contestée », dans la file de la cellule cyber, qui peut **retenir une source** : son vecteur devient la base dans les projets que couvre la décision, puis le profil et la politique s'appliquent ; la décision se lève si une source revoit son vecteur. Une CVE rejetée par son CNA est ignorée. Une dépendance de build ou de test (portée CycloneDX `optional` ou `excluded`) descend d'un cran.

**La fiche d'une CVE.** Elle s'ouvre sur l'essentiel : l'urgence, les versions ouvertes en service, les projets touchés, l'échéance et la mise à jour. Vient aussitôt « Corriger », avec ses commandes (voir « Mises à jour à faire ») ; puis les projets et leur réponse, où elle tourne (une ligne par brique, les versions hors service repliées), la fiche NVD que Dependency-Track garde dans son propre miroir (description, faiblesses CWE, dates, références), lue après chaque synchronisation, donc sans Internet, la menace et ses scores, les décisions, le formulaire de la cellule cyber (replié, ouvert depuis « À arbitrer ») et l'historique. `vulnFeeds.nvdLink: false` retire le lien vers nvd.nist.gov, mort sans Internet ; `vulnFeeds.lookupUrl` ne change que la cible du lien d'une CVE : Vulnerability-Lookup n'est plus lu.

**Profils d'environnement.** Un profil décrit un type d'environnement une fois : exposition (Internet, réseau interne, poste isolé), accès derrière le SSO, données traitées, criticité métier. Il s'affecte à un groupe GitLab (valable pour ses sous-groupes et ses projets) ou à un projet (qui l'emporte). Ce qui n'en a pas prend le profil par défaut, prudent (Internet, sans SSO, données sensibles, criticité haute) : rien d'oublié n'est sous-évalué. Periskope recalcule le score CVSS environnemental de chaque CVE (formule FIRST, bibliothèque `cvss`, CVSS 3.x et 4.0) : réseau interne → `MAV:A`, poste isolé → `MAV:L`, SSO → `MPR:L`, données → `CR`, criticité → `IR` et `AR`. La sévérité recalculée est celle affichée, et le vecteur modifié alimente SSVC : une faille sur un service interne n'est plus « attaquable par le réseau sans privilège ». Modifier un profil recalcule toutes les applications qui l'utilisent ; l'écran montre avant l'enregistrement combien de CVE baissent ou montent. Chaque changement porte une raison et part au journal d'audit ; un profil non revu depuis un an est signalé.

**Décisions de la cellule cyber.** Sur une CVE ouverte dans au moins un projet de la portée, pour toute l'organisation, une instance, un groupe ou un projet (la plus précise l'emporte, puis la plus récente ; une nouvelle décision remplace celle de la même portée) : baisser ou monter la réponse (par rapport à la politique), déclarer non concerné, confirmer la politique, ou retenir une source. Une raison au moins, tirée des justifications VEX pour baisser (absent à l'exécution, code jamais appelé, fonction désactivée, entrée inatteignable, protection en place à nommer) ou du contexte pour monter. Durée de 1 à 365 jours. Une CVE exploitée qui tourne en prod ne descend jamais sous Hors cycle, sauf « non concerné ». Chaque décision garde ce qui était connu ce jour-là (KEV, CERT-FR, EPSS, CVSS) : une entrée dans KEV ou CERT-FR, un EPSS qui passe le seuil ou un CVSS revu à la hausse la lève d'elle-même. Un Maintainer GitLab propose pour son groupe ou son projet ; la cellule valide ou refuse avec un motif, que l'équipe lit (quatre yeux). Une décision pour l'organisation ou une instance, commentaire compris, est lue par toutes les équipes.

**File « À arbitrer ».** Nouvelles exploitations touchant le parc (15 jours) et scores contestés, tant qu'un projet touché n'est couvert par aucune décision ni proposition ; propositions des équipes ; décisions levées ou expirées (30 jours), jusqu'à une nouvelle décision sur la même portée ; décisions qui expirent sous 15 jours. Le compteur du menu compte les CVE, pas les lignes. Le reste suit la politique sans intervention.

## API REST

FastAPI, préfixe `/api/v1`, JSON uniquement, authentification Bearer Keycloak sur tout sauf `/api/v1/health` et la réception des webhooks. Schéma OpenAPI généré depuis les modèles Pydantic, servi sur `/api/v1/openapi.json` (et sa page sur `/api/v1/docs`) seulement si la valeur `api.docs` du chart est vraie : la carte des routes n'est pas publique par défaut. Un paramètre de requête que la route ne déclare pas est refusé (422) : un filtre mal orthographié n'élargit jamais la réponse en silence. Une valeur que PostgreSQL refuse (octet nul, entier au-delà de 64 bits, curseur d'un autre tri) est une erreur du client (422 ou 400), jamais un 500. Les listes lisent `project_state`, jamais `runs` : le portefeuille de 30 000 projets se pagine sur un index, il ne se calcule pas. Le tableau donne les routes principales ; la carte complète est le schéma OpenAPI.

| Méthode et route | Rôle | Ce qu'elle fait |
| --- | --- | --- |
| `GET /me` | tous | Identité, rôles, instances et namespaces visibles |
| `GET /instances` | tous | Instances GitLab visibles, avec leur état (dernière synchronisation, file, erreurs). Lecture seule : les instances se déclarent dans les values Helm |
| `GET /projects` | tous | Projets du périmètre, toutes instances. Filtres `instance`, `namespace`, `q`, `below_target`, `failed`, `stale` ; tri `score`, `name`, `last_run` |
| `GET /projects/{instance}/{path}` | tous | Fiche projet, chemin GitLab encodé (`gl-prod/groupe%2Fprojet`) |
| `PATCH /projects/{instance}/{path}` | maintainer | `target_level`, `sonar_key`, `enabled` |
| `GET /projects/{instance}/{path}/branches` | tous | Branches du dépôt, pour le sélecteur |
| `POST /projects/{instance}/{path}/runs` | maintainer | Lance une analyse. Corps : `{branch?}`. 202 + identifiant, 409 si déjà en cours, 422 si branche inconnue |
| `GET /projects/{instance}/{path}/runs` | tous | Historique, filtres `branch`, `status`, `since` ; pagination par curseur |
| `GET /runs/{id}` | tous | Analyse complète : 70 résultats, messages, preuves brutes si encore conservées |
| `GET /runs/{id}/diff?against={id}` | tous | Changements entre deux analyses |
| `DELETE /runs/{id}` | admin | Annule une analyse en file ou en cours |
| `GET /checks` | tous | Catalogue des preuves avec leur décision de périmètre |
| `GET /activities` | tous | Référentiel DSOMM importé |
| `GET /scope` | tous | Périmètre effectif, `?instance` et `?project` pour la vue surchargée |
| `PUT` / `DELETE /scope/{target_id}` | admin / maintainer | Retient, écarte ou retire la décision. Corps : `{decision, reason, instance?, project?}` |
| `GET /roadmap` | tous | Activités retenues non en place, avec la marche à suivre |
| `GET /groups/overview` | tous | Une carte par enfant du niveau : les workspaces, puis les groupes d'un workspace (`?instance`), puis les sous-groupes (`?namespace`) : score, projets mesurés et non mesurés, vulnérabilités Immédiat et hors délai, socle à compléter. Mêmes définitions que le résumé : les cartes s'additionnent au total du niveau |
| `GET /vulnerabilities` | tous | CVE ouvertes du périmètre, une ligne par CVE, avec son échéance calculée (`deadline_at`). Filtres `instance`, `namespace`, `environment`, `q`, `severity`, `response`, `late` (hors délai), `kev` (exploitées), `contested`, `project` |
| `GET /tracking` ; `GET /tracking/urgent` ; `GET /tracking/register.csv` | tous | Le suivi du périmètre et de chacun de ses enfants (ouvertes, Immédiat, hors délai, arrivées, corrigées, à temps, qui s'en occupe) ; les CVE à relancer (filtres `who`, `late`) ; le registre en CSV |
| `GET /indicators` | tous | Mois par mois : arrivées, corrigées, ouvertes et hors délai en fin de mois, temps de correction ; aucun mois avant le premier suivi |
| `GET /dt/components?q=` ; `GET /dt/versions` | tous | Où un composant est utilisé, et combien de projets n'ont pas de SBOM lu ; les versions livrées et ce qui empêche de les livrer |
| `GET /stats/trend` | tous | Série de scores par instance, namespace et période |
| `POST /admin/instances/{instance}/sync` | admin | Relance la synchronisation d'une instance |
| `POST /admin/instances/{instance}/analyse` | admin | Met en file une analyse de chaque projet suivi de l'instance (branche par défaut) |
| `GET` / `PUT /admin/settings` | admin | Réglages à chaud (heures, seuils) |
| `GET /cves/{key}/context` | tous | Une CVE dans le périmètre : menace (KEV, CERT-FR, EPSS), score de chaque source, score environnemental et réponse de chaque projet, décisions |
| `POST /cves/{key}/decisions` | cert, admin ; maintainer propose | Décision de la cellule cyber, ou proposition d'un Maintainer pour son groupe ou son projet |
| `POST /decisions/{id}/accept`, `/refuse`, `/extend` ; `DELETE /decisions/{id}` | cert, admin | Valide ou refuse une proposition (avec motif), prolonge, retire (une équipe retire sa propre proposition) |
| `GET /cert/queue` ; `GET /cert/summary` | cert, admin, auditor ; tous | La file « À arbitrer » ; les décisions en vigueur qui touchent le périmètre du lecteur, par sens |
| `GET /profiles`, `GET /profiles/{id}/history` ; `POST /profiles`, `PUT` / `DELETE /profiles/{id}` | cert, admin, auditor ; cert, admin | Profils d'environnement |
| `GET /admin/audit` | admin, auditor, cert | Journal d'audit |
| `PUT /profile-assignments` ; `POST /profiles/preview` | cert, admin | Affecte un profil à un groupe ou un projet ; effet d'un changement avant de l'enregistrer |
| `POST /hooks/gitlab/{instance}` | GitLab (secret) | Reçoit push, merge, pipeline et hooks système ; répond 202 et met en file, sur le service `scheduler` |
| `GET /health` | public | État de l'API, de PostgreSQL, de Valkey et des collecteurs, instance par instance |

**Conventions.** Pagination par curseur (`?cursor=`, 50 éléments par défaut, 200 au maximum), dates en ISO 8601 UTC, erreurs en RFC 7807 (`{type, title, status, detail}`). Une ressource hors périmètre renvoie 404. Les écritures acceptent un en-tête `Idempotency-Key` pour que le re-clic d'un navigateur ne lance pas deux analyses.

**Pourquoi l'instance et le chemin GitLab dans l'URL plutôt qu'un identifiant** : les adresses sont lisibles et partageables en réunion (`/projects/gl-prod/plateforme/equipe/api`), elles correspondent à ce que les équipes connaissent déjà, et deux projets de même chemin sur deux instances ne se confondent pas.

## Frontend React

React 18 + TypeScript + Vite, routage `react-router`, données via TanStack Query (cache, invalidation, re-fetch pendant une analyse), `oidc-client-ts` pour le PKCE Keycloak. Pas de Redux : l'état utile est celui du serveur.

**Les écrans** (état de la 1.19) :

1. **Tableau de bord** (`/`) — d'abord une vue d'ensemble : une carte par workspace, la plus urgente d'abord (CVE Immédiat, puis hors délai, puis score) ; un clic descend d'un niveau (groupes, sous-groupes) où la même vue recommence, et les projets propres d'un groupe s'ouvrent dans l'inventaire. Puis trois onglets : *Mesure* (les chiffres clés, « À corriger maintenant » : les trois mises à jour les plus urgentes avec leurs commandes, « Travail à faire », chaque ligne ouvrant la liste qu'elle compte, puis les cartes, le radar, la répartition, la tendance et « À surveiller »), *Inventaire* (les projets, avec leurs CVE urgentes) et *Analyse* (« Correctifs mutualisés » : les pratiques manquantes groupées par le correctif commun qui les ferme ; la carte de chaleur namespace × dimension ; le tableau « Pratiques à compléter », niveau 1 d'abord). Un périmètre dont aucune vulnérabilité n'a été lue affiche « CVE non mesurées », jamais « aucune CVE urgente ». Recherche, filtres dans l'URL, pagination côté serveur. À la première visite, « Par où commencer » : trois étapes tirées des chiffres du périmètre, masquables, rouvertes depuis le titre.
2. **Fiche projet** (`/p/<instance>/<chemin>`) — score, couverture et date de la dernière analyse en tête, sélecteur de branche et lancement ; onglets *À faire* (ouvert en premier : les CVE à corriger, puis trois pratiques pour commencer et le plan, chacune avec sa raison d'être et « Corriger dans GitLab » quand la correction existe), *Pratiques* (le radar, puis chaque pratique dépliable sur ses preuves, leur résultat et la marche à suivre), *Vulnérabilités* (les mises à jour, puis les CVE du projet, la plus urgente d'abord, avec l'échéance, et celles corrigées depuis 30 jours), *Historique* (la courbe, les analyses et les branches) et *Cadrage* (Maintainer) ; un onglet sans contenu n'apparaît pas. En tête, ce que la dernière analyse a changé.
3. **Analyse et comparaison** (`/r/<id>`) — une analyse, ou deux côte à côte : gagné, perdu, inchangé.
4. **Vulnérabilités** (`/vulnerabilites`) — « À corriger », les mises à jour à faire, copiables en liste de tâches ; « Suivi », où en est le périmètre, équipe par équipe, et qui relancer ; « Par CVE », filtrable par réponse, hors délai, exploitées (KEV), sa synthèse repliée au-dessus ; « Par projet » ; « Versions », peut-on livrer ; « Composants », où l'un d'eux est utilisé ; « Exceptions » ; la fiche de suivi d'une CVE (`/vulnerabilites/cve/<clé>`).
5. **À arbitrer** (`/arbitrer`, cellule cyber) et **Profils d'exposition** (`/admin/profils`).
6. **Rapport** (`/rapport`) — le périmètre, les chiffres du suivi, les mois et les équipes, imprimable ; exports CSV, dont le registre des CVE.
7. **Cadrage** (`/cadrage`) — le catalogue des preuves et des activités avec Retenu / Écarté, le motif, la décision en masse après filtrage (confirmée), la décision héritée ; une décision pour tous les workspaces ou un seul se retire depuis l'écran.
8. **Journal** (`/journal`) — le journal d'audit, en mots.
9. **Glossaire** (`/glossaire`) — 59 termes en cinq thèmes, recherche sans accents, une ancre par terme.
10. **Administration** (`/admin`, admin) — par workspace, les outils reliés et l'état de leur clé ; réglages, synchronisation, file, projets exclus.
11. **Connexion** — redirection Keycloak, rien d'autre.

Chaque page s'ouvre sur un bandeau texturé (le sonar du fond de page) ; la fiche d'une CVE, sur un bloc qui donne l'urgence, les projets, l'échéance et la version qui corrige. La recherche de l'en-tête (`/`) mène à un projet, à une CVE ou à « où est utilisé » un composant ; le retour du navigateur rend la ligne qu'on venait de quitter.

**Règles d'interface :**

- Une analyse en cours affiche un état vivant (file → en cours → terminée) par sondage toutes les 3 secondes, ralenti à 10 secondes après 2 minutes. Pas de WebSocket au lot 1.
- `unknown` ne s'affiche jamais comme un échec : icône et couleur distinctes, et la raison en clair (« SonarQube non configuré pour ce projet »).
- Un bouton d'écriture n'existe pas pour un `viewer` : il est absent, pas grisé.
- Thème clair et sombre, interface utilisable dès 360 px de large, contrastes AA, tableaux navigables au clavier avec `aria-sort`.
- Tout est en français, y compris les messages d'erreur ; les noms des activités DSOMM restent en anglais, c'est leur identifiant commun.

## Exploitation

**Tout est déclaré en code, rien ne se configure à la main.** Le déploiement complet — services, collecteurs, mise à l'échelle, secrets, webhooks — sort d'un chart Helm versionné dans le dépôt de l'outil. Ajouter une instance GitLab, changer un quota ou monter de version passe par une merge request sur les values, jamais par l'interface d'administration ni par `kubectl`.

**Le chart `periskope`** génère, à partir de ses values :

| Ressource | Une par | Rôle |
| --- | --- | --- |
| `Deployment` `api` et `scheduler` | outil | Services Python, même image, rôle choisi par le point d'entrée |
| `Deployment` `collector-<instance>` | instance GitLab | Collecteur dédié, `PERISKOPE_INSTANCE` fixé, jeton monté en fichier |
| `ScaledObject` KEDA | instance GitLab | 0, 1 ou 2 réplicas selon la profondeur de sa file |
| Claim Crossplane du jeton de service | instance GitLab | Crée le jeton de lecture et l'écrit dans un `Secret` |
| Claim Crossplane du webhook | instance GitLab | Pose le hook système vers `/hooks/gitlab/<instance>` avec son secret |
| `ConfigMap` `instances` | outil | Registre des instances, lu par les services au démarrage |
| `Ingress`, `NetworkPolicy`, `PodDisruptionBudget`, `ServiceMonitor` | outil | Exposition, cloisonnement réseau, disponibilité, supervision |
| `Cluster` CloudNativePG | outil | PostgreSQL 16 en 2 instances (primaire + réplica), sauvegarde continue vers le stockage objet, secret de connexion généré |
| Valkey | outil | Files, seaux à jetons, déduplication des webhooks, verrou du scheduler ; sans persistance, tout se reconstruit depuis la base |
| Client OIDC Keycloak | outil | Déclaré par une ressource de l'opérateur Keycloak du cluster ; aucun client créé à la main |

Extrait des values :

```yaml
image:
  repository: registry.interne/periskope
  tag: 1.4.0
instances:
  - slug: gl-prod
    url: https://gitlab-prod.interne
    ratePerMin: 600
    trackedNamespaces: [plateforme, metiers]
    excludedNamespaces: [sandbox]
    sonarUrl: https://sonar-prod.interne
    collector: { minReplicas: 1, maxReplicas: 2, concurrency: 20 }
  - slug: gl-dev
    url: https://gitlab-dev.interne
    ratePerMin: 300
    trackedNamespaces: [plateforme]
    collector: { minReplicas: 0, maxReplicas: 1 }
```

**Le registre des instances devient le reflet des values.** `gitlab_instances` est réécrit à chaque démarrage depuis la `ConfigMap` ; l'administration l'affiche en lecture seule. Ce qui reste modifiable dans l'outil, ce sont les décisions métier — cadrage, niveau cible, clé SonarQube d'un projet — pas l'infrastructure.

**Livraison par la CI.** Le chart est déployé par le pipeline du dépôt Periskope avec le component Helm de la plateforme : un job par environnement, des values par environnement versionnées dans le dépôt, `helm upgrade --install --atomic` pour qu'un déploiement raté revienne seul à la version précédente. Les migrations Alembic tournent dans un `Job` en hook Helm `pre-upgrade` : le schéma est à jour avant que la nouvelle version de l'API démarre.

**Structure du chart** (`chart/periskope/` dans le monorepo) :

```
chart/periskope/
├── Chart.yaml                  version du chart = version de l'application
├── values.yaml                 valeurs par défaut
├── values.schema.json          validation : slug, url, ratePerMin, réplicas…
├── templates/
│   ├── _helpers.tpl
│   ├── configmap-instances.yaml       registre des instances (reflet des values)
│   ├── api/                           deployment, service, ingress, pdb
│   ├── scheduler/                     deployment, service (réception des webhooks)
│   ├── frontend/                      deployment, service
│   ├── collector/
│   │   ├── deployment.yaml            une boucle sur .Values.instances
│   │   └── scaledobject.yaml          une règle KEDA par instance
│   ├── crossplane/
│   │   ├── gitlab-token.yaml          un claim par instance → Secret gitlab-token-<slug>
│   │   └── system-hook.yaml           un claim par instance → Secret gitlab-webhook-<slug>
│   ├── database/
│   │   ├── cnpg-cluster.yaml          Cluster CloudNativePG (primaire + réplica)
│   │   └── scheduled-backup.yaml
│   ├── valkey/                        deployment + service, sans persistance
│   ├── keycloak/client.yaml           ressource de l'opérateur Keycloak
│   ├── jobs/migrate.yaml              Alembic en hook pre-upgrade
│   ├── networkpolicy.yaml
│   └── servicemonitor.yaml
└── tests/                             helm-unittest
    └── collector_test.yaml            2 instances → 2 Deployments, 2 ScaledObjects, 2 claims
```

Valkey n'est pas un sous-chart externe : un Deployment d'une vingtaine de lignes suffit puisqu'il n'y a rien à persister, et ça évite une dépendance de plus à miroiter.

**CI du chart**, dans le pipeline du monorepo :

| Job | Quand | Ce qu'il vérifie ou produit |
| --- | --- | --- |
| `chart:lint` | chaque MR qui touche `chart/` | `helm lint`, validation des values par le schéma |
| `chart:render` | chaque MR | `helm template` passé à kubeconform, avec les schémas des CRD KEDA, CloudNativePG, Crossplane et Keycloak |
| `chart:unittest` | chaque MR | helm-unittest : la boucle sur les instances génère un collecteur, une règle KEDA et deux claims par instance |
| `chart:publish` | sur tag | `helm package` puis `helm push` en OCI dans le registre interne, à la même version que les images |

**Déploiement**, dans le projet `periskope-deploy` :

```
periskope-deploy/
├── values/
│   ├── common.yaml        Keycloak, sauvegardes, ressources
│   ├── dev.yaml           instances GitLab de dev, version épinglée
│   └── prod.yaml          instances GitLab de prod, version épinglée
└── .gitlab-ci.yml         component Helm : deploy:dev automatique, deploy:prod manuel
```

Le component lance `helm upgrade --install --atomic` sur le chart OCI publié par le monorepo, avec `common.yaml` plus le fichier de l'environnement. Monter de version ou ajouter une instance GitLab, c'est une ligne ou un bloc dans `prod.yaml`.

**Prérequis hors Periskope : les compositions Crossplane.** Le chart crée des *claims* (un jeton GitLab, un hook système). Ils ne fonctionnent que si la plateforme a déjà la définition et la composition correspondantes (XRD + Composition) qui, avec le provider GitLab, créent un jeton de lecture d'instance et un hook système et écrivent leur secret dans le namespace de Periskope. Elles appartiennent au dépôt Crossplane de la plateforme, pas à Periskope.

**Mise à l'échelle par instance.** Chaque `collector-<instance>` a sa règle **KEDA** sur la profondeur de **sa** file : 1 réplica en temps normal, 2 quand la file dépasse 200 analyses (revue nocturne, première analyse d'une instance), jamais plus — au-delà, c'est le quota de l'instance qui limite, pas le nombre de collecteurs. Le passage à zéro réplica est possible pour une instance peu active, au prix de \~30 s de démarrage sur le premier webhook. `scheduler` tourne en une seule instance active (verrou Valkey) pour qu'une tâche planifiée ne parte pas deux fois.

**Les secrets GitLab sont fournis par Crossplane.** Pour chaque instance, le chart déclare des claims qui s'appuient sur le provider GitLab de la plateforme, avec un `ProviderConfig` par instance :

1. Crossplane crée le jeton de service de l'instance, capable de lire tous ses projets, en lecture seule (`read_api`, `read_repository`) avec une date d'expiration, et écrit sa valeur dans un `Secret` du namespace de l'outil : `gitlab-token-<instance>`.
2. Le même mécanisme pose le hook système de l'instance vers `/hooks/gitlab/<instance>`, avec un secret aléatoire écrit dans `gitlab-webhook-<instance>`.
3. Le collecteur de l'instance monte `gitlab-token-<instance>` **en fichier**, pas en variable d'environnement, et le relit à chaque réponse 401 et toutes les 5 minutes. Le `scheduler` monte les secrets de webhook de toutes les instances.

La rotation devient un non-événement : Crossplane renouvelle le jeton avant son expiration, Kubernetes met à jour le fichier monté, le collecteur le relit sans redémarrer. Personne ne copie de jeton : il n'est ni dans Git, ni dans les values, ni dans la base. Un jeton absent ou révoqué fait échouer les analyses de **son** instance avec un message explicite, jamais un score de zéro. Le jeton SonarQube suit le même chemin si un provider existe pour lui, sinon un `Secret` géré par la plateforme.

**Variables d'environnement restantes**, toutes injectées par le chart, préfixe `PERISKOPE_` :

| Variable | Rôle |
| --- | --- |
| `PERISKOPE_DATABASE_URL`, `PERISKOPE_VALKEY_URL` | Stockage, files et cache, lus depuis le secret généré par CloudNativePG et celui de Valkey |
| `PERISKOPE_INSTANCE` | Pour un collecteur : le slug de l'instance qu'il sert |
| `PERISKOPE_DT_INSTANCE` | Le workspace auquel appartient le Dependency-Track global (`dependencyTrack.instance`), lu aussi par le job de migration |
| `PERISKOPE_SECRETS_DIR` | Répertoire des secrets montés (`/var/run/secrets/periskope`) |
| `PERISKOPE_OIDC_ISSUER`, `PERISKOPE_OIDC_AUDIENCE`, `PERISKOPE_OIDC_CLIENT_ID` | Keycloak |
| `PERISKOPE_COLLECTOR_CONCURRENCY` | Analyses simultanées par collecteur |
| `PERISKOPE_TIMEZONE` | Fuseau des tâches planifiées |

**Journalisation** en JSON sur la sortie standard (`structlog`), un identifiant de corrélation par analyse, jamais de jeton ni de contenu de fichier dans les journaux.

**Supervision.** OpenTelemetry pour les traces, métriques Prometheus pour le reste : profondeur de file par priorité, analyses par statut et par déclencheur, part d'analyses réutilisées, appels GitLab par minute et taux de 429 par instance, âge du plus vieux `next_due_at` dépassé. Trois alertes dès le départ : rattrapage non terminé à 6 h, plus de 10 % d'analyses en échec sur une heure, aucun webhook reçu d'une instance depuis 30 minutes en journée (signe qu'un hook GitLab est cassé).

**Sauvegarde** : CloudNativePG archive les WAL en continu et fait une sauvegarde de base quotidienne vers le stockage objet de la plateforme, ce qui permet une restauration à un instant donné. Restauration testée avant la mise en service. Valkey n'a rien à sauvegarder : la file se reconstruit depuis `next_due_at`.

## Exigences non fonctionnelles

**Volumétrie visée** : plusieurs instances GitLab, jusqu'à \~1 000 projets chacune, plusieurs dizaines de milliers au total. Le dimensionnement se fait **instance par instance**, sur son quota : les instances avancent en parallèle, donc la durée d'une nuit est celle de l'instance la plus lente, pas la somme.

| Scénario, pour une instance de 1 000 projets | Appels GitLab | Durée à 600 req/min |
| --- | --- | --- |
| Revue complète sans regroupement (\~20 appels par analyse) | \~20 000 | \~33 min |
| Revue complète regroupée (\~5 appels par analyse) | \~5 000 | \~8 min |
| Revue nocturne avec réutilisation des empreintes inchangées | \~3 000 | \~5 min |
| Première analyse d'une instance qu'on vient d'ajouter | \~5 000 | \~8 min |

Un collecteur et 20 analyses simultanées suffisent largement à tenir ces chiffres ; le second réplica n'est là que pour absorber un pic sans retarder les analyses à la demande.

**Performance attendue :**

| Mesure | Cible |
| --- | --- |
| Durée d'une analyse d'un projet | < 30 s en médiane, < 5 min au pire |
| Analyse à la demande, du clic au résultat | < 1 min hors file pleine (priorité haute) |
| Délai entre un merge et la mise à jour du score | < 20 min en journée |
| Page du portefeuille (50 lignes, toutes instances) | < 300 ms côté API |
| Listes de CVE, 10 000 projets et 200 000 CVE ouvertes | < 300 ms ; tableau de bord et suivi < 1,5 s |
| Ouverture d'une analyse complète | < 1 s |
| Appels GitLab par analyse | 5 en moyenne, ≤ 15, taux de 429 sous 1 % |
| Part d'analyses réutilisées (empreinte inchangée) | > 50 % sur le rattrapage |

**Sécurité — l'outil doit tenir ses propres exigences.** Il sera évalué par lui-même, c'est le meilleur test. Points fermes :

- Jeton de service en lecture seule sur toutes les sources ; le jeton GitLab d'une personne, obtenu par OAuth pour « Corriger dans GitLab », n'est gardé que chiffré et jusqu'à son expiration (pas de jeton de rafraîchissement) ; le jeton de service n'apparaît ni dans les journaux, ni dans les réponses d'API, ni dans les preuves brutes.
- Validation stricte des jetons Keycloak, `aud` obligatoire en production.
- Filtre de périmètre dans la couche de données, testé par des tests automatisés dédiés : c'est le risque principal d'une application multi-équipes.
- Pas d'exécution de code provenant d'un dépôt analysé. Les fichiers sont lus et parcourus (YAML en mode sûr), jamais exécutés ; taille lue plafonnée.
- Dépendances à jour, SBOM publié, image non root, et la CI de l'outil porte les scanners qu'il vérifie chez les autres.

**Qualité** : couverture de tests ≥ 70 % sur le moteur de preuves, chaque preuve ayant au moins un test « passe », un test « échoue » et un test « indéterminé » sur des réponses d'API enregistrées. Le but est qu'on puisse ajouter une preuve sans craindre d'en casser une autre.

**Accessibilité** : WCAG 2.1 AA sur les écrans principaux, navigation clavier complète.

## Plan de livraison

Trois lots. Chacun se termine par quelque chose qu'on peut montrer à une équipe.

**Lot 1 — mesurer un projet** (socle)

- [ ] Dépôt, paquet `core`, image unique pour `api` / `scheduler` / `collector`, workspace uv et contrats import-linter, CI de l'outil, chart Helm et claims Crossplane du jeton et du webhook par instance, projet periskope-deploy
- [ ] SSO Keycloak de bout en bout et filtre de périmètre dans la couche de données
- [ ] Synchronisation GitLab par groupe racine, exclusion des projets personnels, archivés et vides
- [ ] Moteur de preuves async, contexte GraphQL regroupé, les 31 preuves GitLab API et les 9 preuves dépôt
- [ ] Registre des instances GitLab, une file ARQ, un collecteur asyncio et un seau à jetons par instance
- [ ] Statut par activité, score, couverture, `project_state`
- [ ] Fiche projet et portefeuille en React, lancement d'analyse sur la branche par défaut

*Acceptation* : sur deux instances GitLab, un membre d'une équipe se connecte avec son compte, voit ses projets et seulement les siens, lance une analyse, obtient un score et la liste de ce qui manque ; le collecteur reste sous 5 appels GitLab par analyse en moyenne.

**Lot 2 — vivre dans le temps**

- [ ] Les 7 preuves SonarQube, sur le SonarQube de chaque instance
- [ ] Webhooks GitLab et hook système, ordonnanceur par `next_due_at`, bilan quotidien
- [ ] Empreintes et réutilisation des résultats inchangés
- [ ] Choix de la branche à l'analyse et comparaison avec la branche de référence
- [ ] Historisation : courbe, journal des changements, purge par partition, agrégat mensuel
- [ ] Écran de cadrage : retenir ou écarter, motif, décision en masse
- [ ] Marche à suivre par preuve et feuille de route du projet
- [ ] Mise à l'échelle des collecteurs par KEDA, une règle par instance, chart Helm générant un collecteur par instance

*Acceptation* : toutes les instances sont suivies, la revue nocturne de chacune tient en moins de 15 minutes, un merge sur la branche par défaut met le score à jour en moins de 20 minutes, et une équipe peut vérifier sa branche avant de merger.

**Lot 3 — piloter et intégrer**

- [ ] Vue par groupe GitLab avec carte de chaleur
- [ ] Tendance, projets en baisse, alertes (webhook ou Mattermost)
- [ ] Export CSV et rapport PDF du périmètre et de ses justifications

*Acceptation* : un responsable présente l'état de son périmètre en comité sans export manuel.

## Décisions à prendre

**Déjà tranché :**

- L'outil s'appelle Periskope ; Python sans Django ; PostgreSQL en JSONB et Valkey, pour rester open source.
- Periskope lit avec son jeton de service, qui reste en lecture seule. Depuis la 1.1.0, il n'écrit dans GitLab que sur le clic d'un mainteneur, après un aperçu, et avec le compte GitLab de cette personne (« Corriger dans GitLab » : un réglage de projet appliqué ou une merge request ouverte, jamais de push sur la branche principale ; activé par instance). Son ordonnanceur revoit tout le parc à intervalle régulier, réanalyse un projet quand sa branche par défaut change, et un mainteneur peut lancer une analyse à la main sur une branche de test. Pas de lancement depuis un pipeline, pas de commentaire de merge request, pas de création d'issue, pas d'appel machine à machine.
- Un jeton par instance capable de lire tout le GitLab, créé par Crossplane ; un hook système par instance.
- Déploiement par la CI avec le component Helm ; CloudNativePG déjà installé sur le cluster ; client Keycloak déclaré par l'opérateur Keycloak du cluster.
- Toutes les instances sont joignables depuis le cluster de Periskope ; quota de 600 req/min ou plus par instance.
- Droits : l'appartenance GitLab fait foi.
- Un SonarQube par instance GitLab, clé de projet déduite du chemin.
- Toutes les instances en Ultimate : les 47 preuves collectées sont mesurables partout.
- Pas d'accès Internet : les 6 preuves Scorecard sont écartées.

**Reste à trancher :**

1. **La 54ᵉ preuve.** La liste transmise en compte 53 ; à vérifier sur l'export de la mind map.
2. **Realm Keycloak.** L'opérateur Keycloak officiel importe un realm entier par `KeycloakRealmImport`, à la création seulement : il ne met pas à jour un realm existant et ne sait pas y ajouter un client isolé. Soit Periskope a son propre realm, entièrement déclaratif, relié au realm commun par fédération d'identité ; soit son client va dans le realm commun, et il faut un autre mécanisme pour ce seul client. À vérifier aussi : l'opérateur installé est-il l'officiel ou un opérateur communautaire qui gère des clients ?
3. **Compositions Crossplane.** Les XRD et Compositions qui créent un jeton de lecture d'instance et un hook système existent-elles déjà dans le dépôt Crossplane de la plateforme ? Sinon, c'est un chantier à mener avant le premier déploiement, hors du dépôt Periskope.

## Sources

- Référentiel OWASP DSOMM 5.0.2, `generated/model.yaml` — activités, niveaux, dépendances, utilité.
- Registre des 227 preuves existant, dont les 53 retenues ont été extraites (identifiants, sources, activités rattachées, nature preuve ou indice).
