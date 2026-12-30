# Ce qu'il faut créer pour Periskope

Periskope ne crée rien et n'écrit nulle part (sauf « Corriger dans GitLab » et « Créer l'issue », sur le clic d'une personne et avec son compte) : il lit. Une preuve dont la source n'existe pas reste « non mesurée », jamais réussie. Cette page liste, en plus des projets GitLab eux-mêmes, ce que la plateforme et les équipes doivent mettre en place pour que chaque preuve se mesure.

| Quoi | Où | Qui le crée | Preuves | Sans |
|---|---|---|---|---|
| Adresses de Harbor et Nexus | valeurs du chart | plateforme | sources autorisées | non mesuré : voir § 1 |
| Runners Kubernetes | GitLab | plateforme | build et tests éphémères | échec |
| Runner `bac-a-sable` | GitLab + cluster (gVisor) | plateforme | détonation, reconstruction | échec |
| Composants CI `antivirus`, `detonation` | `.gitlab-ci.yml` des projets | équipe projet | antivirus dépendances et livrables, détonation | échec |
| Projet `securite` du groupe | GitLab, un par groupe | responsable sécurité du groupe | organisation, rôles, incidents, revue annuelle, reconstruction | échec |
| Clé de signature des commits | profil GitLab de chaque développeur | chacun | commits signés | échec |
| Mapper de groupes du client `periskope` | Keycloak (à la main ou par l'outillage du realm) | plateforme | lecture d'un workspace par ses managers (`<slug>.manager`) | les managers ne voient que leurs projets GitLab, sans message : voir § 7 |
| Clé de projet SonarQube | instance SonarQube | plateforme | preuves `sonar.*` | « projet absent de SonarQube » : voir § 8 |
| Jeton de service `gitlab-token-<slug>` | GitLab, un par instance, `read_api` et `read_repository` | plateforme | toutes, et qui s'occupe de chaque CVE | sans le rôle Reporter sur un projet, ses issues de CVE (confidentielles) s'affichent sans responsable : voir § 11 |
| Webhook entrant (Mattermost ou autre) | Secret nommé par `alerts.secret` | plateforme | aucune : il prévient | personne n'est prévenu : voir § 11 |

## 1. Harbor et Nexus : les sources autorisées

Periskope vérifie que dépendances, images de base et images de CI ne viennent que de vos registres. Il lui faut leurs adresses, sans compte ni jeton : il ne les appelle jamais.

```yaml
signing:
  harborHosts: [harbor.interne]
  nexusUrl: https://nexus.interne
supply:
  allowedSources: []   # Harbor et Nexus ci-dessus sont déjà autorisés ; n'ajouter que les autres (registre GitLab…)
```

Un workspace qui a ses propres Harbor et Nexus les nomme dans son entrée de `instances` (`harborHosts`, `nexusUrl`) ; un champ vide reprend la valeur de `signing` ci-dessus. Les sources autorisées d'un projet sont celles de son workspace.

## 2. Runners

- **Build et tests** : exécuteur `kubernetes` (un pod neuf par job, détruit après). `shell` et `docker` échouent ; `docker-autoscaler` et `instance` sont « à confirmer » (il faut `max_use_count = 1`).
- **`bac-a-sable`** : un runner dédié avec ce tag, exécuteur Kubernetes, `RuntimeClass` gVisor, `NetworkPolicy` sans sortie. Il sert à la détonation et à la reconstruction. Le job mesure lui-même son isolation et l'écrit dans son rapport.

## 3. Composants CI à inclure dans les projets

Publiés par la plateforme à partir de `ci/preuves/` :

```yaml
include:
  - component: $CI_SERVER_FQDN/plateforme/preuves/antivirus@1
    inputs: { portee: dependances }
  - component: $CI_SERVER_FQDN/plateforme/preuves/antivirus@1
    inputs: { portee: livrables, cibles: "dist image.tar", stage: deliver }   # pipeline de tag
  - component: $CI_SERVER_FQDN/plateforme/preuves/detonation@1
```

- Les rapports (`periskope/*.json`) restent un an dans les artefacts.
- Les rapports de tests (`artifacts:reports:junit`) du pipeline de tag se gardent un an (`expire_in: 1 year`).
- Image ClamAV et base de signatures depuis le miroir interne (input `miroir`).

## 4. Le projet `securite` de chaque groupe

Un projet nommé `securite` dans le groupe ; Periskope prend celui du groupe le plus proche au-dessus du projet.

**`organisation.yaml`** : l'organisation approuvée (un indice : le dossier signé fait foi). Les `compte` sont les identifiants GitLab : chaque Maintainer ou Owner d'un projet doit y avoir un rôle.

```yaml
responsable: { nom: Alice Martin, fonction: RSSI délégué, compte: amartin }
perimetre: groupe cms
roles:
  - { fonction: correspondant sécurité, nom: Bob Durand, compte: bdurand }
approuve_par: { nom: Dana Petit, fonction: directrice technique }
date: 2026-09-01
reference: PSSI-ORG-2026-04
```

**`revue-annuelle.yaml`** : la revue de l'année, moins d'un an.

```yaml
annee: 2026
date: 2026-06-15
approuve_par: { fonction: RSSI }
zones_a_risque:
  - { zone: portail public }
reference: REV-2026
```

**Incidents** : chaque incident est un ticket de type *Incident* du projet, avec sa sévérité. Quand il est clos, sa description porte une section `## Analyse` (cause, impact, actions). Un trimestre sans incident se déclare par un incident étiqueté `incident::neant`. Le registre ne doit pas rester plus de 100 jours sans entrée.

**Reconstruction** : un pipeline du projet `securite` inclut le composant `reconstruction` pour chaque version livrée. Il a besoin d'une variable CI `RECONSTRUCTION_TOKEN` (jeton en lecture sur les projets à reconstruire) et du runner `bac-a-sable`. Le rapport se lit dans les artefacts de la branche `main`.

## 5. Les développeurs

Chacun déclare sa clé de signature (GPG, SSH ou X.509) dans son profil GitLab et signe ses commits. Seule la signature que GitLab vérifie compte. Les commits faits dans l'interface de GitLab sont signés par GitLab.

## 6. Dependency-Track : le SBOM et la VEX

Deux endpoints, jamais l'un pour l'autre :

| Document | Endpoint | Corps |
|---|---|---|
| SBOM CycloneDX | `PUT /api/v1/bom` | `projectName`, `projectVersion` (ou `project` : l'UUID), `bom` en base64 |
| VEX CycloneDX | `PUT /api/v1/vex` | `projectName`, `projectVersion` (ou `project`), `vex` en base64 |

**Ne jamais envoyer une VEX sur `/api/v1/bom`.** Dependency-Track ne l'ignore pas : il la prend pour le nouveau SBOM du projet et remplace l'ancien. Le projet n'a plus que les composants que cite la VEX, il paraît vide dans Periskope et ses preuves `dt.*` tombent en échec, sans rien qui montre la cause.

Envoyer l'un après l'autre : le SBOM, attendre la fin de son traitement (`GET /api/v1/event/token/{token}` jusqu'à `"processing": false`, le jeton est la réponse du `PUT`), puis la VEX. Des envois en parallèle ont déjà fait avorter l'import.

Une VEX minimale (CycloneDX 1.6). Elle cite elle-même le composant qu'elle concerne, et `affects[].ref` désigne le `bom-ref` de ce composant dans la VEX : une VEX qui pointe vers les `bom-ref` du SBOM est acceptée puis ignorée.

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "version": 1,
  "metadata": { "timestamp": "2026-12-09T10:00:00Z" },
  "components": [
    { "bom-ref": "log4j-core", "type": "library", "group": "org.apache.logging.log4j", "name": "log4j-core", "version": "2.14.1",
      "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1" }
  ],
  "vulnerabilities": [
    { "id": "CVE-2021-44228",
      "source": { "name": "NVD", "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228" },
      "analysis": { "state": "not_affected", "justification": "code_not_reachable",
                    "detail": "JndiLookup retiré de l'archive au build ; vérifié le 09/12/2026 sur la version 1.4.2" },
      "affects": [ { "ref": "log4j-core" } ] }
  ]
}
```

```bash
curl -sf -X PUT "$DT_URL/api/v1/vex" -H "X-Api-Key: $DT_API_KEY" -H "Content-Type: application/json" \
  -d "{\"projectName\": \"cms/back/brique-a\", \"projectVersion\": \"1.4.2\", \"vex\": \"$(base64 -w0 vex.json)\"}"
```

Une VEX est datée et ne vaut que pour la version qu'elle décrit : au premier changement de code ou de configuration, elle est à refaire.

**Un projet vide après un envoi** : dans Dependency-Track, l'onglet *Components* du projet ne compte que les composants de la VEX. Renvoyer le SBOM sur `/api/v1/bom`, attendre son traitement, puis la VEX sur `/api/v1/vex`.

## 7. Keycloak : rôles, groupes et mapper

Le chart déclare cinq rôles sur le client `periskope` : `viewer`, `maintainer` (ancien nom, même droit), `auditor`, `cert` et `admin`. Les déclarer ne les donne à personne : on les attribue dans Keycloak, par personne ou par groupe.

Un groupe donne une portée : `<slug>.manager` fait lire tous les projets de l'instance `<slug>` (le slug de l'instance dans les valeurs du chart), et rien des autres. Le manager n'administre rien, ne lance pas d'analyse (cela reste aux Maintainers GitLab) et ne décide pas sur les CVE (rôle `cert`).

Keycloak ne met pas les groupes dans le jeton par défaut. Sur le client `periskope`, ajouter un mapper :

| Champ | Valeur |
|---|---|
| Type | *Group Membership* (`oidc-group-membership-mapper`) |
| Token Claim Name | `groups` |
| Full group path | au choix : Periskope lit `/alpha.manager` comme `alpha.manager` |
| Add to ID token, Add to access token | activés |

Le CRD `KeycloakOIDCClient` ne sait pas déclarer de mapper : c'est un geste Keycloak, à refaire si le realm est réinstallé, ou à porter dans l'outillage qui déclare le realm. Sans mapper, rien ne prévient : le manager ne voit que ses projets GitLab. Pour vérifier, décoder un jeton (il contient `"groups": [...]`) ou ouvrir `/api/v1/me` : `manages` liste les instances gérées.

## 8. SonarQube : la clé de projet

Periskope cherche chaque projet GitLab dans SonarQube par une clé qu'il déduit du chemin, selon `sonarKey` de l'instance :

| `sonarKey` | `groupe/sous-groupe/projet` devient |
|---|---|
| `path` (défaut) | `groupe_sous-groupe_projet` |
| `name` | `projet` |

La clé se lit dans SonarQube, sur la page du projet (*Project Information*, « Project Key »). Si aucune forme ne convient, un Maintainer du projet donne sa clé par l'API (`PATCH /api/v1/projects/<instance>/<chemin>` avec `{"sonar_key": "…"}`, pas encore dans l'interface) : elle prime alors sur `sonarKey`. Une clé introuvable laisse les preuves `sonar.*` « non mesurées » (« projet absent de SonarQube »).

## 9. Une base de données hors du chart

Par défaut le chart crée la base (un `Cluster` CloudNativePG, et sa sauvegarde si `postgres.backup.enabled`). Avec `postgres.enabled: false`, il n'en crée aucune : la base est à vous (un `Cluster` déclaré dans le dépôt du tenant, ou un PostgreSQL géré), et elle survit à un `helm uninstall`.

Le contrat est alors un Secret `periskope-db-app` dans le namespace de Periskope, clé `uri` : l'URI PostgreSQL complète (`postgresql://periskope:…@hôte:5432/periskope`). CloudNativePG l'écrit tout seul pour un `Cluster` nommé `periskope-db` (base et propriétaire `periskope`) ; pour une autre base, c'est à vous de le créer. Le job de migration (au démarrage de chaque version) et tous les services lisent cette URI.

## 10. Le frontend

L'image du frontend lance un seul worker nginx : elle ne sert que des fichiers statiques, et la valeur `auto` de nginx compte les CPU de l'hôte, pas la limite du pod. Ne pas poser `NGINX_ENTRYPOINT_WORKER_PROCESSES_AUTOTUNE` : n'importe quelle valeur active le réglage automatique de l'image, qui réécrirait cette ligne (et échoue de toute façon sur la racine en lecture seule du chart).

## 11. Suivre les CVE : le responsable et les alertes

**Qui s'en occupe.** Les issues ouvertes depuis Periskope sont confidentielles. Le compte du jeton de service doit être Reporter au moins sur les projets suivis (ou lire toute l'instance) pour que « Suivi » dise si l'issue est ouverte, qui elle a pour responsable et si une merge request y est liée. Pour vérifier : `GET /api/v4/projects/<id>/issues?iids[]=<numéro>` avec ce jeton doit rendre l'issue, pas une liste vide.

**Être prévenu.** Sans webhook, rien ne part. Le Secret nommé par `alerts.secret` porte l'adresse dans la clé `url` :

```sh
kubectl -n periskope create secret generic periskope-alerts --from-literal=url=https://mattermost.example/hooks/…
```

Partent alors : une CVE qui passe en réponse Immédiat, une CVE Immédiat qui dépasse son échéance (avec qui la tient), une baisse de score, une source de CVE qui n'est plus à jour, un jeton refusé, les analyses de la nuit en échec et, le lundi à 8 h, le point de la semaine. Le message nomme les référents sécurité que le `CODEOWNERS` du projet désigne.
