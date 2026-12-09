# Ce qu'il faut créer pour Periskope

Periskope ne crée rien et n'écrit nulle part (sauf « Corriger dans GitLab ») : il lit. Une preuve dont la source n'existe pas reste « non mesurée », jamais réussie. Cette page liste, en plus des projets GitLab eux-mêmes, ce que la plateforme et les équipes doivent mettre en place pour que chaque preuve se mesure.

| Quoi | Où | Qui le crée | Preuves | Sans |
|---|---|---|---|---|
| Compte Argo CD en lecture | Argo CD | plateforme | journal GitOps, signature vérifiée, même digest test → prod | non mesuré |
| Annotations des applications Argo CD (facultatives) | manifeste `Application` | équipe projet (ou modèle d'ApplicationSet) | rattachement au projet, environnement | chemin de l'image, namespace : voir § 2 |
| Paire de clés cosign | coffre de la CI + Secret `periskope-cosign` | plateforme | signature vérifiée | échec |
| Règle d'immuabilité Harbor, `ALLOW_ONCE` Nexus | Harbor, Nexus (Crossplane) | plateforme | conservation immuable | échec |
| Compte robot en lecture Harbor et Nexus | Harbor, Nexus (Crossplane) + Secret `periskope-registries` | plateforme | signature, conservation | non mesuré |
| Runners Kubernetes | GitLab | plateforme | build et tests éphémères | échec |
| Runner `bac-a-sable` | GitLab + cluster (gVisor) | plateforme | détonation, reconstruction | échec |
| Composants CI `antivirus`, `detonation` | `.gitlab-ci.yml` des projets | équipe projet | antivirus dépendances et livrables, détonation | échec |
| Projet `securite` du groupe | GitLab, un par groupe | responsable sécurité du groupe | organisation, rôles, incidents, revue annuelle, reconstruction | échec |
| Clé de signature des commits | profil GitLab de chaque développeur | chacun | commits signés | échec |

## 1. Les secrets du déploiement

Dans le namespace de Periskope, à côté de ceux déjà décrits dans le README (instances GitLab, Keycloak) :

| Secret | Contenu | Valeur du chart |
|---|---|---|
| `periskope-argocd` | clé `token` : le jeton du compte Argo CD en lecture | `argocd.tokenSecret` |
| `periskope-cosign` | une clé publique PEM par clé (`cosign.pub`…) ; le nom de la clé apparaît dans la preuve | `signing.cosignKeysSecret` |
| `periskope-registries` | type `kubernetes.io/dockerconfigjson` : les comptes en lecture de Harbor et Nexus | `signing.registriesSecret` |

```yaml
argocd:
  url: https://argocd.interne
signing:
  harborHosts: [harbor.interne]
  nexusUrl: https://nexus.interne
  nexusRepositories: [maven-releases]
supply:
  allowedSources: []   # Harbor et Nexus ci-dessus sont déjà autorisés ; n'ajouter que les autres (registre GitLab…)
```

## 2. Argo CD

Un compte local en lecture seule, sans droit de synchroniser :

```yaml
# argocd-cm
accounts.periskope: apiKey
# argocd-rbac-cm, policy.csv
g, periskope, role:readonly
```

Le jeton se génère avec `argocd account generate-token --account periskope` et va dans le Secret `periskope-argocd`.

**Les annotations se posent sur l'`Application` Argo CD, pas sur les images** : aucune image n'est renommée. Dans un `ApplicationSet`, elles s'écrivent une fois dans le modèle.

```yaml
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata:
  name: portail-prod
  annotations:
    periskope.io/project: cms/portail      # le projet GitLab que l'application déploie
    periskope.io/environment: prod         # test ou prod
```

- Sans `periskope.io/project`, l'application est rattachée au projet GitLab dont le chemin est celui de l'image (`registre/cms/portail…` → `cms/portail`). Si le chemin ne correspond à aucun projet, l'application n'est rattachée à rien ; un projet en production (topic `prod` ou arbre Dependency-Track) sans application rattachée échoue sur les preuves de déploiement.
- Sans `periskope.io/environment`, l'environnement vient du namespace de destination, d'après les motifs déclarés une fois dans le chart (un seul cluster pour tous les environnements) :

  ```yaml
  argocd:
    environments: { test: ["*-test", "recette-*"], prod: ["*-prod"] }
  ```

  Sans annotation ni motif qui correspond, le journal et la signature se mesurent quand même, mais Periskope ne sait pas qu'un digest a tourné en test avant la prod : « même digest test → prod » ne se prouve pas.

## 3. Harbor et Nexus

Créés par Crossplane, ils doivent porter :

- **Harbor** : dans chaque projet qui garde des images livrées, une règle d'immuabilité sur tous les dépôts (`**`) et tous les tags (`**`).
- **Nexus** : les dépôts Maven *hosted* de release en politique d'écriture `ALLOW_ONCE` (une version publiée ne se remplace pas). Listés dans `signing.nexusRepositories`.
- **Un compte en lecture pour Periskope**, créé par le même Crossplane :
  - Harbor : compte robot au niveau des projets, droits `repository: pull` (lire digest et signature cosign), `immutable-tag: list`, `log: list` ;
  - Nexus : un utilisateur avec le privilège `nx-repository-admin-maven-<dépôt>-read` sur chaque dépôt listé.

  Noms exacts des droits à vérifier selon la version de Harbor et Nexus.

Periskope lit l'état réel par l'API de Harbor et Nexus, pas les ressources Crossplane : une règle déclarée mais non appliquée ne passe pas. Nexus OSS n'a pas d'API de journal : la publication d'un jar n'est pas prouvée, seule son immuabilité l'est.

## 4. Signature cosign

1. Générer la paire de l'organisation : `cosign generate-key-pair`.
2. Clé privée et mot de passe en variables CI protégées et masquées (ou dans le coffre), disponibles aux seuls pipelines de tag.
3. Signer chaque image par son digest dans le pipeline : `cosign sign --key env://COSIGN_PRIVATE_KEY harbor.interne/cms/portail@sha256:…`.
4. Clé publique dans le Secret `periskope-cosign`.
5. Déployer par digest (`image@sha256:…`) : une image déployée par tag est vérifiée, mais le journal échoue, il ne nomme pas de digest.

## 5. Runners

- **Build et tests** : exécuteur `kubernetes` (un pod neuf par job, détruit après). `shell` et `docker` échouent ; `docker-autoscaler` et `instance` sont « à confirmer » (il faut `max_use_count = 1`).
- **`bac-a-sable`** : un runner dédié avec ce tag, exécuteur Kubernetes, `RuntimeClass` gVisor, `NetworkPolicy` sans sortie. Il sert à la détonation et à la reconstruction. Le job mesure lui-même son isolation et l'écrit dans son rapport.

## 6. Composants CI à inclure dans les projets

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

## 7. Le projet `securite` de chaque groupe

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

## 8. Les développeurs

Chacun déclare sa clé de signature (GPG, SSH ou X.509) dans son profil GitLab et signe ses commits. Seule la signature que GitLab vérifie compte. Les commits faits dans l'interface de GitLab sont signés par GitLab.
