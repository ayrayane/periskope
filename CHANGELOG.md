# Changelog

## 1.20.0-skinless — 2026-12-30

The migration job (0023) completes the ledger, the issues and the Dependency-Track tables: some seconds, a minute for ten thousand projects. The first Dependency-Track synchronisation after it reads the component list of every version that runs, once.

**A release no longer restarts a deadline.** Dependency-Track keeps one project per version and dates a CVE from the version it is in: shipping again with the flaw started its deadline over, so a team that ships every week was never late. The ledger now keeps the first detection in the project; a CVE that leaves for less than a week (a version read before its CVEs were found, a scan missing for a day) goes on with its first date. Expect more CVEs « hors délai » after this upgrade: they were already.

For who answers for the CVEs of a whole scope:

- **« Suivi »**, a view of Vulnérabilités: what came, what was corrected and what is left over 30 days, late CVEs and the oldest, the share corrected on time over 90 days (what is still late counts as missed), month by month, then team by team down to the project. It says what its figures do not see, prints on its own, and the menu reopens it for who used it last. `GET /tracking`, `GET /tracking/urgent`, `GET /tracking/register.csv`; `GET /indicators` gains `opened`, `fixed` and `open_stock`, and no longer draws months before the first one followed.
- **Who is on it**: the GitLab issues opened from Periskope are read every hour by the collectors, with the service token: opened or closed, assignees, merge requests. « À relancer » lists what cannot wait with who holds it: nobody, somebody, a merge request, or an issue closed while the CVE still runs. The token must see confidential issues (Reporter at least); otherwise the issue shows without its holder.
- **The register** as a CSV file: every CVE ever followed in the scope, open or closed, with its dates, deadline, severity, issue and holder.
- **« Composants »**: where a component is used in what runs, whether or not a CVE names it, from the SBOMs; the header's search finds it too, and a CVE. An absence is said with the number of projects without an SBOM, about which nothing is known. `GET /dt/components?q=`.
- **« Versions »** says whether each delivered version may be shipped: no CVE to fix now, none past its deadline, no accepted risk past its date, an SBOM for each brick. The cyber cell's decisions count there too, and a version some bricks of which are out of the reader's sight, or of the scope, is never said to be ready.
- **Alerts**: a CVE known for long that becomes « Immédiat » is told (only new ones were); an « Immédiat » past its deadline is told with who is on it; one message per CVE whatever the number of projects, a single one past ten CVEs at once; on Monday at 8, where the tenant stands.
- The CVE sheet says how many of its projects are done, and whether each runs in production; a decision shows what was known the day it was taken. Decisions lifted by themselves are in the audit log.

For who fixes them, 42 reviews (developers, tech lead, cyber cell, management, auditor, every UI and UX skill, code) tried to fix a CVE and to follow the DevSecOps model. All of them stopped at the same place: Periskope said what was wrong, not how to repair it.

- **« À corriger »** is the first view of Vulnérabilités, and its first three lines are on the dashboard and on top of a project's « À faire »: one line per update, the most urgent first, with the version, the deadline, the CVEs it removes, the projects and, under « Comment corriger », the commands to copy: what brings the dependency, the change when the project declares it and when another brings it, then the push that opens the merge request. npm, pnpm, Yarn, Maven, Gradle, pip, uv, Poetry, Go, NuGet, Bundler, Cargo, Composer, and system packages through the image. It replaces « Gains rapides »; old links still open it. No command is written from a package name that carries anything a package name does not need.
- **The version to move to was wrong in four cases**, found on real advisories: a target that another known CVE still covered (spring-web 5.3.30 to 6.0.0, now 5.3.38 today and 6.0.23 to plan), « aucun correctif publié » when the advisory only said how far the flaw goes (jackson-databind 2.13.2), a step back for versions written with a `v` (containerd v1.6.5 to 1.5.13), the Android build of a `-jre` library (guava). A Maven target keeps the word its releases end with (`5.3.38.Final`). On a CVE's own sheet the target is the version that removes that CVE, a major one if needed. Checked on 3 968 versions of 190 packages against their real advisories: every CVE said to be removed is, and none is left out. An advisory without a fix is read again each day, no longer each week.
- One GitLab issue per update, for every CVE it removes, with the same version and commands as the screen. It named another version (log4j-core 2.15.0, itself vulnerable), and sometimes one that no longer runs. `GET /dt/quickwins` gains `response`, `deadline_at`, `beyond`, `recipe`, each project's `issue`, and the filters `project` and `key`; `fixed` counts the CVEs the target really removes. « Créer les N issues manquantes » opens them for every project that has none, once confirmed.
- The CVE sheet opens on the fix; one line per brick, whatever the number of versions that hold it; the cyber cell's form is folded, and opens from « À arbitrer ». The list of CVEs starts at once, its synthesis folded above it, the deadline and the age in two columns, « Nouvelle » on what was found since the day before. A project shows what it corrected in the last 30 days (`closed` in `GET /projects/{instance}/{path}`).
- **An accepted risk is no longer counted as a corrected CVE**: a CVE that leaves the lists because of an exception or a « not affected » statement, while the version that runs still carries it, was « corrigée » in the report and in the evidences of the ledger.
- Each practice says in one sentence what it protects from, and each of the 70 guides ends with how to check it worked. Eight more words in the glossary (runner, digest, webhook, Renovate…).
- **Guides and one-click fixes corrected**: the CI merge request broke a `.gitlab-ci.yml` whose `include:` list was not indented by two, erased what the team had changed in `periskope-security.yml`, added a second `include:` that hid the first, and is now checked by GitLab's own linter before it is opened; the SBOM is sent to Dependency-Track, not only published; the image scan names the image to set; Renovate opens security merge requests; the nightly image is pushed; the SonarQube key matches the one Periskope looks for; air-gapped registries are covered.
- Background, in place of the nautical chart of 1.19.0 (`--color-scene-*` and `--opacity-scene` are gone; its sidebar stays): a band of deep water behind the header and the head of every page, with a long swell lit from its horizon (`frontend/theme/swell.svg`), over a quiet page, on the sign-in page too. Light and dark. The selected tab and the severities stay visible under the contrast themes of Windows, and in print. The tokens `--color-page-1…4`, `--color-sonar-*`, `--color-banner-ring` and `--color-banner-dot` are replaced by `--color-band-*`: a fork theme sets those.
- Figures that misled: « 100 % dans les délais » in the report now counts the CVEs still open past their deadline; « Aucune baisse mesurée » is no longer green when nothing can be compared; the dashboard says when Dependency-Track is not read; the two better bands of the heat map are told apart; the radar shows its figures.
- The menu keeps the workspace, the group and the environment from the dashboard to the vulnerabilities, and back from a CVE or a project; a project's branches show without waiting for GitLab; words explained: brique, purl, dépendance transitive.
- **Faster at 10 000 projects and 200 000 open CVEs**: the list of CVEs from 14 s to 0.2 s, by project from 21 s to 0.2 s, the dashboard's summary from 10 s to 0.9 s and its overview from 14 s to 0.3 s. They count the ledger's lines instead of judging every finding again; the ledger writes only what changed (it rewrote every line every five minutes), and a synchronisation no longer holds a workspace's findings in memory (scheduler limit raised to 512 MiB). The scale test now feeds the lists it measures.
- Defects of the December audit: a feed that cannot be read no longer stops the night's synchronisation and review; the scheduler keeps its lock during a long task (the administration said it was stopped); « en retard depuis » only for a project a night really missed; the merge request that installs Renovate no longer proves that Renovate works; a Dockerfile of empty lines, or YAML aliases in `organisation.yaml`, no longer stall an analysis; practices, profile and heat map count the measured projects only; more urgent responses cannot get longer deadlines; one workspace's silent Dependency-Track is named while the others answer; two clicks at once open one issue; every branch is listed (past 100, the others passed for deleted ones); the first rows of an inventory of more than 500 projects no longer vanish while scrolling; Back returns to the line just left.
- The demo's guides and commands are written by the real code (`ci/demo_data.py`, checked by a test); its figures now agree from one screen to the next.

## 1.19.0-skinless — 2026-12-23

- The sidebar of workspaces and groups is redone. Each workspace has a porthole: two letters that tell it from the others, its average score as the ring around them; scores and chevrons line up from a workspace to its last subgroup, on tree lines. It filters workspaces and groups (accents ignored, Enter opens the first match), is walked with the arrows, reduces to the portholes alone (kept in the browser), and keeps what is unfolded from one page to the next. Under 1100 px it is one button that names the scope and opens the list, no longer the whole list above the page.
- A new background on every page, in the spirit of Pupitre's, in place of the gradient and its sonar rings: a nautical chart with the badge's submarine at periscope depth and what Periskope watches drawn around the edges. One drawing (`components/Backdrop.tsx`), a day chart in light and a night one in dark, whose cards turn navy to match. A page's banner is a window on it, except a project's and a CVE's, which stay plain. On a small screen only the chart and the sea remain; prints leave it out.
- Themes: `--color-page-1…4`, `--color-sonar-*` and `--color-banner-*` are gone; a fork that set them now sets `--color-surface-page`, and `--color-scene-*` or `--opacity-scene: 0` for a plain page. New: `--color-nav-*`, `--container-rail`, and the icons `nav.*`.
- CI: text over the page is judged against the deepest tint of the sea, and an e2e test covers the sidebar (filter, reduced, small screen).

## 1.18.0-skinless — 2026-12-22

- **Argo CD, Harbor and Nexus are no longer read.** Four checks leave the catalogue (70 checks, 56 practices): `deploy.gitops_journal`, `deploy.signature_verified`, `deploy.immutable_storage`, `deploy.same_digest`. « Defined deployment process », « Signing of artifacts » and « Immutable artifact repository » are no longer measured; « Same artifact for environments » still is, by Dependency-Track. **Before upgrading**, remove from the values `argocd`, `signing.cosignKeysSecret`, `signing.registriesSecret`, `signing.nexusRepositories` and each workspace's `nexusRepositories` (the chart refuses the last four); the Secrets `periskope-argocd`, `periskope-cosign` and `periskope-registries` are no longer used. `harborHosts` and `nexusUrl` stay: they are the allowed sources, by address only. The tables `deployments`, `oci_signatures` and `registry_policies` stay in the database, unused, so a rollback finds them.
- Scores are compared only on the same check catalogue: « En progrès », « En recul », the month's move, the declining projects and the score-drop alert no longer report a change that comes from Periskope adding or retiring checks. After this upgrade they have nothing to compare for up to 30 days.
- Project page: five tabs instead of seven, in sight on arrival. « À faire » opens first (three actions to start with, then the plan, the one-click fix where it exists); « Pratiques » unfolds each practice on its evidences; « Historique » holds the analyses and the branches. Old links to « Preuves » and « Branches » open the right tab.
- Dashboard: « Travail à faire » right after the headline figures, Immédiat first; « Analyse » holds the heat map and one table of the practices to complete, level 1 first; the inventory gains « CVE urgentes » (`immediate` and `overdue` in `GET /projects`).
- A scope whose vulnerabilities were never read says « CVE non mesurées » instead of a green « aucune CVE urgente » (`vulns_measured` in `GET /groups/overview`). A project's evidences that cannot be read say so instead of vanishing.
- Gone: the « +N points » badge on a step (the gain was miscalculated), and the sort and filter by evidence of the former « Preuves » tab (the CSV export keeps every evidence).

## 1.17.2-skinless — 2026-12-20

- Argo CD: an application whose image path is not its GitLab path (GitLab `test/demo`, Harbor `base_image/demo`) is tied to its project by the image's label `org.opencontainers.image.source`, after the annotation `periskope.io/project` and the image path, which still win. Set it in the shared CI template (`--label "org.opencontainers.image.source=$CI_PROJECT_URL"`) on every image: one without its own inherits its base image's. Read only in the declared registries; images of several projects still need the annotation. See `docs/prerequis.md`.
- Registries that keep their layers on object storage: the redirect is followed (https only, without the registry's login). Cosign signatures there were reported as invalid.
- Correction deadline: the vulnerability lists show the server's date. They added the delay to the detection, so a CVE that entered KEV after its detection showed too early a date, or none, and counted too many days late. The rule itself is unchanged, and now written in the help and the settings: from the detection, or from the entry into KEV when it comes later. `GET /vulnerabilities` returns `deadline_at`.
- Documentation catches up with 1.15 to 1.17: the specification (`docs/spec.md`) covers workspaces, the screens, the CVE sheet, the deadline and the reopened CVE, `/groups/overview` and `/vulnerabilities`; the README a Dependency-Track per workspace, the CERT-FR feed and the air-gap mirrors of NVD and OSV (GitHub source off, `MAL-` records kept); `docs/prerequis.md` the Harbor and Nexus of each workspace.

## 1.17.1-skinless — 2026-12-20

**Upgrade straight to 1.17.1 from anything older than 1.14: 1.17.0 cannot be installed there.** Its migration job waited for the `periskope-valkey` Secret, which the release only creates afterwards. The job now receives the database address and the owning Dependency-Track workspace (`PERISKOPE_DT_INSTANCE`, needed by migration 0021), nothing else.

Found by eight testers on a running installation (access, accuracy against GitLab, outages, accessibility, administrator, developer, tech lead, security). Access held: no project, group or CVE shown outside the reader's GitLab rights; 120 evidences compared with GitLab, none wrong.

- Dependency-Track configured but silent is no longer good news: its evidences are « indéterminée », and the pages that read it say « n'a encore rien transmis » (or since when it was not read) instead of green zeros. The CVE sheet says when the KEV or CERT-FR feed is not configured.
- Nightly review: a project analysed during the afternoon was skipped the next night; every project due before the end of the day is taken.
- Indicators: a CVE that comes back within seven days was not fixed, and no longer counts as such. The comparison of two analyses keeps to the evidences both know; the gap between branches shows only when they were judged by the same catalogue; the trend compares the same projects at both dates.
- Links from « Travail à faire » open the list they count: the vulnerability list gains the filters « Hors délai », « Exploitées (KEV) » and by response. A search field follows Back; the CSV export says when it is filtered, gives local dates and the figures of the screens.
- Outages: a tab left open during an upgrade showed a blank page at the next click, it now says to reload; blocks that could not be read say so instead of vanishing or showing zeros; « Réessayer » asks again for everything missing. A session that ends says so, and a link opened in a new tab reuses the Keycloak session.
- Administration: an outage keeps the page and the settings being typed; a stopped scheduler, a missing collector and a refused token are explained with what to do; a service that does not answer is no longer taken for a refused key; « Réintégrer » asks first. Leaving unsaved settings by a link asks too. The journal reads in words.
- Cadrage: decisions taken for all workspaces or one workspace can be withdrawn again from the screen. A practice whose evidences all pass but stays partial names the practice that caps it.
- Evidences: an SBOM or image-secret evidence is not held against a project it does not concern; the push message names the branch and the roles. Fixes: registry sign-in for Trivy, a current Docker for the nightly scan, what to do when `include:` already exists.
- API: an unknown filter is refused after identity and role, never before; a path with a trailing slash is not redirected.
- Accessibility: focus no longer lost when a button disappears; 200 % zoom without sideways scrolling; radar labels at 12 px; a link to one view of a project shows that view first. The printed report no longer overlaps.

## 1.17.0-skinless — 2026-12-19

- Home: an overview card per workspace, then per group and subgroup, the most urgent first (CVE in Immédiat, then overdue, then score); a click goes one level down, where the same view starts again; a group's own projects open in the inventory. Every page head is a textured banner, the sonar of the new page background; the CVE sheet opens on a hero with the urgency, the projects, the deadline and the version that fixes it.
- UX campaign, 20 reviewers (developer, tech lead, security, management, auditor, administrator, accessibility, data visualisation, wording, navigation, performance): the information each one needs, and nothing it repeats.
  - « Travail à faire » moves to the first tab; its links keep the scope and open the filtered list. Gone: the « socle » pill on every card, « N comparables », the bare project counts of the side tree, the heat map when it has one row, the counts sentence repeated under « Par où commencer », « Les plus en retard » in the first-visit guide.
  - Freshness: « à jour » only within two days of the last success, else « il y a N j » (inventory and report); the project head says how long ago it was analysed. The demo lives in the present instead of a fixed November date.
  - The CVE sheet no longer shows a green « aucune ouverte » for a CVE Dependency-Track does not see, nor « aucune » deadline while loading; the severity says it is « dans notre contexte »; the decision form folds when no project is touched. An overdue CVE reads « échue le 28 nov. +19 j », not its age.
  - Back undoes tabs, views, filters and the chosen CVE (only the typed search replaces); the tab title follows a drill-down; an unknown project, analysis or workspace is a page « introuvable » with its way back. CVE identifiers are links (open in a new tab). The skip link lands on the page heading, past the group tree; the CVE detail takes the focus and gives it back on close.
  - A fix guide shows only under a failing evidence (an undetermined one says it is out of the team's hands); the evidence and analysis lists open on « À corriger »; the project tab is « Pratiques »; « indéterminée » everywhere; « partielle » amber everywhere.
  - Journal in words (« cadrage · exclusion », « decision : retained → excluded »), CVE targets as links. A bulk exclusion in Cadrage asks first; exclusions list first. « À arbitrer » acts only on the rows the filter shows.
  - Readable for red-green blind readers: heat map by lightness, the bad end of stacked bars hatched, bright gauge steps; banner texture kept at 4.5:1 under text; table rows no longer fade on hover (a tenth of the paint while scrolling). Printing keeps bar colours and does not cut a card. Warnings use `.notice`, no longer the banner class.
  - The detailed CSV gives each evidence its analysis, commit, date and catalogue, and a line « jamais analysé » for a project without one; the flat CSV gives whole scores. A server or network failure says so in French.
  - UI skills pass (audit, accessibility, forms, errors, labels, verbs, typography): a failed read offers « Réessayer » when trying again can help; every search has a visible label; buttons say what they do (« Exporter les projets (CSV) »); no text under 12 px; a project never analysed says when it will be and shows only the tabs that hold something; filters without a result can be cleared on the Vulnérabilités page too, whose coverage folds into one line so the list starts sooner. At 1280 px the inventory's project names no longer wrap.
  - The demo says what each evidence saw (« main protégée : push « Personne » »), never defines no pipeline beside a pipeline that ran, and shows scans enforced by a group policy.

## 1.16.1-skinless — 2026-12-17

- Administration: each workspace lists its connected services in one place, GitLab, SonarQube, Dependency-Track, Harbor and Nexus with the state of their key; a workspace without SonarQube or Dependency-Track says « non relié ». The scheduler's key check names the workspaces each Dependency-Track, Harbor and Nexus serves (Argo CD: the whole tenant), and what to renew names each Dependency-Track's own Secret (`dtrack-<slug>`), never its key.

## 1.16.0-skinless — 2026-12-17

- What the GitLab administrators enforce counts (GitLab Ultimate): the security policies of the project and of its groups are read. A scan a scan execution policy enforces (secret detection, SAST, container scanning…) counts as declared though absent from `.gitlab-ci.yml`, and passes once its job ran; a pipeline execution policy's jobs likewise. A merge request approval policy's settings apply whatever the project's own: author excluded, push and force push blocked, approvals removed on each commit, approvals required on every MR. The evidence names the policy and the group enforcing it; a policy added or removed judges the scanners again at the same commit. One more GitLab call per analysis, on Ultimate only.
- The version that fixes a CVE comes from Dependency-Track's own GitHub (else OSV) mirror, without Internet: Vulnerability-Lookup is no longer read (`vulnFeeds.lookupUrl` only changes where a CVE links). The CVE sheet gains « Corriger », the target version of each affected component; an update that crosses a major version is marked « majeure », in the quick wins too.
- The CVE sheet shows the NVD record that Dependency-Track mirrors (description, weaknesses, dates, references), read after each DT sync (migration 0022). `vulnFeeds.nvdLink: false` drops the link to nvd.nist.gov, dead without Internet.
- Faster at 10 000 projects: the dashboard summary from 8.5 s to 1 s, the CSV export from 4.1 s to 1.2 s. PostgreSQL's JIT is off on every connection (its compilation cost more than these queries); the summary reads the practices in one pass; the export streams by 200 rows. The first page loads 385 kB of script instead of 455 kB: the project, run and scope pages load on demand, the project page is fetched once the browser is idle.
- First visit: « Par où commencer », three steps drawn from the scope's figures (open your project, add what is missing most, treat the urgent vulnerabilities); hidden on request, reopened from the dashboard's title.
- The glossary: 46 terms in five themes, search ignoring accents, a card and an anchor per term.
- Less repetition: the dashboard drops « Ce que veut dire le score moyen » (the tile says it), the project sheet its second row of dimension links. Fewer layout shifts on the Vulnérabilités page and the score tile.
- Removed: `cn()` with clsx and tailwind-merge, the scheduler's Vulnerability-Lookup reader, two unused Python dependencies.

## 1.15.0-skinless — 2026-12-16

- Tenant and workspaces: a workspace is one GitLab with its own SonarQube, Dependency-Track, Harbor and Nexus; the tenant is every workspace. The interface says « workspace » where it said « instance », and « tenant » where it said « organisation »; the tenant's name (`tenant.name`) heads the list of workspaces (« Tous les workspaces » without one).
- Each workspace may name its own Dependency-Track (`dtUrl`, `dtApiKeySecret`, default Secret `dtrack-<slug>`), Harbor hosts (`harborHosts`) and Nexus (`nexusUrl`, `nexusRepositories`). One left empty uses the global one (`dependencyTrack`, `signing`), the global Dependency-Track still belonging to `dependencyTrack.instance`: existing values work unchanged.
- Dependency-Track is read workspace by workspace: the sync of one never removes what another's holds, and one DT down leaves the others read. The key check of the administration lists each workspace's DT, Harbor and Nexus.
- « Sources autorisées » allows the Harbor and Nexus of the project's own workspace.
- Migration 0021: the Dependency-Track tables gain the workspace; the rows already read are given to `dependencyTrack.instance`.

## 1.14.2-skinless — 2026-12-16

- Header on one row: brand, search, the menu and the account; the page measures whether the menu fits and only then moves it below (an admin's longer menu moves sooner, from about 1400 px).
- Account menu: a round avatar with the initials opens a card with the name and « Se déconnecter »; Échap, a click away or a page change close it. The glossary and the theme switch stay as icons beside it.
- No more sideways jumps between pages: the scrollbar's room is kept, the project's side menu shows while the project loads, the plan keeps its place while it loads.

## 1.14.1-skinless — 2026-12-15

- Header: the quick search no longer overlaps the menu. The menu (Tableau de bord, Vulnérabilités…) stays on top; the search gets the row below. When an admin's menu leaves no room beside it, the account block moves down next to the search; under 1100 px the menu takes its own row.

## 1.14.0-skinless — 2026-12-14

From a review by ten agents (six developer, lead, cyber and manager personas, four interface reviewers).

- Figures that agree: the level-1 foundation, « sous leur niveau cible » and the score bands count the measured projects only (a failed analysis is in « Non mesurés »), so the bands add up to the scope; the API, the list filters and the CSV follow. The Vulnérabilités page and the report name their own denominator (projects whose vulnerabilities GitLab Ultimate or Dependency-Track report). The report shows the « Immédiat » CVEs still open next to the share fixed on time.
- « Par où commencer » and À faire: without a pipeline, what only CI can prove waits for « Defined build process » (`periskope_core.roadmap`); work that can start now comes first; each step shows the GitLab licence it needs and what it adds to the score.
- Projects of the same name read apart: instance and group under the name in quick wins, exceptions, the CVE sheet, the trend, the cyber cell and « À surveiller ».
- Analyse: « Correctifs mutualisés » groups the missing practices by the shared fix that closes them (a shared CI template, group settings, template files, tool hookup); missing practices filter by level and copy as a GitLab checklist.
- Project vulnerabilities: the update that fixes each CVE (Dependency-Track), the deadline as a date, and how to declare a false positive (GitLab dismissal or the VEX file).
- A glossary page and help on SSVC, KEV, EPSS, SBOM, VEX, the foundation and coverage; « Profils » is « Profils d'exposition ». The trend gives its change over a month.
- À arbitrer: expired Dependency-Track exceptions in sight, « Tout sélectionner », confirmation before a grouped action or a withdrawal, « Ouvrir la fiche pour décider ».
- Interface: real radio buttons (arrow keys), one keyboard focus ring, focus kept in « Corriger dans GitLab », the score chart usable by keyboard, status messages announced, a warning before leaving an unsaved form, a 404 page, narrow no-break space before « % ».
- Fixes: a branch typed before the list loaded no longer launches on the reference branch; the report no longer breaks without monthly data; the project summary no longer says « 0 pratique » while loading.
- Project sheet: Activités opens on what is left to do, passing evidences fold into one line, a sticky bar jumps to each dimension; the first step of the plan comes open. Vulnérabilités folds deadlines and sources under one line per response; the heat map lists the weakest first.
- Security: only an admin changes a project's SonarQube key (read with the service token, it could read another project's results); a registry's token realm must be HTTPS on the registry's own domain; Valkey requires a password (generated Secret, kept across upgrades); a link from an answer opens only http(s); a CSV cell starting with spaces then a formula character is neutralised.
- Demo: XSS and injection evidences behave as the real checks, quick wins point at projects that carry the CVE, the journal has entries.

## 1.13.0-skinless — 2026-12-14

Everything in 1.13.0, on the skinless interface.

- Administration checks the tokens: « Vérifier les jetons » on each GitLab instance asks its collector to try the GitLab and SonarQube tokens now, and the row says when they were last checked. A new section « Clés du scheduler » shows whether Dependency-Track, Argo CD, Harbor and Nexus accept the scheduler's keys (accepté, refusé, non vérifié, sans identifiant), checked every hour and on « Vérifier les clés », with the secret to renew. A registry without a login is « sans identifiant », never « accepté »: an anonymous answer proves nothing. No key is shown; the page says when the scheduler is not running or does not answer.
- Quick search in the header: find a project by name or path from any page; the last projects opened come first.
- Project sheet: what the last analysis changed against the one before (evidences gained or lost, score), the project's own open vulnerabilities most urgent first, and each evidence of an activity with its result, a failing one opening its fix in place.
- Vulnérabilités: with nothing chosen the list takes the whole width; a choice opens its projects beside it (below it under 1400 px, brought into view) with a « Fermer » button.
- API: `/vulnerabilities?project=` needs `instance` (a path can exist on two instances, 422 otherwise); an admin still sees the vulnerabilities of a disabled project there.
- Fixes: the quick search keeps its highlight on a list that shrinks, ignores Enter after Escape, and survives a malformed stored history or address.
- CI: an e2e job opens every demo screen in a real browser, light and dark, at 1920, 1440 and 1280 px: no console error, tables that hold together, text at WCAG AA (Playwright and axe).
- Skinless interface, on the model of pupitre's: every style value is a token of `frontend/theme` (colours by role, the 2 px
  spacing unit, named scales of radii, sizes, weights, shadows, durations), on Tailwind v4 (4.3.3, no preflight). Dark mode is
  the `dark` class on `<html>`; a fork restyles Periskope with one file of variables selected by `data-theme` (`theme.demo.css`
  is an example), and renames it, changes its logo or redraws its icons with `configureBranding()` (`src/branding.ts`).
  Rules in `docs/theming.md`, guarded by `src/theme.test.ts`. The screens look the same, within a pixel of rounding.

## 1.12.0 — 2026-12-11

- One scale of urgency: the P1–P4 priority is gone. A CVE shows its severity and its SSVC response (which sets the deadline), with the KEV and EPSS badges that explain it; lists sort by response then severity, « Par projet » counts by response, the report's indicators follow « Immédiat » (fixed on time, mean days by response), the alert fires on a new « Immédiat » finding, and the DSOMM evidence `ledger.sla` and `ledger.kpi_targets` count by response. The ledger keeps its priority column for history. API: `priority` and `by_priority` leave the vulnerability answers; indicators carry `immediate_fixed`, `immediate_on_time` and `days` by response.
- A sign-in page: the badge, one sentence and a « Se connecter » button; nothing leaves for Keycloak before the click. A failure stays on the page and says what happened and what to do: Keycloak unreachable (with its address), access refused, a request expired or opened in another tab, a client misconfigured, a token the API refuses (with the API's reason), a session that expired; the raw message is folded under « Détail technique », and « Réessayer la connexion » starts again.
- An API 401 no longer redirects to Keycloak on its own: when Keycloak signs someone in but the API refuses the token, that redirect looped; the sign-in page now shows the API's reason.
- Vulnérabilités: the analysis coverage and the open vulnerabilities by severity come first, on every view.
- « Par CVE » fits its card at every width, no sideways scroll: fixed columns, a description cut at two lines (whole in its tooltip), long tokens (package coordinates, URLs) broken anywhere; the list and its detail sit side by side from 1400 px only.

## 1.11.1 — 2026-12-11

- Periskope opens on « Mesure »; « Inventaire » is the second tab (`?onglet=inventaire`), and every figure that lists projects still leads to it.
- The theme switch is a switch: a sun on a day sky, a moon and stars on a night sky, the knob sliding with a little overshoot; the new theme spreads from it as a circle where the browser has View Transitions. Without animation when the system asks for less motion.
- The project list's column titles stand over their cells at every width: each row is its own grid (the list is virtualised), so the tracks now come from fixed minimums, never from a row's content; the head carries the rows' 4 px band and reserves the body's scrollbar, themed in both modes.
- A failed analysis reads « En échec » in the list, its error cut under it and whole in the tooltip (it overflowed the column).
- Checked on 21 screens at 1920, 1440 and 1280 px: no overlapping tables or cards, no cell hidden by another element, no column off its title.

## 1.11.0 — 2026-12-10

Ten defects confirmed on 1.10.0 in real use, and two build alignments.

- A run reusing an analysis of more than a day showed no evidence: the time bound followed the run, not the analysis it reuses. It now follows the source; the answer names it (`source_run_id`) and says when the retention dropped it (`purged`).
- `POST /profiles/preview`: exactly `{id, values}` or `{assignment}` (422 otherwise), an unknown profile is a 404, ids are bounded; the profiles screen applies nothing when the estimate fails, and says so.
- A value PostgreSQL refuses (a NUL byte, an integer past 64 bits, a cursor of another sort) is a 422 or 400 in `application/problem+json`, never a 500.
- Headers: HSTS on the shell; `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` on every API answer; `WWW-Authenticate: Bearer` on a 401. `Vary: Accept-Encoding` on compressed files; `theme.js`, `logo.png`, `favicon.png` are revalidated at each visit.
- An unknown query parameter is refused (422) and names the accepted ones; the dashboard sends only the list's own filters. The OpenAPI schema is served with the chart value `api.docs: true`. A wrong method still answers 404, not 405 (it would tell a reserved route exists).
- The CSV export holds what the list shows: the list's filters (`q`, `failed`, `unmeasured`, …) apply to it, and the export button sends them.
- « Mesurés » replaces « analysés » on the dashboard and the report: projects whose last analysis succeeded, the complement of « Non mesurés ». The average score, coverage and score bands are theirs; `/groups` counts `measured` (was `analysed`) and sums their scores only; « Socle niveau 1 à compléter » is the count of its filter.
- Each run records the fingerprint of the check catalogue its score was computed on (`catalog_version`, migration 0020; older runs stay unknown). A diff and the declining projects say when two scores are not comparable.
- Screens stop at 1600 px, centred, header included: on a large screen the table's columns no longer drift apart. Introductions read in lines of 75 characters at most; a date and its column title stay on one line.
- Tables, checked on every screen at 1920, 1440 and 1280 px: no overlapping cells, nothing out of its card, no page scroll. A column's sort button and a row's checkbox are targets of at least 24 px (WCAG 2.2).
- The header shows the Periskope badge at 44 px (`logo.png`), the tab its `favicon.png`; `favicon.svg` is gone.
- The final image's virtual environment belongs to the runtime user (`--chown=10001:10001`).
- Python 3.14 at runtime, in CI and in `.python-version` (uv 0.9.18 in the build and CI images); 3.12 stays the minimum supported. The full suite passes on both.

## 1.10.0 — 2026-12-09

- A workspace manager reads their workspace: the Keycloak group `<slug>.manager` makes every project of instance `<slug>` visible, and nothing of the others; it administers, launches and decides nothing (`Viewer.read_instances`, `/me` › `manages`). Needs a group membership mapper on the client, which the chart cannot declare (README, `docs/prerequis.md` § 10).
- The Keycloak client declares its five roles: `viewer`, `maintainer`, `auditor`, `cert`, `admin` (declared, granted to no one).
- A failed nightly analysis is queued again an hour after it failed, up to `scheduler.nightlyTries` attempts (3); past that it stays failed and one alert per instance and night names the projects. Runs left active by a killed collector are failed at each pass, not only at the catch-up. The administration and `periskope_nightly_failed_projects` show them.
- Tokens are checked, not merely mounted: the collector asks GitLab (`/user`) and SonarQube (`authentication/validate`) at start and at each sync; a refused token shows in the administration, is alerted once (again only after an accepted check) and sets `periskope_token_refused`; GitLab down is « non vérifié », never « refusé » (migration 0019).
- `sonarKey` per instance: `path` (default, `group/project` → `group_project`) or `name` (the repository name).
- `postgres.enabled: false`: the chart renders no CloudNativePG object and reads the database from the Secret `periskope-db-app`, key `uri`.
- `image.pullPolicy` (empty by default: no line, Kubernetes' default).
- The frontend image runs one nginx worker (`auto` counted the host's CPUs).
- « Followed » is written down once: the project's vulnerabilities are measured, with or without findings (unchanged).
- Docs: SBOM to `/api/v1/bom`, VEX to `/api/v1/vex` (a VEX on `/bom` replaces the SBOM), with a VEX example; the external database contract; the SonarQube key.
- The score-drop alert test counts only its own alert (the session database is shared).
- Vulnérabilités: the list comes first, the synthesis (coverage, severities, deadlines) after it.
- Priority reads P1–P4 (« P1 · Critique »), an outlined rank with no severity colour, so the two scales are no longer read as one.
- One title size on every page; in « À arbitrer » one button family (« Décider » is the primary pill); a greyed button says why (Cadrage: the reason; Profils: « Aucun changement »).
- Dead CSS removed (unused classes and pastel tokens, a header rule the current look overrode, a duplicated breakpoint); a running badge keeps its accent outline.
- Vulnérabilités › « Gains rapides »: each dependency version that carries open CVEs in what runs, the smallest version that fixes them all and how many it removes, exploited and critical first (`GET /dt/quickwins`). The fixed versions come from Vulnerability-Lookup (`vulnFeeds.lookupUrl`, CIRCL's or the organisation's own instance): the OSV record of each GitHub advisory DT names, read after each DT synchronisation and kept a week; without one, the latest release DT knows, marked unverified (migration 0018).
- Each CVE links to its Vulnerability-Lookup page instead of the NVD's when `vulnFeeds.lookupUrl` is set.
- « Créer l'issue » on a CVE's sheet, per project: a confidential GitLab issue opened with the person's own GitLab account (« Corriger dans GitLab » login), due at the correction deadline, naming the update that fixes it; one per project and CVE, its link shown to everyone who sees the project (`POST /projects/{instance}/{path}/cve/{key}/issue`, audit `cve.issue`).
- The CVE sheet's last two cards stay side by side, the history (five columns) on the wider side.
- Light or dark from the header (« Mode sombre / Mode clair »), kept in the browser; without a pick the system's, followed live; set before the first paint (`theme.js`), and prints are always light.
- Interface review: errors shown where a page waited forever (report, Mesure/Analyse, vulnerabilities, administration); buttons disabled while sending; tables no longer cut dates and words mid-way; one sort arrow; « Basse » in yellow, apart from « Moyenne »; dark contrasts fixed (critical severity, heat map, placeholders, field borders, cards outlined); the « À arbitrer » count no longer paints the group tree's counts red; radio choices no longer announce two roles; one wording per action (« Prolonger de 90 jours », « Valider » primary after « Refuser »); « Dependency-Track » spelled out, « Non classés » everywhere.
- Every dropdown is the same pill and list (`Select`): profiles, decision target; an open list is no longer cut by its table.

## 1.9.0 — 2026-12-09

- Argo CD on one cluster: an application without `periskope.io/environment` takes its environment from its destination namespace, matched against `argocd.environments` (shell patterns, e.g. `prod: ["*-prod"]`).
- `docs/prerequis.md`: what to create besides the GitLab projects, and what each missing piece leaves unmeasured.
- `repo.allowed_sources`: the organisation's Harbor and Nexus (`signing.harborHosts`, `signing.nexusUrl`) are allowed sources by themselves; `supply.allowedSources` only adds others.
- Supply chain, nine checks that read a fact where it happens, never the presence of a job (63 checks, 53 DSOMM activities):
  - `gitlab.signed_commits`: the branch's last 20 commits carry a signature GitLab verified (`verificationStatus`, one GraphQL query);
  - `gitlab.ephemeral_build`, `gitlab.ephemeral_test`: one sensor, two steps: the runner executor that took each build or test job (`kubernetes`: a new pod per job); shell and docker fail, docker-autoscaler and instance are to confirm;
  - `ci.antivirus_dependencies`, `ci.antivirus_deliverables`, `ci.sandbox_detonation`: the reports the new CI components `ci/preuves/antivirus.yml` and `ci/preuves/detonation.yml` leave in the artifacts, read and judged (files scanned, nothing found, signature base of the day, under 30 days, kept a year; for the detonation, each binary run, sandbox runtime and no network measured by the job, no suspect behaviour);
  - `deploy.gitops_journal`: Argo CD's journal for each application of the project: revision, image pinned by digest, date, actor;
  - `deploy.signature_verified`: the cosign signature of the digest that runs, verified by Periskope itself with the organisation's public keys (classic layout);
  - `org.security_attestation` (hint): the dated, approved security organisation published in the group's `securite/organisation.yaml`.
- Argo CD and registries, read only and optional (chart `argocd`, `signing`): the scheduler reads Argo CD hourly with Dependency-Track, ties each application to its project (annotation `periskope.io/project`, else the image path) and verifies each new digest once (migration 0016).
- What the audit asks for beyond (74 checks, 59 activities, each mapped after reading the full text of DSOMM 5.0.2; three local practices where DSOMM has none):
  - `gitlab.role_attribution` (Account inventory): every human Maintainer and Owner holds a role, by GitLab account, in the approved organisation;
  - `org.incident_register`, `org.incident_analysis`, `org.annual_review` (Security-Lessoned-Learned): GitLab incidents of the group's `securite` project, qualified, fed (a quiet period is declared `incident::neant`), each closed one analysed; the yearly review with its map of risk areas (hint);
  - `ledger.kpi_targets` (Generation of response statistics): the indicators held to their targets instead of written in prose;
  - `repo.allowed_sources` (Evaluation of the trust of used components): lock files, package manager settings, `FROM` and CI `image:` only from the allowed hosts (`supply.allowedSources`);
  - `gitlab.sast_incremental`: static analysis in each merged MR's own pipeline, SonarQube gate on new code;
  - `gitlab.tests_archived` (local): the tag pipeline's JUnit reports kept a year;
  - `deploy.immutable_storage` (local): Harbor immutable-tag rule over everything and the push in the project log, Nexus release repositories ALLOW_ONCE (`signing.harborHosts`, `nexusUrl`, `nexusRepositories`);
  - `ci.reproducible_build` (local): the security project's « reconstruction » job (`ci/preuves/reconstruction.yml`) rebuilt the delivered version to the same digests;
  - `deploy.same_digest` (Same artifact for environments): the digest in prod first ran in a test application (`periskope.io/environment`);
  - the GitOps journal also requires Argo CD's installer report: last operation succeeded, synced, healthy (migration 0017).
- Call budget of an analysis: 17 GitLab calls at most (was 8), 12 when the commit has not changed; CI and rebuild reports are read only when their job exists.

- Naming: the team deciding on CVEs is the « cellule cyber » on every screen and message (the Keycloak role stays `cert`); CERT-FR is only the national feed.
- « À arbitrer »: a decision or a proposal takes a CVE out of the queue only for the projects it covers; decisions run out come back like lifted ones, until a new decision on the same scope; the menu counts CVEs, not lines; a team's proposal shows the protection it names; refusing asks for a reason the team reads.
- Decisions: only on a CVE open in at least one project of the scope; « lower » and « raise » must move the response away from the policy's; reasons kept once; a new decision on the same scope replaces the one in force (« remplacée par la décision n° … »); the ledger and the CVE sheet follow a decision at once; lowering or raising starts the deadline on the day of the decision.
- Contested scores: the cyber cell can retain one source (« Retenir une source », migration 0015): its vector becomes the base in the projects the decision covers, then the profile and the policy apply; lifted when a source changes its vector.
- Auditor: reads the queue, the profiles with their history and the audit log (menu « Journal »), without any action.
- Scope: `/cert/summary` and the report count only the decisions that touch the reader's projects; the context of a CVE outside the reader's projects is « introuvable »; a decision on the organisation or an instance warns that every team reads it.
- CVE sheet: its header shows the response in force in our projects; « Versions touchées » lists a GHSA and its CVE alias once and no longer shows DT's raw response; EPSS falls back to DT's when Periskope has no feed, as in the list; a decision past its end shows « Expirée » at once.
- Profiles: a name of spaces is refused, names are unique whatever the case, the default profile cannot be deleted (409), the history refreshes after a save, a project can be set back to the default profile, a deletion records the assignments it dropped; the auditor and admins get the Profils menu.
- Administration: « Analyser tout » counts only what it adds (a second click within the minute adds nothing and writes no audit line) and warns when no collector runs; audit log filters for decisions and profiles.
- Decisions can last 30 to 365 days in the form, a confirmation too; the EPSS lift line says when the EPSS is already above the threshold.

## 1.8.0 — 2026-12-08

- Screens use the whole width of the window instead of a 1 480 px centre column; long component names, paths and vectors wrap inside their cell, and a table wider than its card scrolls inside the card, never the page. A delivered version's open CVEs get the larger column, and the full width below 1 600 px; two-column pages stack below 1 200 px.
- Decisions, after a functional test by agents playing each role:
  - a decision taken on a CVSS such as 6.1 was lifted at the next scheduler pass (« score revu de 6.1 à 6.1 »: the snapshot was compared as a 4-byte float);
  - accepting and refusing the same proposal at once (double click, two tabs) could both succeed: only a pending proposal is accepted or refused, the other gets 409;
  - a viewer outside a scope could tell which groups, projects and decisions exist from 403/404/409 answers: rights are checked first, and someone else's decision is « introuvable »;
  - two decisions in force on the same scope: the latest wins; raising a CVE starts its deadline on the day of the decision; lift reasons and statuses in French (« 0,2 % à 60,0 % », « décision levée »).
- CVE in our context (cyber cell): a Keycloak role `cert` reads everything, decides on CVEs and keeps the environment profiles.
- Environment profiles: a kind of environment (exposure, SSO, data, criticality) described once, assigned to GitLab groups or projects; every CVE is scored again in it (CVSS environmental metrics, FIRST's formula through the `cvss` library, 3.x and 4.0). The environmental severity sets the priority and the modified vector feeds SSVC. A preview shows how many CVEs go down or up before a change is saved. Screen: Administration › Profils d'environnement (migration 0014).
- CERT decisions on a CVE, for the organisation, an instance, a group or a project: lower, raise, not concerned or confirm, with VEX reasons and a duration. Floor: an exploited CVE running in prod never goes below « out of cycle ». A decision lifts itself when the threat changes (KEV, CERT-FR, EPSS past the threshold, higher CVSS). A GitLab Maintainer proposes for their group or project, the CERT accepts or refuses. Shown on the CVE sheet, counted in the report.
- « À arbitrer » queue: new exploitations touching the park, team proposals, lifted decisions, decisions ending soon, contested scores.
- Each source's CVSS vector (NVD, GitHub, OSV) is kept; the highest counts, and a 2-point spread marks a contested score (badge and filter on Vulnérabilités). CVEs rejected by their CNA are ignored. A build or test dependency (CycloneDX scope optional or excluded) goes one response down.
- CERT-FR alerts (`vulnFeeds.certfrUrl`, internal mirror) count as exploitation, like KEV. A KEV CVE tied to a ransomware campaign is immediate, even outside prod.
- EPSS kept at its 30-day peak, so a priority does not flap; the deadline runs from the latest of detection, exploitation becoming known and EPSS crossing the threshold.
- Tests: a CVE detection date in the feeds test is relative to today (the fixed one ran out of its deadline on 5 December).
- Administration: « Analyser tout » queues an analysis of every tracked project of an instance on its default branch (`POST /admin/instances/{instance}/analyse`), recorded in the audit log and under the admin's name. A double click within the minute queues nothing more.
- Visibility: a project shows in Periskope from the Developer level up (group or project). Guests and Reporters no longer see it: evidence, branches and vulnerable components are more than GitLab shows them on a private project.
- Rights come from GitLab only: the hand-granted rights table, never written by any screen or route, is dropped (migration 0013), with the code that read it and its "whole instance" namespace. Admins stay the Keycloak `admin` role and the `admins` list.
- Portfolio: « Projet » sorts on the name shown (the path's last segment), and a second click on a column reverses it (`dir=asc|desc`, keyset paging both ways).
- Detailed CSV: dimensions and practices under their French names, as on screen (one table per language of the code, kept equal by a test).
- Administration opened by a non-admin says the area is for Periskope admins instead of « Not Found ».
- Project page: the badge of an analysis launched there stays on « Terminée » or « Analyse impossible » once it ends instead of vanishing.
- Run page: no comparison asked for an analysis that does not exist.
- Fonts are served as files, never inlined as data: URIs the Content-Security-Policy refuses (one console error per page).
- Scheduler log: each GitLab member event logs how many cached rights it dropped (`member_event … forgot=`).
- CI evidence: a scanner job the runner never really played (system failure, timeout, scheduling) no longer counts as run; one whose own script failed still does.
- Sync: the first commit of a project created empty queues a sync, so the project is followed within minutes rather than after the night's sync.

## 1.7.2 — 2026-12-04

- Frontend image: the official nginx image (1.30.8), made unprivileged at build time. `nginxinc/nginx-unprivileged` stopped at 1.30.6 in October and carries four critical CVEs fixed since (HTTP/2, HTTP/3 and mail proxy use-after-free, HTTP/2 window overflow); the image scan stopped the 1.7.1 pipeline on them.
- Rights: a member added, removed or changed in GitLab (group or project) reaches Periskope in under a minute instead of 15: the system hook drops that person's cached rights, and a renamed or deleted group drops them for the whole instance.
- Audit log: withdrawing a scope decision names its target with the instance, like setting it does.
- Errors: every error, a route that does not exist included, answers in the same problem+json shape, so an admin route refused to a non-admin cannot be told apart from a route that does not exist.
- Evidence tab: a check set aside on the project or its instance shows as set aside, not as missing with a fix offered (`/checks?instance=&project=` returns the decision in force for that project).
- Sync: a project GitLab is about to delete (delayed deletion, or under a group renamed `-deletion_scheduled-`) is no longer tracked.
- Spec: the role table follows the code (launching and scoping go by the GitLab level, not the Keycloak role).

## 1.7.1 — 2026-12-03

- Chart: `podLabels`, extra labels on every pod (a team or cost-centre label, or the one a cluster NetworkPolicy requires to let a pod out to GitLab), set from the values instead of patching the rendered manifests at each upgrade. An empty value drops a label a shared values file set; the chart's own labels stay (selectors and network policies rely on them, a podLabels entry naming one is refused) and selectors are untouched.
- Project sync: `trackedNamespaces: ["*"]` follows every top-level group of the instance, listed again at each sync, so a root group created after the deployment joins without editing the values (excluded namespaces still apply and are not read). A listed group deleted before its projects are read is skipped and retires nothing. Group create, rename and destroy system-hook events now queue a sync too: a renamed or deleted group moves or removes its projects without project events of their own.
- Filter dropdowns (audit log, scope, vulnerabilities): a pill that opens an animated list with a check on the current choice, driven from the keyboard like a select, without motion under reduced-motion.
- First sign-in: while rights are still being read, the empty dashboard says so instead of « Aucun projet »; `/me`, asked every second during that wait, no longer rewrites the user's row each time.
- Tests: the fake GitLab's dated data is judged at its own date (two tests had broken as the calendar moved on).
- Frontend: react-router 7.18.7. Every 6.x has a high-severity open redirect and a ReDoS in route matching, and `npm audit` stopped the pipeline; the pages and links behave as before.

### Since 1.7.0, documentation

- Delivered versions, contract only (no code change): for each brick chosen, the GitOps job merges the code SBOM from DT with the CycloneDX SBOM Trivy generates for the brick's OCI image in Harbor, and uploads the result back into the brick's DT project before building the delivered version. Periskope then sees the image's CVEs too, read once with the brick's VEX. Checked on DT 5.2.1 with an SBOM from Trivy 0.58.1 (CycloneDX 1.6); pulling from Harbor itself is not checked (no Harbor on the lab).

## 1.7.0 — 2026-11-17

- Dependency-Track: a delivered version is now a DT project tagged `version-livree`, built by the GitOps template from the chosen brick versions (each brick a component named and versioned as its own DT project), so it reads as a whole in DT and a brick version can be in several delivered versions, of one CMS or several. Collection projects could not: a DT project has one parent. Periskope finds the bricks among the components, reads their findings and analyses once on their own project, and keeps which delivered versions hold which brick (migration 0012, `dt_members`). The GitOps template has to change accordingly (README). A brick's VEX must list the components it concerns: DT 5.2.1 accepts a VEX that only points at the SBOM's references and ignores it. Checked end to end on the test DT 5.2.1 (export, cyclonedx-cli 0.27.2 hierarchical merge, tag, VEX, Periskope's sync with its read-only key).
- First sign-in: while the instance's collector reads a person's GitLab rights, `/me` names the instances still being read and the interface waits (« Lecture de vos droits GitLab ») instead of showing « 0 projet »; after 15 s it opens with a banner and reloads by itself once the rights are read. A rights entry still in use is read again before it expires.
- Dependency-Track: lapsed exceptions are counted the same way in the work items, the exceptions page and the indicators (a retired version no longer counts in one and not the others); the list of delivered versions counts only the findings its pages show; a delivered version none of whose bricks the viewer sees is a 404.
- Project sync: a project deleted and created again at the same path, or two projects that swap paths, no longer stop the whole sync of the instance.
- The portfolio sorted by last success pages to the end again (the second page failed).
- Vulnerabilities: the severity filter is applied by the API, over every CVE, not over the 1 000 first.
- Administration: the audit log pages on (date, target), so the hundreds of rows of one bulk scope decision are all shown; every excluded project is listed, not the first 100; a filter for the fixes made from Periskope.
- Screens: missing practices read as projects without the practice (red bar, « 65 / 91 projets sans »), never as a score; the tables of an open CVE stay inside their cards; the level-1 tile is green only when every project has its foundation; the Immediate deadline comes from the settings; a score change with no evidence change says it comes from the scope or the target level; scope and branch selections no longer carry over to another level or project.

## 1.6.1 — 2026-11-16

- CI: the `python` job installs git, which the repository listing test of 1.5.2 drives; `main` had been red since. 1.6.0 was tagged but its images were never built (the lab runner failed three times), so 1.6.1 is the first published 1.6.

## 1.6.0 — 2026-11-16

- Dependency-Track as it is organised in production: one DT project per GitLab repository, named by its full path (`group/subgroup/project`), its version the GitLab tag, at any depth. Before, only the direct children of a root project were read, and only a root named `… · prod|test|dev` was an environment: on such a DT nothing was linked and every production check stayed unknown.
- A delivered version is a DT collection project, named after the CMS with the delivery's version, that the GitOps repository fills with the chosen brick versions. Periskope reads every collection by itself, nothing to link by hand, and counts a delivered version as production: `dt.prod_component`, `dt.prod_artifact`, `dt.prod_dependencies` and the CVE exposure read its bricks. GitLab topics stay the fallback. A project in no collection counts its latest SBOM, without environment.
- `dt.same_artifact` can no longer compare with test or dev (DT says what is delivered, not where it ran before): it fails a brick deployed by tag and is unknown otherwise.
- Only the versions that run are read in DT (components and findings): the collections' bricks and each other project's latest SBOM, not every version DT keeps.
- The last-segment match (`lib` for `team-a/sub/lib`) is gone: a DT group could be taken for a project of the same name.
- Migration 0011: `dt_collections`, the views `dt_trees` and `dt_bricks`; `dt_projects` loses `root`, `kind` and `env` and is read again at the next sync.
- Checked against a real Dependency-Track 5.2.1: a collection (`AGGREGATE_DIRECT_CHILDREN`) with hand-picked versions in a subgroup, read with the read-only API key.
- Repository cleaned for publication: `docs/mesure-gros-depot.py` and `docs/vuln-feeds.gitlab-ci.yml` removed, the specification now in Markdown (`docs/spec.md`, from the Claude Doc), the lab's Keycloak URL no longer in `frontend/public/config.json` (the chart writes it).

## 1.5.2 — 2026-11-15

- Large monorepos are read whole: the repository listing comes from one shallow git fetch of the commit's trees (no file contents), with the service token's `read_repository`. gitlab-org/gitlab: 118 195 files in 2 s and 6 MB, where the paginated tree API stopped at 120 s with folders only. The paginated listing, capped at 50 000 entries or 120 s, stays as the fallback when git cannot read the repository. The image now carries git.

## 1.5.1 — 2026-11-14

- Large monorepos: the report types of the branch's pipelines are read by their own query, over the last 5 pipelines instead of 20. On gitlab-org/gitlab (about 1 200 artifacts per pipeline) the single project query took more than 60 s, gitlab.com gave up and the whole analysis failed as « GitLab injoignable ». If that query still fails, only the checks that need reports (`gitlab.sbom_artifact`, `gitlab.vuln_layers`, `gitlab.secure_headers`, `dt.sca`…) are unknown. About 8 GitLab calls per analysis instead of 7.
- A cut repository listing says « (0 fichier), la suite… » again: the sentence comma was turned into a space with the thousands separators, and « fichier » now agrees.
- Dependency-Track is required on every instance (README): without it « Inventory of production components » (level 1) stays unknown and no project reaches the « socle N1 ». Decided: no fallback on the GitLab topic, no default exclusion.
- `docs/mesure-gros-depot.py`: a read-only measurement of one large repository, run in an instance's collector pod. It lists the tree as an analysis does, runs every check once and says what stopped the listing (the 50 000-entry cap or the 120 s). On the lab GitLab: 0.19 s per page of 100, so the cap stops it; on gitlab.com, anonymous, about 1.2 s per page, so the time does.
- Vulnérabilités: « Par CVE » is no longer shown pressed on the « Par version livrée » and « Exceptions et VEX » views.

## 1.5.0 — 2026-11-14

- The five scanner checks read in the merged CI (`gitlab.secret_detection`, `gitlab.image_secret_scan`, `gitlab.dockerfile_lint`, `gitlab.sast`, `gitlab.dead_code`) now need the declared job to have run, succeeded or failed, in the last pipelines (10 of the project, 10 of the branch, 5 of tags). A job declared but never run fails; a result still waiting for its first pipeline is marked `pending` and judged again at each run, even at the same commit. No extra GitLab call on an unchanged commit once the job has run.
- Dependency-Track counts in the checks: an SBOM held by Dependency-Track passes `gitlab.sbom_artifact` (« SBOM of components ») and is the dependency layer of `gitlab.vuln_layers`.
- Seven new checks read from what Periskope already stores, 54 checks and 48 activities in all: `dt.sca` (Software Composition Analysis, level 2), `dt.prod_component`, `dt.prod_artifact`, `dt.prod_dependencies` (inventory of production components, artifacts and dependencies, levels 1, 2, 3), `dt.same_artifact` (level 4, hint: the production version was seen in test or dev and is not deployed by tag; versions are compared, not digests), `ledger.sla` (no open vulnerability past its deadline, level 3) and `ledger.fix_rate` (level 3, hint: a measurement, no threshold). Without a production tree in Dependency-Track the inventories follow the GitLab topic: `prod` fails, `test` or `dev` is not applicable, no topic is unknown.
- On an instance where Dependency-Track is not linked, the four checks that need it are unknown. « Inventory of production components » is level 1: such a project no longer counts in the « socle N1 » unless the activity is excluded from the scope, as for the level-1 SonarQube activities.
- Checked against a real Dependency-Track 5.2.1. Its API key needs one more team permission, `SYSTEM_CONFIGURATION_READ`: without it Dependency-Track refuses (403) the date of the last mirror of each CVE source and the source shows a read error. A source whose first mirror run failed no longer shows a completion date: it is listed as stale.
- Accessibility, found by reading the real interface through the desktop accessibility tree: each practice table of a project page carries the name of its DSOMM dimension, the sort arrows and the « Comment corriger » chevron no longer leak into button names, the practices tooltip agrees in number (« 1 partielle »), every table of the interface now carries an accessible name, each « Comment corriger » button names, for screen readers, the evidence or step it fixes, the administration error state has a page heading, and the tab title and focus wait for the new page's heading instead of keeping the previous page's title when a page loads slowly (seen on the report).
- Code review fixes: a CI job only counts as run under its exact name or as a parallel or matrix run of it (« sast:report » no longer counts for « sast »); a result judged again after waiting for its first pipeline becomes the commit's reference, so later runs at that commit read nothing again; the « dt.same_artifact » title says it compares version numbers, not digests.

## 1.4.1 — 2026-11-13

- « Pratiques absentes » (Analyse): each practice shows its DSOMM family (icon, colour, name), its level and the share of projects; filter by family with counts. The DSOMM profile (Mesure) uses the same icons and colours. Family colours are the validated categorical palette (CVD-checked, light and dark), always written beside. API: `dimension` on each item of `gaps`.
- Layout checked at 1440, 1280, 1024, 768 and 390 px: no side scroll, no overlap, nothing outside its card, no clipped text.

## 1.4.0 — 2026-11-13

- Repository checks on large repositories: the tree is read whole (up to 50 000 entries or 120 s, instead of 1 000 entries); `.gitignore`, CODEOWNERS, SECURITY.md and the pre-commit files are read by name, exact whatever the size. A listing still cut never yields « non applicable » or « absent »: the check is unknown and says how much was read (`entries_read`, `files_read`, `truncated`). Before, a Dockerfile or a manifest past the first 1 000 entries made the practice not applicable and raised the score.
- Dependency-Track, read only (plan P1–P10 of the CVE follow-up doc): hourly read of DT's trees (one per environment, one per JAR delivery) with their bricks, components and findings; DT's findings replace GitLab's dependency and container ones (no double count), GitLab keeps SAST, secrets and DAST. Bricks without SBOM, deployed by tag, with components without purl, lapsed exceptions and stale CVE sources in « Travail à faire ». Views « Par version livrée » (with comparison), « Exceptions et VEX », « Fiche de suivi » of a CVE, deployed versions on the project page. Chart `dependencyTrack.*`. Migration 0010.
- SSVC response (Immédiat, Hors cycle, Planifié, Différé) on every vulnerability; the correction deadline follows it (7, 30, 90 days, none). Settings `sla_immediate_days`, `sla_out_of_cycle_days`, `sla_scheduled_days` replace the four deadlines by priority; `exception_days`. API: `response` on findings, `by_response` and `sources` on the summary, `overdue` and `sla_hours` keyed by response.
- Ledger of every finding opened and closed; report section « Indicateurs de suivi des vulnérabilités » (critical CVEs fixed on time, mean time to fix, stock past deadline, SBOM coverage in prod, exceptions). API `GET /indicators`, `/dt/work`, `/dt/versions`, `/dt/versions/{uuid}`, `/dt/compare`, `/dt/cve/{key}`, `/dt/exceptions`.
- Alerts: a new vulnerability of critical priority, once per CVE and project, naming the CODEOWNERS security referents; a CVE source older than 2 days. Alerts sent are recorded in the database (`alerts_sent`), no longer in Valkey.
- Air-gap: the Valkey and PostgreSQL images are chart values (`image.valkey`, `image.postgres`) to point at an internal mirror, and both use `image.pullSecret`. README « Without Internet (air-gap) »: images, chart, prerequisites, private CA, KEV/EPSS.
- Dashboard in three tabs (`?onglet=`): « Inventaire » (the project list, with an « Environnement » column), « Mesure » (tiles, DSOMM profile, distribution, trend, heat map) and « Analyse » (« Travail à faire »: vulnerabilities past deadline, level-1 foundation incomplete, in decline, not measured, without environment, each line opening its list; every absent practice of the scope with its share of projects, most widespread first; projects to watch). `gaps` on `/projects/summary` is no longer cut to five; the report keeps the first five.
- Environments: a project's GitLab topic `prod`, `test` or `dev` is its environment. Filter « Tous / Production / Test / Développement / Non classés » on the dashboard and the Vulnerabilities tab, kept when changing tab, instance or group; the report and the CSV exports follow it. API: `?env=prod|test|dev|none` on the project, summary, trend, heat map, vulnerability and export routes; `topics` on `/projects` rows, `envs` on `/projects/summary`. Migration 0009 adds `projects.topics`, filled at the next synchronisation.
- Vulnerabilities tab: a « Par projet » view next to « Par CVE », projects most impacted first (open vulnerabilities by priority, past deadline, exploited), loading more while scrolling. API `GET /vulnerabilities/by-project`.
- Default correction deadlines now follow the SECURITY.md template that Periskope proposes: critical 7 days, high 30 days, medium 90 days (low stays 90 days). Deadlines an admin already changed are kept.

## 1.3.1 — 2026-11-09

- KEV and EPSS feeds: with a private CA (`oidc.caConfigMap`), the feeds trusted that CA alone and refused every public certificate (seen on the lab: `ConnectError`). They now trust the public authorities and the private CA together. A failed read says its cause (certificate, DNS, timeout), still never the address.

## 1.3.0 — 2026-11-09

**Retours UX**
- Open vulnerabilities leave the dashboard (no tile, card or list badge): they live in the « Vulnérabilités » tab, and in a « Vulnérabilités » tab of the project page.
- The « Vulnérabilités » tab opens on the scope's coverage: share of projects whose count can be trusted, split into « remontent des vulnérabilités », « SBOM publié, aucune vulnérabilité », « sans SBOM CycloneDX » (a zero that proves nothing) and « non mesurés »; one click lists the projects of a group. API: `vuln_coverage` on `/projects` (row and filter) and on `/projects/summary`.
- Practices behind the score: the project page reads « 21 pratiques absentes sur 36 attendues » with partial, done and unverified counts; the project list gains a « Pratiques » column; the dashboard shows absent practices per project on average. API: `practices` on `/projects` rows and `/projects/summary`.

- Dashboard tiles fit a low maturity: « Socle niveau 1 en place » (every level-1 practice implemented), « En progrès sur 30 jours » (with those in decline), « Pratiques absentes par projet », « Non mesurés » (never analysed or failing). « Niveau cible non atteint » left the tiles and filters (still in the report). API: `foundation_ok`, `improving`, `declining`, `compared`, `unmeasured` on `/projects/summary`; filters `foundation_missing`, `trend=up|down`, `unmeasured` on `/projects`.
- Project page « Branches » tab: every GitLab branch with its latest analysis, score, gap to the reference branch and an « Analyser » button for maintainers; analysed branches since deleted stay listed. API: `GET /projects/{instance}/{path}/branch-scores`.

**Vulnérabilités (gestion des CVE)**
- Severity colours are GitLab's own (vulnerability report tokens red-800, red-600, orange-400, orange-300, blue-400), each severity shown with its CVSS range (critical 9.0–10, high 7.0–8.9, medium 4.0–6.9, low 0.1–3.9).
- Age of each open vulnerability (from GitLab's first detection, `detectedAt`) and correction deadlines by severity: 24 h, 7, 30 and 90 days by default, admin settings `sla_*`. Counts past the deadline per severity, per CVE and per project. Dates arrive with each project's next analysis.
- Priority of each CVE from exploitation feeds read nightly from an internal mirror (chart `vulnFeeds.kevUrl`, `vulnFeeds.epssUrl`): in CISA's KEV → critical; EPSS ≥ threshold (admin `epss_high_pct`, 10 %) → one level up; low EPSS brings a critical to high; otherwise the severity. Deadlines and « hors délai » follow the priority; « Exploitée (KEV) » badge and EPSS shown per CVE; feed dates and errors shown on the Vulnerabilities tab. Migration 0008 adds `vuln_kev`, `vuln_epss`, `vuln_feeds`.
- Feed URLs may be the official sites, go through `vulnFeeds.proxy`, or hold `{date}` for a daily archive (most recent of the last 7 days); `docs/vuln-feeds.gitlab-ci.yml` copies both feeds into a Nexus raw repository each day.
- Admin settings: `alert_drop` was shown but not saved; it is now.

**Authentification**
- The API no longer checks the token's audience: Keycloak needs no audience mapper. Tokens must still come from the Periskope client (`azp`), from the realm's issuer, signed and unexpired. Chart value `oidc.audience` and `PERISKOPE_OIDC_AUDIENCE` are gone (an old value is ignored).
- Admins by Keycloak login: chart value `admins` (`PERISKOPE_ADMINS`), kept in the deployment repository's `admins.yaml`. A listed login is admin whatever its Keycloak roles; roleMap, client roles and hand grants still work.

**Catalogue**
- The 6 OpenSSF Scorecard entries are removed (never collected, duplicates of existing checks): 47 retained checks. Migration 0007 drops their scope decisions.

## 1.2.0 — 2026-11-04

**Vulnérabilités**
- New « Vulnérabilités » tab: open vulnerabilities of the default branch grouped by CVE (by title without one), searchable, filtered by instance, group and severity; one click lists every project it touches, with its score.
- Portfolio card « Vulnérabilités ouvertes » links to it; the committee report gains an open-vulnerabilities section.
- Read from GitLab's vulnerability report (Ultimate); on CE it says « non mesuré », never zero. Migration 0006 adds the per-project findings.

**Security and robustness (code audit)**
- Plain realm roles of other applications (`admin`, `auditor`) no longer grant Periskope rights: only `periskope-*` realm roles, `oidc.roleMap` entries and client roles count.
- « Corriger dans GitLab »: the GitLab login is bound to the browser that started it; a login link opened by someone else completes nothing.
- Runs left active by a stopped collector are failed by the nightly catch-up instead of blocking their project.
- Hand-granted rights: a project grant opens that project, an instance grant without namespace the whole instance.
- A project listing cut short by the page limit retires no project; a failed nightly task is retried; a tampered cursor is a 400.
- API docs (`/api/v1/docs`) are off unless `PERISKOPE_API_DOCS=true`.

**Interface**
- Long names no longer overflow cards and tables (tooltips on truncated paths), dashboard layout fixed between 1000 and 1400 px.

## 1.1.0 — 2026-11-03

**Corriger dans GitLab**
- A Maintainer fixes a failing check from its project page: a preview first, then one click applies it with their own GitLab account (OAuth, PKCE). Periskope's service token stays read-only; nothing is ever changed without that click.
- GitLab settings are changed in place (protected branch, force push, pipeline must succeed, visibility, approvals, secret push protection, nightly schedule, masked variables); files arrive as a merge request on a `periskope/…` branch, never pushed to the default branch, and an existing file is never overwritten.
- Each fix is audited (`fix.apply`, `fix.refused`); a setting fix re-analyses the project. Premium and Ultimate fixes are not offered on CE.
- Off by default: `instances[].fixes: true` plus a GitLab OAuth application (`gitlab-oauth-<slug>` Secret, scope `api`); the chart generates the key that encrypts the borrowed GitLab tokens.

**Rights and identity**
- Keycloak roles are mapped to Periskope rights by configuration (`oidc.roleMap`); new `auditor` right reads every project without administering (e.g. a workspace `manager`).
- Account matching by login for LDAP-only realms (`identity.match: username`, optionally GitLab LDAP accounts only), as an alternative to the verified e-mail.
- Launching analyses and scoping a project follow GitLab: Maintainer or Owner of the group or project. The Keycloak `maintainer` role no longer grants it (v1 security audit).

## 1.0.0 — 2026-11-01

First release announced to teams. Periskope reads several GitLab instances, measures 53 OWASP DSOMM 5.0.2 checks per project without asking teams anything, shows each user only the projects they belong to in GitLab, and says what to fix and how.

**Measure**
- 47 collected checks (GitLab API, repository, SonarQube); the 6 Scorecard checks are scoped out by default (no Internet access).
- Score, coverage and per-dimension score up to each project's target level; an unknown result never counts as a failure.
- Sample, vendored and generated code (`examples/`, `vendor/`, `fixtures/`…) is never judged as the product.
- Results are reused only for the same commit, settings, SonarQube analysis and check-engine version.

**Use**
- Dashboard by GitLab instance, group and subgroup; "my projects" first when the scope is small.
- Project page: where to start, practices and checks with filters and sorting, a fix guide for each of the 53 checks (steps, snippet, official docs), to-do, history, branch analysis compared with the default branch.
- Trend, declining projects, heat map, CSV exports (with justifications), printable committee report.
- French names for practices and dimensions; plain-language definitions next to each term.
- Score-drop alerts to Mattermost or any JSON webhook (URL in a Secret).

**Operate**
- Helm chart: one collector, queue and KEDA rule per instance; CloudNativePG primary and replica with continuous WAL archiving and a nightly base backup; Prometheus ServiceMonitor, PodMonitor and alert rules.
- CI: tests with a 70 % coverage gate on the check engine (95 % measured), secret detection, SAST, SBOM, dependency and image scans.

**Security**
- A Keycloak user is tied to a GitLab account only through a verified e-mail; every route hides other teams' projects behind a 404 (tested per route); read-only toward GitLab; no code from analysed repositories is ever run.

**Known limits**
- SonarQube checks untested against a real server (they stay "undetermined" until one is configured).
- Deployment is still run by hand (`helm upgrade`), not by the CI.
- Guests see raw evidence; Keycloak "maintainer" acts on every project the user belongs to; alerts go to one channel for all teams. Planned for 1.1.
