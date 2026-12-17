{{- define "periskope.image" -}}{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}{{- end }}
{{- define "periskope.tokenSecret" -}}{{ if $.root.Values.crossplane.enabled }}gitlab-token-{{ .i.slug }}{{ else }}{{ .i.tokenSecret | default (printf "gitlab-token-%s" .i.slug) }}{{ end }}{{- end }}
{{- define "periskope.webhookSecret" -}}{{ if $.root.Values.crossplane.enabled }}gitlab-webhook-{{ .i.slug }}{{ else }}{{ .i.webhookSecret | default (printf "gitlab-webhook-%s" .i.slug) }}{{ end }}{{- end }}

{{- define "periskope.pod" -}}
securityContext: { runAsNonRoot: true, runAsUser: 10001, seccompProfile: { type: RuntimeDefault } }
automountServiceAccountToken: false
{{- with .Values.image.pullSecret }}
imagePullSecrets: [{ name: {{ . }} }]
{{- end }}
{{- end }}

{{- define "periskope.container" -}}
image: {{ include "periskope.image" . }}
{{- with .Values.image.pullPolicy }}
imagePullPolicy: {{ . }}
{{- end }}
securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: [ALL] } }
env:
  - name: PERISKOPE_DATABASE_URL
    valueFrom: { secretKeyRef: { name: periskope-db-app, key: uri } }
  - name: PERISKOPE_VALKEY_PASSWORD
    valueFrom: { secretKeyRef: { name: periskope-valkey, key: password } }
  - { name: PERISKOPE_VALKEY_URL, value: "redis://:$(PERISKOPE_VALKEY_PASSWORD)@periskope-valkey:6379" }
  - { name: PERISKOPE_INSTANCES_FILE, value: /etc/periskope/instances.json }
  - { name: PERISKOPE_SECRETS_DIR, value: /var/run/secrets/periskope }
  - { name: PERISKOPE_TIMEZONE, value: {{ .Values.timezone | quote }} }
  - { name: PERISKOPE_NIGHTLY_TRIES, value: {{ .Values.scheduler.nightlyTries | default 3 | quote }} }
  - { name: PERISKOPE_API_DOCS, value: {{ .Values.api.docs | default false | quote }} }
  - { name: PERISKOPE_TENANT_NAME, value: {{ .Values.tenant.name | quote }} }
  - { name: PERISKOPE_PUBLIC_URL, value: {{ printf "https://%s" .Values.host | quote }} }
  - { name: PERISKOPE_OIDC_ISSUER, value: {{ .Values.oidc.issuer | quote }} }
  - { name: PERISKOPE_OIDC_CLIENT_ID, value: {{ .Values.oidc.clientId | quote }} }
  - { name: PERISKOPE_ROLE_MAP, value: {{ .Values.oidc.roleMap | toJson | quote }} }
  - { name: PERISKOPE_ADMINS, value: {{ .Values.admins | toJson | quote }} }
  - { name: PERISKOPE_IDENTITY_MATCH, value: {{ .Values.identity.match | quote }} }
  - { name: PERISKOPE_GITLAB_LDAP_ONLY, value: {{ .Values.identity.gitlabLdapOnly | quote }} }
  - { name: PERISKOPE_KEV_URL, value: {{ .Values.vulnFeeds.kevUrl | quote }} }
  - { name: PERISKOPE_EPSS_URL, value: {{ .Values.vulnFeeds.epssUrl | quote }} }
  - { name: PERISKOPE_CERTFR_URL, value: {{ .Values.vulnFeeds.certfrUrl | quote }} }
  - { name: PERISKOPE_LOOKUP_URL, value: {{ .Values.vulnFeeds.lookupUrl | quote }} }
  - { name: PERISKOPE_NVD_LINK, value: {{ .Values.vulnFeeds.nvdLink | quote }} }
  - { name: PERISKOPE_FEEDS_PROXY, value: {{ .Values.vulnFeeds.proxy | quote }} }
  - { name: PERISKOPE_DT_URL, value: {{ .Values.dependencyTrack.url | quote }} }
  - { name: PERISKOPE_DT_INSTANCE, value: {{ .Values.dependencyTrack.instance | default (first .Values.instances).slug | quote }} }
  - { name: PERISKOPE_DT_SOURCES, value: {{ .Values.dependencyTrack.sources | quote }} }
  - { name: PERISKOPE_ARGOCD_URL, value: {{ .Values.argocd.url | quote }} }
  - { name: PERISKOPE_ARGOCD_INSTANCE, value: {{ .Values.argocd.instance | default (first .Values.instances).slug | quote }} }
  - { name: PERISKOPE_ARGOCD_ENVIRONMENTS, value: {{ .Values.argocd.environments | toJson | quote }} }
  - { name: PERISKOPE_HARBOR_HOSTS, value: {{ join "," .Values.signing.harborHosts | quote }} }
  - { name: PERISKOPE_NEXUS_URL, value: {{ .Values.signing.nexusUrl | quote }} }
  - { name: PERISKOPE_NEXUS_REPOSITORIES, value: {{ join "," .Values.signing.nexusRepositories | quote }} }
  - { name: PERISKOPE_ALLOWED_SOURCES, value: {{ join "," .Values.supply.allowedSources | quote }} }
  {{- if .Values.oidc.caConfigMap }}
  - { name: PERISKOPE_OIDC_CA_FILE, value: /etc/periskope/ca/ca.crt }
  - { name: SSL_CERT_FILE, value: /etc/periskope/ca/ca.crt }
  {{- end }}
{{- end }}

{{- define "periskope.mounts" -}}
- { name: config, mountPath: /etc/periskope/instances.json, subPath: instances.json, readOnly: true }
- { name: tmp, mountPath: /tmp }
{{- if .Values.oidc.caConfigMap }}
- { name: ca, mountPath: /etc/periskope/ca, readOnly: true }
{{- end }}
{{- end }}

{{- define "periskope.volumes" -}}
- { name: config, configMap: { name: periskope-instances } }
- { name: tmp, emptyDir: {} }
{{- with .Values.oidc.caConfigMap }}
- { name: ca, configMap: { name: {{ . }} } }
{{- end }}
{{- end }}

{{- /* True when at least one instance offers « Corriger dans GitLab ». */ -}}
{{- define "periskope.anyStores" -}}{{ range .Values.instances }}{{ if or .harborHosts .nexusUrl }}true{{ end }}{{ end }}{{- end }}
{{- define "periskope.anyFixes" -}}
{{- range .Values.instances }}{{ if .fixes }}true{{ end }}{{ end -}}
{{- end }}

{{- /* Labels of every pod: the chart's own labels plus .Values.podLabels. An empty value drops a label, so a values file
can turn off one that a shared file set. The chart's own labels stay: selectors and network policies rely on them. */ -}}
{{- define "periskope.podLabels" -}}
{{- $labels := dict }}
{{- range $k, $v := .root.Values.podLabels }}
{{- if hasKey $.labels $k }}{{ fail (printf "podLabels.%s: the chart sets this label itself, its selectors and network policies rely on it" $k) }}{{ end }}
{{- if not (or (kindIs "invalid" $v) (eq (toString $v) "")) }}{{ $_ := set $labels $k (toString $v) }}{{ end }}
{{- end }}
{{- toYaml (merge $labels .labels) }}
{{- end }}
