{{- define "attenuo.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "attenuo.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "attenuo.selectorLabels" -}}
app.kubernetes.io/name: {{ include "attenuo.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "attenuo.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "attenuo.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "attenuo.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "attenuo.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "attenuo.configSecretName" -}}
{{- default (printf "%s-config" (include "attenuo.fullname" .)) .Values.existingConfigSecret }}
{{- end }}

{{- define "attenuo.policyConfigMapName" -}}
{{- default (printf "%s-policy" (include "attenuo.fullname" .)) .Values.existingPolicyConfigMap }}
{{- end }}

{{/* "true" when the chart runs on Postgres. */}}
{{- define "attenuo.postgres" -}}
{{- if eq .Values.store.backend "postgres" }}true{{ end }}
{{- end }}

{{/* How many pods: one on SQLite, store.replicas on Postgres. */}}
{{- define "attenuo.replicas" -}}
{{- if include "attenuo.postgres" . }}{{ .Values.store.replicas }}{{ else }}1{{ end }}
{{- end }}

{{- define "attenuo.claimName" -}}
{{- default (printf "%s-data" (include "attenuo.fullname" .)) .Values.persistence.existingClaim }}
{{- end }}

{{/* Stop the install with a clear message when a required value is missing or unsafe. */}}
{{- define "attenuo.validate" -}}
{{- if not .Values.publicUrl }}
{{- fail "publicUrl is required: the URL agents use to reach attenuo, for example https://attenuo.example.com" }}
{{- end }}
{{- if not (or (hasPrefix "https://" .Values.publicUrl) (hasPrefix "http://" .Values.publicUrl)) }}
{{- fail "publicUrl must start with https:// (or http:// together with allowInsecureHttp)" }}
{{- end }}
{{- if and (hasPrefix "http://" .Values.publicUrl) (not .Values.allowInsecureHttp) }}
{{- fail "publicUrl is http://: tokens and the admin bearer would cross the network in cleartext. Use an https:// URL, or set allowInsecureHttp=true for a network you trust" }}
{{- end }}
{{- if and (not .Values.config) (not .Values.existingConfigSecret) }}
{{- fail "config is required: the text of attenuo.toml (--set-file config=attenuo.toml), or existingConfigSecret" }}
{{- end }}
{{- if and .Values.config .Values.existingConfigSecret }}
{{- fail "set config or existingConfigSecret, not both" }}
{{- end }}
{{- if and (not .Values.policy) (not .Values.existingPolicyConfigMap) }}
{{- fail "policy is required: the text of the Cedar policy file (--set-file policy=policy.cedar), or existingPolicyConfigMap" }}
{{- end }}
{{- if and .Values.policy .Values.existingPolicyConfigMap }}
{{- fail "set policy or existingPolicyConfigMap, not both" }}
{{- end }}
{{- with .Values.image.digest }}
{{- if not (regexMatch "^sha256:[0-9a-f]{64}$" .) }}
{{- fail "image.digest must be sha256: followed by 64 lowercase hex digits, as cosign verify and the registry print it" }}
{{- end }}
{{- end }}
{{- if not (has .Values.store.backend (list "sqlite" "postgres")) }}
{{- fail "store.backend must be \"sqlite\" or \"postgres\"" }}
{{- end }}
{{- if include "attenuo.postgres" . }}
{{- $pg := .Values.store.postgres }}
{{- if lt (int .Values.store.replicas) 2 }}
{{- fail "store.replicas must be 2 or more with store.backend \"postgres\": one leads, the others wait as standbys" }}
{{- end }}
{{- if not $pg.url }}
{{- fail "store.postgres.url is required with store.backend \"postgres\": the runtime login, postgres://USER@HOST:PORT/DATABASE" }}
{{- end }}
{{- if regexMatch "^postgres(ql)?://[^/@]*:[^/@]*@" $pg.url }}
{{- fail "store.postgres.url must not hold a password: give it in store.postgres.passwordSecret" }}
{{- end }}
{{- if not $pg.passwordSecret.name }}
{{- fail "store.postgres.passwordSecret.name is required: the Secret with the runtime login's password" }}
{{- end }}
{{- if not (has $pg.replication (list "synchronous" "storage" "async_accepted")) }}
{{- fail "store.postgres.replication is required: \"synchronous\", \"storage\" or \"async_accepted\" (docs/guides/postgres-durability.md)" }}
{{- end }}
{{- if not (has $pg.rollbackReference (list "required" "none_attested")) }}
{{- fail "store.postgres.rollbackReference must be \"required\" or \"none_attested\"" }}
{{- end }}
{{- if not (has $pg.tls (list "verify-full" "disable")) }}
{{- fail "store.postgres.tls must be \"verify-full\" or \"disable\"" }}
{{- end }}
{{- if and (eq $pg.tls "verify-full") (not $pg.caSecret.name) }}
{{- fail "store.postgres.caSecret.name is required with tls \"verify-full\": the CA of the database's certificate" }}
{{- end }}
{{- if and $pg.pruneUrl (regexMatch "^postgres(ql)?://[^/@]*:[^/@]*@" $pg.pruneUrl) }}
{{- fail "store.postgres.pruneUrl must not hold a password: give it in store.postgres.prunePasswordSecret" }}
{{- end }}
{{- if and $pg.migrate.url (regexMatch "^postgres(ql)?://[^/@]*:[^/@]*@" $pg.migrate.url) }}
{{- fail "store.postgres.migrate.url must not hold a password: give it in store.postgres.migrate.passwordSecret" }}
{{- end }}
{{- if and $pg.pruneUrl (not $pg.prunePasswordSecret.name) }}
{{- fail "store.postgres.prunePasswordSecret.name is required with pruneUrl" }}
{{- end }}
{{- if and $pg.migrate.enabled (not $pg.migrate.url) }}
{{- fail "store.postgres.migrate.url is required with migrate.enabled: the migration login (the schema's owner), or set migrate.enabled=false and run `attenuo store migrate` yourself before each upgrade" }}
{{- end }}
{{- if and $pg.migrate.enabled (not $pg.migrate.passwordSecret.name) }}
{{- fail "store.postgres.migrate.passwordSecret.name is required with migrate.enabled" }}
{{- end }}
{{- if not .Values.issuerKey.existingSecret }}
{{- fail "issuerKey.existingSecret is required with store.backend \"postgres\": every pod must sign with the same key, and there is no data volume to make one on" }}
{{- end }}
{{- if .Values.persistence.existingClaim }}
{{- fail "persistence.existingClaim is for store.backend \"sqlite\": with \"postgres\" there is no data volume" }}
{{- end }}
{{- if and .Values.store.podLabel.enabled (not .Values.serviceAccount.create) }}
{{- fail "store.podLabel needs serviceAccount.create: its Role lets the pod patch any pod in the namespace, and it must go to a service account of this chart only, not to one other pods use (such as default)" }}
{{- end }}
{{- else }}
{{- if .Values.store.podLabel.enabled }}
{{- fail "store.podLabel is for store.backend \"postgres\": on SQLite the one pod always leads" }}
{{- end }}
{{- end }}
{{- range .Values.persistence.accessModes }}
{{- if ne . "ReadWriteOnce" }}{{- if ne . "ReadWriteOncePod" }}
{{- fail "persistence.accessModes must be ReadWriteOnce or ReadWriteOncePod: one attenuo process per database file, and never a network filesystem" }}
{{- end }}{{- end }}
{{- end }}
{{- end }}
