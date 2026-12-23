{{/*
Expand the name of the chart.
*/}}
{{- define "connectsecure-mcp.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "connectsecure-mcp.fullname" -}}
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

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "connectsecure-mcp.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Container image reference. Prefer image.digest (sha256:...) in production;
falls back to repository:tag or Chart.AppVersion when digest is unset.
*/}}
{{- define "connectsecure-mcp.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) -}}
{{- end -}}
{{- end -}}

{{/*
Common labels
*/}}
{{- define "connectsecure-mcp.labels" -}}
helm.sh/chart: {{ include "connectsecure-mcp.chart" . }}
{{ include "connectsecure-mcp.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "connectsecure-mcp.selectorLabels" -}}
app.kubernetes.io/name: {{ include "connectsecure-mcp.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Create the name of the service account to use
*/}}
{{- define "connectsecure-mcp.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "connectsecure-mcp.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Whether the pod needs a redis connection.
*/}}
{{- define "connectsecure-mcp.usesRedis" -}}
{{- if or (eq .Values.connectsecure.tokenStore.backend "redis") (eq .Values.connectsecure.cache.mode "redis") }}true{{ end }}
{{- end }}

{{/*
Secrets mounted as files under /app/secrets, as a YAML list of
{env, secret, key, file, direct}. direct entries set env to the file path;
the rest set env_FILE.
*/}}
{{- define "connectsecure-mcp.secretFiles" -}}
{{- $chartSecret := printf "%s-secret" (include "connectsecure-mcp.fullname" .) }}
{{- $t := .Values.connectsecure }}
{{- $files := list }}
{{- if include "connectsecure-mcp.usesRedis" . }}
{{- if $t.redis.existingSecret }}
{{- $files = append $files (dict "env" "CS_REDIS_CONNECTION" "secret" $t.redis.existingSecret "key" $t.redis.existingSecretKey "file" "cs_redis_connection") }}
{{- else if or $t.redis.connection $t.redisConnection }}
{{- $files = append $files (dict "env" "CS_REDIS_CONNECTION" "secret" $chartSecret "key" "cs_redis_connection" "file" "cs_redis_connection") }}
{{- end }}
{{- end }}
{{- if .Values.dcrInitialAccessToken }}
{{- $files = append $files (dict "env" "MCP_DCR_INITIAL_ACCESS_TOKEN" "secret" $chartSecret "key" "mcp_dcr_initial_access_token" "file" "mcp_dcr_initial_access_token") }}
{{- end }}
{{- if $t.webhook.existingSecret }}
{{- $files = append $files (dict "env" "CS_WEBHOOK_SECRET" "secret" $t.webhook.existingSecret "key" $t.webhook.existingSecretKey "file" "cs_webhook_secret") }}
{{- else if $t.webhook.secret }}
{{- $files = append $files (dict "env" "CS_WEBHOOK_SECRET" "secret" $chartSecret "key" "cs_webhook_secret" "file" "cs_webhook_secret") }}
{{- end }}
{{- if $t.clientCredentials.enabled }}
{{- $ccSecret := default $chartSecret $t.clientCredentials.existingSecret }}
{{- $files = append $files (dict "env" "MCP_SERVICE_CLIENT_SECRET" "secret" $ccSecret "key" "mcp_service_client_secret" "file" "mcp_service_client_secret") }}
{{- $files = append $files (dict "env" "CS_SERVICE_API_KEY" "secret" $ccSecret "key" "cs_service_api_key" "file" "cs_service_api_key") }}
{{- end }}
{{- if $t.dataProtection.secret.existingSecret }}
{{- $files = append $files (dict "env" "CS_DPKEY_SECRET" "secret" $t.dataProtection.secret.existingSecret "key" $t.dataProtection.secret.existingSecretKey "file" "dpkey_secret") }}
{{- else if not (or $t.dataProtection.certificate.existingSecret $t.dataProtection.unencrypted) }}
{{- fail "connectsecure.dataProtection.secret.existingSecret (or dataProtection.certificate.existingSecret) is required: the server refuses to start with an unencrypted key ring" }}
{{- end }}
{{- with $t.dataProtection.certificate }}
{{- if .existingSecret }}
{{- $files = append $files (dict "env" "CS_DPKEY_CERT_FILE" "secret" .existingSecret "key" .certKey "file" "dpkey_cert.pfx" "direct" true) }}
{{- if .passwordKey }}
{{- $files = append $files (dict "env" "CS_DPKEY_CERT_PASSWORD" "secret" .existingSecret "key" .passwordKey "file" "dpkey_cert_password") }}
{{- end }}
{{- end }}
{{- end }}
{{- toYaml $files }}
{{- end }}

{{/*
TCP port of the ConnectSecure API, from connectsecure.url.
*/}}
{{- define "connectsecure-mcp.apiPort" -}}
{{- $u := urlParse (required "connectsecure.url is required" .Values.connectsecure.url) }}
{{- $parts := splitList ":" $u.host }}
{{- if gt (len $parts) 1 }}{{ last $parts }}{{ else if eq $u.scheme "http" }}80{{ else }}443{{ end }}
{{- end }}
