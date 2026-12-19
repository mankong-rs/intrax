{{- define "intrax-connector.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "intrax-connector.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "intrax-connector.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "intrax-connector.labels" -}}
helm.sh/chart: {{ include "intrax-connector.chart" . }}
{{ include "intrax-connector.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- with .Values.podLabels }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{- define "intrax-connector.selectorLabels" -}}
app.kubernetes.io/name: {{ include "intrax-connector.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "intrax-connector.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "intrax-connector.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "intrax-connector.configSecretName" -}}
{{- default (include "intrax-connector.fullname" .) .Values.existingSecret -}}
{{- end -}}

{{- define "intrax-connector.image" -}}
{{- printf "%s:%s" .Values.image.repository (default .Chart.AppVersion .Values.image.tag) -}}
{{- end -}}

{{- define "intrax-connector.dashboardToken" -}}
{{- if .Values.dashboard.token -}}
{{- .Values.dashboard.token -}}
{{- else -}}
{{- $name := include "intrax-connector.configSecretName" . -}}
{{- $existing := lookup "v1" "Secret" .Release.Namespace $name -}}
{{- if and $existing $existing.data (hasKey $existing.data "dashboard-token") -}}
{{- index $existing.data "dashboard-token" | b64dec -}}
{{- else -}}
{{- randAlphaNum 32 -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "intrax-connector.clientToml" -}}
{{- if .Values.clientToml -}}
{{- .Values.clientToml -}}
{{- else -}}
{{- $clientId := required "clientId is required when existingSecret is not used (1..=64 chars [A-Za-z0-9._-])" .Values.clientId -}}
{{- if not (regexMatch "^[A-Za-z0-9._-]{1,64}$" $clientId) -}}
{{- fail "clientId must be 1..=64 characters of [A-Za-z0-9._-]" -}}
{{- end -}}
{{- $addr := required "server.addr is required" .Values.server.addr -}}
{{- $port := required "server.port is required" .Values.server.port -}}
{{- $token := required "token is required (or provide existingSecret)" .Values.token -}}
{{- $transport := default "tcp" .Values.server.transport -}}
{{- if not (has $transport (list "tcp" "quic")) -}}
{{- fail "server.transport must be tcp or quic" -}}
{{- end -}}
{{- $mount := .Values.certs.mountPath -}}
client_id = {{ $clientId | quote }}
server_addr = {{ $addr | quote }}
server_port = {{ $port }}
token = {{ $token | quote }}
ca_cert_path = {{ printf "%s/%s" $mount .Values.certs.caKey | quote }}
client_cert_path = {{ printf "%s/%s" $mount .Values.certs.clientKey | quote }}
client_key_path = {{ printf "%s/%s" $mount .Values.certs.keyKey | quote }}
transport = {{ $transport | quote }}
tunnels = []
{{- if .Values.dashboard.enabled }}
dashboard_port = {{ .Values.dashboard.port }}
dashboard_bind = {{ .Values.dashboard.bind | quote }}
dashboard_token = {{ include "intrax-connector.dashboardToken" . | quote }}
{{- end }}
{{- if .Values.rotation.enabled }}
[rotation]
enabled = true
port = {{ required "rotation.port is required when rotation.enabled=true" .Values.rotation.port }}
{{- if .Values.rotation.serverName }}
server_name = {{ .Values.rotation.serverName | quote }}
{{- end }}
renew_before_days = {{ .Values.rotation.renewBeforeDays }}
check_interval_secs = {{ .Values.rotation.checkIntervalSecs }}
{{- end }}
{{- end -}}
{{- end -}}
