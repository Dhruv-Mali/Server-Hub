{{- define "serverhub.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "serverhub.fullname" -}}
{{- printf "%s-%s" .Release.Name (include "serverhub.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "serverhub.labels" -}}
app.kubernetes.io/name: {{ include "serverhub.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "serverhub.secretName" -}}
{{- .Values.secrets.existingSecret | default (printf "%s-secrets" (include "serverhub.fullname" .)) -}}
{{- end -}}
