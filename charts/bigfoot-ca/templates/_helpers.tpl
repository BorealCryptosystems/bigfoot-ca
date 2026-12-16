{{/* vim: set filetype=mustache: */}}
{{/*
Expand the name of the chart.
*/}}
{{- define "bigfoot-ca.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "bigfoot-ca.fullname" -}}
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

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "bigfoot-ca.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Common labels
*/}}
{{- define "bigfoot-ca.labels" -}}
helm.sh/chart: {{ include "bigfoot-ca.chart" . }}
app.kubernetes.io/name: {{ include "bigfoot-ca.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/*
Create CA URL
*/}}
{{- define "bigfoot-ca.url" -}}
{{- if .Values.ca.url -}}
{{- .Values.ca.url -}}
{{- else -}}
{{- printf "https://%s.%s.svc.cluster.local" (include "bigfoot-ca.fullname" .) .Release.Namespace -}}
{{- end -}}
{{- end -}}

{{/*
Create CA DNS
*/}}
{{- define "bigfoot-ca.dns" -}}
{{- if .Values.ca.dns -}}
{{- .Values.ca.dns -}}
{{- else -}}
{{- printf "%s.%s.svc.cluster.local,127.0.0.1" (include "bigfoot-ca.fullname" .) .Release.Namespace -}}
{{- end -}}
{{- end -}}

{{/*
Linked CA variables
*/}}
{{- define "bigfoot-ca.linkedca.secretKeyRef.name" -}}
{{- if .Values.linkedca.secretKeyRef.name -}}
{{- .Values.linkedca.secretKeyRef.name -}}
{{- else -}}
{{- printf "%s-bigfoot-ca-token" (include "bigfoot-ca.fullname" .) -}}
{{- end -}}
{{- end -}}

{{- define "bigfoot-ca.linkedca.secretKeyRef.key" -}}
{{- if .Values.linkedca.secretKeyRef.key -}}
{{- .Values.linkedca.secretKeyRef.key -}}
{{- else -}}
token
{{- end -}}
{{- end -}}

{{/*
Create the name of the service account to use
*/}}
{{- define "bigfoot-ca.serviceaccountname" -}}
{{- if .Values.serviceaccount.create -}}
    {{ default (include "bigfoot-ca.fullname" .) .Values.serviceaccount.name }}
{{- else -}}
    {{ default "default" .Values.serviceaccount.name }}
{{- end -}}
{{- end -}}

