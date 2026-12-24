{{- define "trace.workload" }}
{{- $g := .g -}}
{{- $s := deepCopy .s -}}
{{- if and (eq .name "grafana") (not $g.district) -}}
{{- $_ := unset $s "disk" -}}
{{- end -}}
{{- $name := .name -}}
{{- $ns := .ns -}}
{{- $replicas := ternary 1 (int (default 1 $s.replicas)) $g.district }}
{{- $stateful := and (not $g.district) (eq $name "clamav") }}
{{- if and (not $g.district) (lt $replicas 2) }}{{ fail (printf "State requires multiple replicas for %s" $name) }}{{ end }}
---
apiVersion: apps/v1
kind: {{ ternary "StatefulSet" "Deployment" $stateful }}
metadata: {name: {{ $name }}, namespace: {{ $ns }}}
spec:
  replicas: {{ $replicas }}
  {{- if $stateful }}
  serviceName: clamav
  {{- else if $s.disk }}
  strategy: {type: Recreate}
  {{- end }}
  selector:
    matchLabels: {app: {{ $name }}}
  template:
    metadata:
      labels: {app: {{ $name }}, trace-zone: {{ $ns }}}
      annotations: {trace/config: {{ .checksum | default "" | quote }}}
    spec:
      automountServiceAccountToken: false
      securityContext:
        seccompProfile: {type: RuntimeDefault}
        {{- if $s.quarantine }}
        fsGroup: 1000
        fsGroupChangePolicy: OnRootMismatch
        {{- end }}
      {{- if and (has $name (list "worker-enclave" "mitmproxy-guard")) (not $s.sandbox) }}
      {{- fail "Enclave worker and proxy require gVisor" }}
      {{- end }}
      {{- if $s.sandbox }}
      runtimeClassName: gvisor
      {{- end }}
      {{- if and (eq $ns $g.enclave) (not $g.district) }}
      nodeSelector: {trace.zone: enclave}
      tolerations: [{key: trace.zone, operator: Equal, value: enclave, effect: NoSchedule}]
      {{- end }}
      {{- if $s.gpu }}
      nodeSelector: {trace.gpu: "true"}
      tolerations: [{key: nvidia.com/gpu, operator: Exists, effect: NoSchedule}]
      {{- end }}
      {{- if gt $replicas 1 }}
      affinity:
        podAntiAffinity:
          requiredDuringSchedulingIgnoredDuringExecution:
            - topologyKey: kubernetes.io/hostname
              labelSelector: {matchLabels: {app: {{ $name }}}}
      topologySpreadConstraints:
        - {maxSkew: 1, minDomains: 2, topologyKey: topology.kubernetes.io/zone, whenUnsatisfiable: DoNotSchedule, labelSelector: {matchLabels: {app: {{ $name }}}}}
        - {maxSkew: 1, topologyKey: kubernetes.io/hostname, whenUnsatisfiable: DoNotSchedule, labelSelector: {matchLabels: {app: {{ $name }}}}}
      {{- end }}
      containers:
        - name: {{ $name }}
          image: {{ default (printf "%s/%s:%s" $g.registry $name $g.tag) $s.image | quote }}
          securityContext:
            allowPrivilegeEscalation: false
            {{- if eq $name "mitmproxy-guard" }}
            runAsUser: 1000
            runAsGroup: 1000
            runAsNonRoot: true
            {{- end }}
            {{- if $s.sandbox }}
            capabilities: {drop: ["ALL"]}
            {{- end }}
          {{- if $s.command }}
          command: {{ $s.command | toJson }}
          {{- end }}
          {{- if $s.args }}
          args: {{ tpl (toJson $s.args) .root }}
          {{- end }}
          {{- if $s.secret }}
          envFrom: [{secretRef: {name: {{ $s.secret }}}}]
          {{- end }}
          env:
            - {name: TRACE_ZONE, value: {{ $ns }}}
            {{- if and (not $g.district) (eq $name "grafana") }}
            - {name: GF_DATABASE_TYPE, value: postgres}
            {{- range $key := list "GF_DATABASE_HOST" "GF_DATABASE_NAME" "GF_DATABASE_USER" "GF_DATABASE_PASSWORD" "GF_SECURITY_SECRET_KEY" }}
            - name: {{ $key }}
              valueFrom: {secretKeyRef: {name: trace-grafana, key: {{ $key }}}}
            {{- end }}
            {{- end }}
          {{- range $k,$v := $s.env }}
            - {name: {{ $k }}, value: {{ tpl (toString $v) $.root | quote }}}
          {{- end }}
          {{- if eq $name "worker-enclave" }}
          {{- range $key := list "TRACE_ENCLAVE_ED25519_PRIVATE_KEY_HEX" "TRACE_CORE_TRUSTED_PUBLIC_KEYS_HEX" "TRACE_NATS_URL" }}
            - name: {{ $key }}
              valueFrom: {secretKeyRef: {name: trace-enclave, key: {{ $key }}}}
          {{- end }}
          {{- end }}
          {{- if $s.evidence }}
            - {name: TRACE_EVIDENCE_BACKEND, value: rgw}
            - {name: TRACE_RGW_ENDPOINT, value: {{ $g.rgw | quote }}}
            - {name: TRACE_RGW_BUCKET, value: {{ $g.bucket }}}
            - {name: TRACE_RETENTION_DAYS, value: {{ $g.retentionDays | quote }}}
          {{- end }}
          {{- if $s.port }}
          ports: [{name: main, containerPort: {{ $s.port }}}]
          readinessProbe: {tcpSocket: {port: main}, periodSeconds: 10}
          {{- else }}
          readinessProbe:
            exec:
              command: [python, -c, "import os,sys,time; sys.exit(time.time()-os.stat('/tmp/trace-ready').st_mtime > 30)"]
            timeoutSeconds: 3
            periodSeconds: 10
          {{- end }}
          resources:
            requests: {cpu: {{ default "100m" $s.cpu | quote }}, memory: {{ default "256Mi" $s.memory }}}
            {{- if $s.gpu }}
            limits: {nvidia.com/gpu: {{ $s.gpu }}}
            {{- end }}
          {{- if or $s.config $s.disk $s.gpu $s.mount $s.quarantine }}
          volumeMounts:
            {{- if $s.quarantine }}
            - {name: quarantine, mountPath: /quarantine}
            {{- end }}
            {{- if $s.config }}
            - {name: config, mountPath: {{ $s.path }}, readOnly: true}
            {{- end }}
            {{- if $s.disk }}
            - {name: data, mountPath: {{ $s.disk }}}
            {{- end }}
            {{- if $s.gpu }}
            - {name: models, mountPath: /models, readOnly: true}
            - {name: shm, mountPath: /dev/shm}
            {{- end }}
            {{- if $s.mount }}
            - {name: settings, mountPath: {{ $s.mount }}, readOnly: true}
            {{- end }}
          {{- end }}
      volumes:
        {{- if $s.quarantine }}
        - {name: quarantine, persistentVolumeClaim: {claimName: quarantine}}
        {{- end }}
        {{- if $s.config }}
        - name: config
          configMap:
            name: {{ $s.config }}
            {{- if eq $name "grafana" }}
            items:
              - {key: sources.yaml, path: datasources/trace.yaml}
              - {key: providers.yaml, path: dashboards/trace.yaml}
              - {key: pipeline.json, path: boards/pipeline.json}
            {{- end }}
        {{- end }}
        {{- if and $s.disk (not $stateful) }}
        - {name: data, persistentVolumeClaim: {claimName: {{ $name }}-data}}
        {{- end }}
        {{- if $s.gpu }}
        - {name: models, persistentVolumeClaim: {claimName: trace-models}}
        - {name: shm, emptyDir: {medium: Memory, sizeLimit: 8Gi}}
        {{- end }}
        {{- if $s.mount }}
        - {name: settings, secret: {secretName: {{ $s.settings }}}}
        {{- end }}
{{ if $stateful }}
  volumeClaimTemplates:
    - metadata: {name: data}
      spec:
        storageClassName: {{ $g.storageClass }}
        accessModes: [ReadWriteOnce]
        resources: {requests: {storage: 20Gi}}
{{ else if $s.disk }}
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata: {name: {{ $name }}-data, namespace: {{ $ns }}}
spec:
  storageClassName: {{ $g.storageClass }}
  accessModes: [ReadWriteOnce]
  resources: {requests: {storage: {{ default "20Gi" $s.size }}}}
{{ end }}
{{ if $s.port }}
---
apiVersion: v1
kind: Service
metadata: {name: {{ $name }}, namespace: {{ $ns }}}
spec:
  {{- if $stateful }}
  clusterIP: None
  {{- end }}
  selector: {app: {{ $name }}}
  ports:
    - {name: main, port: {{ $s.port }}, targetPort: main}
    {{- if $s.extraPort }}
    - {name: extra, port: {{ $s.extraPort }}, targetPort: {{ $s.extraPort }}}
    {{- end }}
{{ end }}
{{ if gt $replicas 1 }}
---
apiVersion: policy/v1
kind: PodDisruptionBudget
metadata: {name: {{ $name }}, namespace: {{ $ns }}}
spec: {maxUnavailable: 1, selector: {matchLabels: {app: {{ $name }}}}}
{{ end }}
{{ end }}
