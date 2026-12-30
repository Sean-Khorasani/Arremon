# Kubernetes and Helm Starter

## Goal

Run Arremon in Kubernetes with a minimal, self-contained manifest using the
published image `ghcr.io/sean-khorasani/arremon:x.y.z` (replace `x.y.z` with
the release tag you want to run). This is an experimental/starting-point
recipe; adapt storage, TLS, probes, resources and replica strategy to your
cluster.

> No official Helm chart repository is published or claimed. The manifest below
> is a starter that you can apply directly or wrap in a locally authored Helm
> chart.

## Prerequisites

- `kubectl` configured against a cluster and permission to create ConfigMaps,
  Deployments and Services.
- Network access from the cluster to `ghcr.io` (or mirror the image locally).
- `curl` for verification. Optional: `helm` if you want to template the
  manifest.

## 1. Minimal manifest

Save as `arremon-k8s.yaml`:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: arremon-config
data:
  arremon.conf: |
    workers 1
    admin_listen none
    log_level info
    log_format json
    server {
        listen 0.0.0.0:8080
        root /var/www/site
        index index.html
        cache_size 4m
        cache_revalidate 1
        health_path /healthz
        metrics_path /metrics
    }
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: arremon-site
data:
  index.html: |
    <!doctype html>
    <title>Arremon on Kubernetes</title>
    <h1>Hello from Arremon</h1>
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: arremon
  labels:
    app: arremon
spec:
  replicas: 1
  selector:
    matchLabels:
      app: arremon
  template:
    metadata:
      labels:
        app: arremon
    spec:
      containers:
        - name: arremon
          image: ghcr.io/sean-khorasani/arremon:x.y.z
          ports:
            - containerPort: 8080
          readinessProbe:
            httpGet:
              path: /healthz
              port: 8080
          livenessProbe:
            httpGet:
              path: /healthz
              port: 8080
          volumeMounts:
            - name: config
              mountPath: /etc/arremon/arremon.conf
              subPath: arremon.conf
              readOnly: true
            - name: site
              mountPath: /var/www/site
              readOnly: true
      volumes:
        - name: config
          configMap:
            name: arremon-config
        - name: site
          configMap:
            name: arremon-site
---
apiVersion: v1
kind: Service
metadata:
  name: arremon
spec:
  selector:
    app: arremon
  ports:
    - name: http
      port: 80
      targetPort: 8080
```

The image entrypoint runs `/usr/local/bin/arremon /etc/arremon/arremon.conf`,
so mounting the ConfigMap at that exact path replaces the default config.
`admin_listen none` is used because the pod has no shared local control socket
requirement; config changes are rolled out by restarting pods.

## 2. Apply and verify

```sh
kubectl apply -f arremon-k8s.yaml
kubectl rollout status deployment/arremon
kubectl get pods -l app=arremon
kubectl logs -l app=arremon --tail=50

# Validate the mounted configuration from inside the pod (optional)
kubectl exec deploy/arremon -- /usr/local/bin/arremon -t /etc/arremon/arremon.conf

# Reach the Service locally
kubectl port-forward svc/arremon 8080:80
# in another terminal
curl -i http://127.0.0.1:8080/
curl -i http://127.0.0.1:8080/healthz
curl -s http://127.0.0.1:8080/metrics | head
```

Update the ConfigMap and roll the Deployment:

```sh
kubectl apply -f arremon-k8s.yaml
kubectl rollout restart deployment/arremon
kubectl rollout status deployment/arremon
```

## 3. TLS, modules and scaling notes

- **TLS**: terminate at an Ingress/load balancer, or mount a TLS `Secret` and
  add `tls_listen 0.0.0.0:8443`, `tls_cert`, `tls_key` to the config and expose
  the extra port. Remember TCP vs UDP listeners if adding HTTP/3.
- **Modules**: the `x.y.z` image in this starter is treated as the server
  image; if you need first-party modules, use an image built from the full
  image recipe or mount compatible module libraries/manifests and set
  `module_dir`/`MF_MODULE_DIR`. Module files must be readable inside the pod.
- **Runtime state**: `root` is mounted read-only above; Arremon’s static cache
  and module shared memory are in-process. Multiple replicas do not share
  caches or module KV state. Use `replicas: 1` until your application and
  routing tolerate independent replicas.
- **No admin control plane**: with `admin_listen none`, `arremon pause/drain/
  reload` over a socket are unavailable in-pod. Prefer Deployment rolling
  updates for config changes; use pod termination/graceful shutdown via
  `shutdown_grace` if you add long-lived connections.
- **Resources**: no CPU/memory requests/limits are assumed; set them from your
  own load testing. Do not rely on benchmark numbers from another host for
  capacity planning.

## 4. Helm (local starter chart)

Because there is no published chart repo, treat the YAML above as your starter
manifest/template. A minimal local workflow is:

```sh
helm create arremon
# Replace the generated templates with the Deployment/Service/ConfigMap
# from arremon-k8s.yaml, move image/config/site values into values.yaml,
# then render and install locally:
helm template arremon ./arremon
helm install arremon ./arremon
```

Do not point at an invented remote chart URL. If you publish a chart later,
document its repository and version explicitly.

## Troubleshooting

- **ImagePullBackOff**: check cluster egress or mirror
  `ghcr.io/sean-khorasani/arremon:x.y.z` into a registry the cluster can pull
  from. Confirm the image supports your cluster’s CPU architecture.
- **Pod restarts / readiness failing**: inspect `kubectl logs` and
  `kubectl describe pod`; verify the ConfigMap mounted at
  `/etc/arremon/arremon.conf` is valid (`arremon -t`) and `/healthz` is enabled
  in the config.
- **403/404 from the Service**: the site ConfigMap mounts at `/var/www/site`;
  make sure `root` matches and `index.html` exists.
- **Metrics exposed publicly**: `metrics_path` is served by Arremon itself; put
  it behind an internal Service/NetworkPolicy or remove it if not needed.

## Related

- [Configuration reference](../CONFIG.md)
- [Operations guide](../OPERATIONS.md)
- [Docker and Compose](docker-compose.md)
- [Static site on a VPS](static-site-vps.md)
- [`README.md`](../../README.md)
