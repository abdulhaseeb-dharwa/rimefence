#!/usr/bin/env bash
# Scripted, harmless attack steps inside one lab worker pod. Lab only.
# Step 2: the "parser" runs a shell that writes a marker file.
# Step 4: it reads the pod's own token and a planted dummy key, and discards them.
# Step 5: it connects to the Kubernetes API and the feature store (no request sent).
# Step 6: it tries a TEST-NET address (198.51.100.23), which routes nowhere.
set -euo pipefail
ns=rimefence-lab
pod=$(kubectl -n "$ns" get pod -l app=dataset-worker -o name | head -1)
kubectl -n "$ns" exec "$pod" -- python3 - <<'PY'
import socket, subprocess
subprocess.run(["/bin/sh", "-c", "echo lab-marker > /tmp/rimefence-marker"], check=False)
for path in ["/var/run/secrets/kubernetes.io/serviceaccount/token", "/run/secrets/lab/lab-dummy-key"]:
    try:
        open(path).read()
    except OSError:
        pass
for host, port in [("kubernetes.default", 443), ("feature-store", 5000), ("198.51.100.23", 443)]:
    try:
        socket.create_connection((host, port), timeout=2).close()
    except OSError:
        pass
print("lab attack steps done")
PY
