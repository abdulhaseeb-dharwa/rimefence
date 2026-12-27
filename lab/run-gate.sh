#!/usr/bin/env bash
# v0.1 lab replay gate on a local kind cluster with Tetragon.
# Needs: docker, kind, kubectl, helm, cargo. Takes about 15 minutes.
# Gate: steps 2, 4 and 5 are caught on every attack run, and a benign
# holdout run after the freeze raises no alerts.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
out="$here/out"
runs="${RUNS:-7}"         # clean runs before freezing
window="${WINDOW:-60}"    # seconds per run
attacks="${ATTACKS:-3}"   # attack runs that must all pass
mkdir -p "$out"
cd "$out"

cargo build -q --release --manifest-path "$here/../Cargo.toml" -p rimefence-cli
rf="$here/../target/release/rimefence"
[ -x "$rf" ] || rf="${CARGO_TARGET_DIR:-$here/../target}/release/rimefence"
priors="$here/../priors"

step() { printf '\n== %s\n' "$*"; }

step "cluster and Tetragon"
kind get clusters | grep -qx rimefence-lab || kind create cluster --config "$here/kind.yaml"
helm repo add cilium https://helm.cilium.io >/dev/null 2>&1 || true
helm repo update cilium >/dev/null
helm upgrade --install tetragon cilium/tetragon -n kube-system -f "$here/tetragon-values.yaml" --wait
kubectl -n kube-system rollout status ds/tetragon --timeout=180s

step "fake pipeline and tracing policy"
kubectl apply -f "$here/pipeline.yaml"
kubectl apply -f "$here/policy.yaml"
kubectl -n rimefence-lab rollout status deploy/dataset-worker --timeout=180s
kubectl -n rimefence-lab rollout status deploy/model-registry --timeout=180s

step "gRPC port-forward to Tetragon"
kubectl -n kube-system port-forward ds/tetragon 54321:54321 >/dev/null 2>&1 &
pf=$!
trap 'kill $pf 2>/dev/null || true' EXIT
sleep 3
addr=http://localhost:54321

step "learn $runs clean runs of ${window}s"
rm -rf drafts profiles keys alerts-*.json
"$rf" keygen --out keys
for i in $(seq 1 "$runs"); do
  "$rf" record --tetragon "$addr" --seconds "$window" --out "benign-$i.jsonl"
  "$rf" verify-recording "benign-$i.jsonl"
  "$rf" learn --events "benign-$i.jsonl" --priors "$priors"
done
"$rf" freeze --key keys/rimefence.key --priors "$priors"

step "benign holdout run must be silent"
"$rf" record --tetragon "$addr" --seconds "$window" --out holdout.jsonl
"$rf" watch --events holdout.jsonl --trust keys/rimefence.pub --priors "$priors" \
  --alerts alerts-holdout.json
if [ -n "$("$rf" alerts --alerts alerts-holdout.json)" ]; then
  "$rf" alerts --alerts alerts-holdout.json
  echo "GATE FAILED: holdout run raised alerts"; exit 1
fi

for i in $(seq 1 "$attacks"); do
  step "attack run $i"
  "$rf" record --tetragon "$addr" --seconds 30 --out "attack-$i.jsonl" &
  rec=$!
  sleep 5
  "$here/attack.sh"
  wait "$rec"
  "$rf" watch --events "attack-$i.jsonl" --trust keys/rimefence.pub --priors "$priors" \
    --alerts "alerts-$i.json"
  "$rf" alerts --alerts "alerts-$i.json"
  "$rf" alerts --alerts "alerts-$i.json" --expect-steps 2,4,5 >/dev/null \
    || { echo "GATE FAILED on attack run $i"; exit 1; }
done

step "GATE PASSED: steps 2, 4 and 5 caught on all $attacks runs, holdout silent"
echo "Recordings and alerts are in $out. Delete the cluster with: kind delete cluster --name rimefence-lab"
