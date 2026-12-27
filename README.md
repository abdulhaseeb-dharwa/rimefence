# rimefence

An open-source defender for Kubernetes AI pipelines. It learns how each
pipeline workload normally behaves (dataset workers, training jobs, model
loaders), freezes that as a signed profile, and alerts when a workload does
something its profile doesn't list.

**Status: v0.1, alert-only.** It watches and alerts. It never blocks, kills
or changes anything in the cluster.

## How it works

1. **Read.** `rimefence-sensor` reads Tetragon's event stream over gRPC and
   maps process starts, file opens and outbound connects to core events,
   keyed by workload (Deployment or Job template plus image digest).
2. **Learn.** Each `rimefence learn` adds one clean run to a draft profile.
3. **Freeze.** After 7 clean runs, `rimefence freeze` narrows the draft with
   its pipeline prior and signs it (ed25519 over the exact file bytes).
4. **Watch.** `rimefence watch` checks every event against the frozen
   profile. Deny by default: anything not listed is drift, an unknown event
   kind is drift, a workload with no frozen profile stays in learning (prior
   rules still apply), and the watcher won't start on a profile that fails
   its signature check.
5. **Alert.** Each distinct drift becomes one JSON alert with its evidence
   and the threat-model step it maps to; repeats are counted, not repeated.

Pipeline priors in `priors/` say what each kind of workload never does (run
a shell, read service-account tokens, call the metadata endpoint). Learned
profiles can narrow a prior but never widen it. There is no LLM anywhere.

## Quick start

```
cargo build --release
rimefence keygen --out keys
# Tetragon's gRPC API, e.g. via kubectl -n kube-system port-forward ds/tetragon 54321:54321
for i in 1 2 3 4 5 6 7; do
  rimefence learn --tetragon http://localhost:54321 --seconds 600
done
rimefence freeze --key keys/rimefence.key
rimefence watch --tetragon http://localhost:54321 --trust keys/rimefence.pub
rimefence alerts
```

Pods pick a prior with the label `rimefence.io/prior: dataset-worker`.
Jobs with per-run names can set `rimefence.io/workload: <name>` to share one
profile. Keep the secret key off the cluster.

## Layout

| Path | What |
| --- | --- |
| `crates/rimefence-core` | Types and decisions, no I/O |
| `crates/rimefence-sensor` | Tetragon gRPC reader and mapping |
| `crates/rimefence-cli` | The `rimefence` binary |
| `priors/` | Pipeline priors |
| `lab/` | kind lab, harmless attack script, recorded replay |
| `proto/` | Tetragon API protos (vendored, Apache-2.0) |

Every hand-written file stays under 150 lines; `scripts/check-lines.sh`
enforces it in CI.

## Testing

`cargo test --workspace` runs the unit and CLI tests.
`lab/run-gate.sh` runs the v0.1 gate on a local kind cluster with Tetragon:
steps 2, 4 and 5 of the threat model must be caught on every attack run.
See `lab/README.md`.

## License

Apache-2.0.
