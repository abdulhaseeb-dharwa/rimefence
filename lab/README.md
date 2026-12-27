# Lab

Everything here is lab-only: a local kind cluster, a fake dataset pipeline,
dummy secrets and harmless attack steps. No real credentials, no internet
egress, and the attack script only writes a marker file, reads the pod's own
lab token and a planted dummy key, and opens connections that carry no data.

## Run the v0.1 gate on your machine

Needs docker, [kind](https://kind.sigs.k8s.io), kubectl, helm and cargo.

```
lab/run-gate.sh
```

It creates the cluster, installs Tetragon with `tetragon-values.yaml`,
applies `pipeline.yaml` and `policy.yaml`, records 7 clean runs of 60 seconds,
learns and freezes signed profiles, checks that one more benign run raises no
alerts, then runs `attack.sh` three times and checks that steps 2, 4 and 5
are caught on every run. `RUNS`, `WINDOW` and `ATTACKS` change the counts.
Output goes to `lab/out/` (ignored by git).

## Recorded replay (CI)

`recorded/` holds synthetic recordings in Tetragon's JSON export format,
made by `synth/make_recordings.py`. They are not captured from a cluster;
they let CI run the same gate without one:

```
cargo run -p rimefence-cli -- replay lab/recorded/replay.json --check-gate
```

Once you have run the kind gate, you can replace them with the recordings in
`lab/out/` to make the CI replay use real Tetragon output.
