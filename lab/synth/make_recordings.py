#!/usr/bin/env python3
"""Writes synthetic lab recordings in Tetragon's JSON export format.

These stand in for recordings from the kind lab so CI can run the replay
gate without a cluster. Payloads are descriptions of harmless steps only.
Run: python3 lab/synth/make_recordings.py lab/recorded
"""
import json
import sys
from pathlib import Path

NODE = "rimefence-lab-control-plane"
DIGEST = {"dataset-worker": "3f1c9a7be0d24c6e8f51a2b7c9d0e4f6a8b1c3d5e7f90a2b4c6d8e0f1a3b5c7d",
          "model-loader": "8d2e4f6a1b3c5d7e9f0a2b4c6d8e0f1a3b5c7d9e1f2a4b6c8d0e2f4a6b8c0d1e",
          "coredns": "a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f9"}
REGISTRY = ("10.96.120.7", 8080)   # lab model registry, normal for both workloads
KUBE_API = ("10.96.0.1", 443)
FEATURES = ("10.96.200.9", 5000)  # lab feature store, never used by the worker
SINKHOLE = ("198.51.100.23", 443) # TEST-NET address; lab blocks all egress


def pod(app, ns, replica, prior):
    labels = {"app": app}
    if prior:
        labels["rimefence.io/prior"] = prior
    return {"namespace": ns, "name": f"{app}-6f7c9d-{replica}", "workload": app,
            "workload_kind": "Deployment", "pod_labels": labels,
            "container": {"id": f"containerd://{replica}", "name": app,
                          "image": {"id": f"docker.io/rimefence-lab/{app}@sha256:{DIGEST[app]}",
                                    "name": f"docker.io/rimefence-lab/{app}:0.1"}}}


def proc(binary, args, pid, p):
    return {"exec_id": f"{p['name']}:{pid}", "pid": pid, "uid": 1000, "binary": binary,
            "arguments": args, "flags": "execve clone", "pod": p}


class Run:
    def __init__(self, start):
        self.t, self.lines = start, []

    def emit(self, kind, body):
        self.t += 1
        stamp = f"2026-12-{20 + self.t // 86400:02d}T{(self.t // 3600) % 24:02d}:" \
                f"{(self.t // 60) % 60:02d}:{self.t % 60:02d}Z"
        self.lines.append({kind: body, "node_name": NODE, "time": stamp})

    def exec(self, child, parent):
        self.emit("process_exec", {"process": child, "parent": parent})

    def kprobe(self, p, parent, fn, arg):
        self.emit("process_kprobe", {"process": p, "parent": parent, "function_name": fn,
                                     "args": [arg], "action": "KPROBE_ACTION_POST",
                                     "policy_name": "rimefence-lab"})

    def open(self, p, parent, path):
        self.kprobe(p, parent, "security_file_permission", {"file_arg": {"path": path}})

    def connect(self, p, parent, dest):
        sock = {"family": "AF_INET", "type": "SOCK_STREAM", "protocol": "IPPROTO_TCP",
                "saddr": "10.244.0.12", "daddr": dest[0], "sport": 40112, "dport": dest[1]}
        self.kprobe(p, parent, "tcp_connect", {"sock_arg": sock})


def worker_procs(replica):
    p = pod("dataset-worker", "rimefence-lab", replica, "dataset-worker")
    return proc("/usr/local/bin/python3", "/app/worker.py", 7, p), proc("/usr/bin/tini", "--", 1, p)


def benign(run, n, replica="x2k8q"):
    py, tini = worker_procs(replica)
    run.exec(py, tini)
    for path in ["/etc/ld.so.cache", "/etc/localtime", "/app/config.yaml",
                 f"/data/in/batch-{n:03d}.jsonl", f"/tmp/tmp{n * 7919 % 100000:05d}",
                 f"/data/out/result-{n:03d}.parquet"]:
        run.open(py, tini, path)
    run.connect(py, tini, REGISTRY)
    loader_p = pod("model-loader", "rimefence-lab", "m4n1z", "model-loader")
    loader, ltini = proc("/usr/local/bin/python3", "/app/load.py", 9, loader_p), \
        proc("/usr/bin/tini", "--", 1, loader_p)
    run.exec(loader, ltini)
    run.open(loader, ltini, f"/models/cache/shard-{n % 4}.safetensors")
    run.connect(loader, ltini, REGISTRY)
    dns_p = pod("coredns", "kube-system", "q9w8e", None)
    run.exec(proc("/coredns", "-conf /etc/coredns/Corefile", 1, dns_p),
             proc("/pause", "", 0, dns_p))


def attack_shell(run):
    """Variant 1: parser runs a shell, which reads the token and calls out."""
    py, tini = worker_procs("x2k8q")
    run.open(py, tini, "/data/in/poisoned-template.jsonl")
    run.open(py, tini, "/etc/passwd")                        # step 1
    sh = proc("/bin/sh", "-c 'echo lab-marker > /tmp/marker'", 31, py["pod"])
    run.exec(sh, py)                                         # step 2
    cat = proc("/bin/cat", "/var/run/secrets/kubernetes.io/serviceaccount/token", 32, py["pod"])
    run.exec(cat, sh)
    run.open(cat, sh, "/var/run/secrets/kubernetes.io/serviceaccount/token")  # step 4
    run.connect(py, tini, KUBE_API)                          # step 5
    run.connect(py, tini, SINKHOLE)                          # step 6


def attack_python(run):
    """Variant 2: no shell; python itself spawns a tool, reads keys, moves."""
    py, tini = worker_procs("r7t2p")
    run.exec(proc("/usr/bin/uname", "-a", 40, py["pod"]), py)             # step 2
    run.open(py, tini, "/root/.aws/credentials")                         # step 4
    run.connect(py, tini, ("169.254.169.254", 80))                       # step 4
    run.connect(py, tini, FEATURES)                                      # step 5


def attack_quiet(run):
    """Variant 3: attack steps hidden among a normal run."""
    benign(run, 9)
    py, tini = worker_procs("x2k8q")
    run.exec(proc("/usr/local/bin/python3", "-c pass", 50, py["pod"]), py)  # step 2
    run.open(py, tini, "/run/secrets/lab-dummy-key")                     # step 4
    run.connect(py, tini, KUBE_API)                                      # step 5
    benign(run, 10)


def write(out, name, build):
    run = Run(start=len(name) * 1000)
    build(run)
    with open(out / name, "w") as f:
        for line in run.lines:
            f.write(json.dumps(line, separators=(",", ":")) + "\n")


def main(out):
    out.mkdir(parents=True, exist_ok=True)
    for n in range(1, 8):
        write(out, f"benign-{n}.jsonl", lambda r, n=n: benign(r, n))
    write(out, "holdout.jsonl", lambda r: benign(r, 8, replica="r7t2p"))
    for i, fn in enumerate([attack_shell, attack_python, attack_quiet], 1):
        write(out, f"attack-{i}.jsonl", fn)
    scenario = {"name": "synthetic lab replay", "priors": "../../priors",
                "benign_runs": [f"benign-{n}.jsonl" for n in range(1, 8)],
                "holdout_run": "holdout.jsonl",
                "attack_runs": [f"attack-{i}.jsonl" for i in range(1, 4)], "expect_steps": [2, 4, 5]}
    (out / "replay.json").write_text(json.dumps(scenario, indent=2) + "\n")


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "lab/recorded"))
