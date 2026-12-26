# Pipeline priors

Each file says what one kind of AI pipeline workload never does. A pod opts
in with the label `rimefence.io/prior: <name>`. Learned profiles can narrow a
prior but never widen it: anything a prior forbids is drift, even if a
profile lists it, and `rimefence freeze` strips such entries before signing.

- `never_run`: binaries by basename (`sh`) or full path.
- `never_open`: paths, exact or a prefix ending in `/**`.
- `never_connect`: addresses, as `addr` or `addr:port`.
- `per_run_dirs`: directories whose file names change every run; the learner
  records `<dir>/**` instead of each name.
