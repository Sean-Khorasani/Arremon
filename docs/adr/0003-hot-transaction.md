# ADR 0003: Hot reload and module lifecycle

Status: Accepted partially implemented.

Configuration reload is the activation transaction: each worker prepares a
new module set (manifest verify, content-addressed copy, `dlopen`, `init`,
`configure`, `compile`) before swapping config and module pointers. Failures
keep the previous config active. Requests pin their generation; retired sets
are shut down/unloaded after in-flight requests drain. Startup validation runs
in a forked child so the master never executes module code. Cross-worker
two-phase ack (explicit SHA stage/commit barrier) remains a future hardening
step; the existing SHM config-generation mechanism is used for publication.
