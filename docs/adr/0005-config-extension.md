# ADR 0005: Module configuration blocks

Status: Accepted (implemented).

Modules are enabled with `module <name> { raw text }` blocks at global or
server scope. The core parser stores raw blocks without interpreting module
semantics; workers load the module and pass global/site blocks to `configure`
and filter `compile`. Manifest files carry `name` and `sha256`; the master
scans no code. Site-scoped blocks are remapped when the implicit flat site is
dropped. Raw module blocks are intentionally omitted from `--dump-config` to
avoid leaking secrets.
