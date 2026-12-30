# Code Coverage

Arremon includes an instrumented coverage helper for local use:

```sh
sh scripts/coverage.sh fast   # core + module build, examples probe
sh scripts/coverage.sh full   # core + modules + make test suite
```

The helper copies the working tree to a temporary directory (excluding
`.git`, `local/`, `release/`, `build/`, `old/`, generated website output,
example runtime/data directories and prior object/coverage files), rebuilds
with:

```text
CFLAGS=-O0 -g -Wall -Wextra --coverage -ffunction-sections -fdata-sections
LDFLAGS=--coverage
```

and then runs a test workload:

- **fast** (default) — builds `./arremon` and modules, then runs
  `test/examples_probe.py` to exercise core request handling, TLS, static
  serving, proxy/gateway and module paths used by the standalone and modular
  examples.
- **full** — also runs the main integration suite
  (`sh test/run_tests.sh ./arremon ./arremon.conf`), which covers protocol,
  module and example probes listed in [`TESTING.md`](TESTING.md).

After the workload, `gcov -b -c` is run over `src/*.c` and a compact
file/line summary is printed. The temporary build directory is removed on
exit; no coverage artifacts are committed to the repository.

## Requirements

- `gcc` with `gcov` (GCC toolchain)
- `python3`, `curl`, `node`, and the other tools used by `make test`
  (for `full` mode; see [`TESTING.md`](TESTING.md))
- Optional: `lcov`/`gcovr` if you want HTML reports from the `.gcov`
  output, though neither is required by the helper.

## Getting HTML reports with lcov/gcovr

Run the instrumented build in a scratch copy and keep the `.gcda`/`.gcno`
files yourself, for example:

```sh
cp -a . /tmp/arremon-cov
cd /tmp/arremon-cov
CFLAGS='-O0 -g --coverage' LDFLAGS='--coverage' make -j"$(nproc)" modules
sh test/run_tests.sh ./arremon ./arremon.conf
lcov --capture --directory src --output-file coverage.info
genhtml coverage.info --output-directory htmlcov
```

(Adjust options to your tool versions; `lcov`/`gcovr` are not required for
normal development.)

## What is measured

`gcov` covers the C sources under `src/` that are exercised by the selected
test run. Modules under `modules/` are compiled as shared objects and are not
included in the `src/*.c` summary produced by the helper. Treat coverage as a
practical guide for untested branches, not as a release gate; the project's
merge gate is the test suite plus static analysis/sanitizer probes in
[`TESTING.md`](TESTING.md). Coverage numbers are environment- and
build-configuration-dependent (mbedTLS vs OpenSSL backends compile different
TLS source files) and should not be published as stable project metrics
without recording the exact commit, backend and command used.
