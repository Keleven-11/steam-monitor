# steam-monitor pipeline

Every 15 min CI polls the stable + beta win64 manifests. On a new build it
downloads the DLLs, re-resolves all hook signatures from scratch, and
publishes per-SHA TOMLs. Same entry schema as the legacy feed
(`[FNV-hash] / name / rva / sig`), so the client only needs a URL swap.
IPC interface data goes to `ipc/steamclient/<sha>.toml` in the upstream IPC
schema (`interface_id` / `vtable_rva` plus per-method `method_index` /
`funcHash` / `wrapper_rva` / `fencepost` / `argc`).

1. `tools/fetch_client.py` → `bins/<channel>/` (exit 2 = already published, skip)
2. `tools/resolve_patterns.py` → `pattern/<side>/<sha256>.toml` (any FAIL = nonzero exit)
3. `tools/resolve_ipc.py` → `ipc/steamclient/<sha256>.toml` (any FAIL = nonzero exit)
4. Any FAIL → nothing published, an issue is filed, re-run via `workflow_dispatch`
5. On success: `README.md` is re-rendered (knap, do not hand-edit) and committed with `pattern/` + `ipc/`.
   A version whose three TOMLs are not all on disk stays out of the table (a
   half-published feed used to link a 404).

CI runs `python3 -m unittest discover -s tests` before fetching, so a broken
picker never reaches a publish.

Blocked-run triage notes:
- Duplicate prevention: one open issue per beta SHA pair; a green publish
  closes leftover issues whose title SHAs are now published.
- `steamclient` anchor collisions: candidates can be pinned by prologue
  bytes via `PROLOGUE_PINS` in `tools/resolve_patterns.py` (worked example:
  the 1792192922 beta twins for `CUtlBufferEnsureCapacity`).
- Phase-2 pickers pin the same way in code when the twin only shows up
  there (worked example: `PIPE_CLIENT_PREFIX` in `p2_pipeclient`, the
  1796754395 beta twin whose tail landed on an unrelated function).
- IPC funcHash/fencepost are read out of the wrapper body on every run
  (`mov r8d, 4` = `41 B8 04 00 00 00`, then a `C7 /0 imm32` memory store;
  first immediate is funcHash, second is fencepost). There is no
  hand-maintained constant table: stable and beta re-roll these
  independently, so a table silently goes stale — that is exactly what
  blocked every run between 2026-11-10 and 2026-11-16. A wrapper without
  exactly two immediate 4-byte appends FAILs loudly instead.

No TOMLs are shipped or fetched — every hook derives from the DLLs alone.
`tools/migrate_patterns.py` is a seed-era analysis aid, not in the pipeline.

## Local run

```sh
python3 -m unittest discover -s tests
python3 tools/fetch_client.py --out bins/ --channels stable beta
python3 tools/resolve_patterns.py resolve \
  --dll bins/stable/steamclient64.dll --side steamclient --out-dir pattern/
python3 tools/resolve_ipc.py resolve \
  --dll bins/stable/steamclient64.dll --channel stable --out-dir ipc/
```
