# Scribe Manifest and Module Specification

## Overview

In addition to Nmap Scripting Engine (NSE) scripts (`manifest.json` + `scripts/*.nse`), the `SiriusScan/sirius-nse` repository distributes **Scribe** modules (`scribe/manifest.json` + `scribe/*.lua`). Scribe (`github.com/SiriusScan/scribe`) is a bounded Lua 5.4 runtime embedded in the Sirius scanner (`app-scanner`) for running `sirius`-dialect scan modules without shelling out to external binaries.

Both module types ship together through this repository channel:

```text
manifest.json          NSE script catalog (schema unchanged)
scripts/*.nse          NSE scripts
defaults.json          Default NSE scripts run in addition to each built-in scan profile
scribe/manifest.json   Scribe module catalog with SHA-256 integrity hashes
scribe/<id>.lua        Scribe modules (<= 1 MiB, regular files, no symlinks)
```

---

## `scribe/manifest.json` Schema

- **Path**: `scribe/manifest.json`
- **Format**: UTF-8 JSON, 2-space indentation, no duplicate keys

### Root Object

```json
{
  "schema_version": 1,
  "name": "sirius-scribe",
  "version": "0.1.0",
  "modules": {
    "<id>": { ... }
  }
}
```

| Field | Type | Required | Constraints |
|---|---|---|---|
| `schema_version` | integer | Yes | Must be `1` |
| `name` | string | Yes | Must be `"sirius-scribe"` |
| `version` | string | Yes | Semantic version (`x.y.z`) |
| `modules` | object | Yes | Map of `<id>` to module descriptor |

### Module Entry Object

```json
{
  "sirius-selftest": {
    "id": "sirius-selftest",
    "path": "scribe/sirius-selftest.lua",
    "sha256": "45e768e1c31193b4c1b1eccf533ca44e706f22845bf79df56f5ebace53948c05",
    "dialect": "sirius",
    "min_api_version": 1,
    "title": "Sirius Scribe Channel Selftest",
    "description": "Harmless example Scribe module...",
    "cve": [],
    "severity": "info",
    "capabilities": ["http.get"],
    "enabled_by_default": false,
    "references": [
      "https://github.com/SiriusScan/sirius-nse/blob/main/docs/SCRIBE-MANIFEST-SPEC.md"
    ],
    "target_hints": {
      "protocols": ["tcp"],
      "ports": [80, 443, 8080, 8443],
      "services": ["http", "https", "http-alt", "https-alt", "ssl/http", "http-proxy"]
    }
  }
}
```

| Field | Type | Required | Constraints |
|---|---|---|---|
| `id` | string | Yes | Must equal the map key; matches `^[a-z0-9][a-z0-9._-]{0,127}$` |
| `path` | string | Yes | Must equal `scribe/<id>.lua`, stay inside `scribe/`, and point to a regular non-symlink file <= 1 MiB (`1048576` bytes) |
| `sha256` | string | Yes | 64-character lowercase hex SHA-256 digest of the raw file bytes |
| `dialect` | string | Yes | Must be `"sirius"` |
| `min_api_version` | integer | Yes | Positive integer (`1` for native API v1) |
| `title` | string | Yes | Non-empty human-readable module title |
| `description` | string | Yes | Non-empty summary of what the module checks |
| `cve` | array of strings | Yes | List of CVE identifiers (`CVE-YYYY-NNNN...`); may be empty (`[]`) |
| `severity` | string | Yes | One of `"info"`, `"low"`, `"medium"`, `"high"`, `"critical"` |
| `capabilities` | array of strings | Yes | Exact Scribe capabilities the module may invoke (see below); no duplicates |
| `enabled_by_default` | boolean | Yes | Whether the scanner enables the module by default when running Scribe checks |
| `references` | array of strings | Yes | Reference URLs (advisories, docs) |
| `target_hints` | object | No | Informational target hints (`protocols`, `ports`, `services`); runtime selection is still decided by the module's `rule()` function |
| `review` | object | No | Rule identifying when a completed `verdict = "unknown"` run with no `findings` becomes a patch review candidate (`path` required, optional finite numeric `min`; no other keys) |

Every `scribe/*.lua` file in the repository must have a corresponding entry in `scribe/manifest.json`, and every entry in `scribe/manifest.json` must point to an existing file.

### Optional `review` Rule

A module that returns structured observation data under `output.data` without setting `findings` or `data.patch_review_candidate` can declare an optional `review` object in `scribe/manifest.json`:

```json
{
  "example-stack-review": {
    "id": "example-stack-review",
    "path": "scribe/example-stack-review.lua",
    "sha256": "<64-char-lowercase-hex>",
    "dialect": "sirius",
    "min_api_version": 1,
    "title": "Example Stack Patch Review",
    "description": "Collects non-destructive HTTP stack signals for manual patch review.",
    "cve": [],
    "severity": "medium",
    "capabilities": ["http.get"],
    "enabled_by_default": false,
    "references": ["https://example.invalid/advisory"],
    "review": {
      "path": "confidence.stack.score",
      "min": 2
    }
  }
}
```

- `path` (required): 1 to 8 dot-separated segments inside `output.data`, each matching `^[A-Za-z0-9_]{1,64}$`.
- `min` (optional): finite number (not a boolean, not a string). When `min` is present, the value at `path` must be a number `>= min`. When `min` is absent, the value at `path` must be boolean `true`.
- No other keys are permitted inside `review`. While the scanner ignores an invalid `review` object with a warning, `tools/validate-manifests.py` rejects it so invalid rules cannot be published.

---

## Scribe Module Contract (`sirius` Dialect, API v1)

Each module is a single self-contained `.lua` file (at most 1 MiB) that returns a descriptor table:

```lua
return {
  api_version = 1,
  rule = function(target, args)
    -- Return true to run action, false to skip.
    return target.protocol == "tcp" and target.port > 0
  end,
  action = function(target, args)
    local response = sirius.call("http.get", "/")
    return {
      verdict = "unknown",
      data = { status = response.status },
      findings = {},
    }
  end,
}
```

### Target & Arguments

- `target`: flat endpoint table with caller-supplied facts: `host`, `ip`, `port`, `protocol`, `state`, `service`, `tls`, `product`, `version`.
- `args`: caller-supplied JSON object decoded as a Lua table (empty table `{}` by default).

### Allowed Capabilities

Modules call host functions via `sirius.call(name, ...)`. The Sirius scanner grants **only** the following capabilities, and each module must declare the exact subset it uses in `scribe/manifest.json`:

| Capability | Purpose |
|---|---|
| `http.get` | Issue a bounded HTTP(S) `GET` request to a relative path on the target endpoint; returns `{status, headers, body}` (lowercase header keys mapping to arrays of strings) |
| `http.head` | Issue a bounded HTTP(S) `HEAD` request to a relative path on the target endpoint; returns `{status, headers}` |
| `tcp.exchange` | Open a single bounded TCP (or verified TLS) connection to the target endpoint, send an optional payload (<= 64 KiB), read one chunk (<= 64 KiB), and close |

Any capability outside `["http.get", "http.head", "tcp.exchange"]` is rejected by validation and not granted by the scanner.

### Return Value & Verdicts

`action(target, args)` returns a table with any combination of:

- `verdict`: `"vulnerable"`, `"not_vulnerable"`, or `"unknown"` (omitting `verdict` defaults to `"unknown"`). Returning `verdict = "not_vulnerable"` alongside non-empty `findings` is rejected by Scribe.
- `data`: JSON-compatible structured observation map.
- `findings`: array of finding objects (`id`, `title`, `severity`, optional `evidence`, `references`, `metadata`).

---

## How Results Surface in Sirius

When `app-scanner` runs a Scribe module against a discovered endpoint, completed results map to Sirius records as follows:

| Execution Result | Sirius Records Emitted |
|---|---|
| `output.findings` is non-empty | One vulnerability record per finding (using each finding's `id`, `title`, `severity`, `evidence`, `references`, `metadata`) |
| `verdict == "vulnerable"` with no `findings` | One vulnerability record synthesized from manifest metadata (`id` = first entry in `cve`, else `SCRIBE-<MODULE-ID>`) |
| `verdict == "unknown"` with no `findings`, and review candidate matched | One informational `"patch review candidate"` record (`SIRIUS-REVIEW-<CVE>`) |
| Anything else (`not_vulnerable`, unmatched `unknown`, `skipped`, `error`) | Nothing |

A completed `verdict == "unknown"` run with no `findings` is treated as a **patch review candidate** when **either**:

1. `output.data.patch_review_candidate == true`, **or**
2. The module's manifest entry defines `review` and the value at the dotted `review.path` inside `output.data` is a number `>= review.min` (or boolean `true` when `review.min` is omitted).

---

## How Auto-Update Reaches Sirius Installs

Sirius Community's `app-scanner` synchronizes this repository at runtime:

- **On scanner startup**: pulls the configured branch/ref of `SiriusScan/sirius-nse` before accepting scans.
- **Hourly**: refreshes the local mirror on a background schedule so newly published NSE scripts, `defaults.json` updates, and Scribe modules reach running installs without rebuilding scanner images.
- **On demand**: operators can trigger an immediate refresh via the scanner API/CLI.

Before loading any Scribe module, `app-scanner` verifies the module path containment, file size limit, and `sha256` digest recorded in `scribe/manifest.json`.

---

## Validating and Testing Locally

### 1. Validate Manifests and Hashes

```bash
# Validate manifest.json, defaults.json, and scribe/manifest.json
python3 tools/validate-manifests.py

# Recompute and update sha256 entries in scribe/manifest.json after editing a module
python3 tools/validate-manifests.py --fix-hashes

# Also compile/lint every Scribe module with the Scribe CLI
python3 tools/validate-manifests.py --scribe-bin /usr/local/bin/scribe

# Run the validator unit tests
python3 -m unittest discover -s tools -p 'test_*.py' -v
```

### 2. Lint a Scribe Module

```bash
# Install Scribe CLI (requires Go 1.24+) if not already installed at /usr/local/bin/scribe
go install github.com/SiriusScan/scribe/cmd/scribe@v1.140.0

# Compile and static-check a module without executing it
/usr/local/bin/scribe --dialect sirius --script scribe/sirius-selftest.lua --check
```

### 3. Run Against a Local Loopback Fixture Server

Always bind local test fixtures to `127.0.0.1` only and stop them when finished:

```bash
# Start a minimal loopback fixture server returning X-Sirius-Selftest: ok
python3 - << 'EOF' &
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("X-Sirius-Selftest", "ok")
        self.end_headers()
        self.wfile.write(b"ok\n")
    def log_message(self, *args):
        pass
http.server.HTTPServer(("127.0.0.1", 18080), H).serve_forever()
EOF
FIXTURE_PID=$!

# Execute the selftest module against the loopback fixture
/usr/local/bin/scribe \
  --dialect sirius \
  --script scribe/sirius-selftest.lua \
  --host 127.0.0.1 \
  --port 18080 \
  --protocol tcp \
  --service http

# Verify rule skipping on a non-web service
/usr/local/bin/scribe \
  --dialect sirius \
  --script scribe/sirius-selftest.lua \
  --host 127.0.0.1 \
  --port 18080 \
  --protocol tcp \
  --service ssh

# Stop the loopback fixture server
kill "${FIXTURE_PID}" && wait "${FIXTURE_PID}" 2>/dev/null || true
```
