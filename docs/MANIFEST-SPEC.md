# Manifest Specification

## Overview

The `manifest.json` file serves as the central registry for all NSE (Nmap Scripting Engine) scripts available in the `sirius-nse` repository. Alongside `manifest.json`, this repository also carries:

- **`defaults.json`**: NSE scripts that every built-in Sirius scan profile runs in addition to its own configured list (see [Default NSE Scripts (`defaults.json`)](#default-nse-scripts-defaultsjson) below).
- **`scribe/manifest.json` and `scribe/*.lua`**: Scribe (`sirius`-dialect) Lua scan modules consumed by the embedded Scribe runtime in `app-scanner`. See [docs/SCRIBE-MANIFEST-SPEC.md](SCRIBE-MANIFEST-SPEC.md) for the Scribe channel specification.

All three manifests are validated together by `tools/validate-manifests.py`.

## File Location

- **Path**: `manifest.json` (repository root)
- **Format**: JSON
- **Encoding**: UTF-8
- **Indentation**: 2 spaces

## Schema

### Root Structure

```json
{
  "name": "sirius-nse",
  "version": "0.1.0",
  "description": "NSE scripts for Sirius",
  "scripts": {
    // Script entries (see below)
  }
}
```

### Required Fields

| Field | Type | Description |
|-------|------|-------------|
| `name` | string | Repository/package name (always "sirius-nse") |
| `version` | string | Semantic version of the manifest schema |
| `description` | string | Human-readable description |
| `scripts` | object | Map of script key → ScriptEntry |

### Script Entry Structure

Each entry in the `scripts` object represents a single NSE script:

```json
{
  "script-key": {
    "name": "script-name",
    "path": "scripts/script-name.nse",
    "protocol": "protocol-name"
  }
}
```

#### ScriptEntry Fields

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | Yes | Script name (filename without .nse extension) |
| `path` | string | Yes | Relative path from repository root to .nse file |
| `protocol` | string | Yes | Target protocol or "*" for protocol-agnostic |

## Key Naming Rules

### Backward Compatibility

**Critical**: Existing script keys must NEVER change to maintain compatibility with Sirius engine.

**Current Legacy Keys** (as of v0.1.0):
- `"vulners"` → `scripts/vulners.nse`
- `"smb-vuln-ms17-010.nse"` → `scripts/smb-vuln-ms17-010.nse`

These keys are preserved exactly by the manifest builder, even though they follow different conventions.

### New Script Keys

For new scripts discovered during synchronization, keys follow this format:

```
{filename}.nse
```

**Examples**:
- `http-vuln-cve2017-5638.nse` → key: `"http-vuln-cve2017-5638.nse"`
- `ssh-auth-methods.nse` → key: `"ssh-auth-methods.nse"`
- `dns-zone-transfer.nse` → key: `"dns-zone-transfer.nse"`

## Protocol Inference

The `protocol` field is automatically inferred from the script filename prefix:

### Protocol Mapping

| Prefix Pattern | Protocol Value | Example |
|----------------|----------------|---------|
| `http-*` | `http` | `http-vuln-*.nse` |
| `https-*` | `https` | `https-redirect.nse` |
| `smb-*`, `smb2-*` | `smb` | `smb-vuln-ms17-010.nse` |
| `ftp-*` | `ftp` | `ftp-anon.nse` |
| `ssh-*` | `ssh` | `ssh-auth-methods.nse` |
| `smtp-*` | `smtp` | `smtp-enum-users.nse` |
| `mysql-*` | `mysql` | `mysql-databases.nse` |
| `postgres-*` | `postgres` | `postgres-version.nse` |
| `rdp-*` | `rdp` | `rdp-enum-encryption.nse` |
| `dns-*` | `dns` | `dns-zone-transfer.nse` |
| `snmp-*` | `snmp` | `snmp-info.nse` |
| `ldap-*` | `ldap` | `ldap-search.nse` |
| *(no match)* | `*` | `vulners.nse` (protocol-agnostic) |

**Note**: When adding a script manually, pick the matching protocol prefix above or `"*"` if protocol-agnostic.

### Protocol Value `*`

Scripts with protocol value `"*"` are:
- Protocol-agnostic (work across multiple protocols)
- General-purpose utilities
- Scripts without recognized protocol prefix

## Default NSE Scripts (`defaults.json`)

- **Path**: `defaults.json` (repository root)
- **Format**: UTF-8 JSON, 2-space indentation

```json
{
  "schema_version": 1,
  "nse": {
    "default_scripts": [
      "example-script-name"
    ]
  }
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `schema_version` | integer | Yes | Must be `1` |
| `nse.default_scripts` | array of strings | Yes | Script names **without** the `.nse` extension; each name `<name>` must correspond to an existing `scripts/<name>.nse` file. Every built-in Sirius scan profile runs these scripts in addition to its own script list. |

## Manifest Maintenance

> **Note**: Earlier documentation referenced a Go generator at `tools/build-manifest/`, which is not present in this repository. Only `tools/sync-from-nmap.sh` (upstream script sync) and `tools/validate-manifests.py` (validation and Scribe SHA-256 hash updates) exist under `tools/`. Maintain `manifest.json` directly and verify changes with `tools/validate-manifests.py`.

## Validation

Manifest validation is performed by `tools/validate-manifests.py` (Python 3 standard library only) and enforced in `.github/workflows/validate-manifest.yml`:

```bash
python3 tools/validate-manifests.py
python3 tools/validate-manifests.py --scribe-bin /usr/local/bin/scribe
```

### Validation Checks

1. **`manifest.json`**:
   - Valid JSON with no duplicate keys
   - Required root fields present (`name`, `version`, `description`, `scripts`)
   - Every entry has `name`, `path`, and `protocol`
   - Every `path` stays under `scripts/`, ends with `.nse`, points to an existing non-symlink file, and has no duplicates
   - Entry key equals the path basename (preserving the legacy `"vulners"` → `scripts/vulners.nse` key)
2. **`defaults.json`**:
   - Valid JSON with `schema_version: 1` and `nse.default_scripts` list
   - No `.nse` suffixes, no duplicates, and every entry has a corresponding `scripts/<name>.nse` file
3. **`scribe/manifest.json`**:
   - Full schema, path containment, symlink, 1 MiB size limit, SHA-256 integrity, allowed severities/capabilities, bidirectional `scribe/*.lua` completeness, and optional `scribe --check` linting (see [docs/SCRIBE-MANIFEST-SPEC.md](SCRIBE-MANIFEST-SPEC.md))

Validation runs automatically on:
- Pull requests and pushes to `main` touching `manifest.json`, `defaults.json`, `scripts/**`, `scribe/**`, or `tools/**`

## Examples

### Complete Manifest Example

```json
{
  "name": "sirius-nse",
  "version": "0.1.0",
  "description": "NSE scripts for Sirius",
  "scripts": {
    "dns-zone-transfer.nse": {
      "name": "dns-zone-transfer",
      "path": "scripts/dns-zone-transfer.nse",
      "protocol": "dns"
    },
    "http-vuln-cve2017-5638.nse": {
      "name": "http-vuln-cve2017-5638",
      "path": "scripts/http-vuln-cve2017-5638.nse",
      "protocol": "http"
    },
    "smb-vuln-ms17-010.nse": {
      "name": "smb-vuln-ms17-010",
      "path": "scripts/smb-vuln-ms17-010.nse",
      "protocol": "smb"
    },
    "vulners": {
      "name": "vulners",
      "path": "scripts/vulners.nse",
      "protocol": "*"
    }
  }
}
```

### Adding a Custom Script

To add a custom NSE script:

1. Place script in `scripts/` directory: `scripts/my-custom-check.nse`
2. Add an entry to `manifest.json` (keyed by `<filename>.nse`):
   ```json
   "my-custom-check.nse": {
     "name": "my-custom-check",
     "path": "scripts/my-custom-check.nse",
     "protocol": "*"
   }
   ```
3. (Optional) If the script should run in every built-in scan profile, add `"my-custom-check"` (without `.nse`) to `defaults.json`.
4. Validate with `python3 tools/validate-manifests.py`.
5. Commit script and manifest updates: `git add scripts/my-custom-check.nse manifest.json`

## Maintenance

### Manual Manifest Edits

1. Edit `manifest.json` (and `defaults.json` if applicable) directly
2. Run validation: `python3 tools/validate-manifests.py`
3. Review diff carefully before committing

### Troubleshooting

**Validate all manifests and find missing/duplicate entries**:
```bash
python3 tools/validate-manifests.py
```

**Recompute Scribe module SHA-256 hashes**:
```bash
python3 tools/validate-manifests.py --fix-hashes
```

## Future Enhancements

Potential additions to manifest schema (not yet implemented):

- **categories**: Array of NSE script categories (e.g., `["vuln", "exploit"]`)
- **tags**: Additional metadata tags
- **upstream_sha**: Git commit SHA from nmap/nmap for traceability
- **last_updated**: Timestamp of last sync
- **dependencies**: NSE library dependencies

These would be added as optional fields to maintain backward compatibility.

## References

- **Nmap NSE Documentation**: https://nmap.org/book/nse.html
- **Upstream Scripts**: https://github.com/nmap/nmap/tree/master/scripts
- **Sirius Architecture**: https://sirius.publickey.io

---

*This specification ensures manifest.json remains a reliable, machine-readable index of NSE scripts for the Sirius vulnerability scanner.*

