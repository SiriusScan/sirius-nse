# Manifest Specification

## Overview

The `manifest.json` file serves as the central registry for all NSE (Nmap Scripting Engine) scripts available in the sirius-nse repository. This file is consumed by the Sirius vulnerability scanner to discover and execute NSE scripts during scan operations.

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

**Full list** of recognized prefixes available in `tools/build-manifest/main.go::inferProtocol()`

### Protocol Value `*`

Scripts with protocol value `"*"` are:
- Protocol-agnostic (work across multiple protocols)
- General-purpose utilities
- Scripts without recognized protocol prefix

## Manifest Generation

The manifest is **automatically generated** by `tools/build-manifest`:

```bash
go run ./tools/build-manifest \
  -manifest manifest.json \
  -scripts scripts \
  -write
```

### Generation Process

1. **Load existing manifest** (if present)
2. **Discover all *.nse files** in `scripts/` directory
3. **Preserve existing keys** for scripts with known entries
4. **Generate new keys** for newly discovered scripts
5. **Infer protocols** from filename prefixes
6. **Write deterministic output** (alphabetically sorted keys)

### Key Preservation Logic

```
FOR each discovered script:
  IF manifest has existing entry pointing to this path:
    PRESERVE that key exactly
    UPDATE fields if needed (name, protocol)
  ELSE:
    CREATE new key as "{filename}.nse"
    GENERATE ScriptEntry with inferred values
```

This ensures backward compatibility while automatically incorporating new scripts.

## Validation

Manifest validation is performed by `.github/workflows/validate-manifest.yml`:

### Validation Checks

1. **JSON Syntax**: File must be valid JSON
2. **Required Fields**: All root fields present (`name`, `version`, `description`, `scripts`)
3. **Scripts Structure**: `scripts` must be an object/dict
4. **Path Existence**: All `path` values must point to existing files
5. **Entry Structure**: All entries have required fields (`name`, `path`, `protocol`)
6. **Path Extensions**: All paths end with `.nse`
7. **No Duplicates**: No two entries share the same `path`

Validation runs automatically on:
- All pull requests modifying `manifest.json` or `scripts/`
- Pushes to `main` branch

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
2. Run manifest builder: `go run ./tools/build-manifest -write`
3. New entry automatically created:
   ```json
   "my-custom-check.nse": {
     "name": "my-custom-check",
     "path": "scripts/my-custom-check.nse",
     "protocol": "*"
   }
   ```
4. Commit both script and manifest: `git add scripts/my-custom-check.nse manifest.json`

## Maintenance

### Manual Manifest Edits

**Not recommended**. The manifest should be managed by automation.

If manual edits are required:
1. Edit `manifest.json` directly
2. Run validation: `python3` (inline validation script from workflow)
3. Run manifest builder to normalize: `go run ./tools/build-manifest -write`
4. Review diff carefully before committing

### Troubleshooting

**Missing scripts in manifest**:
```bash
# Regenerate manifest from current scripts/
go run ./tools/build-manifest -write
```

**Duplicate keys**:
```bash
# Check for duplicates
python3 -c "import json; m=json.load(open('manifest.json')); paths={}; [print(f'Duplicate: {k} and {paths[v[\"path\"]]}') for k,v in m['scripts'].items() if v['path'] in paths or paths.update({v['path']:k})]"
```

**Invalid JSON**:
```bash
# Validate JSON syntax
python3 -m json.tool manifest.json > /dev/null && echo "Valid JSON" || echo "Invalid JSON"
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

