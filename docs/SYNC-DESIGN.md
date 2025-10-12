# NSE Auto-Sync System Design

## Overview

The NSE Auto-Sync system automatically synchronizes Nmap Scripting Engine (NSE) scripts from the upstream Nmap repository into sirius-nse, ensuring that Sirius users always have access to the latest vulnerability scanning capabilities without manual intervention.

## Architecture

### Components

```
┌─────────────────────────────────────────────────────────────────┐
│                    Upstream: nmap/nmap                           │
│              (GitHub mirror of official SVN)                     │
│                  https://github.com/nmap/nmap                    │
└────────────────────────────┬────────────────────────────────────┘
                             │
                             │ Git Sparse Checkout
                             │ (scripts/ only)
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│              GitHub Actions: sync-nse.yml                        │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │ Sync Script  │→ │ Manifest     │→ │ Create Pull Request  │  │
│  │ (bash)       │  │ Builder (Go) │  │ (peter-evans action) │  │
│  └──────────────┘  └──────────────┘  └──────────────────────┘  │
│         │                  │                      │              │
│         ▼                  ▼                      ▼              │
│  scripts/*.nse      manifest.json           PR to main          │
└─────────────────────────────────────────────────────────────────┘
                             │
                             │ Review & Merge
                             ▼
┌─────────────────────────────────────────────────────────────────┐
│                 sirius-nse Repository (main)                     │
│   ┌─────────────┐                  ┌─────────────────┐          │
│   │  scripts/   │                  │  manifest.json  │          │
│   │  *.nse      │◄─────────────────┤  (registry)     │          │
│   └─────────────┘                  └─────────────────┘          │
│                                                                  │
│                   Consumed by Sirius Engine                      │
└─────────────────────────────────────────────────────────────────┘
```

### Data Flow

1. **Schedule Trigger**: GitHub Actions cron triggers every 6 hours
2. **Sparse Checkout**: Clone only `/scripts` from nmap/nmap (fast, minimal bandwidth)
3. **File Sync**: Copy new/changed *.nse files to `scripts/`
4. **Manifest Update**: Regenerate `manifest.json` preserving existing keys
5. **PR Creation**: Open automated PR with changes for review
6. **Validation**: Run manifest validation checks on PR
7. **Review & Merge**: Manual review and merge (or future auto-merge)
8. **Integration**: Sirius engine picks up new scripts on next sync/deployment

## Technical Implementation

### 1. Sync Script (`tools/sync-from-nmap.sh`)

**Purpose**: Fetch latest NSE scripts from upstream

**Technology**: Bash (portable across CI environments)

**Key Features**:
- Sparse checkout (only `/scripts` directory)
- Shallow clone (depth=1, single commit)
- Temporary workspace with automatic cleanup
- File comparison to detect changes
- Idempotent (safe to run repeatedly)

**Algorithm**:
```bash
1. Create temporary directory (trap cleanup on exit)
2. git clone --depth=1 --filter=blob:none --sparse nmap/nmap
3. git sparse-checkout set scripts
4. For each *.nse file in upstream/scripts:
   a. If file exists locally:
      - Compare with cmp
      - Copy if different
   b. If file is new:
      - Copy to scripts/
   c. Log changes
5. Cleanup temporary directory
```

**Environment Variables**:
- `UPSTREAM_REPO`: Source repository URL (default: https://github.com/nmap/nmap.git)
- `UPSTREAM_REF`: Git ref to checkout (default: master)

**Usage**:
```bash
./tools/sync-from-nmap.sh
# Or with custom upstream:
UPSTREAM_REPO=https://github.com/custom/nmap.git ./tools/sync-from-nmap.sh
```

### 2. Manifest Builder (`tools/build-manifest/`)

**Purpose**: Generate/update manifest.json from scripts/

**Technology**: Go 1.22+

**Key Features**:
- Preserves existing manifest keys (backward compatibility)
- Discovers all *.nse files recursively
- Infers protocol from filename prefix
- Deterministic output (sorted keys for clean diffs)
- Type-safe with Go structs

**Algorithm**:
```go
1. Load existing manifest.json (or initialize new)
2. Build map: existing_path → manifest_key
3. Discover all *.nse files in scripts/
4. For each discovered script:
   a. If path exists in existing_path map:
      - Preserve existing key
      - Update entry fields if needed
   b. Else:
      - Create new key: {filename}.nse
      - Infer protocol from filename
      - Create new ScriptEntry
5. Sort scripts by key (alphabetically)
6. Marshal to JSON with 2-space indentation
7. Write to manifest.json
```

**Protocol Inference**:
```go
func inferProtocol(name string) string {
  prefixes := map[string]string{
    "smb-": "smb",
    "http-": "http",
    "ssh-": "ssh",
    // ... (30+ prefixes)
  }
  for prefix, protocol := range prefixes {
    if strings.HasPrefix(strings.ToLower(name), prefix) {
      return protocol
    }
  }
  return "*" // Protocol-agnostic
}
```

**Usage**:
```bash
# Build and run
cd tools/build-manifest
go build -o ../../build-manifest .
cd ../..
./build-manifest -manifest manifest.json -scripts scripts -write

# Or run directly
go run ./tools/build-manifest -write
```

**CLI Flags**:
- `-manifest`: Path to manifest.json (default: "manifest.json")
- `-scripts`: Scripts directory path (default: "scripts")
- `-write`: Write changes to file (default: true, use false for dry-run)
- `-name`: Override manifest.name
- `-version`: Override manifest.version

### 3. GitHub Actions Workflows

#### Sync Workflow (`.github/workflows/sync-nse.yml`)

**Triggers**:
- **Schedule**: `0 */6 * * *` (every 6 hours)
- **Manual**: `workflow_dispatch` (GitHub UI or API)

**Permissions**:
- `contents: write` (for committing changes)
- `pull-requests: write` (for creating PRs)

**Steps**:
1. Checkout sirius-nse repository
2. Setup Go 1.22.x
3. Run sync script
4. Build and run manifest builder
5. Create PR if changes detected

**PR Configuration**:
- **Branch**: `chore/sync-nse`
- **Title**: `chore(sync): update NSE scripts from upstream`
- **Labels**: `automation`, `sync`, `nse-scripts`
- **Auto-delete branch**: After merge
- **Body**: Includes source link, change summary, and review checklist

**Frequency Considerations**:
- 6-hour schedule balances freshness vs. CI costs
- Nmap scripts update infrequently (days to weeks)
- Most runs will result in no changes (empty PR creation skipped)

#### Validation Workflow (`.github/workflows/validate-manifest.yml`)

**Triggers**:
- Pull requests modifying `manifest.json` or `scripts/**`
- Pushes to `main` branch

**Validation Checks**:
1. **JSON Syntax**: Valid JSON structure
2. **Required Fields**: name, version, description, scripts present
3. **Path Existence**: All script paths exist on disk
4. **Entry Structure**: All entries have name, path, protocol
5. **Path Format**: All paths end with .nse
6. **No Duplicates**: No duplicate paths across entries

**Technology**: Python 3 (pre-installed in GitHub Actions)

**Failure Behavior**: Blocks PR merge if validation fails

## Backward Compatibility

### Critical Requirement

**Existing Sirius integrations must continue working without modification.**

### Preservation Strategy

**Legacy Keys** (as of v0.1.0):
- `"vulners"` → maintains existing key
- `"smb-vuln-ms17-010.nse"` → maintains existing key

**Mechanism**:
```go
// In manifest builder
existingPaths := map[string]string{} // path → key
for k, v := range currentManifest.Scripts {
  existingPaths[v.Path] = k  // Build reverse lookup
}

// When processing scripts
if existingKey, ok := existingPaths[scriptPath]; ok {
  // Preserve this key
  newManifest.Scripts[existingKey] = updateEntry(existing)
} else {
  // New script, generate new key
  newManifest.Scripts[newKey] = createEntry(scriptPath)
}
```

This ensures:
- Sirius engine's existing script references remain valid
- New scripts don't conflict with existing keys
- Manifest schema remains unchanged

## Operational Procedures

### Manual Sync Trigger

```bash
# Via GitHub CLI
gh workflow run sync-nse.yml --repo SiriusScan/sirius-nse

# Via GitHub UI
# Navigate to: Actions → Sync NSE Scripts → Run workflow
```

### Monitoring

**Success Indicators**:
- PR created within 6 hours of upstream changes
- Validation workflow passes on PR
- No manual intervention required for routine syncs

**Failure Scenarios**:
- Workflow fails: Check logs in GitHub Actions
- Validation fails: Review manifest.json for errors
- PR not created: May indicate no upstream changes

**Metrics to Track**:
- Sync frequency (how often PRs created)
- Time to sync (upstream commit → PR opened)
- Merge success rate (% PRs merged without manual fixes)
- Script count growth over time

### Troubleshooting

#### Workflow Fails to Clone Upstream

**Symptoms**: `git clone` fails in sync script

**Causes**:
- Network issues to github.com
- Upstream repository moved/renamed
- Rate limiting

**Resolution**:
```bash
# Test upstream access
git ls-remote https://github.com/nmap/nmap.git

# Check GitHub Actions logs for specific error
# Retry workflow manually after transient issues resolve
```

#### Manifest Builder Fails

**Symptoms**: `./build-manifest` exits with error

**Causes**:
- Invalid manifest.json (corrupted)
- Go build failure
- Filesystem permissions

**Resolution**:
```bash
# Test locally
cd tools/build-manifest
go build .
./build-manifest -write=false  # Dry-run

# Check manifest.json syntax
python3 -m json.tool manifest.json

# Reset to known-good state if corrupted
git checkout main -- manifest.json
```

#### Validation Fails on PR

**Symptoms**: validate-manifest.yml reports errors

**Causes**:
- Missing script files
- Duplicate entries
- Malformed manifest

**Resolution**:
```bash
# Run validation locally
cd sirius-nse
python3 << 'EOF'
import json
manifest = json.load(open('manifest.json'))
# ... (validation logic from workflow)
EOF

# Fix issues and regenerate
go run ./tools/build-manifest -write
```

#### Large Initial Sync

**Expected Behavior**: First sync will add 600+ scripts

**Actions**:
- PR will be large (expected)
- Review sample of scripts for validity
- Spot-check protocol inference
- Merge after validation passes

**Performance**:
- Sync time: ~3-5 minutes (sparse checkout is fast)
- Manifest generation: <10 seconds
- Total workflow: ~5-10 minutes

## Security Considerations

### Supply Chain

**Risk**: Malicious scripts from upstream

**Mitigation**:
- PR-based workflow (manual review gate)
- Validation checks catch obvious issues
- Nmap project is trusted, well-established
- Future: Add NSE script static analysis

### Secrets Management

**Current**: No secrets required for read-only GitHub operations

**Future** (if implementing auto-merge):
- Use GitHub App token (not personal access token)
- Scope permissions to minimum required
- Rotate tokens regularly

### Rate Limiting

**Git Operations**:
- Sparse checkout uses minimal bandwidth
- 6-hour schedule well within GitHub rate limits
- No API calls required for git operations

**GitHub API**:
- PR creation uses GitHub Actions built-in token
- Ample quota for 4 PRs/day maximum rate

## Performance Characteristics

### Resource Usage

**Sync Script**:
- Disk: ~5 MB temporary workspace (cleaned up)
- Network: ~2-3 MB (sparse checkout of /scripts only)
- Time: ~30-60 seconds

**Manifest Builder**:
- CPU: Negligible (simple file operations)
- Memory: <50 MB
- Time: <5 seconds for 600+ scripts

**Total Workflow**:
- Duration: 5-10 minutes typical
- Cost: ~0.01 USD per run (GitHub Actions free tier)

### Scalability

**Current Scale**:
- ~600 NSE scripts in upstream nmap/nmap
- Manifest size: ~30 KB

**Future Scale** (projected):
- 1000+ scripts: Still performant
- Manifest size: ~50 KB
- No architectural changes needed

## Future Enhancements

### Planned Improvements

1. **SVN Fallback**:
   - Direct check against https://svn.nmap.org/nmap/scripts/
   - Fallback if GitHub mirror significantly lags

2. **Lua Linting**:
   - Add `luacheck` to validation workflow
   - Configure for Lua 5.3 (Nmap's version)
   - Catch syntax errors before merge

3. **Script Curation**:
   - Allow/deny lists for script categories
   - Exclude intrusive/brute scripts optionally
   - Configurable via manifest or separate file

4. **Metadata Enrichment**:
   - Parse upstream `scripts/script.db`
   - Extract categories, author, license
   - Add to manifest as optional fields

5. **Change Reporting**:
   - Enhanced PR body with detailed changes
   - List new scripts, updated scripts, removed scripts
   - Include upstream commit SHAs

6. **Auto-merge** (after validation):
   - Automatically merge PRs that pass validation
   - Notify on failure
   - Reduce manual overhead

### Research Items

- **NSE Script Adaptation**: Automated modifications for Sirius-specific optimizations
- **SBOM Generation**: Create Software Bill of Materials for supply chain transparency
- **Performance Profiling**: Profile NSE scripts for Sirius-specific performance characteristics
- **Custom Script Repository**: Separate repo for Sirius-specific custom NSE scripts

## Testing

### Local Testing

```bash
# Test sync script
./tools/sync-from-nmap.sh

# Test manifest builder
go run ./tools/build-manifest -write=false  # Dry-run
go run ./tools/build-manifest -write        # Actually write

# Test validation
python3 << 'EOF'
import json
manifest = json.load(open('manifest.json'))
print(f"Valid JSON with {len(manifest['scripts'])} scripts")
EOF

# Full integration test
git checkout -b test/sync-test
./tools/sync-from-nmap.sh
go run ./tools/build-manifest -write
git diff manifest.json  # Review changes
git checkout main
git branch -D test/sync-test
```

### CI Testing

```bash
# Trigger workflow manually
gh workflow run sync-nse.yml

# Check status
gh run list --workflow=sync-nse.yml

# View logs
gh run view <run-id> --log
```

## References

- **Nmap Official Repository**: https://svn.nmap.org/nmap/
- **Nmap GitHub Mirror**: https://github.com/nmap/nmap
- **NSE Documentation**: https://nmap.org/book/nse.html
- **Sirius Architecture**: https://sirius.publickey.io
- **Manifest Specification**: [MANIFEST-SPEC.md](./MANIFEST-SPEC.md)

---

*This design enables sirius-nse to stay automatically synchronized with upstream Nmap NSE scripts, providing Sirius users with the latest vulnerability scanning capabilities while maintaining backward compatibility and operational safety through PR-based review.*

