# sirius-nse

**NSE Scripts Repository for Sirius Vulnerability Scanner**

This repository contains Nmap Scripting Engine (NSE) scripts used by the [Sirius](https://sirius.publickey.io) vulnerability scanner. Scripts are automatically synchronized from the upstream Nmap project and registered via `manifest.json` for consumption by the Sirius engine.

## Overview

**Sirius** is an open-source vulnerability scanner that leverages Nmap's powerful NSE ecosystem for comprehensive security assessments. This repository serves as the centralized NSE script library for Sirius, with automated synchronization from upstream Nmap to ensure users always have access to the latest vulnerability detection capabilities.

### Key Features

- 🔄 **Automated Sync**: Scripts automatically synchronized from [nmap/nmap](https://github.com/nmap/nmap) every 6 hours
- 📋 **Manifest Registry**: `manifest.json` provides structured metadata for each script
- 🔒 **Backward Compatible**: Existing integrations preserved through intelligent key management
- ✅ **Validated**: Automated validation ensures manifest correctness
- 🚀 **CI/CD Integration**: GitHub Actions workflows for sync and validation

## Repository Structure

```
sirius-nse/
├── scripts/              # NSE script files (*.nse)
│   ├── vulners.nse
│   ├── smb-vuln-ms17-010.nse
│   └── ...
├── manifest.json         # Script registry consumed by Sirius
├── tools/
│   ├── build-manifest/   # Go tool to generate manifest.json
│   └── sync-from-nmap.sh # Bash script to sync from upstream
├── docs/
│   ├── MANIFEST-SPEC.md  # Manifest schema documentation
│   └── SYNC-DESIGN.md    # Auto-sync system design
└── .github/workflows/
    ├── sync-nse.yml      # Automated sync workflow
    └── validate-manifest.yml  # Manifest validation
```

## Auto-Sync System

### How It Works

1. **Schedule**: GitHub Actions runs every 6 hours
2. **Sync**: Sparse checkout of upstream `/scripts` directory
3. **Update**: New/changed scripts copied to this repository
4. **Manifest**: Automatically regenerated with new entries
5. **PR**: Changes submitted via pull request for review
6. **Validate**: Automated checks ensure correctness
7. **Merge**: Manual review and merge (or future auto-merge)

### Manual Sync Trigger

```bash
# Via GitHub CLI
gh workflow run sync-nse.yml --repo SiriusScan/sirius-nse

# Via GitHub UI
# Navigate to: Actions → Sync NSE Scripts → Run workflow
```

## Manifest Format

The `manifest.json` file provides structured metadata for each NSE script:

```json
{
  "name": "sirius-nse",
  "version": "0.1.0",
  "description": "NSE scripts for Sirius",
  "scripts": {
    "script-key": {
      "name": "script-name",
      "path": "scripts/script-name.nse",
      "protocol": "protocol-name"
    }
  }
}
```

**See**: [docs/MANIFEST-SPEC.md](docs/MANIFEST-SPEC.md) for complete specification

## Usage with Sirius

The Sirius engine consumes `manifest.json` to discover available NSE scripts:

```go
// In Sirius engine
manifest := loadManifest("path/to/sirius-nse/manifest.json")
for key, script := range manifest.Scripts {
    // Register script for protocol-specific or general scans
    registerScript(script.Name, script.Path, script.Protocol)
}
```

Scripts are executed during Sirius scan operations based on target protocols and scan configurations.

## Contributing Custom Scripts

### Adding a Custom NSE Script

1. **Create script**: Place your `.nse` file in `scripts/` directory

   ```bash
   # Example: scripts/custom-vuln-check.nse
   ```

2. **Update manifest**: Run manifest builder

   ```bash
   cd tools/build-manifest
   go build -o ../../build-manifest .
   cd ../..
   ./build-manifest -write
   ```

3. **Validate**: Check manifest is correct

   ```bash
   python3 -m json.tool manifest.json
   ```

4. **Commit and PR**:
   ```bash
   git add scripts/custom-vuln-check.nse manifest.json
   git commit -m "feat(nse): add custom vulnerability check script"
   git push origin feature/custom-script
   # Open PR on GitHub
   ```

### Script Requirements

- **Valid NSE**: Must be syntactically correct Lua 5.3
- **Nmap Compatible**: Should follow Nmap NSE conventions
- **Documented**: Include description and usage comments
- **Safe**: Avoid destructive operations (follow NSE "safe" category guidelines)

**See**: [Nmap NSE Documentation](https://nmap.org/book/nse.html) for script development

## Development

### Local Testing

#### Test Manifest Builder

```bash
# Dry run (print to stdout)
go run ./tools/build-manifest -write=false

# Actually write manifest.json
go run ./tools/build-manifest -write

# With custom paths
go run ./tools/build-manifest \
  -manifest custom-manifest.json \
  -scripts custom-scripts/ \
  -write
```

#### Test Sync Script

```bash
# Sync from upstream
./tools/sync-from-nmap.sh

# With custom upstream
UPSTREAM_REPO=https://github.com/custom/nmap.git \
  ./tools/sync-from-nmap.sh
```

#### Validate Manifest

```bash
# JSON syntax
python3 -m json.tool manifest.json > /dev/null && echo "Valid" || echo "Invalid"

# Path existence
python3 << 'EOF'
import json, os
manifest = json.load(open('manifest.json'))
missing = [k for k, v in manifest['scripts'].items() if not os.path.exists(v['path'])]
print(f"Missing: {missing}" if missing else "All paths exist")
EOF
```

### Building from Source

#### Manifest Builder

```bash
cd tools/build-manifest
go build -o build-manifest .
./build-manifest --help
```

**Requirements**: Go 1.22+

## CI/CD Workflows

### Automated Sync (`sync-nse.yml`)

- **Trigger**: Every 6 hours + manual dispatch
- **Actions**: Sync scripts, regenerate manifest, create PR
- **Output**: Pull request with upstream changes

### Manifest Validation (`validate-manifest.yml`)

- **Trigger**: PRs modifying manifest/scripts, pushes to main
- **Checks**: JSON syntax, path existence, entry structure
- **Output**: Pass/fail status blocking merge

### Existing Validation (`ci.yml`)

- **Trigger**: PRs and pushes to main
- **Checks**: Lua linting with luacheck, manifest schema validation
- **Integration**: Notifies main Sirius repo on changes

## Documentation

- **[MANIFEST-SPEC.md](docs/MANIFEST-SPEC.md)**: Complete manifest.json specification
- **[SYNC-DESIGN.md](docs/SYNC-DESIGN.md)**: Auto-sync system architecture and operations
- **[Project Plan](documentation/nse-auto-sync-plan.md)**: Development sprint plan and milestones

## Troubleshooting

### Manifest out of sync with scripts/

```bash
# Regenerate manifest
go run ./tools/build-manifest -write
```

### Sync workflow fails

```bash
# Check workflow logs
gh run list --workflow=sync-nse.yml
gh run view <run-id> --log

# Test sync locally
./tools/sync-from-nmap.sh
```

### Validation errors

```bash
# Run validation locally
python3 << 'EOF'
import json
manifest = json.load(open('manifest.json'))
# Check structure
assert 'scripts' in manifest
assert isinstance(manifest['scripts'], dict)
print(f"Valid manifest with {len(manifest['scripts'])} scripts")
EOF
```

## Links

- **Sirius Main Project**: [SiriusScan/Sirius](https://github.com/SiriusScan/Sirius)
- **Sirius Website**: [sirius.publickey.io](https://sirius.publickey.io)
- **Upstream Nmap**: [nmap/nmap](https://github.com/nmap/nmap) (GitHub mirror)
- **Official Nmap SVN**: [svn.nmap.org](https://svn.nmap.org/nmap/)
- **NSE Documentation**: [nmap.org/book/nse.html](https://nmap.org/book/nse.html)

## License

NSE scripts in this repository are sourced from the Nmap project and retain their original licensing (Nmap Public Source License). See individual script headers for specific license information.

The auto-sync tooling and manifest management system (tools/, docs/, workflows/) are part of the Sirius project and follow Sirius project licensing.

**See**: [LICENSE](LICENSE) for complete license information

## Support

- **Issues**: [GitHub Issues](https://github.com/SiriusScan/sirius-nse/issues)
- **Discussions**: [GitHub Discussions](https://github.com/SiriusScan/Sirius/discussions)
- **Documentation**: [docs/](docs/)

---

**Maintained by**: Sirius Project Team  
**Status**: Active Development  
**Last Sync**: Automated (see latest PR)
