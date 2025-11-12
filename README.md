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

## Future Improvements

This section outlines planned enhancements and potential future developments for the sirius-nse repository.

### Phase 1: Enhanced Validation & Quality (Q1 2025)

#### Script Quality Assurance

- **Advanced Lua Linting**: Enhanced luacheck configurations with custom rules
- **Static Analysis**: Detect common NSE script anti-patterns
- **Security Auditing**: Automated security review for script safety
- **Performance Profiling**: Identify and flag resource-intensive scripts

#### Metadata Enhancement

- **CVE Mapping**: Automatic CVE/vulnerability ID extraction from scripts
- **Category Tagging**: Classify scripts by function (discovery, exploit, vuln detection)
- **Dependency Tracking**: Map script dependencies and libraries
- **Version Tracking**: Track upstream script version changes

### Phase 2: Intelligent Adaptation (Q2 2025)

#### Sirius-Specific Enhancements

- **Script Adaptation Pipeline**: Modify scripts for optimal Sirius integration
- **Output Standardization**: Convert NSE output to Sirius-native formats
- **Error Handling**: Enhanced error reporting and graceful degradation
- **Rate Limiting**: Add configurable rate limits for safe scanning

#### Smart Protocol Detection

- **Deep Protocol Analysis**: Enhanced protocol inference from script metadata
- **Port Mapping**: Automatic port-to-protocol associations
- **Service Detection**: Integration with Sirius service identification
- **Custom Protocols**: Support for custom protocol definitions

### Phase 3: Advanced Automation (Q3 2025)

#### Intelligent PR Management

- **Auto-Merge**: Automated merging of validated upstream syncs
- **Change Analysis**: AI-powered review of script modifications
- **Impact Assessment**: Predict impact of script changes on Sirius
- **Rollback Capabilities**: Automatic rollback on regression detection

#### Testing Infrastructure

- **Integration Tests**: Automated testing of synced scripts
- **Regression Testing**: Detect breaking changes from upstream
- **Performance Benchmarks**: Track script execution performance
- **Coverage Analysis**: Ensure comprehensive protocol coverage

### Phase 4: Community & Ecosystem (Q4 2025)

#### Custom Script Repository

- **Community Scripts**: User-submitted custom NSE scripts
- **Script Marketplace**: Browse and install community scripts
- **Quality Ratings**: Community ratings and reviews
- **Curation System**: Moderated approval process

#### Enhanced Documentation

- **Script Documentation Generator**: Auto-generate docs from script metadata
- **Interactive Examples**: Live examples and tutorials
- **Video Guides**: Video tutorials for script development
- **Best Practices**: Comprehensive style guide and patterns

### Phase 5: Intelligence & Analytics (2026)

#### Vulnerability Intelligence

- **Threat Feed Integration**: Sync with vulnerability databases
- **Zero-Day Detection**: Rapid integration of new vulnerability scripts
- **Exploit Database**: Cross-reference with exploit databases
- **Threat Scoring**: Risk scoring for detected vulnerabilities

#### Analytics & Insights

- **Usage Statistics**: Track most-used scripts across Sirius deployments
- **Effectiveness Metrics**: Measure script detection rates
- **Performance Optimization**: Data-driven script optimization
- **Trend Analysis**: Identify emerging vulnerability patterns

### Technical Debt & Infrastructure

#### Code Quality

- **Go Module Migration**: Full Go modules support for build-manifest
- **Test Coverage**: Comprehensive unit and integration tests
- **Documentation**: Enhanced inline code documentation
- **Error Handling**: Robust error handling and recovery

#### Performance Optimization

- **Parallel Sync**: Multi-threaded script synchronization
- **Incremental Updates**: Only sync changed scripts
- **Caching Strategy**: Smart caching for faster operations
- **Manifest Compression**: Optimize manifest.json size

#### Security Enhancements

- **GPG Verification**: Cryptographic verification of upstream scripts
- **Supply Chain Security**: SBOM generation and vulnerability scanning
- **Access Controls**: Enhanced repository security measures
- **Audit Logging**: Comprehensive audit trails

### Integration Opportunities

#### Sirius Core Integration

- **Dynamic Loading**: Hot-reload scripts without Sirius restart
- **Script Marketplace UI**: Web UI for script management
- **Configuration API**: RESTful API for script configuration
- **WebSocket Updates**: Real-time script update notifications

#### Third-Party Integrations

- **MITRE ATT&CK**: Map scripts to ATT&CK techniques
- **OVAL Integration**: Support for OVAL definitions
- **OpenSCAP**: Integration with OpenSCAP content
- **Custom Frameworks**: Plugin architecture for external frameworks

### Research & Innovation

#### AI/ML Enhancements

- **Smart Script Selection**: ML-based script recommendation
- **Anomaly Detection**: Identify unusual script behavior
- **Predictive Scanning**: Predict likely vulnerabilities
- **Natural Language**: Natural language script search

#### Emerging Technologies

- **Container Scanning**: NSE scripts for container security
- **Cloud Native**: Scripts for Kubernetes/cloud platforms
- **IoT/OT Security**: Specialized scripts for IoT/OT devices
- **API Security**: Scripts for API vulnerability detection

### Community Contributions

We welcome contributions in any of these areas! See our [Contributing Guide](CONTRIBUTING.md) for details on how to get involved.

**Priority areas for community contribution:**

- Custom NSE script development
- Documentation improvements
- Testing and validation enhancements
- Integration examples and tutorials

### Roadmap Updates

This roadmap is updated quarterly. See [GitHub Projects](https://github.com/SiriusScan/sirius-nse/projects) for current sprint planning and detailed task tracking.

**Last Updated**: October 2025  
**Next Review**: January 2026

## Support

- **Issues**: [GitHub Issues](https://github.com/SiriusScan/sirius-nse/issues)
- **Discussions**: [GitHub Discussions](https://github.com/SiriusScan/Sirius/discussions)
- **Documentation**: [docs/](docs/)
- **Roadmap**: [GitHub Projects](https://github.com/SiriusScan/sirius-nse/projects)

## Contributing

We welcome contributions! Please see our [Contributing Guide](CONTRIBUTING.md) for:

- Code of Conduct
- Development workflow
- PR guidelines
- Testing requirements
- Documentation standards

For major changes, please open an issue first to discuss your proposal.

---

**Maintained by**: Sirius Project Team  
**Status**: ✅ Production Ready (Auto-Sync Active)  
**Current Scripts**: 612 NSE scripts from upstream Nmap  
**Last Major Update**: October 2025 - Auto-sync system implementation  
**Next Scheduled Sync**: Automated every 6 hours
