# sirius-nse

**Scan Modules Repository (NSE & Scribe) for Sirius Vulnerability Scanner**

This repository is the runtime scan-module channel for the [Sirius](https://sirius.publickey.io) vulnerability scanner (`app-scanner`). It distributes two module types:

1. **Nmap Scripting Engine (NSE) scripts** (`manifest.json`, `scripts/*.nse`, and `defaults.json`)
2. **Scribe (`sirius`-dialect) Lua modules** (`scribe/manifest.json` and `scribe/*.lua`) executed by the embedded [Scribe](https://github.com/SiriusScan/scribe) Lua 5.4 runtime

Sirius Community's scanner fetches this repository on startup, hourly, and on demand so new detections reach installations without rebuilding images.

## Overview

**Sirius** is an open-source vulnerability scanner that combines Nmap's NSE ecosystem with Scribe's bounded Lua 5.4 runtime. This repository serves as the unified module distribution channel for both engines.

### Key Features

- 📦 **Two Module Channels**: Classic NSE scripts (`scripts/*.nse` + `manifest.json` + `defaults.json`) and Scribe Lua modules (`scribe/*.lua` + `scribe/manifest.json`)
- 🔐 **Integrity Verification**: Scribe modules include SHA-256 hashes, explicit capability allowlists (`http.get`, `http.head`, `tcp.exchange`), and 1 MiB / no-symlink constraints
- 🔒 **Backward Compatible**: Existing `manifest.json` schema and legacy keys (`"vulners"`) remain unchanged
- ✅ **Validated**: `tools/validate-manifests.py` validates all three manifests and runs `scribe --check` in CI
- 🚀 **CI/CD Integration**: GitHub Actions workflows for manifest/module validation and upstream NSE sync

## Repository Structure

```
sirius-nse/
├── manifest.json                   # NSE script registry (schema unchanged)
├── defaults.json                   # Default NSE scripts run across built-in scan profiles
├── scripts/                        # NSE script files (*.nse)
│   ├── vulners.nse
│   ├── smb-vuln-ms17-010.nse
│   └── ...
├── scribe/                         # Scribe (sirius-dialect) Lua modules
│   ├── manifest.json               # Scribe module registry with SHA-256 hashes
│   └── sirius-selftest.lua         # Harmless example selftest module
├── tools/
│   ├── validate-manifests.py       # Pure-stdlib validator for all manifests (+ --fix-hashes / --scribe-bin)
│   ├── test_validate_manifests.py  # Unit tests for the manifest validator
│   └── sync-from-nmap.sh           # Bash script to sync NSE scripts from upstream Nmap
├── docs/
│   ├── MANIFEST-SPEC.md            # NSE manifest.json and defaults.json specification
│   ├── SCRIBE-MANIFEST-SPEC.md     # Scribe manifest, module contract, and CLI test guide
│   └── SYNC-DESIGN.md              # Auto-sync system design
└── .github/workflows/
    ├── validate-manifest.yml       # Manifest & Scribe module validation
    ├── ci.yml                      # General CI & Sirius dispatch
    └── sync-nse.yml                # Upstream Nmap sync workflow (manual dispatch)
```

> **Note on `tools/build-manifest/`**: Earlier documentation referenced a Go manifest generator under `tools/build-manifest/`, which does not exist in this repository. Maintain `manifest.json`, `defaults.json`, and `scribe/manifest.json` directly and verify them with `tools/validate-manifests.py`.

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

## Manifest Formats

1. **`manifest.json`** (NSE catalog, schema unchanged): maps `<filename>.nse` (plus legacy key `"vulners"`) to `{name, path, protocol}`. See [docs/MANIFEST-SPEC.md](docs/MANIFEST-SPEC.md).
2. **`defaults.json`** (default NSE scripts): declares NSE script names (without `.nse`) that every built-in scan profile runs in addition to its own list:
   ```json
   {
     "schema_version": 1,
     "nse": {
       "default_scripts": []
     }
   }
   ```
3. **`scribe/manifest.json`** (Scribe catalog): declares `sirius`-dialect Lua modules under `scribe/<id>.lua` with SHA-256 digests, capabilities (`http.get`, `http.head`, `tcp.exchange`), severities, CVEs, and optional `target_hints`. See [docs/SCRIBE-MANIFEST-SPEC.md](docs/SCRIBE-MANIFEST-SPEC.md).

## Usage with Sirius

The Sirius scanner (`app-scanner`) fetches this repository at startup, hourly, and on demand, then loads:
- `manifest.json` and `defaults.json` for NSE scans
- `scribe/manifest.json` and `scribe/*.lua` for embedded Scribe module execution

## Contributing Custom Scripts & Modules

### Adding a Custom NSE Script

1. **Create script**: Place your `.nse` file in `scripts/` (e.g., `scripts/custom-vuln-check.nse`).
2. **Register in `manifest.json`**: Add a `"custom-vuln-check.nse"` entry with `name`, `path`, and `protocol`.
3. **(Optional) Update `defaults.json`**: Add `"custom-vuln-check"` (without `.nse`) to `nse.default_scripts` only if every built-in scan profile should execute it.
4. **Validate**:
   ```bash
   python3 tools/validate-manifests.py
   ```
5. **Commit and PR**:
   ```bash
   git add scripts/custom-vuln-check.nse manifest.json
   git commit -m "feat(nse): add custom vulnerability check script"
   ```

### Adding a Scribe Module

1. **Create module**: Place a single `sirius`-dialect Lua file at `scribe/<id>.lua` (at most 1 MiB, regular file).
2. **Register in `scribe/manifest.json`**: Add its entry under `modules["<id>"]` declaring exact `capabilities` (`http.get`, `http.head`, and/or `tcp.exchange`), `severity`, `cve`, `enabled_by_default`, and `references`.
3. **Compute SHA-256 and validate**:
   ```bash
   python3 tools/validate-manifests.py --fix-hashes --scribe-bin /usr/local/bin/scribe
   ```
4. **Test against a local loopback fixture** using the Scribe CLI (see [docs/SCRIBE-MANIFEST-SPEC.md](docs/SCRIBE-MANIFEST-SPEC.md#3-run-against-a-local-loopback-fixture-server)).

### Script Requirements

- **NSE**: Valid Lua 5.3 following Nmap NSE conventions, documented, safe
- **Scribe**: Valid `sirius`-dialect API v1 Lua (`return { api_version = 1, rule = ..., action = ... }`), passes `scribe --check`, <= 1 MiB

**See**: [Nmap NSE Documentation](https://nmap.org/book/nse.html) and [docs/SCRIBE-MANIFEST-SPEC.md](docs/SCRIBE-MANIFEST-SPEC.md)

## Development

### Local Testing

#### Validate Manifests and Run Validator Tests

```bash
# Run validator unit tests
python3 -m unittest discover -s tools -p 'test_*.py' -v

# Validate manifest.json, defaults.json, and scribe/manifest.json
python3 tools/validate-manifests.py

# Update SHA-256 digests in scribe/manifest.json and validate
python3 tools/validate-manifests.py --fix-hashes

# Also compile/lint every Scribe module with the Scribe CLI
python3 tools/validate-manifests.py --scribe-bin /usr/local/bin/scribe
```

#### Lint & Run a Scribe Module Locally

```bash
# Lint the example selftest module
/usr/local/bin/scribe --dialect sirius --script scribe/sirius-selftest.lua --check

# Run against a local 127.0.0.1 HTTP fixture (see docs/SCRIBE-MANIFEST-SPEC.md for full fixture script)
/usr/local/bin/scribe \
  --dialect sirius \
  --script scribe/sirius-selftest.lua \
  --host 127.0.0.1 \
  --port 18080 \
  --protocol tcp \
  --service http
```

#### Test Sync Script

```bash
# Sync NSE scripts from upstream Nmap
./tools/sync-from-nmap.sh

# With custom upstream
UPSTREAM_REPO=https://github.com/custom/nmap.git \
  ./tools/sync-from-nmap.sh
```

## CI/CD Workflows

### Manifest & Scribe Validation (`validate-manifest.yml`)

- **Trigger**: PRs and pushes to `main` touching `manifest.json`, `defaults.json`, `scripts/**`, `scribe/**`, or `tools/**`
- **Checks**: Runs `tools/test_validate_manifests.py`, installs `github.com/SiriusScan/scribe/cmd/scribe@v1.140.0`, and runs `python3 tools/validate-manifests.py --scribe-bin ...`

### General CI (`ci.yml`)

- **Trigger**: PRs and pushes to `main`
- **Checks**: Runs `python3 tools/validate-manifests.py`, advisory `luacheck` over `scripts/`, and notifies `SiriusScan/Sirius` via `repository_dispatch` on push to `main`

### Upstream Sync (`sync-nse.yml`)

- **Trigger**: Manual `workflow_dispatch` (scheduled cron is paused because `tools/build-manifest/` is not present in this repository)

## Documentation

- **[MANIFEST-SPEC.md](docs/MANIFEST-SPEC.md)**: `manifest.json` and `defaults.json` specification
- **[SCRIBE-MANIFEST-SPEC.md](docs/SCRIBE-MANIFEST-SPEC.md)**: `scribe/manifest.json`, module contract, Sirius result surfacing, and CLI testing
- **[SYNC-DESIGN.md](docs/SYNC-DESIGN.md)**: Auto-sync system architecture and operations
- **[Project Plan](documentation/nse-auto-sync-plan.md)**: Development sprint plan and milestones

## Troubleshooting

### Manifest or Scribe hash validation errors

```bash
# Recompute Scribe SHA-256 hashes and re-validate all manifests
python3 tools/validate-manifests.py --fix-hashes --scribe-bin /usr/local/bin/scribe
```

### Sync workflow fails

`tools/build-manifest/` is not present in this repository. To sync upstream NSE scripts locally, run `./tools/sync-from-nmap.sh`, update `manifest.json`, and run `python3 tools/validate-manifests.py`.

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

- **Manifest Generator**: Implement or replace the missing `tools/build-manifest` generator if automated NSE manifest regeneration is desired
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
