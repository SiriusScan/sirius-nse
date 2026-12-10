# Changelog

All notable changes to the sirius-nse repository will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **Scribe Module Channel (`scribe/`)**:
  - Added `scribe/manifest.json` (`schema_version: 1`, `name: "sirius-scribe"`, `version: "0.1.0"`) with SHA-256 integrity hashes, capability allowlists (`http.get`, `http.head`, `tcp.exchange`), and optional `target_hints`.
  - Added `scribe/sirius-selftest.lua`, a harmless example `sirius`-dialect Scribe module (`enabled_by_default: false`, `severity: "info"`).
- **Default NSE Script List (`defaults.json`)**:
  - Added `defaults.json` (`schema_version: 1`) for declaring NSE scripts run across every built-in scan profile in addition to each profile's own script list.
- **Unified Manifest Validator (`tools/validate-manifests.py` & `tools/test_validate_manifests.py`)**:
  - Pure Python 3 standard library validator covering `manifest.json`, `defaults.json`, and `scribe/manifest.json` (including SHA-256 checks, symlink/containment checks, 1 MiB size limit, `--fix-hashes`, and optional `--scribe-bin` linting).
- **Documentation (`docs/SCRIBE-MANIFEST-SPEC.md`)**:
  - Documented the Scribe manifest and module contract, allowed capabilities, result surfacing in Sirius (findings vs. patch review candidates), runtime auto-update behavior, and local CLI testing commands.

### Changed

- Updated `.github/workflows/validate-manifest.yml` to run `tools/validate-manifests.py` unit tests and validate all manifests with Scribe `v1.140.0` (`--scribe-bin`).
- Updated `.github/workflows/ci.yml` to use `tools/validate-manifests.py` (replacing the skipped missing-schema AJV step) and run `luacheck` in advisory mode with NSE globals.
- Paused the broken 6-hour schedule in `.github/workflows/sync-nse.yml` and added an explicit guard for the missing `tools/build-manifest/` tool.
- Updated `README.md`, `CONTRIBUTING.md`, and `docs/MANIFEST-SPEC.md` to document both module types, `defaults.json`, and accurate tooling status (removing claims that `tools/build-manifest/` exists in this repo).

### Planned

- Enhanced Lua linting with custom `.luacheckrc` rules
- CVE mapping and metadata extraction
- Script adaptation pipeline for Sirius-specific optimizations
- Community script submission system

## [1.0.0] - 2025-10-12

### Added - Auto-Sync System Implementation 🚀

#### Core Infrastructure

- **Auto-Sync System**: Automated synchronization from upstream nmap/nmap repository

  - Scheduled sync every 6 hours via GitHub Actions
  - Sparse checkout for efficient script-only cloning
  - Automatic pull request creation for upstream changes
  - Manual sync trigger support via workflow_dispatch

- **Manifest Builder Tool** (`tools/build-manifest/`)

  - Go-based manifest generator with deterministic output
  - Protocol inference from script filenames
  - Backward compatibility with existing manifest keys
  - Preserves legacy keys: "vulners" and "smb-vuln-ms17-010.nse"
  - Sorted JSON output for clean diffs

- **Sync Script** (`tools/sync-from-nmap.sh`)
  - Bash script for upstream synchronization
  - Git sparse-checkout for performance
  - Detailed sync statistics
  - Change detection (new/updated/unchanged)

#### GitHub Actions Workflows

- **sync-nse.yml**: Automated synchronization workflow

  - Runs every 6 hours (0 _/6 _ \* \*)
  - Creates PRs with upstream changes
  - Includes sync statistics in PR description
  - Manual trigger support

- **validate-manifest.yml**: Manifest integrity validation

  - Validates JSON syntax
  - Verifies script path existence
  - Checks manifest structure
  - Runs on PRs and pushes to main

- **ci.yml**: Existing CI integration
  - Lua script linting with luacheck
  - Manifest schema validation with AJV
  - Repository dispatch to main Sirius repo

#### NSE Scripts

- **612 NSE Scripts**: Complete sync from upstream nmap/nmap
  - Vulnerability detection scripts (CVE checks, exploit detection)
  - Service enumeration and discovery
  - Brute force and authentication testing
  - Protocol-specific analysis (HTTP, SMB, SSH, DNS, etc.)
  - Network mapping and reconnaissance

#### Protocol Coverage

- HTTP/HTTPS (150+ scripts)
- SMB/SMB2 (35+ scripts)
- SSH (10+ scripts)
- DNS (20+ scripts)
- MySQL (15+ scripts)
- FTP (10+ scripts)
- SMTP (10+ scripts)
- And 40+ other protocols

#### Documentation

- **README.md**: Comprehensive project overview

  - Auto-sync system explanation
  - Usage guide for Sirius integration
  - Contributing guidelines
  - Troubleshooting section
  - Future improvements roadmap (5-phase plan)

- **docs/MANIFEST-SPEC.md**: Manifest specification

  - Complete JSON schema
  - Key preservation rules
  - Protocol inference logic
  - Usage examples

- **docs/SYNC-DESIGN.md**: System architecture

  - Design decisions and rationale
  - CI/CD workflow explanation
  - Operational procedures
  - Performance considerations

- **CONTRIBUTING.md**: Contributor guide

  - Development workflow
  - Code style guidelines
  - Testing procedures
  - PR process

- **CHANGELOG.md**: This file

  - Version history
  - Change documentation

- **documentation/nse-auto-sync-plan.md**: Project plan
  - Goals and objectives
  - Technical approach
  - Success criteria
  - Risk assessment

#### Project Management

- **tasks/nse-auto-sync.json**: Task tracking
  - Phased implementation plan
  - Detailed task breakdown
  - Status tracking
  - Test strategies

#### Configuration

- **.gitignore**: Build artifacts exclusion
  - Go binary (build-manifest)
  - Temporary files
  - OS-specific files

### Changed

- **manifest.json**: Expanded from 2 to 612 script entries

  - Preserved existing keys for backward compatibility
  - Added protocol inference for all scripts
  - Deterministic alphabetical sorting
  - Consistent JSON formatting

- **scripts/vulners.nse**: Updated to latest upstream version

  - Enhanced vulnerability detection
  - Updated CVE database references

- **scripts/smb-vuln-ms17-010.nse**: Updated to latest upstream version
  - Improved detection accuracy
  - Enhanced error handling

### Infrastructure

- Repository structure reorganized for maintainability
- Automated workflows for continuous integration
- Documentation-driven development approach

### Statistics

- **Files Changed**: 623 files
- **Insertions**: 121,592 lines
- **New Scripts**: 610 scripts added
- **Updated Scripts**: 2 scripts updated
- **Documentation**: 5 major documents added
- **Tools**: 2 automation tools created
- **Workflows**: 3 GitHub Actions workflows

## [0.1.0] - 2024-XX-XX

### Initial Release

- Basic repository structure
- Two NSE scripts:
  - `vulners.nse`: Vulnerability detection via Vulners API
  - `smb-vuln-ms17-010.nse`: MS17-010 (EternalBlue) detection
- Manual `manifest.json` management
- Basic CI workflow

---

## Version History Summary

| Version | Date       | Scripts | Key Feature      |
| ------- | ---------- | ------- | ---------------- |
| 1.0.0   | 2025-10-12 | 612     | Auto-sync system |
| 0.1.0   | 2024-XX-XX | 2       | Initial release  |

## Migration Guide

### Upgrading from 0.1.0 to 1.0.0

**For Sirius Integrations:**

- No breaking changes - manifest keys preserved
- 610 additional scripts now available
- Protocol field now populated for all scripts
- Same consumption pattern: `loadManifest("manifest.json")`

**For Contributors:**

- New manifest builder tool available: `./build-manifest`
- Sync script for upstream updates: `./tools/sync-from-nmap.sh`
- Enhanced documentation in `docs/` directory
- CI/CD workflows for automated validation

**Action Required:**

- None - fully backward compatible
- Optional: Review new scripts for enhanced scanning capabilities

## Future Releases

### Planned for 2.0.0 (Q1 2025)

- Enhanced metadata with CVE mappings
- Category tagging for scripts
- Dependency tracking
- Advanced validation rules
- Performance profiling

### Planned for 3.0.0 (Q2 2025)

- Script adaptation pipeline
- Sirius-specific optimizations
- Output format standardization
- Smart protocol detection

See [README.md#future-improvements](README.md#future-improvements) for complete roadmap.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on contributing to this project.

## Links

- **Repository**: https://github.com/SiriusScan/sirius-nse
- **Sirius Main**: https://github.com/SiriusScan/Sirius
- **Issues**: https://github.com/SiriusScan/sirius-nse/issues
- **Discussions**: https://github.com/SiriusScan/Sirius/discussions

---

**Note**: Dates use ISO 8601 format (YYYY-MM-DD). Versions follow [Semantic Versioning](https://semver.org/).

[Unreleased]: https://github.com/SiriusScan/sirius-nse/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/SiriusScan/sirius-nse/releases/tag/v1.0.0
[0.1.0]: https://github.com/SiriusScan/sirius-nse/releases/tag/v0.1.0


