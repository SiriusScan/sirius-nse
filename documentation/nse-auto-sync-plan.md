---
title: "NSE Auto-Sync - Project Plan"
description: "Automated synchronization of Nmap NSE scripts to sirius-nse repository with manifest management"
template: "TEMPLATE.documentation-standard"
version: "1.0.0"
last_updated: "2025-01-12"
author: "Development Team"
tags: ["project-plan", "sprint", "nse-auto-sync", "automation", "ci-cd"]
categories: ["development", "planning", "automation"]
difficulty: "intermediate"
prerequisites: ["nmap", "nse-scripts", "github-actions", "go"]
related_docs:
  - "README.md"
  - "MANIFEST-SPEC.md"
  - "SYNC-DESIGN.md"
dependencies: []
llm_context: "high"
search_keywords:
  ["nse-auto-sync", "project-plan", "automation", "nmap-sync", "ci-cd"]
---

# NSE Auto-Sync - Project Plan

## Project Overview

**Goal**: Implement automated synchronization of Nmap NSE scripts from upstream nmap/nmap repository to sirius-nse, maintaining backward-compatible manifest.json and enabling continuous integration.

**Timeline**: Single sprint (estimated 2-3 days)

**Scope**:

- **Included**: Auto-sync from GitHub mirror, manifest generation, CI/CD workflows, validation, documentation
- **Excluded**: SVN direct integration (future enhancement), NSE script modification/linting (future enhancement), script allow/deny lists (future enhancement)

## Context & Background

### Current State

- **Repository**: `SiriusScan/sirius-nse` contains 2 NSE scripts (vulners.nse, smb-vuln-ms17-010.nse)
- **Manifest**: `manifest.json` follows established schema that Sirius engine consumes
- **Integration**: Sirius vulnerability scanner uses manifest.json to locate and execute NSE scripts
- **Problem**: Manual process to add new NSE scripts as they're released by Nmap project

### Upstream Source

- **Official Repository**: Nmap development happens in SVN at https://svn.nmap.org/nmap
- **GitHub Mirror**: https://github.com/nmap/nmap mirrors official SVN repository
- **Script Location**: NSE scripts are in `/scripts/` directory (flat structure)
- **Update Frequency**: Nmap releases updates periodically with new/updated NSE scripts

### Strategic Objective

Enable sirius-nse to automatically stay current with upstream Nmap NSE scripts, reducing manual maintenance and ensuring Sirius users have access to the latest vulnerability scanning capabilities.

## Key Deliverables

1. **Manifest Builder Tool** - Go CLI that generates/updates manifest.json from scripts/ directory
2. **Sync Script** - Shell script to fetch latest NSE scripts from nmap/nmap GitHub mirror
3. **CI/CD Workflows** - GitHub Actions for automated sync and validation
4. **Documentation** - Technical specs for manifest format and sync design
5. **Validation System** - Automated checks for manifest correctness and JSON validity

## Technical Approach

### Architecture Decision: GitHub Mirror vs SVN

**Decision**: Use GitHub mirror (nmap/nmap) as primary sync source

**Rationale**:

- Native integration with GitHub Actions (no SVN client needed)
- Faster operations with sparse checkout (only /scripts directory)
- Simpler authentication and network setup
- Mirror lag is minimal and acceptable for our use case
- SVN fallback can be added later if needed

### Backward Compatibility Strategy

**Critical Requirement**: Must not break existing Sirius integration

**Approach**:

1. Preserve existing manifest.json schema exactly
2. Maintain existing entry keys (e.g., "vulners" → scripts/vulners.nse)
3. New scripts use predictable key format: `{filename}.nse`
4. Protocol inference from filename prefixes (smb-, http-, etc.)
5. Existing scripts/ directory structure unchanged

### Sync Mechanism

**Workflow**:

1. Sparse checkout of nmap/nmap `/scripts` directory (shallow clone)
2. Copy new/changed \*.nse files to sirius-nse/scripts/
3. Run manifest builder to regenerate manifest.json
4. Create PR if changes detected

**Frequency**: Every 6 hours via GitHub Actions schedule

**Pull Request Model**: Automated PRs for review before merge (safety check)

### Manifest Generation Logic

**Key Preservation**:

```
IF manifest entry exists with path → existing script:
  PRESERVE existing key (e.g., "vulners")
ELSE:
  CREATE new key as "{filename}.nse"
```

**Protocol Inference**:

```
filename prefix → protocol mapping:
  smb-*, smb2-* → "smb"
  http-*, https-* → "http"
  ftp-* → "ftp"
  ssh-* → "ssh"
  (etc.)
  default → "*"
```

## Success Criteria

- [ ] Sync workflow runs successfully on schedule
- [ ] Manifest builder preserves existing entries
- [ ] All upstream NSE scripts synchronized to sirius-nse
- [ ] Validation workflow catches manifest errors
- [ ] Documentation complete and accurate
- [ ] Existing Sirius integration unaffected
- [ ] First automated PR successfully merged

## Technical Components

### 1. tools/build-manifest/ (Go)

**Purpose**: Generate/update manifest.json from scripts/

**Key Features**:

- Read existing manifest.json (preserve keys)
- Discover all \*.nse files in scripts/
- Generate entries for new scripts
- Protocol inference from filename
- Deterministic output (sorted keys for clean diffs)

**Interface**:

```bash
go run ./tools/build-manifest \
  -manifest manifest.json \
  -scripts scripts \
  -write
```

### 2. tools/sync-from-nmap.sh

**Purpose**: Fetch latest NSE scripts from upstream

**Key Features**:

- Sparse checkout (scripts/ only)
- Shallow clone (depth=1, fast)
- Copy changed files only
- Environment variables for customization

**Interface**:

```bash
UPSTREAM_REPO=https://github.com/nmap/nmap.git \
UPSTREAM_REF=master \
./tools/sync-from-nmap.sh
```

### 3. .github/workflows/sync-nse.yml

**Purpose**: Automated sync workflow

**Triggers**:

- Schedule: Every 6 hours (cron: "0 _/6 _ \* \*")
- Manual: workflow_dispatch

**Actions**:

1. Checkout sirius-nse
2. Setup Go
3. Run sync script
4. Run manifest builder
5. Create PR via peter-evans/create-pull-request

### 4. .github/workflows/validate.yml

**Purpose**: Validation on PRs and main pushes

**Checks**:

- JSON syntax validation
- Manifest path existence validation
- (Future: Lua linting with luacheck)

### 5. Documentation Files

**docs/MANIFEST-SPEC.md**: Manifest schema and compatibility rules

**docs/SYNC-DESIGN.md**: Technical design of sync system

**README.md**: Updated with auto-sync information

## Risk Assessment

### High Risk Items

**Risk**: Sync pulls incompatible/breaking NSE scripts

- **Mitigation**: PR-based workflow allows review before merge; validation catches obvious errors
- **Future**: Add Lua linting and NSE compatibility checks

**Risk**: Manifest builder breaks existing entries

- **Mitigation**: Comprehensive key preservation logic with tests; validate against current manifest
- **Backup**: Manual rollback via Git if needed

**Risk**: GitHub mirror lags significantly behind SVN

- **Mitigation**: Monitor sync latency; acceptable for initial implementation
- **Future**: Add SVN fallback check

### Medium Risk Items

**Risk**: Large sync creates massive PR

- **Mitigation**: First sync will be large (600+ scripts), subsequent syncs small
- **Note**: This is expected and one-time

**Risk**: CI costs increase with frequent syncs

- **Mitigation**: 6-hour schedule is reasonable; can adjust if needed
- **Note**: Lightweight operations (sparse checkout, Go binary)

### Low Risk Items

**Risk**: Merge conflicts from manual changes

- **Mitigation**: Branch protection and PR workflow
- **Resolution**: Manual merge if needed

## Dependencies

**External**:

- GitHub Actions availability
- nmap/nmap mirror accessibility
- Go 1.21+ in CI environment

**Internal**:

- No breaking changes to scripts/ directory structure
- Sirius engine continues consuming manifest.json as-is

## Timeline & Milestones

### Phase 0: Project Foundation (1-2 hours)

- Create project plan and task breakdown
- Setup directory structure (tools/, docs/)
- Create documentation templates

### Phase 1: Core Implementation (4-6 hours)

- Implement manifest builder (Go)
- Create sync script
- Add CI workflows
- Test locally

### Phase 2: Validation & Documentation (2-3 hours)

- Add validation workflow
- Write MANIFEST-SPEC.md
- Write SYNC-DESIGN.md
- Update README.md

### Phase 3: Testing & Cleanup (1-2 hours)

- Test complete workflow
- First manual sync execution
- Verify PR creation
- Documentation review

## Future Enhancements (Post-Sprint)

**Not in scope for this sprint, but planned for future**:

1. **SVN Fallback**: Direct SVN check if mirror unchanged for extended period
2. **Lua Linting**: Add luacheck validation for NSE scripts (Lua 5.3 standard)
3. **Script Curation**: Allow/deny lists for script categories (e.g., exclude intrusive/brute)
4. **Metadata Enrichment**: Parse upstream script.db to populate script categories/tags
5. **Supply Chain Security**: SHA256 hashing of scripts, SBOM generation
6. **Change Reporting**: PR comments with detailed diff (new scripts, updated scripts, removed scripts)
7. **Script Adaptation**: Automated modifications for Sirius-specific optimizations

## Metrics & KPIs

**Sync Performance**:

- Sync latency: < 12 hours from upstream commit to PR opened
- Script parity: 100% of upstream scripts (minus any future deny list)

**Reliability**:

- PR success rate: > 95% merge without manual intervention
- Validation pass rate: 100% on all PRs
- Zero manifest errors in production

**Operational**:

- Sync execution time: < 5 minutes per run
- CI costs: Monitor and optimize if needed

## Notes & Decisions

### Key Technical Decisions

1. **GitHub mirror over SVN**: Simpler CI integration, acceptable latency
2. **Go for manifest builder**: Type safety, fast, easy to test
3. **PR-based workflow**: Safety check before auto-merge
4. **6-hour sync schedule**: Balance freshness vs. CI costs
5. **Protocol inference**: Sensible defaults from filename patterns

### Open Questions (To Resolve During Implementation)

- Do we want to automatically merge sync PRs after validation passes? (Decision: Start with manual review, automate later)
- Should we vendor nselib/ for hermetic runtime? (Decision: No, Sirius uses Nmap's bundled nselib)
- Do we need a manifest.lock.json for audit trail? (Decision: Future enhancement)

### Stakeholder Communication

- **Users**: Auto-sync keeps Sirius current with latest NSE capabilities
- **Contributors**: Clear contribution path for custom NSE scripts
- **Maintainers**: Reduced manual maintenance burden

---

_This project enables sirius-nse to automatically stay synchronized with upstream Nmap NSE scripts, ensuring Sirius users always have access to the latest vulnerability scanning capabilities._
