# Contributing to sirius-nse

Thank you for your interest in contributing to the sirius-nse repository! This document provides guidelines and instructions for contributing to the NSE script library for the Sirius vulnerability scanner.

## Table of Contents

- [Code of Conduct](#code-of-conduct)
- [Getting Started](#getting-started)
- [Development Workflow](#development-workflow)
- [Contributing Scripts](#contributing-scripts)
- [Contributing Code](#contributing-code)
- [Documentation](#documentation)
- [Testing](#testing)
- [Pull Request Process](#pull-request-process)
- [Community](#community)

## Code of Conduct

### Our Pledge

We are committed to providing a welcoming and inclusive environment for all contributors, regardless of:

- Experience level
- Background
- Identity
- Personal characteristics

### Expected Behavior

- Be respectful and inclusive
- Welcome newcomers and help them get started
- Accept constructive criticism gracefully
- Focus on what's best for the community
- Show empathy towards other community members

### Unacceptable Behavior

- Harassment, discrimination, or exclusionary behavior
- Trolling, insulting comments, or personal attacks
- Public or private harassment
- Publishing others' private information
- Other conduct inappropriate in a professional setting

## Getting Started

### Prerequisites

- **Git**: Version control
- **Python**: 3.10+ (for `tools/validate-manifests.py` and unit tests; standard library only)
- **Go**: 1.24+ (optional, for installing the Scribe CLI via `go install github.com/SiriusScan/scribe/cmd/scribe@v1.140.0`)
- **GitHub Account**: For pull requests

### Fork and Clone

```bash
# Fork the repository on GitHub
# Then clone your fork:
git clone https://github.com/YOUR_USERNAME/sirius-nse.git
cd sirius-nse

# Add upstream remote
git remote add upstream https://github.com/SiriusScan/sirius-nse.git

# Verify remotes
git remote -v
```

### Setup Development Environment

```bash
# Make tools executable
chmod +x tools/validate-manifests.py tools/sync-from-nmap.sh

# Run validator unit tests and verify current manifests
python3 -m unittest discover -s tools -p 'test_*.py' -v
python3 tools/validate-manifests.py

# Optional: install Scribe CLI to lint and run Scribe modules locally
go install github.com/SiriusScan/scribe/cmd/scribe@v1.140.0
python3 tools/validate-manifests.py --scribe-bin "$(go env GOPATH)/bin/scribe"
```

> **Note**: Earlier docs mentioned `tools/build-manifest/`; that Go generator does not exist in this repository. Maintain `manifest.json`, `defaults.json`, and `scribe/manifest.json` directly and validate them with `tools/validate-manifests.py`.

## Development Workflow

### Branch Strategy

- `main`: Production-ready code
- `feature/*`: New features or enhancements
- `fix/*`: Bug fixes
- `docs/*`: Documentation updates

### Creating a Branch

```bash
# Update your fork
git checkout main
git pull upstream main
git push origin main

# Create feature branch
git checkout -b feature/my-new-feature
```

### Making Changes

```bash
# Make your changes
# Add and commit
git add .
git commit -m "feat: add new feature"

# Push to your fork
git push origin feature/my-new-feature
```

### Commit Message Format

We follow [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <subject>

<body>

<footer>
```

**Types:**

- `feat`: New feature
- `fix`: Bug fix
- `docs`: Documentation changes
- `style`: Code style changes (formatting, etc.)
- `refactor`: Code refactoring
- `test`: Adding or updating tests
- `chore`: Maintenance tasks

**Examples:**

```bash
feat(scripts): add new vulnerability detection script
fix(manifest): correct protocol inference for DNS scripts
docs(readme): update installation instructions
chore(deps): update Go dependencies
```

## Contributing Scripts

### Adding a New NSE Script

1. **Create Your Script**

   Place your `.nse` file in the `scripts/` directory:

   ```bash
   # scripts/my-custom-vuln.nse
   ```

2. **Script Requirements**

   Your script must:

   - Be valid Lua 5.3 syntax
   - Follow Nmap NSE conventions
   - Include comprehensive documentation
   - Be safe (no destructive operations)
   - Have clear error handling

3. **Script Template**

   ```lua
   description = [[
   Brief description of what the script does.

   Longer explanation of the vulnerability or check,
   including CVE references if applicable.
   ]]

   ---
   -- @usage
   -- nmap --script my-custom-vuln <target>
   --
   -- @output
   -- PORT   STATE SERVICE
   -- 80/tcp open  http
   -- | my-custom-vuln:
   -- |   VULNERABLE:
   -- |   Vulnerability Description
   -- |     State: VULNERABLE
   -- |     IDs:  CVE:2024-XXXXX
   --
   -- @xmloutput
   -- <elem key="state">VULNERABLE</elem>

   author = "Your Name"
   license = "Same as Nmap--See https://nmap.org/book/man-legal.html"
   categories = {"vuln", "safe"}

   local shortport = require "shortport"
   local http = require "http"
   local vulns = require "vulns"

   portrule = shortport.http

   action = function(host, port)
     local vuln = {
       title = "Vulnerability Title",
       state = vulns.STATE.NOT_VULN,
       description = [[
       Detailed description
       ]],
       references = {
         'https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2024-XXXXX'
       }
     }

     local report = vulns.Report:new(SCRIPT_NAME, host, port)

     -- Your detection logic here

     return report:make_output(vuln)
   end
   ```

4. **Update Manifest (and `defaults.json` if needed)**

   Add your script entry to `manifest.json` keyed by `<filename>.nse` with `name`, `path`, and `protocol`. If the script should run in every built-in scan profile, add `<name>` (without `.nse`) to `defaults.json`. Then validate:

   ```bash
   python3 tools/validate-manifests.py
   ```

5. **Test Your Script**

   ```bash
   # Test with Nmap directly against a local loopback fixture
   nmap --script scripts/my-custom-vuln.nse -p <port> 127.0.0.1

   # Lint the script
   luacheck scripts/my-custom-vuln.nse
   ```

### Adding a New Scribe Module (`scribe/`)

1. **Create Your Module**: Place a single `sirius`-dialect Lua file at `scribe/<id>.lua` (<= 1 MiB, regular file, `<id>` matching `^[a-z0-9][a-z0-9._-]{0,127}$`).
2. **Register in `scribe/manifest.json`**: Add an entry under `modules["<id>"]` with `id`, `path`, `sha256`, `dialect: "sirius"`, `min_api_version: 1`, `title`, `description`, `cve`, `severity`, `capabilities` (subset of `http.get`, `http.head`, `tcp.exchange`), `enabled_by_default`, `references`, and optional `target_hints`. See [docs/SCRIBE-MANIFEST-SPEC.md](docs/SCRIBE-MANIFEST-SPEC.md).
3. **Update Hashes and Validate**:
   ```bash
   python3 tools/validate-manifests.py --fix-hashes --scribe-bin /usr/local/bin/scribe
   ```
4. **Lint and Run Locally**:
   ```bash
   /usr/local/bin/scribe --dialect sirius --script scribe/<id>.lua --check
   /usr/local/bin/scribe --dialect sirius --script scribe/<id>.lua \
     --host 127.0.0.1 --port <port> --protocol tcp --service http
   ```

### Modifying Existing Scripts

When modifying upstream scripts:

1. **Document Changes**: Add comments explaining modifications
2. **Preserve Attribution**: Keep original author information
3. **Note Divergence**: Document why it differs from upstream
4. **Track Version**: Note which upstream version it's based on

**Example:**

```lua
-- Modified for Sirius integration - 2025-10-12
-- Original: nmap/nmap @ commit abc123
-- Changes:
--   - Added custom output format
--   - Enhanced error handling
```

## Contributing Code

### Manifest Validator (Python 3 stdlib)

Located in `tools/validate-manifests.py` with tests in `tools/test_validate_manifests.py`:

```bash
# Run unit tests
python3 -m unittest discover -s tools -p 'test_*.py' -v

# Validate repository manifests
python3 tools/validate-manifests.py --scribe-bin /usr/local/bin/scribe
```

### Sync Script (Bash)

Located in `tools/sync-from-nmap.sh`:

```bash
# Test locally
./tools/sync-from-nmap.sh

# Check with shellcheck
shellcheck tools/sync-from-nmap.sh
```

### GitHub Actions Workflows

Located in `.github/workflows/`:

- **sync-nse.yml**: Automated synchronization
- **validate-manifest.yml**: Manifest validation
- **ci.yml**: Continuous integration

Test workflow changes locally:

```bash
# Install act
brew install act  # macOS
# or download from: https://github.com/nektos/act

# Test workflow
act -W .github/workflows/validate-manifest.yml
```

## Documentation

### Documentation Standards

- Use Markdown for all documentation
- Include code examples
- Keep explanations clear and concise
- Update table of contents when needed
- Link to related documents

### Documentation Files

- **README.md**: Project overview and quick start
- **CONTRIBUTING.md**: This file
- **docs/MANIFEST-SPEC.md**: NSE `manifest.json` and `defaults.json` specification
- **docs/SCRIBE-MANIFEST-SPEC.md**: Scribe `scribe/manifest.json` and module specification
- **docs/SYNC-DESIGN.md**: Sync system architecture
- **CHANGELOG.md**: Version history

### Updating Documentation

```bash
# Edit documentation
vim README.md

# Verify links
markdown-link-check README.md

# Check spelling (optional)
aspell check README.md
```

## Testing

### Manual Testing

#### Validate Manifests & Unit Tests

```bash
# Run validator unit tests
python3 -m unittest discover -s tools -p 'test_*.py' -v

# Validate all manifests and lint Scribe modules
python3 tools/validate-manifests.py --scribe-bin /usr/local/bin/scribe
```

#### Test Script Sync

```bash
# Run sync
./tools/sync-from-nmap.sh

# Check for new scripts
git status scripts/

# After updating manifest.json, validate
python3 tools/validate-manifests.py
```

#### Test Individual Scripts

```bash
# Syntax check
lua -l scripts/my-script.nse

# Lint
luacheck scripts/my-script.nse

# Run with Nmap
nmap --script scripts/my-script.nse target.example.com
```

### Automated Testing

Automated tests run via GitHub Actions on:

- Pull requests
- Pushes to main
- Scheduled (for sync)

View test results:

```bash
# Via GitHub CLI
gh run list
gh run view <run-id>

# Or visit:
# https://github.com/SiriusScan/sirius-nse/actions
```

## Pull Request Process

### Before Submitting

**Checklist:**

- [ ] Code follows project style guidelines
- [ ] All tests pass locally
- [ ] Documentation is updated
- [ ] Commit messages follow conventions
- [ ] Changes are in a feature branch
- [ ] Branch is up to date with main

```bash
# Update branch
git checkout main
git pull upstream main
git checkout feature/my-feature
git rebase main

# Run final checks
python3 -m unittest discover -s tools -p 'test_*.py' -v
python3 tools/validate-manifests.py --scribe-bin /usr/local/bin/scribe
```

### Submitting a Pull Request

1. **Push to Your Fork**

   ```bash
   git push origin feature/my-feature
   ```

2. **Create PR on GitHub**

   - Go to https://github.com/SiriusScan/sirius-nse
   - Click "New Pull Request"
   - Select your fork and branch
   - Fill out the PR template

3. **PR Template**

   ```markdown
   ## Description

   Brief description of changes

   ## Type of Change

   - [ ] New NSE script
   - [ ] Bug fix
   - [ ] Documentation update
   - [ ] Code improvement

   ## Testing

   How was this tested?

   ## Checklist

   - [ ] Code follows style guidelines
   - [ ] Self-review completed
   - [ ] Documentation updated
   - [ ] Tests pass
   ```

### Review Process

1. **Automated Checks**: CI/CD workflows run automatically
2. **Maintainer Review**: A maintainer will review your PR
3. **Feedback**: Address any requested changes
4. **Approval**: PR approved by maintainer
5. **Merge**: Merged into main branch

### After Merge

```bash
# Update your fork
git checkout main
git pull upstream main
git push origin main

# Delete feature branch
git branch -d feature/my-feature
git push origin --delete feature/my-feature
```

## Community

### Communication Channels

- **GitHub Issues**: Bug reports and feature requests
- **GitHub Discussions**: General discussions and questions
- **Pull Requests**: Code contributions
- **Main Sirius Discussions**: [Sirius Discussions](https://github.com/SiriusScan/Sirius/discussions)

### Getting Help

**For questions about:**

- **NSE Scripts**: [Nmap NSE Documentation](https://nmap.org/book/nse.html)
- **Sirius Integration**: [Sirius Documentation](https://sirius.publickey.io)
- **This Repository**: [GitHub Issues](https://github.com/SiriusScan/sirius-nse/issues)

### Recognition

Contributors are recognized in:

- Commit history
- Pull request comments
- Release notes
- Documentation (where appropriate)

Major contributors may be invited to join the maintainer team.

## License

By contributing to sirius-nse, you agree that your contributions will be licensed under:

- **NSE Scripts**: Nmap Public Source License (matches upstream)
- **Tooling/Infrastructure**: Sirius Project License

See [LICENSE](LICENSE) for details.

## Questions?

If you have questions not covered here:

1. Check existing [Issues](https://github.com/SiriusScan/sirius-nse/issues)
2. Ask in [Discussions](https://github.com/SiriusScan/Sirius/discussions)
3. Open a new issue

---

**Thank you for contributing to sirius-nse!** 🎉

Your contributions help make vulnerability scanning more accessible and effective for the entire security community.


