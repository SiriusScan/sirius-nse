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
- **Go**: 1.22+ (for manifest builder)
- **Python**: 3.8+ (for validation scripts)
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
# Install Go dependencies
cd tools/build-manifest
go mod download
cd ../..

# Build manifest tool
go build -o build-manifest ./tools/build-manifest

# Make sync script executable
chmod +x tools/sync-from-nmap.sh

# Verify setup
./build-manifest --help
```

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

4. **Update Manifest**

   ```bash
   # Regenerate manifest.json
   ./build-manifest -write
   
   # Verify your script appears
   python3 -c "import json; m=json.load(open('manifest.json')); print([k for k in m['scripts'] if 'my-custom' in k])"
   ```

5. **Test Your Script**

   ```bash
   # Test with Nmap directly
   nmap --script scripts/my-custom-vuln.nse -p 80 target.example.com
   
   # Lint the script
   luacheck scripts/my-custom-vuln.nse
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

### Manifest Builder (Go)

Located in `tools/build-manifest/`:

```bash
cd tools/build-manifest

# Run tests
go test ./...

# Format code
go fmt ./...

# Run linter
golangci-lint run

# Build
go build -o build-manifest .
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
- **docs/MANIFEST-SPEC.md**: Manifest specification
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

#### Test Manifest Generation

```bash
# Dry run
./build-manifest -write=false > test-manifest.json

# Compare with current
diff manifest.json test-manifest.json

# Validate JSON
python3 -m json.tool test-manifest.json > /dev/null
```

#### Test Script Sync

```bash
# Run sync
./tools/sync-from-nmap.sh

# Check for new scripts
git status scripts/

# Verify manifest update
./build-manifest -write
git diff manifest.json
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
./build-manifest -write
luacheck scripts/*.nse
python3 -m json.tool manifest.json > /dev/null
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

