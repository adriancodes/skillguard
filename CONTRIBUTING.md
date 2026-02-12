# Contributing to SkillGuard

Thanks for your interest in contributing to SkillGuard! This guide will help you get started.

## Getting Started

### Prerequisites

- Node.js >= 20
- npm >= 10
- Git

### Setup

```bash
git clone https://github.com/adriancodes/skillguard.git
cd skillguard
npm install
npm run build -w apps/scanner
```

### Running Tests

```bash
# Run all scanner tests (620 tests across 38 suites)
npm test -w apps/scanner

# Run in watch mode
cd apps/scanner && npx vitest

# Type check
cd apps/scanner && npx tsc --noEmit
```

### Running the Scanner

```bash
# Scan a skill directory
cd apps/scanner && npx tsx bin/skillguard.ts scan test/fixtures/secret-detection

# Batch scan all test fixtures
cd apps/scanner && npx tsx bin/skillguard.ts batch test/fixtures/

# List all analyzers
cd apps/scanner && npx tsx bin/skillguard.ts list-analyzers
```

### Running the Web Dashboard

```bash
echo 'TURSO_DATABASE_URL=file:local.db' > apps/web/.env.local
cd apps/web && npx drizzle-kit push
npm run dev -w apps/web
```

## Adding a New Analyzer

SkillGuard's architecture makes it straightforward to add new security analyzers. Here's how:

### 1. Create the Analyzer

Create `apps/scanner/src/analyzers/your-analyzer.ts`:

```typescript
import { BaseAnalyzer } from './base.js';
import type { Finding, SkillManifest, DetectionPattern } from '../types.js';

const patterns: DetectionPattern[] = [
  {
    id: 'YOUR_PATTERN_ID',
    pattern: /your-regex-here/gi,
    severity: 'HIGH',
    title: 'What was detected',
    description: 'Why this is dangerous',
    recommendation: 'What the user should do',
  },
];

export class YourAnalyzer extends BaseAnalyzer {
  id = 'your-analyzer';
  name = 'Your Analyzer Name';
  description = 'What this analyzer detects.';

  analyze(manifest: SkillManifest): Finding[] {
    const content = manifest.skillMd?.rawContent ?? '';
    const matches = this.scanContent(content, patterns);
    return this.matchesToFindings(matches, manifest.skillMd?.path ?? 'SKILL.md');
  }
}
```

### 2. Register It

Add your analyzer to `apps/scanner/src/analyzers/index.ts`:

```typescript
import { YourAnalyzer } from './your-analyzer.js';

// Add to getAllAnalyzers(), before ReferencePoisoningAnalyzer (which must be last)
new YourAnalyzer(),
```

### 3. Create a Test Fixture

Create `apps/scanner/test/fixtures/your-analyzer/SKILL.md` with content that should trigger your analyzer's patterns.

### 4. Write Tests

Create `apps/scanner/test/analyzers/your-analyzer.test.ts` following the pattern in existing test files. Every test suite should include:

- Metadata tests (id, name, description)
- Fixture test (scan the fixture, expect findings)
- Clean test (scan `clean-skill`, expect 0 findings)
- Inline tests for each pattern using `makeManifest()`
- Verify each finding's `analyzer` field matches the analyzer ID

### 5. Update Fixture Counts

Update the hardcoded fixture directory count in:

- `apps/scanner/test/engine/file-collector.test.ts`
- `apps/scanner/test/engine/scanner.test.ts`
- `apps/scanner/test/e2e/cli.test.ts`

### 6. Run the Full Suite

```bash
cd apps/scanner
npx vitest run        # All tests must pass
npx tsc --noEmit      # No type errors
```

## Project Structure

```
apps/
├── scanner/              # Core scanner (npm package: @adriancodes/skillguard)
│   ├── src/
│   │   ├── analyzers/    # Security analyzers (one file per analyzer)
│   │   ├── engine/       # Scanner engine, file collector, skill parser
│   │   ├── scoring/      # Risk scorer with combo detection
│   │   ├── reporters/    # Terminal + JSON output formatters
│   │   └── commands/     # CLI command handlers
│   ├── test/
│   │   ├── analyzers/    # One test suite per analyzer
│   │   ├── fixtures/     # Test SKILL.md files (one dir per analyzer + clean-skill)
│   │   ├── engine/       # Scanner engine tests
│   │   └── e2e/          # CLI end-to-end tests
│   └── bin/              # CLI entry point
└── web/                  # Next.js dashboard
    ├── src/
    │   ├── app/          # App Router pages and API routes
    │   ├── components/   # React components
    │   └── lib/          # Database, utilities, GitHub scanner
    └── drizzle/          # Database migrations
```

## Code Guidelines

- **TypeScript strict mode** — no `as any` casts (enforced in CI)
- **No external runtime dependencies** in the scanner (only `picocolors` for terminal colors)
- **Every analyzer must have tests** — fixture test + clean test + inline pattern tests
- **Test fixtures use synthetic data only** — never include real credentials, URLs, or personal information
- **Analyzer ordering matters** — `ReferencePoisoningAnalyzer` must always be last (it's the composite analyzer)

## Pull Request Process

1. Fork the repository and create a feature branch
2. Make your changes with tests
3. Run the full test suite and type check
4. Submit a PR with a clear description of what changed and why
5. Ensure CI passes

## Reporting Issues

- **Security vulnerabilities** — See [SECURITY.md](SECURITY.md) (do not use GitHub Issues)
- **Bug reports** — Open a GitHub Issue with steps to reproduce
- **Feature requests** — Open a GitHub Issue describing the use case
- **Analyzer bypass reports** — If you find a SKILL.md pattern that evades detection, report it as a security issue

## License

By contributing to SkillGuard, you agree that your contributions will be licensed under the AGPL-3.0 License.
