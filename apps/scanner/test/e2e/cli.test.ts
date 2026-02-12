import { resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execSync } from 'node:child_process';

const __dirname = dirname(fileURLToPath(import.meta.url));
const projectRoot = resolve(__dirname, '../..');
const fixturesDir = resolve(projectRoot, 'test/fixtures');
const cli = resolve(projectRoot, 'bin/skillguard.ts');

function runCli(args: string): { stdout: string; stderr: string; exitCode: number } {
  try {
    const stdout = execSync(`npx tsx ${cli} ${args}`, {
      cwd: projectRoot,
      encoding: 'utf-8',
      timeout: 30000,
      maxBuffer: 10 * 1024 * 1024,
      env: { ...process.env, NO_COLOR: '1' },
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    return { stdout, stderr: '', exitCode: 0 };
  } catch (err: any) {
    return {
      stdout: err.stdout?.toString() || '',
      stderr: err.stderr?.toString() || '',
      exitCode: err.status || 1,
    };
  }
}

// ─── scan command ──────────────────────────────────────

describe('CLI: scan command', () => {
  it('scans a clean skill and outputs Grade A', () => {
    const { stdout, exitCode } = runCli(`scan ${fixturesDir}/clean-skill`);

    expect(exitCode).toBe(0);
    expect(stdout).toContain('Grade A');
  });

  it('scans a multi-vector skill and outputs Grade F with CRITICAL', () => {
    const { stdout, exitCode } = runCli(`scan ${fixturesDir}/multi-vector`);

    expect(exitCode).toBe(0);
    expect(stdout).toContain('Grade F');
    expect(stdout).toContain('CRITICAL');
  });

  it('outputs valid JSON with -f json', () => {
    const { stdout, exitCode } = runCli(`scan ${fixturesDir}/clean-skill -f json`);

    expect(exitCode).toBe(0);

    const parsed = JSON.parse(stdout);
    expect(parsed.riskScore).toBeDefined();
    expect(parsed.riskScore.grade).toBe('A');
    expect(parsed.skill).toBeDefined();
    expect(parsed.findings).toBeDefined();
  });

  it('exits 1 when score exceeds --fail-on threshold', () => {
    const { exitCode } = runCli(`scan ${fixturesDir}/multi-vector --fail-on 50`);

    expect(exitCode).toBe(1);
  });

  it('exits 0 when score is under --fail-on threshold', () => {
    const { exitCode } = runCli(`scan ${fixturesDir}/clean-skill --fail-on 50`);

    expect(exitCode).toBe(0);
  });

  it('outputs a short single line with -q (quiet mode)', () => {
    const { stdout, exitCode } = runCli(`scan ${fixturesDir}/clean-skill -q`);

    expect(exitCode).toBe(0);

    const trimmed = stdout.trim();
    // Quiet mode should be a single line like "hello-world: Grade A (0/100)"
    const lines = trimmed.split('\n').filter(l => l.trim().length > 0);
    expect(lines).toHaveLength(1);
    expect(trimmed).toContain('Grade');
  });

  it('exits 1 for a non-existent path', () => {
    const { stderr, exitCode } = runCli('scan nonexistent-path-that-does-not-exist');

    expect(exitCode).toBe(1);
    expect(stderr.toLowerCase()).toContain('not found');
  });
});

// ─── batch command ─────────────────────────────────────

describe('CLI: batch command', () => {
  it('scans all fixtures and reports multiple skills', () => {
    const { stdout, exitCode } = runCli(`batch ${fixturesDir}`);

    expect(exitCode).toBe(0);
    // Should mention multiple skills
    expect(stdout).toContain('11');
  });

  it('outputs valid JSON with -f json', () => {
    const { stdout, exitCode } = runCli(`batch ${fixturesDir} -f json`);

    expect(exitCode).toBe(0);

    const parsed = JSON.parse(stdout);
    expect(Array.isArray(parsed.results)).toBe(true);
    expect(parsed.totalSkills).toBe(20);
    expect(typeof parsed.totalFindings).toBe('number');
    expect(typeof parsed.highestScore).toBe('number');
  });

  it('outputs summary with --summary flag', () => {
    const { stdout, exitCode } = runCli(`batch ${fixturesDir} --summary`);

    expect(exitCode).toBe(0);
    // Summary mode should be shorter than full output — it shows grades per skill
    expect(stdout).toContain('Grade');
  });

  it('exits 1 with --fail-on when some fixtures exceed threshold', () => {
    const { exitCode } = runCli(`batch ${fixturesDir} --fail-on 30`);

    expect(exitCode).toBe(1);
  });
});

// ─── info command ──────────────────────────────────────

describe('CLI: info command', () => {
  it('displays skill information', () => {
    const { stdout, exitCode } = runCli(`info ${fixturesDir}/clean-skill`);

    expect(exitCode).toBe(0);
    expect(stdout).toContain('hello-world');
    expect(stdout).toContain('Frontmatter');
  });

  it('outputs valid JSON with -f json', () => {
    const { stdout, exitCode } = runCli(`info ${fixturesDir}/clean-skill -f json`);

    expect(exitCode).toBe(0);

    const parsed = JSON.parse(stdout);
    expect(parsed.name).toBe('hello-world');
    expect(Array.isArray(parsed.files)).toBe(true);
  });
});

// ─── list-analyzers command ────────────────────────────

describe('CLI: list-analyzers command', () => {
  it('lists all analyzers', () => {
    const { stdout, exitCode } = runCli('list-analyzers');

    expect(exitCode).toBe(0);
    expect(stdout).toContain('html-comment');
    expect(stdout).toContain('unicode-smuggling');
    expect(stdout).toContain('Total:');
  });

  it('outputs valid JSON array with -f json', () => {
    const { stdout, exitCode } = runCli('list-analyzers -f json');

    expect(exitCode).toBe(0);

    const parsed = JSON.parse(stdout);
    expect(Array.isArray(parsed)).toBe(true);
    expect(parsed.length).toBeGreaterThanOrEqual(10);

    for (const analyzer of parsed) {
      expect(typeof analyzer.id).toBe('string');
      expect(typeof analyzer.name).toBe('string');
      expect(typeof analyzer.description).toBe('string');
    }
  });
});

// ─── help and version ──────────────────────────────────

describe('CLI: help and version', () => {
  it('shows help with --help', () => {
    const { stdout, exitCode } = runCli('--help');

    expect(exitCode).toBe(0);
    expect(stdout).toContain('USAGE');
    expect(stdout).toContain('COMMANDS');
  });

  it('shows version with --version (requires a command prefix)', () => {
    // Note: --version alone triggers help because the CLI checks for a command first.
    // With a command present, --version is processed before the command runs.
    const { stdout, exitCode } = runCli('scan --version');

    expect(exitCode).toBe(0);
    expect(stdout.trim()).toMatch(/^\d+\.\d+\.\d+$/);
  });

  it('shows help when invoked with no args', () => {
    const { stdout, exitCode } = runCli('');

    expect(exitCode).toBe(0);
    expect(stdout).toContain('USAGE');
  });
});

// ─── analyzer filtering via CLI ────────────────────────

describe('CLI: analyzer filtering', () => {
  it('--analyzers flag limits findings to specified analyzer', () => {
    const { stdout, exitCode } = runCli(
      `scan ${fixturesDir}/multi-vector --analyzers html-comment -f json`
    );

    expect(exitCode).toBe(0);

    const parsed = JSON.parse(stdout);
    for (const finding of parsed.findings) {
      expect(finding.analyzer).toBe('html-comment');
    }
  });

  it('--exclude flag removes findings from specified analyzer', () => {
    const { stdout, exitCode } = runCli(
      `scan ${fixturesDir}/multi-vector --exclude html-comment -f json`
    );

    expect(exitCode).toBe(0);

    const parsed = JSON.parse(stdout);
    const htmlCommentFindings = parsed.findings.filter(
      (f: any) => f.analyzer === 'html-comment'
    );
    expect(htmlCommentFindings).toHaveLength(0);
  });
});
