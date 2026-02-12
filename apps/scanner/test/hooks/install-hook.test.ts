import {
  mkdtempSync,
  mkdirSync,
  writeFileSync,
  readFileSync,
  existsSync,
  statSync,
  rmSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { resolve, join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execSync } from 'node:child_process';

const __dirname = dirname(fileURLToPath(import.meta.url));
const projectRoot = resolve(__dirname, '../..');
const installerScript = resolve(projectRoot, 'scripts/install-hook.ts');

function createTempDir(): string {
  return mkdtempSync(join(tmpdir(), 'skillguard-hook-test-'));
}

function runInstaller(targetDir: string): { stdout: string; stderr: string; exitCode: number } {
  try {
    const stdout = execSync(
      `npx tsx "${installerScript}" --target "${targetDir}"`,
      {
        encoding: 'utf-8',
        timeout: 30000,
        cwd: projectRoot,
        env: { ...process.env, PATH: process.env.PATH },
        stdio: ['pipe', 'pipe', 'pipe'],
      },
    );
    return { stdout: stdout.trim(), stderr: '', exitCode: 0 };
  } catch (err: any) {
    return {
      stdout: (err.stdout?.toString() || '').trim(),
      stderr: (err.stderr?.toString() || '').trim(),
      exitCode: err.status || 1,
    };
  }
}

function readJson(filePath: string): Record<string, unknown> {
  return JSON.parse(readFileSync(filePath, 'utf-8'));
}

// ─── Hook installer ─────────────────────────────────────

describe('Hook installer', () => {
  let tempDir: string;

  beforeEach(() => {
    tempDir = createTempDir();
  });

  afterEach(() => {
    // Clean up temp directories
    try {
      rmSync(tempDir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup errors
    }
  });

  it('creates .claude/hooks/ directory from scratch', () => {
    const { exitCode } = runInstaller(tempDir);

    expect(exitCode).toBe(0);

    const hookPath = resolve(tempDir, '.claude', 'hooks', 'post-skill-install.sh');
    expect(existsSync(hookPath)).toBe(true);
  });

  it('hook script is executable', () => {
    const { exitCode } = runInstaller(tempDir);

    expect(exitCode).toBe(0);

    const hookPath = resolve(tempDir, '.claude', 'hooks', 'post-skill-install.sh');
    const stats = statSync(hookPath);
    // Check that execute bit is set (owner, group, or other)
    const isExecutable = (stats.mode & 0o111) !== 0;
    expect(isExecutable).toBe(true);
  });

  it('creates settings.json with hooks config when none exists', () => {
    const { exitCode } = runInstaller(tempDir);

    expect(exitCode).toBe(0);

    const settingsPath = resolve(tempDir, '.claude', 'settings.json');
    expect(existsSync(settingsPath)).toBe(true);

    const settings = readJson(settingsPath);
    expect(settings).toHaveProperty('hooks');

    const hooks = settings.hooks as Record<string, unknown>;
    expect(hooks).toHaveProperty('PostToolUse');

    const postToolUse = hooks.PostToolUse as Array<Record<string, unknown>>;
    expect(Array.isArray(postToolUse)).toBe(true);
    expect(postToolUse.length).toBeGreaterThanOrEqual(1);

    // Find the Bash matcher entry
    const bashHook = postToolUse.find(
      (h) => h.matcher === 'Bash' || h.matcher === 'bash',
    );
    expect(bashHook).toBeDefined();
    expect(bashHook!.hooks).toBeDefined();
  });

  it('merges hooks into existing settings.json', () => {
    // Create a pre-existing settings.json with only permissions
    const claudeDir = resolve(tempDir, '.claude');
    mkdirSync(claudeDir, { recursive: true });
    writeFileSync(
      resolve(claudeDir, 'settings.json'),
      JSON.stringify(
        {
          permissions: {
            allow: ['Bash(ls:*)'],
          },
        },
        null,
        2,
      ),
    );

    const { exitCode } = runInstaller(tempDir);

    expect(exitCode).toBe(0);

    const settings = readJson(resolve(claudeDir, 'settings.json'));

    // Original permissions should be preserved
    expect(settings).toHaveProperty('permissions');
    const permissions = settings.permissions as Record<string, unknown>;
    expect(permissions.allow).toEqual(['Bash(ls:*)']);

    // Hooks should now be present
    expect(settings).toHaveProperty('hooks');
    const hooks = settings.hooks as Record<string, unknown>;
    expect(hooks).toHaveProperty('PostToolUse');
  });

  it('preserves existing PostToolUse hooks', () => {
    // Create settings with an existing PostToolUse hook for a different matcher
    const claudeDir = resolve(tempDir, '.claude');
    mkdirSync(claudeDir, { recursive: true });
    writeFileSync(
      resolve(claudeDir, 'settings.json'),
      JSON.stringify(
        {
          hooks: {
            PostToolUse: [
              {
                matcher: 'Write',
                hooks: [
                  {
                    type: 'command',
                    command: 'echo "write hook"',
                  },
                ],
              },
            ],
          },
        },
        null,
        2,
      ),
    );

    const { exitCode } = runInstaller(tempDir);

    expect(exitCode).toBe(0);

    const settings = readJson(resolve(claudeDir, 'settings.json'));
    const hooks = settings.hooks as Record<string, unknown>;
    const postToolUse = hooks.PostToolUse as Array<Record<string, unknown>>;

    // Should have both the existing Write hook and the new Bash hook
    const writeHook = postToolUse.find((h) => h.matcher === 'Write');
    const bashHook = postToolUse.find(
      (h) => h.matcher === 'Bash' || h.matcher === 'bash',
    );

    expect(writeHook).toBeDefined();
    expect(bashHook).toBeDefined();
    expect(postToolUse.length).toBeGreaterThanOrEqual(2);
  });

  it('is idempotent — does not duplicate on second run', () => {
    // Run installer twice
    runInstaller(tempDir);
    const { exitCode } = runInstaller(tempDir);

    expect(exitCode).toBe(0);

    const settingsPath = resolve(tempDir, '.claude', 'settings.json');
    const settings = readJson(settingsPath);
    const hooks = settings.hooks as Record<string, unknown>;
    const postToolUse = hooks.PostToolUse as Array<Record<string, unknown>>;

    // Count Bash matcher entries — should be exactly one
    const bashHooks = postToolUse.filter(
      (h) => h.matcher === 'Bash' || h.matcher === 'bash',
    );
    expect(bashHooks).toHaveLength(1);
  });

  it('handles settings.json with other hook events', () => {
    // Create settings with a PreToolUse hook
    const claudeDir = resolve(tempDir, '.claude');
    mkdirSync(claudeDir, { recursive: true });
    writeFileSync(
      resolve(claudeDir, 'settings.json'),
      JSON.stringify(
        {
          hooks: {
            PreToolUse: [
              {
                matcher: 'Bash',
                hooks: [
                  {
                    type: 'command',
                    command: 'echo "pre hook"',
                  },
                ],
              },
            ],
          },
        },
        null,
        2,
      ),
    );

    const { exitCode } = runInstaller(tempDir);

    expect(exitCode).toBe(0);

    const settings = readJson(resolve(claudeDir, 'settings.json'));
    const hooks = settings.hooks as Record<string, unknown>;

    // PreToolUse should be preserved
    expect(hooks).toHaveProperty('PreToolUse');
    const preToolUse = hooks.PreToolUse as Array<Record<string, unknown>>;
    expect(preToolUse.length).toBeGreaterThanOrEqual(1);

    // PostToolUse should be added
    expect(hooks).toHaveProperty('PostToolUse');
    const postToolUse = hooks.PostToolUse as Array<Record<string, unknown>>;
    expect(postToolUse.length).toBeGreaterThanOrEqual(1);
  });

  it('hook script content is a valid bash script', () => {
    const { exitCode } = runInstaller(tempDir);

    expect(exitCode).toBe(0);

    const hookPath = resolve(tempDir, '.claude', 'hooks', 'post-skill-install.sh');
    const content = readFileSync(hookPath, 'utf-8');

    // Should start with a shebang
    expect(content.startsWith('#!/bin/bash')).toBe(true);

    // Should contain key parts of the hook logic
    expect(content).toContain('jq');
    expect(content).toContain('tool_input');
    expect(content).toContain('skills');
  });

  it('settings.json hook entry points to the correct script path', () => {
    const { exitCode } = runInstaller(tempDir);

    expect(exitCode).toBe(0);

    const settingsPath = resolve(tempDir, '.claude', 'settings.json');
    const settings = readJson(settingsPath);
    const hooks = settings.hooks as Record<string, unknown>;
    const postToolUse = hooks.PostToolUse as Array<Record<string, unknown>>;

    const bashHook = postToolUse.find(
      (h) => h.matcher === 'Bash' || h.matcher === 'bash',
    );
    expect(bashHook).toBeDefined();

    const hookCommands = bashHook!.hooks as Array<Record<string, unknown>>;
    expect(hookCommands.length).toBeGreaterThanOrEqual(1);

    // The command should reference the hook script
    const command = hookCommands[0].command as string;
    expect(command).toContain('post-skill-install.sh');
  });

  it('creates valid JSON in settings.json', () => {
    const { exitCode } = runInstaller(tempDir);

    expect(exitCode).toBe(0);

    const settingsPath = resolve(tempDir, '.claude', 'settings.json');
    const raw = readFileSync(settingsPath, 'utf-8');

    // Should not throw — valid JSON
    expect(() => JSON.parse(raw)).not.toThrow();
  });
});

// ─── --target flag ─────────────────────────────────────

describe('--target flag', () => {
  let targetDir: string;

  beforeEach(() => {
    targetDir = createTempDir();
  });

  afterEach(() => {
    try {
      rmSync(targetDir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup errors
    }
  });

  it('should install hook to specified target directory', () => {
    const { exitCode } = runInstaller(targetDir);

    expect(exitCode).toBe(0);

    // Verify hook is created in targetDir/.claude/hooks/
    const hookPath = resolve(targetDir, '.claude', 'hooks', 'post-skill-install.sh');
    expect(existsSync(hookPath)).toBe(true);

    // Verify hook script is executable
    const stats = statSync(hookPath);
    const isExecutable = (stats.mode & 0o111) !== 0;
    expect(isExecutable).toBe(true);

    // Verify settings.json is created in targetDir/.claude/
    const settingsPath = resolve(targetDir, '.claude', 'settings.json');
    expect(existsSync(settingsPath)).toBe(true);

    const settings = readJson(settingsPath);
    expect(settings).toHaveProperty('hooks');
    const hooks = settings.hooks as Record<string, unknown>;
    expect(hooks).toHaveProperty('PostToolUse');
  });

  it('should create nested target directories that do not yet exist', () => {
    const nestedTarget = resolve(targetDir, 'deeply', 'nested', 'project');

    const { exitCode } = runInstaller(nestedTarget);

    expect(exitCode).toBe(0);

    // Hook should be installed in the nested directory
    const hookPath = resolve(nestedTarget, '.claude', 'hooks', 'post-skill-install.sh');
    expect(existsSync(hookPath)).toBe(true);

    // Settings file should also exist
    const settingsPath = resolve(nestedTarget, '.claude', 'settings.json');
    expect(existsSync(settingsPath)).toBe(true);

    // Clean up the nested directory
    rmSync(nestedTarget, { recursive: true, force: true });
  });

  it('should install independently to two different target directories', () => {
    const targetDir2 = createTempDir();

    const { exitCode: exit1 } = runInstaller(targetDir);
    const { exitCode: exit2 } = runInstaller(targetDir2);

    expect(exit1).toBe(0);
    expect(exit2).toBe(0);

    // Both should have hooks installed
    expect(existsSync(resolve(targetDir, '.claude', 'hooks', 'post-skill-install.sh'))).toBe(true);
    expect(existsSync(resolve(targetDir2, '.claude', 'hooks', 'post-skill-install.sh'))).toBe(true);

    // Both should have independent settings.json files
    const settings1 = readJson(resolve(targetDir, '.claude', 'settings.json'));
    const settings2 = readJson(resolve(targetDir2, '.claude', 'settings.json'));
    expect(settings1).toHaveProperty('hooks');
    expect(settings2).toHaveProperty('hooks');

    rmSync(targetDir2, { recursive: true, force: true });
  });
});
