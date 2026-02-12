#!/usr/bin/env node

/**
 * SkillGuard Hook Installer
 *
 * Automates installation of the SkillGuard PostToolUse hook into a project's
 * .claude/ configuration. The hook automatically scans skills for security
 * vulnerabilities whenever `npx skills add` is run.
 *
 * Usage (published package):
 *   npx @adriancodes/skillguard-install-hook
 *
 * Usage (monorepo development):
 *   npx tsx apps/scanner/scripts/install-hook.ts
 */

import fs from 'node:fs';
import path from 'node:path';
import { execSync } from 'node:child_process';
import pc from 'picocolors';

// ─── Types ──────────────────────────────────────────────

interface HookEntry {
  type: string;
  command: string;
  timeout: number;
  statusMessage: string;
}

interface HookMatcher {
  matcher: string;
  hooks: HookEntry[];
}

interface SettingsJson {
  hooks?: {
    PostToolUse?: HookMatcher[];
    [key: string]: unknown;
  };
  [key: string]: unknown;
}

// ─── Constants ──────────────────────────────────────────

const HOOK_FILENAME = 'post-skill-install.sh';
const HOOK_COMMAND = `$CLAUDE_PROJECT_DIR/.claude/hooks/${HOOK_FILENAME}`;
const HOOK_STATUS_MESSAGE = 'Scanning skill for security issues...';
const HOOK_TIMEOUT = 30;

const DESIRED_HOOK_ENTRY: HookEntry = {
  type: 'command',
  command: HOOK_COMMAND,
  timeout: HOOK_TIMEOUT,
  statusMessage: HOOK_STATUS_MESSAGE,
};

const DESIRED_MATCHER: HookMatcher = {
  matcher: 'Bash',
  hooks: [DESIRED_HOOK_ENTRY],
};

// ─── Helpers ────────────────────────────────────────────

function printHeader(): void {
  console.log('');
  console.log(pc.bold(pc.cyan('SkillGuard Hook Installer')));
  console.log(pc.dim('========================'));
  console.log('');
}

function printSuccess(message: string): void {
  console.log(`  ${pc.green('\u2713')} ${message}`);
}

function printWarning(message: string): void {
  console.log(`  ${pc.yellow('!')} ${message}`);
}

function printError(message: string): void {
  console.error(`  ${pc.red('\u2717')} ${message}`);
}

/**
 * Find the scanner package's hooks source directory.
 */
function findHookSourcePath(projectRoot: string): string | null {
  const candidates = [
    path.join(projectRoot, 'apps', 'scanner', 'hooks', HOOK_FILENAME),
    path.join(projectRoot, 'hooks', HOOK_FILENAME),
  ];

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }

  return null;
}

/**
 * Check if jq is available on the system.
 */
function isJqAvailable(): boolean {
  try {
    execSync('jq --version', { stdio: 'pipe' });
    return true;
  } catch {
    return false;
  }
}

/**
 * Determine which settings file to use.
 * Prefers settings.local.json, falls back to settings.json.
 */
function resolveSettingsFile(claudeDir: string): string {
  const localPath = path.join(claudeDir, 'settings.local.json');
  const mainPath = path.join(claudeDir, 'settings.json');

  if (fs.existsSync(localPath)) {
    return localPath;
  }
  if (fs.existsSync(mainPath)) {
    return mainPath;
  }

  // Default to settings.json for new installations
  return mainPath;
}

/**
 * Read and parse a JSON settings file.
 * Returns an empty object if the file doesn't exist.
 * Throws on invalid JSON.
 */
function readSettings(settingsPath: string): SettingsJson {
  if (!fs.existsSync(settingsPath)) {
    return {};
  }

  const raw = fs.readFileSync(settingsPath, 'utf-8').trim();
  if (raw.length === 0) {
    return {};
  }

  try {
    return JSON.parse(raw) as SettingsJson;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    throw new Error(
      `Failed to parse ${path.basename(settingsPath)}: ${message}\n` +
      `  Please fix the JSON syntax in: ${settingsPath}`
    );
  }
}

/**
 * Check if two hook entries are equivalent.
 */
function hookEntriesMatch(a: HookEntry, b: HookEntry): boolean {
  return a.type === b.type && a.command === b.command;
}

/**
 * Merge the PostToolUse hook configuration into existing settings
 * without overwriting any existing keys.
 *
 * Returns { settings, changed } where `changed` indicates if
 * any modification was made.
 */
function mergeHookConfig(settings: SettingsJson): { settings: SettingsJson; changed: boolean } {
  // Deep clone to avoid mutating the original
  const merged = JSON.parse(JSON.stringify(settings)) as SettingsJson;

  // Case 1: No hooks key at all
  if (!merged.hooks) {
    merged.hooks = {
      PostToolUse: [DESIRED_MATCHER],
    };
    return { settings: merged, changed: true };
  }

  // Case 2: hooks exists but no PostToolUse
  if (!merged.hooks.PostToolUse) {
    merged.hooks.PostToolUse = [DESIRED_MATCHER];
    return { settings: merged, changed: true };
  }

  // Case 3: PostToolUse exists — look for existing Bash matcher
  const postToolUse = merged.hooks.PostToolUse;
  const bashMatcher = postToolUse.find(
    (m: HookMatcher) => m.matcher === 'Bash'
  );

  if (!bashMatcher) {
    // No Bash matcher — append one
    postToolUse.push(DESIRED_MATCHER);
    return { settings: merged, changed: true };
  }

  // Case 4: Bash matcher exists — check if our hook is already there
  const existingHook = bashMatcher.hooks.find(
    (h: HookEntry) => hookEntriesMatch(h, DESIRED_HOOK_ENTRY)
  );

  if (existingHook) {
    // Already present — check if timeout or statusMessage need updating
    if (
      existingHook.timeout === DESIRED_HOOK_ENTRY.timeout &&
      existingHook.statusMessage === DESIRED_HOOK_ENTRY.statusMessage
    ) {
      // Exact match — nothing to do
      return { settings: merged, changed: false };
    }

    // Update the existing entry in place
    existingHook.timeout = DESIRED_HOOK_ENTRY.timeout;
    existingHook.statusMessage = DESIRED_HOOK_ENTRY.statusMessage;
    return { settings: merged, changed: true };
  }

  // Case 5: Bash matcher exists but our hook is not in it — append
  bashMatcher.hooks.push(DESIRED_HOOK_ENTRY);
  return { settings: merged, changed: true };
}

// ─── Main ───────────────────────────────────────────────

function parseCliArgs(): { targetDir?: string } {
  const args = process.argv.slice(2);
  const targetIdx = args.indexOf('--target');
  if (targetIdx !== -1 && args[targetIdx + 1]) {
    return { targetDir: path.resolve(args[targetIdx + 1]) };
  }
  return {};
}

function main(): void {
  printHeader();

  try {
    const cliArgs = parseCliArgs();

    // 1. Find package root and target directory
    // --target overrides where to install the hook (used for testing)
    // The package root is always where the source hook script lives
    const scriptDir = path.dirname(new URL(import.meta.url).pathname);
    // From dist/scripts/ (compiled) go up two levels; from scripts/ (tsx source) go up one.
    const packageRoot = path.basename(path.dirname(scriptDir)) === 'dist'
      ? path.resolve(scriptDir, '..', '..')
      : path.resolve(scriptDir, '..');
    const installDir = cliArgs.targetDir || process.cwd();
    const claudeDir = path.join(installDir, '.claude');
    const hooksDir = path.join(claudeDir, 'hooks');
    const destHookPath = path.join(hooksDir, HOOK_FILENAME);

    // 2. Find source hook script (always from the package, not the target)
    const sourceHookPath = findHookSourcePath(packageRoot);
    if (!sourceHookPath) {
      printError(`Could not find ${HOOK_FILENAME} in the project.`);
      printError('Expected at: apps/scanner/hooks/post-skill-install.sh');
      process.exit(1);
    }

    // 3. Create .claude/hooks/ directory
    let createdHooksDir = false;
    if (!fs.existsSync(hooksDir)) {
      fs.mkdirSync(hooksDir, { recursive: true });
      createdHooksDir = true;
      printSuccess('Created .claude/hooks/ directory');
    }

    // 4. Copy hook script (always overwrite to ensure latest version)
    const hookAlreadyExisted = fs.existsSync(destHookPath);
    fs.copyFileSync(sourceHookPath, destHookPath);

    if (hookAlreadyExisted) {
      printSuccess(`Hook script already exists at .claude/hooks/${HOOK_FILENAME} (updated)`);
    } else {
      printSuccess(`Copied ${HOOK_FILENAME} to .claude/hooks/`);
    }

    // 5. Make executable
    fs.chmodSync(destHookPath, 0o755);
    if (!hookAlreadyExisted) {
      printSuccess('Made hook script executable');
    }

    // 6. Merge settings
    const settingsPath = resolveSettingsFile(claudeDir);
    const settingsFilename = path.basename(settingsPath);
    const existingSettings = readSettings(settingsPath);
    const { settings: mergedSettings, changed: settingsChanged } = mergeHookConfig(existingSettings);

    if (settingsChanged) {
      fs.writeFileSync(settingsPath, JSON.stringify(mergedSettings, null, 2) + '\n', 'utf-8');
      printSuccess(`Added PostToolUse hook to .claude/${settingsFilename}`);
    } else {
      printSuccess(`PostToolUse hook already configured in .claude/${settingsFilename}`);
    }

    // 7. Check for jq dependency
    if (!isJqAvailable()) {
      console.log('');
      printWarning(
        pc.yellow('jq is not installed. ') +
        'The hook script requires jq to parse JSON input.'
      );
      printWarning('Install it with:');
      console.log(`    ${pc.dim('macOS:')}  brew install jq`);
      console.log(`    ${pc.dim('Ubuntu:')} sudo apt-get install jq`);
      console.log(`    ${pc.dim('Fedora:')} sudo dnf install jq`);
    }

    // 8. Print result
    console.log('');
    if (settingsChanged || !hookAlreadyExisted || createdHooksDir) {
      console.log(pc.bold(pc.green('Hook installed successfully!')));
    } else {
      console.log(pc.bold(pc.green('Hook is up to date!')));
    }

    console.log('');
    console.log(
      pc.dim("The hook will automatically scan skills when you run 'npx skills add'.")
    );
    console.log(
      pc.dim('To test: npx skills add vercel-labs/skills@find-skills -g -y')
    );
    console.log('');

    process.exit(0);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.log('');
    printError(message);
    console.log('');
    process.exit(1);
  }
}

main();
