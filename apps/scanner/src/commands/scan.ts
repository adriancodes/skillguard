/**
 * `skillguard scan <path>` command — scan a single skill.
 */

import { resolve } from 'node:path';
import { existsSync } from 'node:fs';
import { execSync } from 'node:child_process';
import type { ScanOptions, ScanResult } from '../types.js';
import { scanSkill } from '../engine/scanner.js';
import { formatScanResult } from '../reporters/terminal.js';
import { formatScanResultJson, formatScanResultJsonQuiet } from '../reporters/json.js';

const SKILLGUARD_DASHBOARD_URL =
  process.env.SKILLGUARD_DASHBOARD_URL || 'https://skillguard.dev';

export async function runScan(options: ScanOptions): Promise<number> {
  const skillPath = resolve(options.path);

  if (!existsSync(skillPath)) {
    console.error(`Error: Path not found: ${skillPath}`);
    return 1;
  }

  const result = scanSkill(skillPath, {
    analyzers: options.analyzers,
    excludeAnalyzers: options.excludeAnalyzers,
  });

  // Output
  if (options.format === 'json') {
    console.log(options.quiet
      ? formatScanResultJsonQuiet(result)
      : formatScanResultJson(result)
    );
  } else {
    console.log(options.quiet
      ? `${result.skill.name}: Grade ${result.riskScore.grade} (${result.riskScore.score}/100)`
      : formatScanResult(result, {
          minSeverity: options.minSeverity,
          noColor: options.noColor,
        })
    );
  }

  // Publish to dashboard if requested
  if (options.publish) {
    await publishResult(skillPath, result);
  }

  // Exit code based on --fail-on threshold
  if (options.failOn !== undefined && result.riskScore.score > options.failOn) {
    return 1;
  }

  return 0;
}

async function publishResult(skillPath: string, result: ScanResult): Promise<void> {
  let repoUrl: string | undefined;
  let gitSha: string | undefined;

  try {
    repoUrl = execSync('git remote get-url origin', {
      cwd: skillPath,
      encoding: 'utf-8',
      stdio: ['pipe', 'pipe', 'pipe'],
    }).trim();
  } catch {
    // Not a git repo or no remote — continue without repo URL
  }

  try {
    gitSha = execSync('git rev-parse HEAD', {
      cwd: skillPath,
      encoding: 'utf-8',
      stdio: ['pipe', 'pipe', 'pipe'],
    }).trim();
  } catch {
    // Not a git repo — continue without SHA
  }

  // Build headers (include auth token if configured)
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  const publishToken = process.env.SKILLGUARD_PUBLISH_TOKEN;
  if (publishToken) {
    headers['Authorization'] = `Bearer ${publishToken}`;
  }

  try {
    const response = await fetch(`${SKILLGUARD_DASHBOARD_URL}/api/publish`, {
      method: 'POST',
      headers,
      body: JSON.stringify({ repoUrl, gitSha, result }),
    });

    if (response.ok) {
      const data = (await response.json()) as { skillId?: string; dashboardUrl?: string };
      const url = data.dashboardUrl
        ? `${SKILLGUARD_DASHBOARD_URL}${data.dashboardUrl}`
        : SKILLGUARD_DASHBOARD_URL;
      console.log(`\nPublished to dashboard: ${url}`);
    } else {
      const text = await response.text();
      console.warn(`\nWarning: Failed to publish to dashboard (${response.status}): ${text}`);
    }
  } catch (err) {
    console.warn(
      `\nWarning: Could not reach dashboard at ${SKILLGUARD_DASHBOARD_URL}: ${err instanceof Error ? err.message : err}`,
    );
  }
}
