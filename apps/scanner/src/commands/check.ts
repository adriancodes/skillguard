/**
 * `skillguard check <repo@skill>` command — lookup a skill in the public registry.
 */

import pc from 'picocolors';

const SKILLGUARD_DASHBOARD_URL =
  process.env.SKILLGUARD_DASHBOARD_URL || 'https://skillguard.dev';

interface CheckOptions {
  format: string;
  noColor: boolean;
}

/**
 * Matches the SkillDetail shape returned by GET /api/lookup.
 * The API returns nested `latestScan` and `findings`, not flat fields.
 */
interface LookupResult {
  id: string;
  repoUrl: string;
  skillName: string;
  gitSha: string | null;
  description: string | null;
  latestScan: {
    id: string;
    score: number;
    grade: string;
    summary: string;
    findingCount: number;
    scannedAt: string;
  } | null;
  findings: unknown[];
  scanHistory: unknown[];
}

/**
 * Parse a skill reference into repo URL and optional skill name.
 *
 * Supported formats:
 *   owner/repo@skill-name  → repoUrl=https://github.com/owner/repo, skillName=skill-name
 *   https://github.com/owner/repo → repoUrl=that URL, no skillName
 */
function parseSkillRef(ref: string): { repoUrl: string; skillName: string } {
  // Full URL format: https://github.com/owner/repo
  if (ref.startsWith('https://')) {
    return { repoUrl: ref, skillName: '' };
  }

  // Short format: owner/repo@skill-name
  const atIndex = ref.indexOf('@');
  if (atIndex !== -1) {
    const ownerRepo = ref.slice(0, atIndex);
    const skillName = ref.slice(atIndex + 1);
    return {
      repoUrl: `https://github.com/${ownerRepo}`,
      skillName,
    };
  }

  // Bare owner/repo (no skill name)
  return {
    repoUrl: `https://github.com/${ref}`,
    skillName: '',
  };
}

export async function runCheck(
  skillRef: string,
  options: CheckOptions,
): Promise<number> {
  const { repoUrl, skillName } = parseSkillRef(skillRef);

  const params = new URLSearchParams({ repo: repoUrl });
  if (skillName) {
    params.set('skill', skillName);
  }

  const lookupUrl = `${SKILLGUARD_DASHBOARD_URL}/api/lookup?${params.toString()}`;

  try {
    const response = await fetch(lookupUrl);

    if (response.ok) {
      const data = (await response.json()) as LookupResult;
      return printResult(data, skillRef, options);
    }

    if (response.status === 404) {
      if (options.format === 'json') {
        console.log(JSON.stringify({ error: 'not_found', ref: skillRef }, null, 2));
      } else {
        console.log('');
        console.log(
          options.noColor
            ? '  Not found in registry.'
            : `  ${pc.yellow('Not found in registry.')}`,
        );
        console.log('');
        console.log(
          options.noColor
            ? '  Run `skillguard scan <path> --publish` to add it to the registry.'
            : `  Run ${pc.cyan('skillguard scan <path> --publish')} to add it to the registry.`,
        );
        console.log('');
      }
      return 0;
    }

    // Other HTTP errors
    const text = await response.text();
    if (options.format === 'json') {
      console.log(JSON.stringify({ error: 'request_failed', status: response.status, message: text }, null, 2));
    } else {
      console.error(
        options.noColor
          ? `Error: Registry returned ${response.status}: ${text}`
          : `${pc.red('Error:')} Registry returned ${response.status}: ${text}`,
      );
    }
    return 1;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (options.format === 'json') {
      console.log(JSON.stringify({ error: 'network_error', message }, null, 2));
    } else {
      console.error(
        options.noColor
          ? `Error: Could not reach registry at ${SKILLGUARD_DASHBOARD_URL}: ${message}`
          : `${pc.red('Error:')} Could not reach registry at ${SKILLGUARD_DASHBOARD_URL}: ${message}`,
      );
    }
    return 1;
  }
}

function printResult(data: LookupResult, skillRef: string, options: CheckOptions): number {
  if (options.format === 'json') {
    console.log(JSON.stringify(data, null, 2));
    return 0;
  }

  const gradeColor = (grade: string): string => {
    if (options.noColor) return grade;
    switch (grade) {
      case 'A': return pc.green(grade);
      case 'B': return pc.cyan(grade);
      case 'C': return pc.yellow(grade);
      case 'D': return pc.magenta(grade);
      case 'F': return pc.red(grade);
      default: return grade;
    }
  };

  // Extract data from nested response structure
  const grade = data.latestScan?.grade ?? '—';
  const score = data.latestScan?.score ?? 0;
  const findingCount = data.latestScan?.findingCount ?? 0;
  const dashboardUrl = `${SKILLGUARD_DASHBOARD_URL}/skill/${data.id}`;

  console.log('');
  console.log(
    options.noColor
      ? `  ${skillRef}`
      : `  ${pc.bold(skillRef)}`,
  );
  console.log(
    options.noColor
      ? `  Grade: ${grade}  Score: ${score}/100  Findings: ${findingCount}`
      : `  Grade: ${gradeColor(grade)}  Score: ${pc.bold(String(score))}/100  Findings: ${findingCount}`,
  );
  console.log(
    options.noColor
      ? `  Dashboard: ${dashboardUrl}`
      : `  Dashboard: ${pc.underline(dashboardUrl)}`,
  );
  console.log('');

  return 0;
}
