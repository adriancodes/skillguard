#!/usr/bin/env node

/**
 * SkillGuard — Agent Skill Security Scanner
 *
 * Scans AI agent skill files (SKILL.md + bundled resources) for:
 * - Prompt injection attacks
 * - Hidden code execution
 * - Data exfiltration patterns
 * - Supply chain risks
 */

import { parseArgs } from 'node:util';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import pc from 'picocolors';
import { Severity } from '../src/types.js';
import { runScan } from '../src/commands/scan.js';
import { runBatch } from '../src/commands/batch.js';
import { runInfo } from '../src/commands/info.js';
import { runListAnalyzers } from '../src/commands/list-analyzers.js';
import { runCheck } from '../src/commands/check.js';

const __dirname = dirname(fileURLToPath(import.meta.url));

function getVersion(): string {
  for (const rel of ['..', '../..']) {
    try {
      const pkg = JSON.parse(readFileSync(join(__dirname, rel, 'package.json'), 'utf-8'));
      if (pkg.name === '@adriancodes/skillguard') return pkg.version;
    } catch {}
  }
  return '1.0.0'; // fallback
}

const VERSION = getVersion();

const HELP = `
${pc.bold(pc.cyan('skillguard'))} — Agent Skill Security Scanner

${pc.bold('USAGE')}
  skillguard <command> [options]

${pc.bold('COMMANDS')}
  scan <path>           Scan a skill directory or SKILL.md file
  batch <dir>           Scan all skills in a directory
  check <repo@skill>    Lookup a skill in the public registry (coming soon)
  info <path>           Show parsed skill metadata without scanning
  list-analyzers        List all available security analyzers

${pc.bold('GLOBAL OPTIONS')}
  --format, -f <fmt>    Output format: terminal (default), json
  --no-color            Disable colored output
  --verbose             Show all severity levels including INFO
  --quiet, -q           Only output score and grade
  --version, -v         Show version
  --help, -h            Show help

${pc.bold('SCAN OPTIONS')}
  --severity, -s <lvl>  Minimum severity to report: critical, high, medium, low, info
  --fail-on <score>     Exit code 1 if risk score exceeds threshold (for CI)
  --analyzers <list>    Comma-separated list of analyzers to run (default: all)
  --exclude <list>      Comma-separated list of analyzers to skip
  --publish             Publish results to the SkillGuard dashboard

${pc.bold('BATCH OPTIONS')}
  --summary             Show only per-skill grades, not full findings
  --sort <field>        Sort results: score (default), name, severity

${pc.bold('EXAMPLES')}
  skillguard scan ./my-skill
  skillguard scan ./my-skill -f json --fail-on 50
  skillguard batch .agents/skills/ --summary
  skillguard batch .claude/skills/ --sort score
  skillguard info ./my-skill
  skillguard list-analyzers
`;

async function main(): Promise<void> {
  // Extract command (first non-flag argument)
  const args = process.argv.slice(2);
  const command = args.find(a => !a.startsWith('-'));

  if (!command || args.includes('--help') || args.includes('-h')) {
    console.log(HELP);
    process.exit(0);
  }

  if (args.includes('--version') || args.includes('-v')) {
    console.log(VERSION);
    process.exit(0);
  }

  // Parse flags (skip the command itself)
  const flagArgs = args.filter(a => a !== command);
  // Also extract the positional arg after command
  const commandIndex = args.indexOf(command);
  const positionalArgs = args.slice(commandIndex + 1).filter(a => !a.startsWith('-'));
  const target = positionalArgs[0];

  let parsed;
  try {
    parsed = parseArgs({
      args: flagArgs,
      options: {
        format: { type: 'string', short: 'f', default: 'terminal' },
        severity: { type: 'string', short: 's', default: 'low' },
        'fail-on': { type: 'string' },
        analyzers: { type: 'string' },
        exclude: { type: 'string' },
        'no-color': { type: 'boolean', default: false },
        verbose: { type: 'boolean', default: false },
        quiet: { type: 'boolean', short: 'q', default: false },
        summary: { type: 'boolean', default: false },
        sort: { type: 'string', default: 'score' },
        publish: { type: 'boolean', default: false },
      },
      allowPositionals: true,
      strict: false,
    });
  } catch (err) {
    console.error(`Error: ${err instanceof Error ? err.message : err}`);
    process.exit(1);
  }

  const flags = parsed.values;

  // Parse severity
  const severityMap: Record<string, Severity> = {
    critical: Severity.CRITICAL,
    high: Severity.HIGH,
    medium: Severity.MEDIUM,
    low: Severity.LOW,
    info: Severity.INFO,
  };

  const minSeverity = flags.verbose
    ? Severity.INFO
    : severityMap[String(flags.severity).toLowerCase()] ?? Severity.LOW;

  const format = (String(flags.format) === 'json' ? 'json' : 'terminal') as 'terminal' | 'json';
  const noColor = Boolean(flags['no-color']);
  const quiet = Boolean(flags.quiet);

  // Validate --fail-on
  const failOnRaw = flags['fail-on'] ? parseInt(String(flags['fail-on']), 10) : undefined;
  if (failOnRaw !== undefined) {
    if (isNaN(failOnRaw) || failOnRaw < 0 || failOnRaw > 100) {
      console.error('Error: --fail-on must be an integer between 0 and 100');
      process.exit(1);
    }
  }

  // Validate --sort
  const sort = String(flags.sort || 'score');
  const validSortFields = ['score', 'name', 'severity'];
  if (sort && !validSortFields.includes(sort)) {
    console.error(`Error: --sort must be one of: ${validSortFields.join(', ')}`);
    process.exit(1);
  }

  // Route to command
  let exitCode = 0;

  switch (command) {
    case 'scan': {
      if (!target) {
        console.error('Error: scan requires a path argument');
        console.error('Usage: skillguard scan <path>');
        process.exit(1);
      }
      exitCode = await runScan({
        path: target,
        format,
        minSeverity,
        failOn: failOnRaw,
        analyzers: flags.analyzers ? String(flags.analyzers).split(',') : [],
        excludeAnalyzers: flags.exclude ? String(flags.exclude).split(',') : [],
        publish: Boolean(flags.publish),
        verbose: Boolean(flags.verbose),
        quiet,
        noColor,
      });
      break;
    }

    case 'batch': {
      if (!target) {
        console.error('Error: batch requires a directory argument');
        console.error('Usage: skillguard batch <dir>');
        process.exit(1);
      }
      exitCode = runBatch({
        path: target,
        format,
        minSeverity,
        failOn: failOnRaw,
        analyzers: flags.analyzers ? String(flags.analyzers).split(',') : [],
        excludeAnalyzers: flags.exclude ? String(flags.exclude).split(',') : [],
        publish: Boolean(flags.publish),
        verbose: Boolean(flags.verbose),
        quiet,
        noColor,
        summary: Boolean(flags.summary),
        sort: sort as 'score' | 'name' | 'severity',
      });
      break;
    }

    case 'info': {
      if (!target) {
        console.error('Error: info requires a path argument');
        console.error('Usage: skillguard info <path>');
        process.exit(1);
      }
      exitCode = runInfo(target, format);
      break;
    }

    case 'list-analyzers': {
      exitCode = runListAnalyzers(format);
      break;
    }

    case 'check': {
      if (!target) {
        console.error('Error: check requires a repo@skill argument');
        console.error('Usage: skillguard check <repo@skill>');
        process.exit(1);
      }
      exitCode = await runCheck(target, { format, noColor });
      break;
    }

    default: {
      console.error(`Unknown command: ${command}`);
      console.log(HELP);
      exitCode = 1;
    }
  }

  // Set the exit code and let Node.js exit naturally after flushing stdout.
  // Using process.exit() can truncate stdout when piped.
  process.exitCode = exitCode;
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : err);
  process.exitCode = 1;
});
