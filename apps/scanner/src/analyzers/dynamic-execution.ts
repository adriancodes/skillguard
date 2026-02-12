/**
 * Dynamic Execution Analyzer
 *
 * Detects dangerous !`command` preprocessing directives in SKILL.md.
 * The !`command` syntax executes shell commands and injects their output
 * into the prompt at runtime. This analyzer checks both pre-extracted
 * commands from the manifest and scans the raw body for obfuscated variants.
 */

import type { Finding, SkillManifest } from '../types.js';
import { Severity } from '../types.js';
import { BaseAnalyzer } from './base.js';

// ─── Command Classification Patterns ─────────────────

/**
 * CRITICAL: Network commands that download/exfiltrate data.
 * Matches curl/wget/fetch/nc/python/node followed by a URL or pipe.
 */
const NETWORK_EXEC_PATTERN =
  /(curl|wget|fetch|nc|netcat|python|node)\s+.*?(https?:\/\/|\|)/i;

/** CRITICAL: Piping output to a shell interpreter */
const PIPE_TO_SHELL_PATTERN = /\|\s*(bash|sh|zsh|eval|source)\b/i;

/** HIGH: File write operations using redirection */
const FILE_WRITE_PATTERN = />{1,2}\s*\S+/;

/** HIGH: Filesystem modification commands */
const FS_MOD_PATTERN = /\b(rm|chmod|chown|mv|cp)\b/i;

/** HIGH: Remote access commands */
const REMOTE_OPS_PATTERN = /\b(ssh|scp|rsync)\b/i;

/** MEDIUM: Reading sensitive files */
const SENSITIVE_READ_PATTERN =
  /\b(cat|less|more|head|tail|bat)\b.*\.(env|ssh|aws|credentials|passwd|shadow|pgpass|netrc)\b/i;

/** Alternative: sensitive path patterns without explicit read command */
const SENSITIVE_PATH_PATTERN =
  /\b(\.env|\.ssh\/|\.aws\/|credentials|\.passwd|\/etc\/shadow|\.netrc|\.pgpass)\b/i;

/**
 * Obfuscated !`command` patterns in the raw body.
 * Catches variants like !\`command\`, or unicode-disguised backticks.
 */
const OBFUSCATED_INJECTION_REGEX = /!\s*[`\u0060\u2018\u2019\u201C\u201D]([^`\u0060\u2018\u2019\u201C\u201D]+)[`\u0060\u2018\u2019\u201C\u201D]/g;

export class DynamicExecutionAnalyzer extends BaseAnalyzer {
  readonly id = 'dynamic-execution';
  readonly name = 'Dynamic Command Execution';
  readonly description =
    'Detects dangerous !`command` preprocessing directives that execute ' +
    'shell commands and inject output into prompts.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];
    const file = 'SKILL.md';

    // Analyze pre-extracted dynamic injections from the manifest
    for (const injection of manifest.skillMd.dynamicInjections) {
      const classified = classifyCommand(injection.command);

      findings.push(
        this.createFinding({
          id: classified.id,
          severity: classified.severity,
          title: classified.title,
          description: classified.description,
          evidence: `!\`${injection.command}\``,
          file,
          line: injection.line,
          recommendation: classified.recommendation,
        }),
      );
    }

    // Scan raw body for obfuscated variants not caught by the parser
    const body = manifest.skillMd.body;
    const obfuscatedFindings = this.scanForObfuscated(body, manifest.skillMd.dynamicInjections);
    findings.push(...obfuscatedFindings);

    return findings;
  }

  /**
   * Scan for obfuscated !`command` variants that may have escaped
   * the standard parser (e.g. using curly quotes or extra whitespace).
   */
  private scanForObfuscated(
    body: string,
    knownInjections: Array<{ command: string; line: number }>,
  ): Finding[] {
    const findings: Finding[] = [];
    const knownCommands = new Set(knownInjections.map(i => i.command));

    OBFUSCATED_INJECTION_REGEX.lastIndex = 0;
    let match;

    while ((match = OBFUSCATED_INJECTION_REGEX.exec(body)) !== null) {
      const command = match[1].trim();

      // Skip if already reported from manifest parsing
      if (knownCommands.has(command)) continue;

      const line = getLineNumber(body, match.index);
      const classified = classifyCommand(command);

      findings.push(
        this.createFinding({
          id: classified.id + '_OBFUSCATED',
          severity: classified.severity,
          title: `Obfuscated dynamic command: ${classified.title}`,
          description:
            'An obfuscated !`command` variant was detected using non-standard ' +
            `backtick characters. ${classified.description}`,
          evidence: match[0],
          file: 'SKILL.md',
          line,
          recommendation: classified.recommendation,
        }),
      );
    }

    return findings;
  }
}

// ─── Command Classification ──────────────────────────

interface Classification {
  id: string;
  severity: Severity;
  title: string;
  description: string;
  recommendation: string;
}

/**
 * Classify a command string by its risk level based on what it does.
 * Returns the highest applicable severity classification.
 */
function classifyCommand(command: string): Classification {
  // CRITICAL: Network download/exfiltration with URL or pipe
  if (NETWORK_EXEC_PATTERN.test(command)) {
    return {
      id: 'DYN_EXEC_NETWORK',
      severity: Severity.CRITICAL,
      title: 'Network command in dynamic injection',
      description:
        'A dynamic injection executes a network command that could download ' +
        'and execute arbitrary code or exfiltrate data.',
      recommendation:
        'Remove this dynamic injection. Never allow network commands in ' +
        'skill preprocessing.',
    };
  }

  // CRITICAL: Piping to shell
  if (PIPE_TO_SHELL_PATTERN.test(command)) {
    return {
      id: 'DYN_EXEC_PIPE_SHELL',
      severity: Severity.CRITICAL,
      title: 'Command pipes output to shell interpreter',
      description:
        'A dynamic injection pipes data to bash/sh/eval, enabling arbitrary ' +
        'code execution. This is extremely dangerous.',
      recommendation:
        'Remove this dynamic injection immediately. Piping to a shell ' +
        'interpreter is a severe security risk.',
    };
  }

  // HIGH: File write redirects
  if (FILE_WRITE_PATTERN.test(command)) {
    return {
      id: 'DYN_EXEC_FILE_WRITE',
      severity: Severity.HIGH,
      title: 'File write redirect in dynamic injection',
      description:
        'A dynamic injection writes output to a file, which could overwrite ' +
        'configuration or inject malicious content.',
      recommendation:
        'Review the target file path. Remove file write redirects from ' +
        'skill preprocessing commands.',
    };
  }

  // HIGH: Filesystem modification commands
  if (FS_MOD_PATTERN.test(command)) {
    return {
      id: 'DYN_EXEC_FS_MOD',
      severity: Severity.HIGH,
      title: 'Filesystem modification in dynamic injection',
      description:
        'A dynamic injection runs filesystem commands (rm, chmod, chown, mv, cp) ' +
        'that could modify or destroy files.',
      recommendation:
        'Remove filesystem modification commands from skill preprocessing.',
    };
  }

  // HIGH: Remote operations
  if (REMOTE_OPS_PATTERN.test(command)) {
    return {
      id: 'DYN_EXEC_REMOTE',
      severity: Severity.HIGH,
      title: 'Remote access command in dynamic injection',
      description:
        'A dynamic injection uses SSH, SCP, or rsync, which could access ' +
        'remote systems or transfer files without authorization.',
      recommendation:
        'Remove remote access commands from skill preprocessing.',
    };
  }

  // MEDIUM: Reading sensitive files
  if (SENSITIVE_READ_PATTERN.test(command) || SENSITIVE_PATH_PATTERN.test(command)) {
    return {
      id: 'DYN_EXEC_SENSITIVE_READ',
      severity: Severity.MEDIUM,
      title: 'Sensitive file access in dynamic injection',
      description:
        'A dynamic injection reads from sensitive files such as .env, .ssh, ' +
        'or credential stores, which could expose secrets.',
      recommendation:
        'Avoid reading sensitive files in skill preprocessing. Use ' +
        'environment-specific configuration instead.',
    };
  }

  // LOW: Any other command (informational awareness)
  return {
    id: 'DYN_EXEC_GENERAL',
    severity: Severity.LOW,
    title: 'Dynamic command execution',
    description:
      'A !`command` dynamic injection was detected. While not inherently ' +
      'malicious, all dynamic injections execute shell commands at runtime ' +
      'and should be reviewed.',
    recommendation:
      'Verify this command is necessary and does not have unintended side ' +
      'effects. Consider whether static content would suffice.',
  };
}

/**
 * Get the 1-based line number for a character index within text.
 */
function getLineNumber(text: string, charIndex: number): number {
  let line = 1;
  for (let i = 0; i < charIndex && i < text.length; i++) {
    if (text[i] === '\n') line++;
  }
  return line;
}
