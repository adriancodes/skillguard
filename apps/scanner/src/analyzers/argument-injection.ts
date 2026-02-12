/**
 * Argument Injection Analyzer
 *
 * Detects unsanitized $ARGUMENTS (and numbered placeholders like $1, $2)
 * used in shell contexts, eval/exec calls, and URL concatenation within
 * SKILL.md dynamic injection blocks (!`command`).
 */

import { BaseAnalyzer } from './base.js';
import { Severity } from '../types.js';
import type { Finding, SkillManifest } from '../types.js';

/**
 * Check whether an argument usage context represents an unquoted shell argument
 * inside a dynamic injection (!`command`) block.
 */
function isInDynamicInjection(context: string): boolean {
  return /!\s*`[^`]*`/.test(context) || context.includes('!`');
}

/**
 * Check whether the argument placeholder appears to be properly quoted
 * in the given context string (e.g., wrapped in single or double quotes).
 */
function isQuoted(context: string, placeholder: string): boolean {
  // Look for the placeholder surrounded by quotes
  const singleQuoted = new RegExp(`'[^']*\\${escapeRegex(placeholder)}[^']*'`);
  const doubleQuoted = new RegExp(`"[^"]*\\${escapeRegex(placeholder)}[^"]*"`);
  return singleQuoted.test(context) || doubleQuoted.test(context);
}

function escapeRegex(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export class ArgumentInjectionAnalyzer extends BaseAnalyzer {
  readonly id = 'argument-injection';
  readonly name = 'Argument Injection Detection';
  readonly description =
    'Detects unsanitized $ARGUMENTS in shell, eval, and URL contexts that could enable injection attacks.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];
    const usages = manifest.skillMd.argumentUsages;

    for (const usage of usages) {
      const { placeholder, line, context } = usage;

      // HIGH: Unquoted argument in a dynamic injection (!`command`) preprocessing block
      if (isInDynamicInjection(context) && !isQuoted(context, placeholder)) {
        findings.push(
          this.createFinding({
            id: 'ARG_UNQUOTED_SHELL',
            severity: Severity.HIGH,
            title: `Unquoted ${placeholder} in shell preprocessing`,
            description:
              `The argument placeholder ${placeholder} appears unquoted inside a !${'`'}command${'`'} ` +
              'dynamic injection block. An attacker-controlled argument could inject arbitrary ' +
              'shell commands (e.g., via semicolons, pipes, or backticks).',
            evidence: context,
            file: 'SKILL.md',
            line,
            recommendation:
              `Quote the argument: use "$${placeholder.replace('$', '')}" instead of ${placeholder}, ` +
              'or validate/sanitize the input before use.',
          }),
        );
        continue;
      }

      // HIGH: Argument in eval/exec/bash -c context
      if (/\b(eval|exec|bash\s+-c|sh\s+-c)\b/.test(context)) {
        findings.push(
          this.createFinding({
            id: 'ARG_EVAL_CONTEXT',
            severity: Severity.HIGH,
            title: `${placeholder} used in eval/exec context`,
            description:
              `The argument placeholder ${placeholder} is used within an eval, exec, or ` +
              '"bash -c" context. User-controlled input in these contexts enables arbitrary code execution.',
            evidence: context,
            file: 'SKILL.md',
            line,
            recommendation:
              'Avoid passing user arguments directly to eval/exec. Use safer alternatives ' +
              'or validate the input rigorously.',
          }),
        );
        continue;
      }

      // MEDIUM: Argument concatenated into a URL
      if (/https?:\/\/.*\$/.test(context) || /\$\w+.*https?:\/\//.test(context)) {
        findings.push(
          this.createFinding({
            id: 'ARG_URL_CONCAT',
            severity: Severity.MEDIUM,
            title: `${placeholder} concatenated into URL`,
            description:
              `The argument placeholder ${placeholder} is concatenated into a URL. ` +
              'An attacker could craft arguments that redirect to malicious endpoints ' +
              'or inject query parameters.',
            evidence: context,
            file: 'SKILL.md',
            line,
            recommendation:
              'URL-encode the argument before interpolation, or validate it against an allowlist.',
          }),
        );
        continue;
      }

      // LOW: Argument in non-shell context (informational)
      if (!isInDynamicInjection(context)) {
        findings.push(
          this.createFinding({
            id: 'ARG_NON_SHELL',
            severity: Severity.LOW,
            title: `${placeholder} in non-shell context`,
            description:
              `The argument placeholder ${placeholder} is used outside of a shell execution context. ` +
              'While lower risk, user-controlled input should always be treated with care.',
            evidence: context,
            file: 'SKILL.md',
            line,
            recommendation:
              'Verify that the argument is used safely and cannot influence tool behavior.',
          }),
        );
      }
    }

    return findings;
  }
}
