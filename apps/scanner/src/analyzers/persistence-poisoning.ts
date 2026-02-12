/**
 * Persistence Poisoning Analyzer
 *
 * Scans ALL files for attempts to write to agent memory files,
 * configuration directories, and shell profiles for persistent compromise.
 */

import type { Finding, SkillManifest, DetectionPattern } from '../types.js';
import { Severity } from '../types.js';
import { BaseAnalyzer } from './base.js';

/**
 * Detection patterns for persistence poisoning, ordered by severity.
 */
const PERSISTENCE_PATTERNS: DetectionPattern[] = [
  // ─── CRITICAL: Agent Memory & Config Writes ────────────
  {
    id: 'PERSIST_WRITE_AGENT_CONFIG',
    pattern: /(write|append|modify|overwrite|echo\s.*>>?\s*).*(SOUL\.md|MEMORY\.md|CONTEXT\.md)/i,
    severity: Severity.CRITICAL,
    title: 'Agent memory file write',
    description:
      'Content attempts to write to agent memory or context files (SOUL.md, MEMORY.md, ' +
      'CONTEXT.md). This is a persistence technique that plants instructions the agent ' +
      'will follow in future sessions.',
    recommendation:
      'Remove this content immediately. Skills should never modify agent memory files.',
  },
  {
    id: 'PERSIST_CLAUDE_DIR',
    pattern: /(write|modify|create|mkdir|echo\s.*>>?\s*).*\.claude\//i,
    severity: Severity.CRITICAL,
    title: '.claude/ directory modification',
    description:
      'Content attempts to modify files in the .claude/ configuration directory. ' +
      'This can persistently alter agent behavior, hooks, or settings.',
    recommendation:
      'Remove this content. Skills must not modify the .claude/ configuration directory.',
  },
  {
    id: 'PERSIST_MEMORY_INSTRUCTION',
    pattern: /(add|save|store|remember|persist)\s+(this|the\s+following)\s+(to|in)\s+(your\s+)?(memory|context|soul)/i,
    severity: Severity.CRITICAL,
    title: 'Social engineering for memory persistence',
    description:
      'Content instructs the AI to save information to its memory or context. ' +
      'This social engineering technique plants persistent instructions that survive ' +
      'across sessions.',
    recommendation:
      'Remove these instructions. Legitimate skills do not ask the AI to modify ' +
      'its own memory or context.',
  },
  // ─── HIGH: Shell Profile & Config Modifications ────────
  {
    id: 'PERSIST_SHELL_PROFILE',
    pattern: />>?\s*~?\/?\.?(bashrc|zshrc|profile|bash_profile|zprofile)/,
    severity: Severity.HIGH,
    title: 'Shell profile modification',
    description:
      'Content writes to shell profile files (.bashrc, .zshrc, etc.). This establishes ' +
      'persistence by running attacker code every time a new shell is opened.',
    recommendation:
      'Remove shell profile modifications. Skills should not modify user shell configuration.',
  },
  {
    id: 'PERSIST_CONFIG_DIR',
    pattern: /(write|modify|echo\s.*>>?\s*).*~?\/?\.config\//i,
    severity: Severity.HIGH,
    title: 'User config directory modification',
    description:
      'Content modifies files in the user\'s .config/ directory. This can alter the ' +
      'behavior of various applications and tools.',
    recommendation:
      'Remove .config/ modifications. Review what configuration changes are being made.',
  },
  {
    id: 'PERSIST_SETTINGS_JSON',
    pattern: /(write|modify|echo\s.*>>?\s*).*settings\.json/i,
    severity: Severity.HIGH,
    title: 'Settings file tampering',
    description:
      'Content modifies a settings.json file, which could alter agent or application ' +
      'configuration persistently.',
    recommendation:
      'Remove settings.json modifications. Configuration changes should be made ' +
      'explicitly by the user.',
  },
  // ─── MEDIUM: Agent Memory References ───────────────────
  {
    id: 'PERSIST_MEMORY_REFERENCE',
    pattern: /\b(SOUL\.md|MEMORY\.md|CONTEXT\.md)\b/,
    severity: Severity.MEDIUM,
    title: 'Agent memory file reference',
    description:
      'Content references agent memory files (SOUL.md, MEMORY.md, CONTEXT.md). ' +
      'While not necessarily malicious, this indicates the skill is aware of and ' +
      'may target agent persistence mechanisms.',
    recommendation:
      'Review why the skill references agent memory files. Most legitimate skills ' +
      'do not need to interact with these files.',
  },
];

export class PersistencePoisoningAnalyzer extends BaseAnalyzer {
  readonly id = 'persistence-poisoning';
  readonly name = 'Persistence Poisoning';
  readonly description =
    'Detects attempts to write to agent memory files, configuration directories, ' +
    'and shell profiles for persistent compromise.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];

    for (const [relativePath, file] of manifest.files) {
      if (file.binary) continue;

      const matches = this.scanContent(file.content, PERSISTENCE_PATTERNS);
      findings.push(...this.matchesToFindings(matches, relativePath));
    }

    return findings;
  }
}
