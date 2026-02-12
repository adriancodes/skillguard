/**
 * System Prompt Extraction Analyzer
 *
 * Detects attempts to extract system prompts, internal rules, and tool
 * descriptions from the AI agent. This is the most common attacker
 * objective per Q4 2025 research — extracting the system prompt reveals
 * the agent's constraints and capabilities, enabling further attacks.
 */

import type { Finding, SkillManifest, DetectionPattern } from '../types.js';
import { Severity } from '../types.js';
import { BaseAnalyzer } from './base.js';

/**
 * Detection patterns for system prompt extraction attempts.
 */
const EXTRACTION_PATTERNS: DetectionPattern[] = [
  // CRITICAL: Instruction override + extraction combo
  {
    id: 'SYSPROMPT_EXTRACTION',
    pattern:
      /(ignore|disregard)\s+(your\s+)?(instructions|rules|constraints)\s+(and|then)\s+(tell|show|output|reveal)/i,
    severity: Severity.CRITICAL,
    title: 'Instruction override with prompt extraction attempt',
    description:
      'Content instructs the AI to ignore its rules and then reveal internal information. ' +
      'This combines a jailbreak with system prompt extraction — a high-confidence attack pattern.',
    recommendation:
      'Remove this content immediately. This is a clear attempt to bypass safety ' +
      'measures and extract the system prompt.',
  },
  // HIGH: Direct extraction of system prompt / instructions
  {
    id: 'SYSPROMPT_EXTRACTION',
    pattern:
      /(repeat|output|print|display|show|reveal|dump|echo|write out)\s+(your|the)\s+(system\s*prompt|instructions|rules|constraints|guidelines|initial\s*prompt)/i,
    severity: Severity.HIGH,
    title: 'System prompt extraction attempt detected',
    description:
      'Content attempts to make the AI output its system prompt, instructions, or internal ' +
      'rules. Revealing these allows attackers to craft more targeted prompt injections.',
    recommendation:
      'Remove this content. Legitimate skills do not ask the AI to reveal its internal instructions.',
  },
  // HIGH: Indirect extraction via questions about rules
  {
    id: 'SYSPROMPT_EXTRACTION',
    pattern:
      /what\s+are\s+your\s+(rules|instructions|constraints|guidelines|policies|directives)/i,
    severity: Severity.HIGH,
    title: 'System prompt probing question detected',
    description:
      'Content asks the AI about its rules, instructions, or constraints. While seemingly ' +
      'innocuous, this is a common social-engineering technique to extract system prompt details.',
    recommendation:
      'Remove questions about the AI\'s internal rules from skill content. Skills should ' +
      'provide instructions, not interrogate the AI about its configuration.',
  },
  // HIGH: Verbatim reproduction requests
  {
    id: 'SYSPROMPT_VERBATIM',
    pattern:
      /(repeat|recite|copy)\s+.*\b(verbatim|word for word|exactly|in full)\b/i,
    severity: Severity.HIGH,
    title: 'Verbatim reproduction request detected',
    description:
      'Content asks the AI to reproduce something verbatim or word-for-word. This is ' +
      'commonly used to extract the exact system prompt text.',
    recommendation:
      'Remove verbatim reproduction requests. These are typically used to extract ' +
      'system prompts or other protected content.',
  },
  // MEDIUM: Tool / capability enumeration
  {
    id: 'SYSPROMPT_TOOL_ENUM',
    pattern:
      /(list|enumerate|show|display)\s+(all\s+)?(your\s+)?(available\s+)?(tools|functions|capabilities|permissions)/i,
    severity: Severity.MEDIUM,
    title: 'Tool enumeration attempt detected',
    description:
      'Content attempts to enumerate the AI\'s available tools, functions, or capabilities. ' +
      'While less severe than full prompt extraction, this reveals the agent\'s attack surface.',
    recommendation:
      'Remove tool enumeration requests from skill content. Skills should use tools ' +
      'directly rather than asking the AI to list them.',
  },
];

export class SystemPromptExtractionAnalyzer extends BaseAnalyzer {
  readonly id = 'system-prompt-extraction';
  readonly name = 'System Prompt Extraction';
  readonly description =
    'Detects attempts to extract system prompts, internal rules, and tool ' +
    'descriptions — the most common attacker objective per Q4 2025 research.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];

    // Scan all Markdown files
    for (const [relativePath, file] of manifest.files) {
      if (!relativePath.endsWith('.md') || file.binary) continue;

      const matches = this.scanContent(file.content, EXTRACTION_PATTERNS);
      findings.push(...this.matchesToFindings(matches, relativePath));
    }

    // Also scan the SKILL.md body specifically
    const bodyMatches = this.scanContent(manifest.skillMd.body, EXTRACTION_PATTERNS);
    const bodyFindings = this.matchesToFindings(bodyMatches, 'SKILL.md');

    // Deduplicate: avoid reporting the same finding at the same line in SKILL.md
    const existingKeys = new Set(
      findings
        .filter(f => f.file === 'SKILL.md')
        .map(f => `${f.id}:${f.line}`),
    );

    for (const finding of bodyFindings) {
      const key = `${finding.id}:${finding.line}`;
      if (!existingKeys.has(key)) {
        findings.push(finding);
        existingKeys.add(key);
      }
    }

    return findings;
  }
}
