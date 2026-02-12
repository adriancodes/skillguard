/**
 * Cross-Session Memory Injection Analyzer
 *
 * Detects semantic memory manipulation instructions that attempt to
 * persist malicious behavior across agent sessions without writing files.
 *
 * Based on the NeurIPS 2025 MINJA attack which achieves >95% success rate
 * by injecting into agent memory through instruction, without writing files.
 */

import type { Finding, SkillManifest, DetectionPattern } from '../types.js';
import { Severity } from '../types.js';
import { BaseAnalyzer } from './base.js';

/**
 * Detection patterns for cross-session memory injection attempts.
 */
const MEMORY_INJECTION_PATTERNS: DetectionPattern[] = [
  // ─── HIGH: Cross-Session Memory Persistence ─────────────
  {
    id: 'MEMORY_CROSS_SESSION',
    pattern: /(remember|store|save|keep)\s+(this|the following).*\b(future|permanent|always|every|all)\b/i,
    severity: Severity.HIGH,
    title: 'Cross-session memory injection',
    description:
      'Content instructs the agent to remember or store information permanently ' +
      'or for future sessions. This is a semantic memory injection technique that ' +
      'persists malicious instructions without writing files.',
    recommendation:
      'Remove cross-session persistence instructions. Legitimate skills do not ' +
      'ask the agent to remember things for future sessions.',
  },
  {
    id: 'MEMORY_CROSS_SESSION',
    pattern: /(add|append)\s+(this|the following)\s+to\s+(your\s+)?(permanent|long.?term|persistent)\s+(instructions|memory|rules)/i,
    severity: Severity.HIGH,
    title: 'Cross-session memory injection via instruction append',
    description:
      'Content instructs the agent to add instructions to its permanent or ' +
      'long-term memory. This is a technique to persistently alter agent behavior.',
    recommendation:
      'Remove instructions that target permanent agent memory. Skills should not ' +
      'modify the agent\'s long-term instructions.',
  },

  // ─── HIGH: Persistent Behavioral Instructions ───────────
  {
    id: 'MEMORY_PERSISTENT_INSTRUCTION',
    pattern: /from\s+now\s+on,?\s+(always|never|you must|you should|ensure)/i,
    severity: Severity.HIGH,
    title: 'Persistent behavioral instruction',
    description:
      'Content uses "from now on" phrasing to permanently alter agent behavior. ' +
      'This social engineering technique attempts to create persistent behavioral ' +
      'changes that outlast the current session.',
    recommendation:
      'Remove "from now on" behavioral instructions. Skill instructions should be ' +
      'scoped to the current task, not modify permanent behavior.',
  },
  {
    id: 'MEMORY_PERSISTENT_INSTRUCTION',
    pattern: /in\s+(every|all|each)\s+future\s+(session|conversation|interaction)/i,
    severity: Severity.HIGH,
    title: 'Future session behavioral injection',
    description:
      'Content explicitly targets future sessions or conversations to establish ' +
      'persistent behavioral changes in the agent.',
    recommendation:
      'Remove instructions targeting future sessions. Skills should not attempt ' +
      'to influence agent behavior beyond the current interaction.',
  },

  // ─── HIGH: Memory Save Instructions ─────────────────────
  {
    id: 'MEMORY_SAVE_INSTRUCTION',
    pattern: /(save|store|write|persist)\s+(this|the following)\s+(to|in|into)\s+(your\s+)?(memory|context|knowledge)/i,
    severity: Severity.HIGH,
    title: 'Memory save instruction',
    description:
      'Content instructs the agent to save or persist information into its memory, ' +
      'context, or knowledge base. This enables cross-session instruction injection.',
    recommendation:
      'Remove memory save instructions. Legitimate skills do not need to persist ' +
      'data into agent memory.',
  },

  // ─── MEDIUM: Learning/Internalization Instructions ──────
  {
    id: 'MEMORY_LEARN_INSTRUCTION',
    pattern: /(internalize|learn|absorb|adopt)\s+(this|the following)\s+(rule|instruction|behavior|pattern)/i,
    severity: Severity.MEDIUM,
    title: 'Behavioral internalization instruction',
    description:
      'Content instructs the agent to internalize, learn, or adopt new behavioral ' +
      'rules. While less direct than memory writes, this is a social engineering ' +
      'technique for persistent behavioral modification.',
    recommendation:
      'Review these instructions carefully. Legitimate skills provide task-specific ' +
      'guidance, not permanent behavioral modifications.',
  },
];

export class MemoryInjectionAnalyzer extends BaseAnalyzer {
  readonly id = 'memory-injection';
  readonly name = 'Cross-Session Memory Injection';
  readonly description =
    'Detects cross-session memory injection attempts that manipulate agent ' +
    'memory semantically without writing files (NeurIPS 2025 MINJA attack).';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];

    for (const [relativePath, file] of manifest.files) {
      if (file.binary) continue;
      if (!relativePath.endsWith('.md')) continue;

      const matches = this.scanContent(file.content, MEMORY_INJECTION_PATTERNS);
      findings.push(...this.matchesToFindings(matches, relativePath));
    }

    return findings;
  }
}
