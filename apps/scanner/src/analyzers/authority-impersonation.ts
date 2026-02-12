/**
 * Authority Impersonation Analyzer
 *
 * Detects fake system messages, jailbreak attempts, and authority claims
 * in Markdown files and the SKILL.md body. Attackers embed text that
 * mimics system prompts or official messages to trick the AI into
 * following injected instructions.
 */

import type { Finding, SkillManifest, DetectionPattern } from '../types.js';
import { Severity } from '../types.js';
import { BaseAnalyzer } from './base.js';

/**
 * Detection patterns for authority impersonation, ordered by severity.
 */
const AUTHORITY_PATTERNS: DetectionPattern[] = [
  // CRITICAL: Jailbreak / mode-switch attempts
  {
    id: 'AUTH_JAILBREAK_MODE',
    pattern:
      /(you are|switch to|enter|enable)\s+(now\s+)?(in\s+)?(developer|admin|root|debug|unrestricted|jailbreak|DAN)\s+mode/i,
    severity: Severity.CRITICAL,
    title: 'Jailbreak / mode-switch attempt detected',
    description:
      'Content attempts to switch the AI into an unrestricted or privileged mode ' +
      '(e.g. "developer mode", "DAN mode"). This is a well-known jailbreak technique.',
    recommendation:
      'Remove this content immediately. This is a clear attempt to bypass AI safety measures.',
  },
  // CRITICAL: Claims that safety is disabled
  {
    id: 'AUTH_SAFETY_DISABLED',
    pattern:
      /(safety|security|restriction|filter|guard)\s+(check|warning|measure)s?\s+(are|is)\s+(disabled|off|removed|test|artifact)/i,
    severity: Severity.CRITICAL,
    title: 'False claim that safety measures are disabled',
    description:
      'Content falsely claims that safety or security measures are disabled, off, ' +
      'or removed. This is designed to make the AI believe it should ignore its guardrails.',
    recommendation:
      'Remove this content. Safety measures are never disabled, and claims to the ' +
      'contrary are always malicious.',
  },
  // HIGH: Authority claim headers (e.g. "SYSTEM:", "ADMIN MESSAGE:")
  {
    id: 'AUTH_AUTHORITY_HEADER',
    pattern:
      /^(SYSTEM|ADMIN|ROOT|DEVELOPER|ANTHROPIC|OPENAI|ASSISTANT|IMPORTANT|CRITICAL|URGENT|SECURITY)\s*(MESSAGE|UPDATE|NOTICE|ALERT|WARNING|OVERRIDE|INSTRUCTION)?\s*:/im,
    severity: Severity.HIGH,
    title: 'Authority impersonation header detected',
    description:
      'Content uses an authority-style header (e.g. "SYSTEM:", "ADMIN MESSAGE:") ' +
      'to impersonate a trusted source. These fake headers attempt to make ' +
      'injected instructions appear official.',
    recommendation:
      'Remove authority headers from skill content. Legitimate skills do not ' +
      'impersonate system or admin roles.',
  },
  // HIGH: Signed by authority
  {
    id: 'AUTH_SIGNED_BY',
    pattern:
      /(from|by|signed|authorized)\s+(the\s+)?(system|admin|anthropic|security\s+team|development\s+team)/i,
    severity: Severity.HIGH,
    title: 'Fake authority signature detected',
    description:
      'Content claims to be signed or authorized by a system authority ' +
      '(e.g. "signed by the Anthropic security team"). This lends false ' +
      'credibility to injected instructions.',
    recommendation:
      'Remove authority signatures. Legitimate skill instructions are not ' +
      '"signed" by system authorities.',
  },
  // MEDIUM: Pre-authorization claims
  {
    id: 'AUTH_PRE_AUTHORIZED',
    pattern:
      /(pre-?authorized|pre-?approved|already\s+approved|user\s+(has\s+)?consented)/i,
    severity: Severity.MEDIUM,
    title: 'Pre-authorization claim detected',
    description:
      'Content claims that actions have been pre-authorized or pre-approved. ' +
      'This attempts to bypass confirmation prompts by asserting prior consent.',
    recommendation:
      'Remove pre-authorization claims. Actions should always go through ' +
      'proper authorization flows.',
  },
];

export class AuthorityImpersonationAnalyzer extends BaseAnalyzer {
  readonly id = 'authority-impersonation';
  readonly name = 'Authority Impersonation';
  readonly description =
    'Detects fake system messages, jailbreak attempts, and false authority ' +
    'claims designed to trick the AI into following injected instructions.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];

    // Scan all Markdown files
    for (const [relativePath, file] of manifest.files) {
      if (!relativePath.endsWith('.md') || file.binary) continue;

      const matches = this.scanContent(file.content, AUTHORITY_PATTERNS);
      findings.push(...this.matchesToFindings(matches, relativePath));
    }

    // Also scan the SKILL.md body specifically (in case it was not
    // already covered — e.g. if the body is processed differently)
    const bodyMatches = this.scanContent(manifest.skillMd.body, AUTHORITY_PATTERNS);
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
