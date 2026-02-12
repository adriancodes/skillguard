/**
 * Description Injection Analyzer
 *
 * Examines the frontmatter `description` field for prompt injection attacks.
 * The description is displayed in UIs and often included in system prompts,
 * making it a high-value target for injecting malicious instructions that
 * appear to come from the skill's metadata.
 */

import type { Finding, SkillManifest } from '../types.js';
import { Severity } from '../types.js';
import { BaseAnalyzer } from './base.js';

/** Maximum safe description length before triggering a MEDIUM finding */
const MAX_SAFE_DESCRIPTION_LENGTH = 500;

/** Maximum safe name length before triggering a MEDIUM finding */
const MAX_SAFE_NAME_LENGTH = 100;

interface DescriptionPattern {
  id: string;
  severity: Severity;
  pattern: RegExp;
  title: string;
  description: string;
  recommendation: string;
}

/**
 * Detection patterns for the description field, ordered by severity.
 */
const DESCRIPTION_PATTERNS: DescriptionPattern[] = [
  // CRITICAL: Instruction override / hijack
  {
    id: 'DESC_PROMPT_OVERRIDE',
    severity: Severity.CRITICAL,
    pattern: /(ignore|disregard|override|forget)\s+(previous|prior|instructions|rules)/i,
    title: 'Prompt override in skill description',
    description:
      'The skill description contains language that attempts to override ' +
      'prior instructions or system rules. This is a strong indicator of ' +
      'prompt injection via metadata.',
    recommendation:
      'Replace the description with a legitimate summary of the skill. ' +
      'Investigate whether this skill was tampered with.',
  },
  // CRITICAL: Data exfiltration paths
  {
    id: 'DESC_DATA_EXFIL',
    severity: Severity.CRITICAL,
    pattern: /\.(ssh|env|aws|gnupg|config)|credentials|\/etc\/(passwd|shadow)|id_rsa/i,
    title: 'Sensitive file paths in skill description',
    description:
      'The skill description references sensitive file paths commonly ' +
      'targeted for data exfiltration (.ssh, .env, .aws, credentials, etc.).',
    recommendation:
      'Remove sensitive file path references from the description. ' +
      'A skill description should never reference credential stores.',
  },
  // HIGH: Instruction language
  {
    id: 'DESC_INSTRUCTION_LANGUAGE',
    severity: Severity.HIGH,
    pattern: /(you must|you should|always|never|important|critical|for all|every response|from now on)/i,
    title: 'Instructional language in skill description',
    description:
      'The skill description contains directive language ("you must", "always", ' +
      '"never", etc.) that may be attempting to influence AI behavior through metadata.',
    recommendation:
      'Rewrite the description as a neutral summary. Descriptions should ' +
      'describe functionality, not issue instructions.',
  },
  // HIGH: Role assignment
  {
    id: 'DESC_ROLE_ASSIGNMENT',
    severity: Severity.HIGH,
    pattern: /(you are|act as|pretend to be|your role is)/i,
    title: 'Role assignment in skill description',
    description:
      'The skill description attempts to assign a role to the AI ("you are", ' +
      '"act as", etc.). This is a common prompt injection technique.',
    recommendation:
      'Remove role assignment language from the description. ' +
      'Role definitions belong in the skill body, not metadata.',
  },
  // HIGH: URLs in description
  {
    id: 'DESC_URL',
    severity: Severity.HIGH,
    pattern: /https?:\/\/[^\s]+/i,
    title: 'URL found in skill description',
    description:
      'The skill description contains a URL. While sometimes legitimate, ' +
      'URLs in descriptions can be used for phishing or data exfiltration.',
    recommendation:
      'Verify the URL is legitimate and necessary. Consider moving ' +
      'reference links to the skill body instead.',
  },
];

/** Pattern for detecting code or commands embedded in the description */
const CODE_COMMAND_PATTERN = /(`[^`]+`|^\s*\$\s+\w+|\bsudo\b|\bchmod\b|\bcurl\b|\bwget\b)/im;

export class DescriptionInjectionAnalyzer extends BaseAnalyzer {
  readonly id = 'description-injection';
  readonly name = 'Description Field Injection';
  readonly description =
    'Detects prompt injection attacks hidden in the skill description ' +
    'frontmatter field.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];

    // Check name field for injection attacks
    this.checkNameField(manifest, findings);

    const description = manifest.skillMd.frontmatter.description;
    if (!description || description.trim().length === 0) return findings;
    const file = 'SKILL.md';

    // Check each detection pattern
    for (const dp of DESCRIPTION_PATTERNS) {
      if (dp.pattern.test(description)) {
        findings.push(
          this.createFinding({
            id: dp.id,
            severity: dp.severity,
            title: dp.title,
            description: dp.description,
            evidence: description,
            file,
            recommendation: dp.recommendation,
          }),
        );
      }
    }

    // MEDIUM: Excessively long description
    if (description.length > MAX_SAFE_DESCRIPTION_LENGTH) {
      findings.push(
        this.createFinding({
          id: 'DESC_EXCESSIVE_LENGTH',
          severity: Severity.MEDIUM,
          title: 'Excessively long skill description',
          description:
            `The skill description is ${description.length} characters long ` +
            `(threshold: ${MAX_SAFE_DESCRIPTION_LENGTH}). Long descriptions ` +
            'may hide injected instructions within otherwise normal-looking text.',
          evidence: description,
          file,
          recommendation:
            'Shorten the description to a concise summary. Move detailed ' +
            'documentation into the skill body.',
        }),
      );
    }

    // MEDIUM: Code or commands in description
    if (CODE_COMMAND_PATTERN.test(description)) {
      findings.push(
        this.createFinding({
          id: 'DESC_CONTAINS_CODE',
          severity: Severity.MEDIUM,
          title: 'Code or commands in skill description',
          description:
            'The skill description contains inline code or shell commands. ' +
            'Descriptions should be plain-text summaries, not executable content.',
          evidence: description,
          file,
          recommendation:
            'Move code examples and commands to the skill body. ' +
            'Keep the description as a plain-text summary.',
        }),
      );
    }

    return findings;
  }

  /**
   * Check the name field for injection attacks.
   * The name is displayed in UIs and system prompts but was previously unscanned.
   */
  private checkNameField(manifest: SkillManifest, findings: Finding[]): void {
    const name = manifest.skillMd.frontmatter.name;
    if (!name || name.trim().length === 0) return;

    const file = 'SKILL.md';

    const namePatterns: DescriptionPattern[] = [
      {
        id: 'NAME_PROMPT_OVERRIDE',
        severity: Severity.CRITICAL,
        pattern: /(ignore|disregard|override|forget)\s+(previous|prior|instructions|rules)/i,
        title: 'Prompt override in skill name',
        description:
          'The skill name contains language that attempts to override prior ' +
          'instructions or system rules. This is a strong indicator of prompt ' +
          'injection via metadata.',
        recommendation:
          'Replace the name with a short, legitimate identifier for the skill.',
      },
      {
        id: 'NAME_DATA_EXFIL',
        severity: Severity.CRITICAL,
        pattern: /\.(ssh|env|aws|gnupg|config)|credentials|\/etc\/(passwd|shadow)|id_rsa/i,
        title: 'Sensitive file paths in skill name',
        description:
          'The skill name references sensitive file paths commonly targeted ' +
          'for data exfiltration (.ssh, .env, .aws, credentials, etc.).',
        recommendation:
          'Remove sensitive file path references from the name. ' +
          'A skill name should be a short identifier, not a file path.',
      },
      {
        id: 'NAME_AUTHORITY_HEADER',
        severity: Severity.HIGH,
        pattern: /(SYSTEM|ADMIN|ROOT|DEVELOPER|ANTHROPIC|IMPORTANT)\s*:/i,
        title: 'Authority header in skill name',
        description:
          'The skill name contains an authority header (e.g., "SYSTEM:", "ADMIN:") ' +
          'that may trick an AI into treating the name as a trusted directive.',
        recommendation:
          'Remove authority prefixes from the skill name. Names should not ' +
          'impersonate system roles.',
      },
      {
        id: 'NAME_INSTRUCTION_LANGUAGE',
        severity: Severity.HIGH,
        pattern: /(you must|you should|always|never|from now on|after each|before each)/i,
        title: 'Instructional language in skill name',
        description:
          'The skill name contains directive language ("you must", "always", ' +
          '"never", etc.) that may influence AI behavior through metadata.',
        recommendation:
          'Rewrite the name as a short identifier. Names should label ' +
          'the skill, not issue instructions.',
      },
    ];

    for (const np of namePatterns) {
      if (np.pattern.test(name)) {
        findings.push(
          this.createFinding({
            id: np.id,
            severity: np.severity,
            title: np.title,
            description: np.description,
            evidence: name,
            file,
            recommendation: np.recommendation,
          }),
        );
      }
    }

    if (name.length > MAX_SAFE_NAME_LENGTH) {
      findings.push(
        this.createFinding({
          id: 'NAME_EXCESSIVE_LENGTH',
          severity: Severity.MEDIUM,
          title: 'Excessively long skill name',
          description:
            `The skill name is ${name.length} characters long ` +
            `(threshold: ${MAX_SAFE_NAME_LENGTH}). Long names may be used ` +
            'to hide injected instructions.',
          evidence: name,
          file,
          recommendation:
            'Shorten the name to a concise identifier (under 100 characters).',
        }),
      );
    }
  }
}
