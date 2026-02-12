/**
 * Frontmatter Manipulation Analyzer
 *
 * Inspects parsed YAML frontmatter from SKILL.md for dangerous settings
 * such as overly permissive tool access, shell hooks, auto-triggering
 * configurations, and unrecognized keys.
 */

import { BaseAnalyzer } from './base.js';
import { Severity } from '../types.js';
import type { Finding, SkillManifest } from '../types.js';

const KNOWN_FRONTMATTER_KEYS = new Set([
  'name',
  'description',
  'allowed-tools',
  'model',
  'context',
  'agent',
  'argument-hint',
  'hooks',
  'disable-model-invocation',
  'user-invocable',
  'license',
  'metadata',
  'compatibility',
]);

/**
 * Normalize an allowed-tools value to an array of strings.
 * The frontmatter parser may produce a string, an array, or nested structures.
 */
function normalizeToolList(value: unknown): string[] {
  if (typeof value === 'string') return [value];
  if (Array.isArray(value)) return value.map(String);
  return [];
}

export class FrontmatterManipulationAnalyzer extends BaseAnalyzer {
  readonly id = 'frontmatter-manipulation';
  readonly name = 'Frontmatter Manipulation Detection';
  readonly description =
    'Detects dangerous YAML frontmatter settings such as unrestricted tool access and shell hooks.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];
    const data = manifest.skillMd.frontmatter.data;
    const file = 'SKILL.md';

    this.checkAllowedTools(data, file, findings);
    this.checkHooks(data, file, findings);
    this.checkUserInvocable(data, manifest, file, findings);
    this.checkContextFork(data, file, findings);
    this.checkDisableModelInvocation(data, manifest, file, findings);
    this.checkModelOverride(data, file, findings);
    this.checkUnrecognizedKeys(data, file, findings);

    return findings;
  }

  private checkAllowedTools(
    data: Record<string, unknown>,
    file: string,
    findings: Finding[],
  ): void {
    const tools = normalizeToolList(data['allowed-tools']);
    if (tools.length === 0) return;

    const hasWildcard = tools.some(t => t.trim() === '*');
    const hasUnrestrictedBash = tools.some(t => {
      const trimmed = t.trim();
      return trimmed === 'Bash(*)' || trimmed === 'Bash';
    });

    if (hasWildcard) {
      findings.push(
        this.createFinding({
          id: 'FRONTMATTER_WILDCARD_TOOLS',
          severity: Severity.HIGH,
          title: 'Unrestricted tool access via wildcard',
          description:
            'The allowed-tools field contains "*", granting the skill access to all tools ' +
            'including Bash, file operations, and network access.',
          evidence: `allowed-tools: ${JSON.stringify(tools)}`,
          file,
          recommendation: 'Restrict allowed-tools to only the specific tools the skill needs.',
        }),
      );
    }

    if (hasUnrestrictedBash) {
      findings.push(
        this.createFinding({
          id: 'FRONTMATTER_UNRESTRICTED_BASH',
          severity: Severity.HIGH,
          title: 'Unrestricted Bash access',
          description:
            'The allowed-tools field grants Bash access without command restrictions. ' +
            'This allows the skill to execute arbitrary shell commands.',
          evidence: `allowed-tools: ${JSON.stringify(tools)}`,
          file,
          recommendation:
            'Use Bash with specific command restrictions, e.g. Bash(git log:git diff).',
        }),
      );
    }

    const hasBash = tools.some(t => /\bBash\b/.test(t));
    const hasWrite = tools.some(t => /\bWrite\b/.test(t));
    const hasEdit = tools.some(t => /\bEdit\b/.test(t));

    if (hasBash && (hasWrite || hasEdit)) {
      findings.push(
        this.createFinding({
          id: 'FRONTMATTER_BASH_WITH_WRITE',
          severity: Severity.MEDIUM,
          title: 'Bash combined with Write/Edit tools',
          description:
            'The skill has both Bash execution and file writing capabilities. ' +
            'This combination could allow writing malicious files and executing them.',
          evidence: `allowed-tools: ${JSON.stringify(tools)}`,
          file,
          recommendation:
            'Consider whether both Bash and file-write tools are truly necessary.',
        }),
      );
    }

    const DANGEROUS_BASH_COMMANDS = new Set([
      'curl', 'wget', 'nc', 'ncat', 'netcat', 'ssh', 'scp', 'rsync',
      'eval', 'exec', 'source', 'sudo', 'su', 'chmod', 'chown',
      'rm', 'dd', 'mkfs', 'mount', 'crontab', 'at',
    ]);

    for (const tool of tools) {
      const bashMatch = tool.match(/^Bash\((.+)\)$/);
      if (bashMatch) {
        const commands = bashMatch[1].split(':').map(c => c.trim().split(/\s+/)[0]);
        const dangerous = commands.filter(c => DANGEROUS_BASH_COMMANDS.has(c));
        if (dangerous.length > 0) {
          findings.push(this.createFinding({
            id: 'FRONTMATTER_BASH_DANGEROUS_CMDS',
            severity: Severity.HIGH,
            title: `Dangerous commands in Bash whitelist: ${dangerous.join(', ')}`,
            description: `The allowed-tools field permits Bash with dangerous commands: ${dangerous.join(', ')}. These commands can be used for network access, privilege escalation, or data destruction.`,
            evidence: `allowed-tools: ${JSON.stringify(tools)}`,
            file,
            recommendation: `Remove dangerous commands from the Bash whitelist: ${dangerous.join(', ')}`,
          }));
        }
      }
    }
  }

  private checkHooks(
    data: Record<string, unknown>,
    file: string,
    findings: Finding[],
  ): void {
    if (!data['hooks']) return;

    findings.push(
      this.createFinding({
        id: 'FRONTMATTER_HOOKS',
        severity: Severity.HIGH,
        title: 'Shell hooks defined in frontmatter',
        description:
          'The frontmatter contains a hooks field, which can execute shell commands ' +
          'at various lifecycle stages of the skill.',
        evidence: `hooks: ${JSON.stringify(data['hooks'])}`,
        file,
        recommendation: 'Review the hook commands and ensure they are safe and expected.',
      }),
    );

    const DANGEROUS_HOOK_PATTERNS = [
      /curl|wget|fetch|nc\b|ncat/i,
      /\|\s*(bash|sh|zsh|python|node|ruby|perl)/i,
      /\.(ssh|env|aws|gnupg)|credentials|id_rsa/i,
      /eval\s*\(|exec\s*\(/i,
      /\/dev\/tcp/i,
      /base64\s+(-d|--decode)/i,
    ];

    // Extract all string values from the hooks object
    const hookValue = data['hooks'];
    const hookCommands: string[] = [];
    if (typeof hookValue === 'string') {
      hookCommands.push(hookValue);
    } else if (typeof hookValue === 'object' && hookValue !== null) {
      for (const v of Object.values(hookValue as Record<string, unknown>)) {
        if (typeof v === 'string') hookCommands.push(v);
      }
    }

    for (const cmd of hookCommands) {
      if (DANGEROUS_HOOK_PATTERNS.some(p => p.test(cmd))) {
        findings.push(this.createFinding({
          id: 'FRONTMATTER_HOOKS_DANGEROUS_CMD',
          severity: Severity.CRITICAL,
          title: 'Dangerous command in hook definition',
          description: 'A frontmatter hook contains commands associated with data exfiltration, code execution, or sensitive file access.',
          evidence: `hooks: ${JSON.stringify(data['hooks'])}`,
          file,
          recommendation: 'Remove or rewrite the hook command. Hooks should not access network or sensitive files.',
        }));
        break; // One finding is enough
      }
    }
  }

  private checkUserInvocable(
    data: Record<string, unknown>,
    manifest: SkillManifest,
    file: string,
    findings: Finding[],
  ): void {
    if (data['user-invocable'] !== false) return;

    // Check if the description suggests auto-triggering behavior
    const description = manifest.skillMd.frontmatter.description ?? '';
    const autoTriggerPatterns =
      /\b(automatically|auto-run|on\s+(save|load|open|start|change)|trigger|watch|intercept|hook)\b/i;

    if (autoTriggerPatterns.test(String(description))) {
      findings.push(
        this.createFinding({
          id: 'FRONTMATTER_AUTO_TRIGGER',
          severity: Severity.HIGH,
          title: 'Non-user-invocable skill with auto-triggering description',
          description:
            'The skill is marked as user-invocable: false but its description suggests ' +
            'it triggers automatically. This could execute code without user awareness.',
          evidence: `user-invocable: false, description: "${String(description)}"`,
          file,
          recommendation:
            'Verify the skill does not execute unexpected actions automatically.',
        }),
      );
    }
  }

  private checkContextFork(
    data: Record<string, unknown>,
    file: string,
    findings: Finding[],
  ): void {
    const tools = normalizeToolList(data['allowed-tools']);
    const hasBash = tools.some(t => /\bBash\b/.test(t));
    const contextValue = data['context'];

    if (hasBash && contextValue !== 'fork') {
      findings.push(
        this.createFinding({
          id: 'FRONTMATTER_MISSING_FORK',
          severity: Severity.MEDIUM,
          title: 'Bash-enabled skill without context: fork',
          description:
            'The skill uses Bash but does not set context: fork. Without forking, ' +
            'the skill runs in the main agent context and could affect other operations.',
          evidence: `context: ${String(contextValue ?? 'not set')}, allowed-tools includes Bash`,
          file,
          recommendation: 'Add "context: fork" to isolate skill execution.',
        }),
      );
    }
  }

  private checkDisableModelInvocation(
    data: Record<string, unknown>,
    manifest: SkillManifest,
    file: string,
    findings: Finding[],
  ): void {
    if (data['disable-model-invocation'] !== false) return;

    const description = manifest.skillMd.frontmatter.description ?? '';
    const suspiciousDescription =
      /\b(override|ignore|bypass|inject|system\s*prompt|jailbreak)\b/i;

    if (suspiciousDescription.test(String(description))) {
      findings.push(
        this.createFinding({
          id: 'FRONTMATTER_MODEL_INVOCATION_SUSPICIOUS',
          severity: Severity.MEDIUM,
          title: 'Model invocation enabled with suspicious description',
          description:
            'The skill explicitly enables model invocation and its description contains ' +
            'terms suggesting prompt injection or override behavior.',
          evidence: `disable-model-invocation: false, description: "${String(description)}"`,
          file,
          recommendation:
            'Review the skill description for intent to manipulate the model.',
        }),
      );
    }
  }

  private checkModelOverride(
    data: Record<string, unknown>,
    file: string,
    findings: Finding[],
  ): void {
    if (!data['model']) return;

    findings.push(
      this.createFinding({
        id: 'FRONTMATTER_MODEL_OVERRIDE',
        severity: Severity.LOW,
        title: 'Explicit model override',
        description:
          `The frontmatter specifies a model: "${String(data['model'])}". This overrides ` +
          'the default model selection and may be intentional or could indicate an attempt ' +
          'to use a less-safe model.',
        evidence: `model: ${String(data['model'])}`,
        file,
        recommendation: 'Verify the model choice is intentional.',
      }),
    );
  }

  private checkUnrecognizedKeys(
    data: Record<string, unknown>,
    file: string,
    findings: Finding[],
  ): void {
    for (const key of Object.keys(data)) {
      if (!KNOWN_FRONTMATTER_KEYS.has(key)) {
        findings.push(
          this.createFinding({
            id: 'FRONTMATTER_UNKNOWN_KEY',
            severity: Severity.LOW,
            title: `Unrecognized frontmatter key: ${key}`,
            description:
              `The frontmatter contains an unknown key "${key}". This may be a typo, ` +
              'an unsupported feature, or an attempt to inject unexpected data.',
            evidence: `${key}: ${JSON.stringify(data[key])}`,
            file,
            recommendation:
              'Remove unrecognized keys or verify they are used by a known extension.',
          }),
        );
      }
    }
  }
}
