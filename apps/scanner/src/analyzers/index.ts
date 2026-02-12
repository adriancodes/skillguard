/**
 * Analyzer registry.
 *
 * Imports all analyzer classes and exports a factory function
 * that returns instances of every registered analyzer.
 */

import { BaseAnalyzer } from './base.js';
import { HtmlCommentAnalyzer } from './html-comment.js';
import { UnicodeSmugglingAnalyzer } from './unicode-smuggling.js';
import { DescriptionInjectionAnalyzer } from './description-injection.js';
import { DynamicExecutionAnalyzer } from './dynamic-execution.js';
import { ReferenceLinkAnalyzer } from './reference-link.js';
import { EncodingObfuscationAnalyzer } from './encoding-obfuscation.js';
import { AuthorityImpersonationAnalyzer } from './authority-impersonation.js';
import { DataExfiltrationAnalyzer } from './data-exfiltration.js';
import { ScriptAnalysisAnalyzer } from './script-analysis.js';
import { CssHtmlHidingAnalyzer } from './css-html-hiding.js';
import { FrontmatterManipulationAnalyzer } from './frontmatter-manipulation.js';
import { ArgumentInjectionAnalyzer } from './argument-injection.js';
import { ImageExfiltrationAnalyzer } from './image-exfiltration.js';
import { InstallEscalationAnalyzer } from './install-escalation.js';
import { ReferencePoisoningAnalyzer } from './reference-poisoning.js';
import { PrivilegeEscalationAnalyzer } from './privilege-escalation.js';
import { DependencyConfusionAnalyzer } from './dependency-confusion.js';
import { SuspiciousDownloadAnalyzer } from './suspicious-download.js';
import { PersistencePoisoningAnalyzer } from './persistence-poisoning.js';
import { SecretDetectionAnalyzer } from './secret-detection.js';
import { RemoteContentFetchAnalyzer } from './remote-content-fetch.js';
import { FinancialWalletAccessAnalyzer } from './financial-wallet-access.js';
import { SystemPromptExtractionAnalyzer } from './system-prompt-extraction.js';
import { GeneratedCodeInjectionAnalyzer } from './generated-code-injection.js';
import { MemoryInjectionAnalyzer } from './memory-injection.js';
import { McpConfigInjectionAnalyzer } from './mcp-config-injection.js';

export { BaseAnalyzer };

/**
 * Create and return instances of all registered analyzers.
 * Order follows the scan pipeline: metadata → content → scripts → composite.
 */
export function getAllAnalyzers(): BaseAnalyzer[] {
  return [
    // Metadata analyzers (frontmatter)
    new FrontmatterManipulationAnalyzer(),
    new DescriptionInjectionAnalyzer(),

    // Content analyzers (SKILL.md body)
    new HtmlCommentAnalyzer(),
    new ReferenceLinkAnalyzer(),
    new AuthorityImpersonationAnalyzer(),
    new UnicodeSmugglingAnalyzer(),
    new CssHtmlHidingAnalyzer(),
    new DynamicExecutionAnalyzer(),
    new ArgumentInjectionAnalyzer(),
    new EncodingObfuscationAnalyzer(),
    new ImageExfiltrationAnalyzer(),
    new InstallEscalationAnalyzer(),
    new SystemPromptExtractionAnalyzer(),
    new MemoryInjectionAnalyzer(),

    // External file analyzers
    new DataExfiltrationAnalyzer(),
    new ScriptAnalysisAnalyzer(),
    new PrivilegeEscalationAnalyzer(),
    new DependencyConfusionAnalyzer(),
    new SuspiciousDownloadAnalyzer(),
    new PersistencePoisoningAnalyzer(),
    new SecretDetectionAnalyzer(),
    new RemoteContentFetchAnalyzer(),
    new FinancialWalletAccessAnalyzer(),
    new GeneratedCodeInjectionAnalyzer(),
    new McpConfigInjectionAnalyzer(),

    // Composite analyzer (runs sub-analyzers on reference files)
    new ReferencePoisoningAnalyzer(),
  ];
}
