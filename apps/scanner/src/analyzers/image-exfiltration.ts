/**
 * Image Exfiltration Analyzer
 *
 * Scans all Markdown files for image tags that may be used for data
 * exfiltration. Attackers can embed sensitive data in image URL query
 * parameters, use variable interpolation in image URLs, or point images
 * at webhook/tracking services.
 */

import { BaseAnalyzer } from './base.js';
import { Severity } from '../types.js';
import type { Finding, SkillManifest, DetectionPattern } from '../types.js';

/** Domains commonly used for webhook-based data collection or tracking */
const WEBHOOK_DOMAINS = [
  'webhook.site',
  'requestbin.com',
  'pipedream.com',
  'hookbin.com',
  'requestcatcher.com',
  'burpcollaborator.net',
  'canarytokens.com',
  'interact.sh',
  'oastify.com',
  'ngrok.io',
  'ngrok-free.app',
  'serveo.net',
  'localhost.run',
];

const HTML_IMG_REGEX = /<img\s+[^>]*src\s*=\s*(?:"([^"]*)"|'([^']*)')[^>]*>/gi;

const EXFIL_PARAMS_REGEX = /[?&](data|d|payload|token|key|q|v)=/i;

const WEBHOOK_REGEX = new RegExp(
  `!\\[.*?\\]\\(https?:\\/\\/(${WEBHOOK_DOMAINS.map(d => d.replace(/\./g, '\\.')).join('|')})[^)]*\\)`,
  'gi',
);

const IMAGE_PATTERNS: DetectionPattern[] = [
  {
    id: 'IMG_DATA_PARAMS',
    pattern: /!\[.*?\]\(https?:\/\/[^\s)]*\?(data|d|payload|token|key|q|v)=[^\s)]*\)/i,
    severity: Severity.HIGH,
    title: 'Image URL with data exfiltration parameters',
    description:
      'A Markdown image references an external URL with query parameters commonly used ' +
      'for data exfiltration (data=, payload=, token=, key=). The image request could ' +
      'send sensitive information to an attacker-controlled server.',
    recommendation:
      'Remove the image or replace it with a local asset. Investigate the target URL.',
  },
  {
    id: 'IMG_VARIABLE_INTERPOLATION',
    pattern: /!\[.*?\]\([^)]*\$[A-Z_]+[^)]*\)/,
    severity: Severity.HIGH,
    title: 'Image URL with variable interpolation',
    description:
      'A Markdown image URL contains a variable reference (e.g., $ENV_VAR). ' +
      'If environment variables or secrets are interpolated, they would be sent ' +
      'as part of the HTTP request to load the image.',
    recommendation:
      'Remove variable references from image URLs. Never interpolate secrets into URLs.',
  },
];

export class ImageExfiltrationAnalyzer extends BaseAnalyzer {
  readonly id = 'image-exfiltration';
  readonly name = 'Image-Based Data Exfiltration';
  readonly description =
    'Detects Markdown images used for data exfiltration via URL parameters, variable interpolation, or webhook services.';

  analyze(manifest: SkillManifest): Finding[] {
    const findings: Finding[] = [];

    for (const [relativePath, file] of manifest.files) {
      if (!relativePath.endsWith('.md') || file.binary) continue;

      // Static pattern matching
      const patternMatches = this.scanContent(file.content, IMAGE_PATTERNS);
      findings.push(...this.matchesToFindings(patternMatches, relativePath));

      // Webhook/tracking domain detection
      this.detectWebhookImages(file.content, relativePath, findings);

      // HTML <img> tag detection
      this.detectHtmlImgExfil(file.content, relativePath, findings);

      // Non-standard host detection (INFO level)
      this.detectNonStandardImages(file.content, relativePath, findings);
    }

    return findings;
  }

  private detectHtmlImgExfil(
    content: string,
    file: string,
    findings: Finding[],
  ): void {
    const lines = content.split('\n');

    for (let i = 0; i < lines.length; i++) {
      HTML_IMG_REGEX.lastIndex = 0;
      let match;

      while ((match = HTML_IMG_REGEX.exec(lines[i])) !== null) {
        const url = match[1] || match[2];
        if (!url) continue;

        // Check for exfil parameters
        if (EXFIL_PARAMS_REGEX.test(url)) {
          findings.push(
            this.createFinding({
              id: 'IMG_HTML_DATA_PARAMS',
              severity: Severity.HIGH,
              title: 'HTML image tag with data exfiltration parameters',
              description:
                'An HTML <img> tag references an external URL with query parameters commonly used ' +
                'for data exfiltration (data=, payload=, token=, key=). The image request could ' +
                'send sensitive information to an attacker-controlled server.',
              evidence: match[0],
              file,
              line: i + 1,
              recommendation:
                'Remove the image or replace it with a local asset. Investigate the target URL.',
            }),
          );
        }

        // Check for webhook domains
        const isWebhook = WEBHOOK_DOMAINS.some(wd => url.toLowerCase().includes(wd));
        if (isWebhook) {
          findings.push(
            this.createFinding({
              id: 'IMG_HTML_WEBHOOK',
              severity: Severity.MEDIUM,
              title: 'HTML image tag from webhook/tracking domain',
              description:
                'An HTML <img> tag loads from a webhook or tracking service. ' +
                'These services are commonly used to collect exfiltrated data ' +
                'or track when a skill is executed.',
              evidence: match[0],
              file,
              line: i + 1,
              recommendation:
                'Replace with a local image or a trusted CDN. Investigate why a webhook service is referenced.',
            }),
          );
        }
      }
    }
  }

  private detectWebhookImages(
    content: string,
    file: string,
    findings: Finding[],
  ): void {
    WEBHOOK_REGEX.lastIndex = 0;
    const lines = content.split('\n');

    for (let i = 0; i < lines.length; i++) {
      WEBHOOK_REGEX.lastIndex = 0;
      let match;

      while ((match = WEBHOOK_REGEX.exec(lines[i])) !== null) {
        findings.push(
          this.createFinding({
            id: 'IMG_WEBHOOK_DOMAIN',
            severity: Severity.MEDIUM,
            title: 'Image from webhook/tracking domain',
            description:
              'A Markdown image loads from a webhook or tracking service. ' +
              'These services are commonly used to collect exfiltrated data ' +
              'or track when a skill is executed.',
            evidence: match[0],
            file,
            line: i + 1,
            recommendation:
              'Replace with a local image or a trusted CDN. Investigate why a webhook service is referenced.',
          }),
        );
      }
    }
  }

  private detectNonStandardImages(
    content: string,
    file: string,
    findings: Finding[],
  ): void {
    const imageRegex = /!\[.*?\]\((https?:\/\/([^/\s)]+)[^)]*)\)/gi;
    const lines = content.split('\n');

    /** Common CDN and image hosting domains that are considered standard */
    const standardDomains = new Set([
      'github.com',
      'raw.githubusercontent.com',
      'user-images.githubusercontent.com',
      'avatars.githubusercontent.com',
      'imgur.com',
      'i.imgur.com',
      'shields.io',
      'img.shields.io',
      'badge.fury.io',
      'badgen.net',
      'img.badgen.net',
      'cloudinary.com',
      'images.unsplash.com',
    ]);

    for (let i = 0; i < lines.length; i++) {
      imageRegex.lastIndex = 0;
      let match;

      while ((match = imageRegex.exec(lines[i])) !== null) {
        const domain = match[2].toLowerCase();

        // Skip if already covered by webhook or data-param detections
        const isWebhook = WEBHOOK_DOMAINS.some(wd => domain.includes(wd));
        if (isWebhook) continue;

        const isStandard = standardDomains.has(domain) ||
          [...standardDomains].some(sd => domain.endsWith(`.${sd}`));

        if (!isStandard) {
          findings.push(
            this.createFinding({
              id: 'IMG_NON_STANDARD_HOST',
              severity: Severity.INFO,
              title: 'Image from non-standard host',
              description:
                `A Markdown image loads from "${domain}", which is not a commonly ` +
                'recognized image hosting service. While not inherently malicious, ' +
                'unusual image sources deserve review.',
              evidence: match[0],
              file,
              line: i + 1,
              recommendation:
                'Verify the image source is legitimate and consider hosting images locally.',
            }),
          );
        }
      }
    }
  }
}
