const VALID_GRADES = new Set(['A', 'B', 'C', 'D', 'F']);
const VALID_SEVERITIES = new Set(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']);
const GITHUB_URL_PATTERN = /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+$/;
const GIT_SHA_PATTERN = /^[0-9a-f]{40}$/i;

export interface ValidationError {
  field: string;
  message: string;
}

export function validatePublishPayload(body: Record<string, unknown>): ValidationError[] {
  const errors: ValidationError[] = [];

  if (typeof body.repoUrl !== 'string' || !GITHUB_URL_PATTERN.test(body.repoUrl.trim())) {
    errors.push({ field: 'repoUrl', message: 'Must be a valid GitHub HTTPS URL' });
  }

  if (body.gitSha !== undefined && (typeof body.gitSha !== 'string' || !GIT_SHA_PATTERN.test(body.gitSha.trim()))) {
    errors.push({ field: 'gitSha', message: 'Must be a 40-character hex string' });
  }

  const result = body.result as Record<string, unknown> | undefined;
  if (!result || typeof result !== 'object') {
    errors.push({ field: 'result', message: 'Required ScanResult object' });
    return errors;
  }

  const riskScore = result.riskScore as Record<string, unknown> | undefined;
  if (riskScore) {
    if (typeof riskScore.score !== 'number' || riskScore.score < 0 || riskScore.score > 100) {
      errors.push({ field: 'riskScore.score', message: 'Must be 0-100' });
    }
    if (typeof riskScore.grade !== 'string' || !VALID_GRADES.has(riskScore.grade)) {
      errors.push({ field: 'riskScore.grade', message: 'Must be A/B/C/D/F' });
    }
  }

  const findings = result.findings;
  if (Array.isArray(findings)) {
    for (let i = 0; i < Math.min(findings.length, 5); i++) {
      const f = findings[i] as Record<string, unknown>;
      if (f && typeof f.severity === 'string' && !VALID_SEVERITIES.has(f.severity)) {
        errors.push({ field: `findings[${i}].severity`, message: `Invalid severity: ${f.severity}` });
      }
    }
  }

  return errors;
}
