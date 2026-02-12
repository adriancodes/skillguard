/**
 * POST /api/publish — Publish scan results from the CLI.
 *
 * Accepts a pre-computed ScanResult (from the CLI scanner)
 * and stores it in the database. Returns the skill ID, scan ID,
 * and a link to the dashboard page.
 *
 * Authentication: Requires Bearer token matching SKILLGUARD_PUBLISH_TOKEN.
 * When the env var is not set, the endpoint is open (dev mode).
 *
 * Body:
 *   repoUrl  — GitHub repository URL (required, max 2000 chars)
 *   gitSha   — Git commit SHA (optional)
 *   result   — Full ScanResult object (required, max 500 findings)
 */

import { NextRequest, NextResponse } from "next/server";
import { insertScanResult } from "@/lib/db/queries";
import { validatePublishPayload } from "@/lib/validation";
import type { ScanResult } from "@adriancodes/skillguard";

// ─── Authentication ──────────────────────────────────

const PUBLISH_TOKEN = process.env.SKILLGUARD_PUBLISH_TOKEN;

function isAuthenticated(request: NextRequest): boolean {
  // When no token is configured, disable in production, allow in dev
  if (!PUBLISH_TOKEN) {
    if (process.env.NODE_ENV === 'production') {
      console.error('SKILLGUARD_PUBLISH_TOKEN not set — publish API disabled in production');
      return false;
    }
    return true;
  }

  const authHeader = request.headers.get("authorization");
  if (!authHeader) return false;

  const [scheme, token] = authHeader.split(" ", 2);
  return scheme === "Bearer" && token === PUBLISH_TOKEN;
}

// ─── Rate Limiting ───────────────────────────────────

interface RateLimitEntry {
  count: number;
  resetAt: number;
}

const rateLimitMap = new Map<string, RateLimitEntry>();
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX = 5; // stricter than scan (writes are heavier)

function checkRateLimit(ip: string): boolean {
  const now = Date.now();
  const entry = rateLimitMap.get(ip);

  if (!entry || now > entry.resetAt) {
    rateLimitMap.set(ip, { count: 1, resetAt: now + RATE_LIMIT_WINDOW_MS });
    return true;
  }

  if (entry.count >= RATE_LIMIT_MAX) {
    return false;
  }

  entry.count++;
  return true;
}

// ─── Validation Limits ───────────────────────────────

const MAX_URL_LENGTH = 2000;
const MAX_FINDINGS = 500;
const MAX_TEXT_LENGTH = 5000;

function sanitizeText(input: unknown, maxLength = MAX_TEXT_LENGTH): string {
  if (typeof input !== "string") return "";
  return input.slice(0, maxLength);
}

// ─── Route Handler ───────────────────────────────────

export async function POST(request: NextRequest) {
  // ── Auth check ──────────────────────────────────────
  if (!isAuthenticated(request)) {
    return NextResponse.json(
      { error: "Unauthorized. Provide a valid Bearer token." },
      { status: 401 },
    );
  }

  // ── Rate limiting ───────────────────────────────────
  const ip =
    (request as unknown as { ip?: string }).ip ??
    request.headers.get("x-real-ip") ??
    request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
    "unknown";

  if (!checkRateLimit(ip)) {
    return NextResponse.json(
      { error: "Rate limit exceeded. Maximum 5 publishes per minute." },
      { status: 429 },
    );
  }

  // ── Parse body ──────────────────────────────────────
  let body: { repoUrl?: unknown; gitSha?: unknown; result?: unknown };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { error: "Invalid JSON body" },
      { status: 400 },
    );
  }

  const { repoUrl, gitSha, result } = body;

  // ─── Validate payload fields ──────────────────────

  const validationErrors = validatePublishPayload(body as Record<string, unknown>);
  if (validationErrors.length > 0) {
    return NextResponse.json(
      { error: "Validation failed", details: validationErrors },
      { status: 400 },
    );
  }

  // Validate the ScanResult structure has the minimum required shape
  if (!result || typeof result !== "object") {
    return NextResponse.json(
      { error: "Missing required field: result (ScanResult object)" },
      { status: 400 },
    );
  }

  const scanResult = result as Record<string, unknown>;

  if (
    !scanResult.skill ||
    typeof scanResult.skill !== "object" ||
    !Array.isArray(scanResult.findings) ||
    !scanResult.riskScore ||
    typeof scanResult.riskScore !== "object"
  ) {
    return NextResponse.json(
      {
        error:
          "Invalid result structure. Required fields: skill (object), findings (array), riskScore (object)",
      },
      { status: 400 },
    );
  }

  // Enforce findings limit
  if (scanResult.findings.length > MAX_FINDINGS) {
    return NextResponse.json(
      { error: `Too many findings (max ${MAX_FINDINGS})` },
      { status: 400 },
    );
  }

  // Sanitize text fields to prevent storage of excessively long content
  const skill = scanResult.skill as Record<string, unknown>;
  skill.name = sanitizeText(skill.name, 500);
  skill.description = sanitizeText(skill.description, 2000);

  const riskScore = scanResult.riskScore as Record<string, unknown>;
  riskScore.summary = sanitizeText(riskScore.summary, 2000);

  for (const finding of scanResult.findings as Record<string, unknown>[]) {
    finding.title = sanitizeText(finding.title, 500);
    finding.description = sanitizeText(finding.description, MAX_TEXT_LENGTH);
    finding.evidence = sanitizeText(finding.evidence, MAX_TEXT_LENGTH);
    finding.recommendation = sanitizeText(finding.recommendation, 2000);
  }

  // ─── Store and respond ─────────────────────────────

  try {
    const { skillId, scanId } = await insertScanResult({
      repoUrl: (repoUrl as string).trim(),
      gitSha: typeof gitSha === "string" ? gitSha.trim() : undefined,
      result: result as ScanResult,
    });

    return NextResponse.json({
      skillId,
      scanId,
      dashboardUrl: `/skill/${skillId}`,
    });
  } catch (err) {
    console.error('Publish error:', err);
    return NextResponse.json(
      { error: "An internal error occurred. Please try again." },
      { status: 500 },
    );
  }
}
