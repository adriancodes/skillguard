/**
 * POST /api/scan — Scan a GitHub skill for security issues.
 *
 * Flow:
 *  1. Validate the URL format.
 *  2. Call git ls-remote to resolve the current HEAD SHA (no clone needed).
 *  3. If we already have results for that exact SHA, return them immediately.
 *  4. Otherwise clone the repo, scan all skills found, store and return results.
 *
 * Supports single-skill repos, multi-skill repos (multiple SKILL.md files),
 * and explicit sub-paths (github.com/owner/repo/tree/branch/path).
 *
 * Rate-limited to 10 requests per IP per minute.
 *
 * NOTE: Vercel hobby tier has a 10s function timeout. Scanning
 * large repos may exceed this limit. Consider upgrading to Pro
 * (60s timeout) or using the CLI for large scans.
 */

import { NextRequest, NextResponse } from "next/server";
import {
  scanGitHubSkill,
  getRemoteHeadSha,
  parseGitHubUrl,
} from "@/lib/scanner/github";
import {
  insertScanResult,
  lookupSkillsByRepoAndSha,
} from "@/lib/db/queries";

// ─── In-Memory Rate Limiting ───────────────────────────

interface RateLimitEntry {
  count: number;
  resetAt: number;
}

const rateLimitMap = new Map<string, RateLimitEntry>();
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX = 10;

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

// Periodically clean up stale entries to prevent memory leaks
function cleanupRateLimitMap() {
  const now = Date.now();
  for (const [ip, entry] of rateLimitMap) {
    if (now > entry.resetAt) {
      rateLimitMap.delete(ip);
    }
  }
}

setInterval(cleanupRateLimitMap, 60_000).unref?.();

// ─── Route Handler ─────────────────────────────────────

const GITHUB_URL_PATTERN = /^https?:\/\/(www\.)?github\.com\/[\w.-]+\/[\w.-]+/;

export async function POST(request: NextRequest) {
  // Rate limiting
  const ip =
    (request as unknown as { ip?: string }).ip ??
    request.headers.get("x-real-ip") ??
    request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
    "unknown";

  if (!checkRateLimit(ip)) {
    return NextResponse.json(
      { error: "Rate limit exceeded. Maximum 10 scans per minute." },
      { status: 429 },
    );
  }

  // Parse and validate request body
  let body: { url?: unknown };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json(
      { error: "Invalid JSON body" },
      { status: 400 },
    );
  }

  const { url } = body;

  if (typeof url !== "string" || !url.trim()) {
    return NextResponse.json(
      { error: "Missing required field: url (string)" },
      { status: 400 },
    );
  }

  if (url.length > 2000) {
    return NextResponse.json(
      { error: "URL too long (max 2000 characters)" },
      { status: 400 },
    );
  }

  if (!GITHUB_URL_PATTERN.test(url.trim())) {
    return NextResponse.json(
      {
        error:
          "Invalid URL. Expected a GitHub repository URL (e.g. https://github.com/owner/repo)",
      },
      { status: 400 },
    );
  }

  try {
    const { repoUrl, subPath } = parseGitHubUrl(url.trim());

    // ── SHA dedup: skip clone if we already have this commit ──
    // Only applies when no explicit sub-path is requested, since for
    // sub-paths we can't easily verify which specific skill was cached.
    if (!subPath) {
      const remoteSha = getRemoteHeadSha(repoUrl);
      if (remoteSha) {
        const cached = await lookupSkillsByRepoAndSha(repoUrl, remoteSha);
        if (cached.length > 0) {
          const skills = cached
            .filter((s) => s.latestScan !== null)
            .map((s) => ({
              skillId: s.id,
              scanId: s.latestScan!.id,
              skillName: s.skillName,
              grade: s.latestScan!.grade,
              score: s.latestScan!.score,
            }));

          if (skills.length > 0) {
            return NextResponse.json({ skills, cached: true });
          }
        }
      }
    }

    // ── Full scan ──────────────────────────────────────────────
    const results = await scanGitHubSkill(url.trim());

    const stored = await Promise.all(
      results.map((r) =>
        insertScanResult({
          repoUrl: r.repoUrl,
          gitSha: r.gitSha,
          result: r.result,
        }),
      ),
    );

    const skills = stored.map((s, i) => ({
      skillId: s.skillId,
      scanId: s.scanId,
      skillName: results[i].result.skill.name,
      grade: results[i].result.riskScore.grade,
      score: results[i].result.riskScore.score,
    }));

    return NextResponse.json({ skills, cached: false });
  } catch (err) {
    const message =
      err instanceof Error ? err.message : "An unexpected error occurred";

    // Distinguish client errors (bad URL, no SKILL.md) from server errors
    const isClientError =
      message.includes("Invalid GitHub URL") ||
      message.includes("No SKILL.md found") ||
      message.includes("Skill path not found");

    return NextResponse.json(
      { error: message },
      { status: isClientError ? 400 : 500 },
    );
  }
}
