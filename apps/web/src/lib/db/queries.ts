/**
 * Database query functions for the SkillGuard dashboard.
 *
 * All database access goes through these functions — no raw SQL
 * elsewhere in the app. Each function handles its own transaction
 * boundaries where needed.
 */

import { eq, desc, asc, like, or, sql, and, inArray } from "drizzle-orm";
import { db } from "./index";
import { skills, scans, findings } from "./schema";
import type { Scan, FindingRow } from "./schema";
import { ulid } from "../utils";
import type { ScanResult } from "@adriancodes/skillguard";

// ─── Helpers ─────────────────────────────────────────

/** Escape LIKE wildcards so user input doesn't trigger unintended pattern matching */
function escapeLike(str: string): string {
  return str.replace(/[%_\\]/g, "\\$&");
}

// ─── Insert ───────────────────────────────────────────

interface InsertScanInput {
  repoUrl: string;
  gitSha?: string;
  result: ScanResult;
}

interface InsertScanOutput {
  skillId: string;
  scanId: string;
}

/**
 * Store a complete scan result (skill + scan + findings) in a single
 * transaction. Upserts the skill row if it already exists for the
 * same repo + name + SHA combination.
 */
export async function insertScanResult(
  input: InsertScanInput,
): Promise<InsertScanOutput> {
  const { repoUrl, gitSha, result } = input;
  const now = new Date().toISOString();

  return await db.transaction(async (tx) => {
    // Check for existing skill with same repo + name + SHA
    const existing = await tx
      .select({ id: skills.id })
      .from(skills)
      .where(
        and(
          eq(skills.repoUrl, repoUrl),
          eq(skills.skillName, result.skill.name),
          gitSha ? eq(skills.gitSha, gitSha) : sql`${skills.gitSha} IS NULL`,
        ),
      )
      .limit(1);

    const skillId = existing.length > 0 ? existing[0].id : ulid();

    if (existing.length === 0) {
      await tx.insert(skills).values({
        id: skillId,
        repoUrl,
        skillName: result.skill.name,
        gitSha: gitSha ?? null,
        description: result.skill.description,
        createdAt: now,
      });
    }

    // Insert scan record
    const scanId = ulid();
    await tx.insert(scans).values({
      id: scanId,
      skillId,
      score: result.riskScore.score,
      grade: result.riskScore.grade,
      summary: result.riskScore.summary,
      comboDetected: result.riskScore.comboDetected,
      findingCount: result.findings.length,
      scannerVersion: result.scannerVersion,
      scanDuration: result.scanDuration,
      scannedAt: result.scannedAt,
    });

    // Insert all findings
    if (result.findings.length > 0) {
      await tx.insert(findings).values(
        result.findings.map((f) => ({
          id: ulid(),
          scanId,
          analyzer: f.analyzer,
          findingId: f.id,
          severity: f.severity,
          title: f.title,
          description: f.description,
          evidence: f.evidence,
          file: f.file,
          line: f.line ?? null,
          recommendation: f.recommendation,
        })),
      );
    }

    return { skillId, scanId };
  });
}

// ─── List ─────────────────────────────────────────────

type SortKey =
  | "score"
  | "name"
  | "skillName"
  | "recent"
  | "scannedAt"
  | "grade"
  | "findingCount";

interface ListSkillsInput {
  search?: string;
  sort?: SortKey;
  dir?: "asc" | "desc";
  page?: number;
  perPage?: number;
  grade?: string;
}

interface SkillWithLatestScan {
  id: string;
  repoUrl: string;
  skillName: string;
  gitSha: string | null;
  description: string | null;
  createdAt: string;
  latestScan: Scan | null;
}

interface ListSkillsOutput {
  skills: SkillWithLatestScan[];
  total: number;
}

/**
 * List skills with their most recent scan. Supports search, grade
 * filtering, sorting, and pagination.
 *
 * When a grade filter is provided, all matching skills are fetched
 * in-memory so the total count and pagination reflect the filtered
 * set accurately.
 */
export async function listSkills(
  input: ListSkillsInput = {},
): Promise<ListSkillsOutput> {
  const {
    search,
    sort = "recent",
    dir = "desc",
    page = 1,
    perPage = 20,
    grade,
  } = input;

  // Build name/URL search where clause
  const searchWhere = search
    ? or(
        like(skills.skillName, `%${escapeLike(search)}%`),
        like(skills.repoUrl, `%${escapeLike(search)}%`),
      )
    : undefined;

  // Determine SQL ORDER BY (for fields that can be sorted at DB level)
  const nameOrRecentSort = ((): ReturnType<typeof asc> | ReturnType<typeof desc> => {
    if (sort === "name" || sort === "skillName") {
      return dir === "asc" ? asc(skills.skillName) : desc(skills.skillName);
    }
    // "recent" | "scannedAt" | anything else → created_at
    return dir === "asc" ? asc(skills.createdAt) : desc(skills.createdAt);
  })();

  // When grade filter is active, over-fetch all matching skills so we can
  // filter in-memory and return an accurate total + correct page slice.
  const needsInMemoryFilter = !!grade;
  const dbLimit = needsInMemoryFilter ? 10_000 : perPage;
  const dbOffset = needsInMemoryFilter ? 0 : (page - 1) * perPage;

  const skillRows = await db
    .select()
    .from(skills)
    .where(searchWhere)
    .orderBy(nameOrRecentSort)
    .limit(dbLimit)
    .offset(dbOffset);

  // Batch-fetch latest scan for all fetched skills (avoids N+1)
  const latestScanMap = new Map<string, Scan>();
  if (skillRows.length > 0) {
    const skillIds = skillRows.map((s) => s.id);
    const allScans = await db
      .select()
      .from(scans)
      .where(inArray(scans.skillId, skillIds))
      .orderBy(desc(scans.scannedAt));

    for (const scan of allScans) {
      if (!latestScanMap.has(scan.skillId)) {
        latestScanMap.set(scan.skillId, scan);
      }
    }
  }

  let result: SkillWithLatestScan[] = skillRows.map((skill) => ({
    ...skill,
    latestScan: latestScanMap.get(skill.id) ?? null,
  }));

  // Apply grade filter in-memory
  if (grade) {
    result = result.filter((s) => s.latestScan?.grade === grade);
  }

  // In-memory sort for scan-derived fields (score, grade, findingCount)
  if (sort === "score" || sort === "grade" || sort === "findingCount") {
    result.sort((a, b) => {
      const d = dir === "asc" ? 1 : -1;
      if (sort === "score") {
        return ((a.latestScan?.score ?? 0) - (b.latestScan?.score ?? 0)) * d;
      }
      if (sort === "findingCount") {
        return (
          ((a.latestScan?.findingCount ?? 0) -
            (b.latestScan?.findingCount ?? 0)) *
          d
        );
      }
      // grade: alphabetic
      return (
        (a.latestScan?.grade ?? "").localeCompare(
          b.latestScan?.grade ?? "",
        ) * d
      );
    });
  }

  // Total count
  let total: number;
  if (needsInMemoryFilter) {
    // Total is the post-filter count (already computed above)
    total = result.length;
    // Apply pagination in-memory
    result = result.slice((page - 1) * perPage, page * perPage);
  } else {
    // Total from DB (no grade filter, pagination already applied at DB level)
    const countResult = await db
      .select({ count: sql<number>`count(*)` })
      .from(skills)
      .where(searchWhere);
    total = countResult[0].count;
  }

  return { skills: result, total };
}

// ─── Get By ID ────────────────────────────────────────

interface SkillDetail {
  id: string;
  repoUrl: string;
  skillName: string;
  gitSha: string | null;
  description: string | null;
  createdAt: string;
  latestScan: Scan | null;
  findings: FindingRow[];
  scanHistory: Scan[];
}

/**
 * Get full details for a skill: metadata, latest scan with
 * all findings, and scan history. Runs three queries in parallel.
 */
export async function getSkillById(id: string): Promise<SkillDetail | null> {
  // Skill and scan history are independent — fetch in parallel
  const [skillRows, scanHistory] = await Promise.all([
    db.select().from(skills).where(eq(skills.id, id)).limit(1),
    db
      .select()
      .from(scans)
      .where(eq(scans.skillId, id))
      .orderBy(desc(scans.scannedAt)),
  ]);

  if (skillRows.length === 0) return null;

  const skill = skillRows[0];
  const latestScan = scanHistory[0] ?? null;

  // Findings depend on latestScan.id — must be sequential
  const findingRows = latestScan
    ? await db
        .select()
        .from(findings)
        .where(eq(findings.scanId, latestScan.id))
    : [];

  return {
    ...skill,
    latestScan,
    findings: findingRows,
    scanHistory,
  };
}

// ─── Lookup ───────────────────────────────────────────

/**
 * Look up a skill by repo URL and optional name. Returns the
 * latest scan if found.
 */
export async function lookupSkill(
  repoUrl: string,
  skillName?: string,
): Promise<SkillDetail | null> {
  const whereClause = skillName
    ? and(eq(skills.repoUrl, repoUrl), eq(skills.skillName, skillName))
    : eq(skills.repoUrl, repoUrl);

  const skillRows = await db
    .select()
    .from(skills)
    .where(whereClause)
    .orderBy(desc(skills.createdAt))
    .limit(1);

  if (skillRows.length === 0) return null;

  return getSkillById(skillRows[0].id);
}

/**
 * Return all skills stored for a given repo URL + git SHA.
 * Used by the scan API to skip re-cloning when we already have
 * results for this exact commit.
 */
export async function lookupSkillsByRepoAndSha(
  repoUrl: string,
  gitSha: string,
): Promise<SkillDetail[]> {
  const skillRows = await db
    .select()
    .from(skills)
    .where(and(eq(skills.repoUrl, repoUrl), eq(skills.gitSha, gitSha)));

  if (skillRows.length === 0) return [];

  const results = await Promise.all(skillRows.map((s) => getSkillById(s.id)));
  return results.filter((s): s is SkillDetail => s !== null);
}

// ─── Stats ────────────────────────────────────────────

interface DashboardStats {
  totalSkills: number;
  totalScans: number;
  avgScore: number;
  gradeDistribution: Record<string, number>;
}

/**
 * Aggregate statistics for the dashboard homepage.
 * All four queries run in parallel via Promise.all.
 */
export async function getStats(): Promise<DashboardStats> {
  const [skillCountRows, scanCountRows, avgRows, gradeRows] = await Promise.all(
    [
      db.select({ count: sql<number>`count(*)` }).from(skills),
      db.select({ count: sql<number>`count(*)` }).from(scans),
      db.select({ avg: sql<number>`coalesce(avg(score), 0)` }).from(scans),
      db
        .select({ grade: scans.grade, count: sql<number>`count(*)` })
        .from(scans)
        .groupBy(scans.grade),
    ],
  );

  const gradeDistribution: Record<string, number> = {
    A: 0,
    B: 0,
    C: 0,
    D: 0,
    F: 0,
  };
  for (const row of gradeRows) {
    gradeDistribution[row.grade] = row.count;
  }

  return {
    totalSkills: skillCountRows[0].count,
    totalScans: scanCountRows[0].count,
    avgScore: Math.round(avgRows[0].avg),
    gradeDistribution,
  };
}
