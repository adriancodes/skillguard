/**
 * Drizzle ORM schema for the SkillGuard dashboard database.
 *
 * Three tables:
 * - skills: Unique skills identified by repo URL + name + git SHA
 * - scans: Individual scan runs against a skill
 * - findings: Security findings from a scan
 */

import { sqliteTable, text, integer, uniqueIndex, index } from "drizzle-orm/sqlite-core";

export const skills = sqliteTable(
  "skills",
  {
    id: text("id").primaryKey(),
    repoUrl: text("repo_url").notNull(),
    skillName: text("skill_name").notNull(),
    gitSha: text("git_sha"),
    version: text("version"),
    description: text("description").default(""),
    createdAt: text("created_at").notNull(),
  },
  (table) => [
    uniqueIndex("idx_skills_repo_name_sha").on(
      table.repoUrl,
      table.skillName,
      table.gitSha,
    ),
    index("idx_skills_repo").on(table.repoUrl, table.skillName),
  ],
);

export const scans = sqliteTable(
  "scans",
  {
    id: text("id").primaryKey(),
    skillId: text("skill_id")
      .notNull()
      .references(() => skills.id),
    score: integer("score").notNull(),
    grade: text("grade").notNull(),
    summary: text("summary").notNull(),
    comboDetected: integer("combo_detected", { mode: "boolean" }).default(
      false,
    ),
    findingCount: integer("finding_count").notNull(),
    scannerVersion: text("scanner_version").notNull(),
    scanDuration: integer("scan_duration"),
    scannedAt: text("scanned_at").notNull(),
  },
  (table) => [index("idx_scans_skill").on(table.skillId)],
);

export const findings = sqliteTable(
  "findings",
  {
    id: text("id").primaryKey(),
    scanId: text("scan_id")
      .notNull()
      .references(() => scans.id),
    analyzer: text("analyzer").notNull(),
    findingId: text("finding_id").notNull(),
    severity: text("severity").notNull(),
    title: text("title").notNull(),
    description: text("description").notNull(),
    evidence: text("evidence").default(""),
    file: text("file").notNull(),
    line: integer("line"),
    recommendation: text("recommendation").notNull(),
  },
  (table) => [
    index("idx_findings_scan").on(table.scanId),
    index("idx_findings_severity").on(table.severity),
  ],
);

// ─── Type Exports ─────────────────────────────────────

export type Skill = typeof skills.$inferSelect;
export type NewSkill = typeof skills.$inferInsert;
export type Scan = typeof scans.$inferSelect;
export type NewScan = typeof scans.$inferInsert;
export type FindingRow = typeof findings.$inferSelect;
export type NewFinding = typeof findings.$inferInsert;
