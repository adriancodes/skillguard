import { CheckCircle2 } from "lucide-react";
import { Card, CardHeader, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { ScoreGauge } from "./score-gauge";
import { GradeChip } from "./grade-chip";
import { SeverityChip } from "./severity-chip";
import { FindingsList } from "./findings-list";
import { RescanButton } from "./rescan-button";
import { ShareButton } from "./share-button";
import { CopyButton } from "./copy-button";
import { ScoreSparkline } from "./score-sparkline";
import {
  gradeLabel,
  formatDuration,
  formatRelativeTime,
} from "@/lib/utils";
import type { Scan, FindingRow } from "@/lib/db/schema";

const BASE_URL =
  process.env.NEXT_PUBLIC_BASE_URL ?? "https://skillguard.dev";

interface SkillDetailViewProps {
  id: string;
  skill: {
    skillName: string;
    repoUrl: string;
    gitSha: string | null;
    description: string | null;
  };
  latestScan: Scan | null;
  findings: FindingRow[];
  scanHistory: Scan[];
}

export function SkillDetailView({
  id,
  skill,
  latestScan,
  findings,
  scanHistory,
}: SkillDetailViewProps) {
  // Count findings by severity
  const severityCounts: Record<string, number> = {};
  for (const finding of findings) {
    severityCounts[finding.severity] =
      (severityCounts[finding.severity] ?? 0) + 1;
  }

  const badgeUrl = `${BASE_URL}/api/badge/${id}`;
  const skillUrl = `${BASE_URL}/skill/${id}`;
  const markdownEmbed = `[![SkillGuard](${badgeUrl})](${skillUrl})`;
  const htmlEmbed = `<a href="${skillUrl}"><img src="${badgeUrl}" alt="SkillGuard Security Grade"/></a>`;

  return (
    <>
      {/* Header */}
      <section className="mb-8">
        <div className="mb-3 flex flex-wrap items-start justify-between gap-3">
          <h1 className="text-3xl font-bold">{skill.skillName}</h1>
          <div className="flex flex-wrap gap-2">
            <ShareButton />
            <RescanButton repoUrl={skill.repoUrl} />
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-3 text-sm text-muted-foreground">
          <a
            href={skill.repoUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 text-sm text-primary hover:underline"
          >
            {skill.repoUrl}
            <svg aria-hidden="true" className="h-3.5 w-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={2}>
              <path strokeLinecap="round" strokeLinejoin="round" d="M10 6H6a2 2 0 00-2 2v10a2 2 0 002 2h10a2 2 0 002-2v-4M14 4h6m0 0v6m0-6L10 14" />
            </svg>
          </a>
          {skill.gitSha && (
            <a
              href={`${skill.repoUrl}/commit/${skill.gitSha}`}
              target="_blank"
              rel="noopener noreferrer"
              title={`View commit ${skill.gitSha}`}
            >
              <Badge
                variant="secondary"
                className="font-mono hover:bg-muted/80"
              >
                {skill.gitSha.slice(0, 7)}
              </Badge>
            </a>
          )}
        </div>
        {skill.description && (
          <p className="mt-3 text-muted-foreground">{skill.description}</p>
        )}
      </section>

      {/* Score + Grade */}
      {latestScan && (
        <>
          {/* Grade A celebration */}
          {latestScan.grade === "A" && (
            <section className="mb-8">
              <Card className="border-green-500/40 bg-green-500/10">
                <CardContent className="flex items-center gap-3 py-4">
                  <CheckCircle2 className="h-6 w-6 shrink-0 text-green-600 dark:text-green-400" />
                  <div>
                    <p className="font-semibold text-green-700 dark:text-green-400">
                      Clean Bill of Health
                    </p>
                    <p className="text-sm text-green-600/80 dark:text-green-500">
                      This skill passed all security checks with no malicious
                      patterns detected.
                    </p>
                  </div>
                </CardContent>
              </Card>
            </section>
          )}

          <section className="mb-8">
            <Card>
              <CardContent className="flex flex-col items-center gap-6 py-8 sm:flex-row sm:justify-center">
                <ScoreGauge score={latestScan.score} grade={latestScan.grade} />
                <div className="text-center sm:text-left">
                  <div className="mb-2 flex items-center gap-3">
                    <GradeChip grade={latestScan.grade} size="lg" />
                    <span className="text-lg font-medium text-foreground/80">
                      {gradeLabel[latestScan.grade] ?? latestScan.grade}
                    </span>
                  </div>
                  <p className="max-w-md text-sm text-muted-foreground">
                    {latestScan.summary}
                  </p>
                </div>
              </CardContent>
            </Card>
          </section>

          {/* Combo Warning Banner */}
          {latestScan.comboDetected && (
            <section className="mb-8">
              <Card className="border-amber-500 bg-amber-50 dark:bg-amber-950/30">
                <CardContent className="flex flex-row items-center gap-3 py-3">
                  <span className="text-lg text-amber-600">⚠</span>
                  <div>
                    <p className="font-semibold text-amber-700 dark:text-amber-400">
                      Multi-Vector Attack Detected
                    </p>
                    <p className="text-sm text-amber-600 dark:text-amber-500">
                      This skill combines multiple attack vectors, which
                      increases the overall risk score. The combination of
                      techniques suggests coordinated malicious intent.
                    </p>
                  </div>
                </CardContent>
              </Card>
            </section>
          )}

          {/* Severity Breakdown */}
          {Object.keys(severityCounts).length > 0 && (
            <section className="mb-8">
              <h2 className="mb-3 text-lg font-semibold">
                Severity Breakdown
              </h2>
              <div className="flex flex-wrap gap-3">
                {["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map(
                  (severity) =>
                    severityCounts[severity] ? (
                      <SeverityChip
                        key={severity}
                        severity={severity}
                        count={severityCounts[severity]}
                      />
                    ) : null,
                )}
              </div>
            </section>
          )}

          {/* Findings */}
          <section className="mb-8">
            <h2 className="mb-3 text-lg font-semibold">
              Findings ({findings.length})
            </h2>
            {findings.length > 0 ? (
              <FindingsList findings={findings} />
            ) : (
              <Card>
                <CardContent className="py-6 text-center text-muted-foreground">
                  No security findings detected. This skill looks clean.
                </CardContent>
              </Card>
            )}
          </section>

          {/* Scan Info Footer */}
          <section className="mb-8">
            <Card>
              <CardHeader className="pb-0">
                <h3 className="text-sm font-semibold text-muted-foreground">
                  Scan Information
                </h3>
              </CardHeader>
              <CardContent className="pt-3">
                <div className="grid grid-cols-2 gap-x-6 gap-y-2 text-sm sm:grid-cols-4">
                  <div>
                    <span className="text-muted-foreground">Scanner</span>
                    <p className="font-mono text-xs">
                      v{latestScan.scannerVersion}
                    </p>
                  </div>
                  {latestScan.scanDuration != null && (
                    <div>
                      <span className="text-muted-foreground">Duration</span>
                      <p>{formatDuration(latestScan.scanDuration)}</p>
                    </div>
                  )}
                  <div>
                    <span className="text-muted-foreground">Scanned</span>
                    <p>{formatRelativeTime(latestScan.scannedAt)}</p>
                  </div>
                  <div>
                    <span className="text-muted-foreground">Scan ID</span>
                    <p className="truncate font-mono text-xs">
                      {latestScan.id}
                    </p>
                  </div>
                </div>
              </CardContent>
            </Card>
          </section>

          {/* Badge Embed */}
          <section className="mb-8">
            <h2 className="mb-3 text-lg font-semibold">Add a Badge</h2>
            <Card>
              <CardContent className="flex flex-col gap-4 pt-5">
                {/* Badge preview */}
                <div>
                  {/* eslint-disable-next-line @next/next/no-img-element */}
                  <img
                    src={`/api/badge/${id}`}
                    alt={`SkillGuard Grade ${latestScan.grade}`}
                    className="h-5"
                  />
                </div>

                {/* Markdown */}
                <div>
                  <p className="mb-1.5 text-xs font-medium text-muted-foreground">
                    Markdown
                  </p>
                  <div className="flex items-center gap-2 rounded-md bg-muted px-3 py-2">
                    <code className="flex-1 overflow-x-auto text-xs font-mono">
                      {markdownEmbed}
                    </code>
                    <CopyButton text={markdownEmbed} />
                  </div>
                </div>

                {/* HTML */}
                <div>
                  <p className="mb-1.5 text-xs font-medium text-muted-foreground">
                    HTML
                  </p>
                  <div className="flex items-center gap-2 rounded-md bg-muted px-3 py-2">
                    <code className="flex-1 overflow-x-auto text-xs font-mono">
                      {htmlEmbed}
                    </code>
                    <CopyButton text={htmlEmbed} />
                  </div>
                </div>
              </CardContent>
            </Card>
          </section>
        </>
      )}

      {/* Previous Scans History */}
      {scanHistory.length > 1 && (
        <section>
          <h2 className="mb-3 text-lg font-semibold">Previous Scans</h2>
          <div className="mb-3">
            <ScoreSparkline scans={scanHistory} />
          </div>
          <Card>
            <CardContent className="p-0">
              <div className="divide-y divide-border">
                {scanHistory.slice(1).map((scan) => (
                  <div
                    key={scan.id}
                    className="flex items-center justify-between px-4 py-3"
                  >
                    <div className="flex items-center gap-3">
                      <GradeChip grade={scan.grade} size="sm" />
                      <span className="text-sm">
                        Score: {scan.score}/100
                      </span>
                      <Badge variant="secondary">
                        {scan.findingCount}{" "}
                        {scan.findingCount === 1 ? "finding" : "findings"}
                      </Badge>
                    </div>
                    <span className="text-xs text-muted-foreground">
                      {formatRelativeTime(scan.scannedAt)}
                    </span>
                  </div>
                ))}
              </div>
            </CardContent>
          </Card>
        </section>
      )}
    </>
  );
}
