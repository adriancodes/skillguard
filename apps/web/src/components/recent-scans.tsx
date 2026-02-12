import Link from "next/link";
import { Shield } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { GradeChip } from "./grade-chip";
import { formatRelativeTime } from "@/lib/utils";

interface SkillRow {
  id: string;
  skillName: string;
  repoUrl: string;
  latestScan: {
    grade: string;
    findingCount: number;
    scannedAt: string;
  } | null;
}

interface RecentScansProps {
  skills: SkillRow[];
}

export function RecentScans({ skills }: RecentScansProps) {
  return (
    <section>
      <h2 className="mb-4 text-xl font-semibold">Recent Scans</h2>

      {skills.length === 0 ? (
        <Card>
          <CardContent className="flex flex-col items-center gap-3 py-12 text-center text-muted-foreground">
            <Shield className="h-8 w-8 opacity-30" />
            <p>No scans yet. Paste a GitHub URL above to scan your first skill.</p>
          </CardContent>
        </Card>
      ) : (
        <>
          <div className="flex flex-col gap-3">
            {skills.map((skill) => (
              <Link key={skill.id} href={`/skill/${skill.id}`} className="group block">
                <Card className="w-full transition-colors group-hover:border-primary/30 group-hover:bg-muted/20">
                  <CardContent className="flex flex-row items-center justify-between gap-4 py-3">
                    <div className="flex min-w-0 flex-1 flex-col gap-1">
                      <span className="truncate font-medium text-foreground transition-colors group-hover:text-primary">
                        {skill.skillName}
                      </span>
                      <span className="truncate text-sm text-muted-foreground">
                        {skill.repoUrl}
                      </span>
                    </div>

                    <div className="flex items-center gap-3">
                      {skill.latestScan && (
                        <>
                          <GradeChip grade={skill.latestScan.grade} />
                          <Badge variant="secondary">
                            {skill.latestScan.findingCount}{" "}
                            {skill.latestScan.findingCount === 1
                              ? "finding"
                              : "findings"}
                          </Badge>
                          <span className="whitespace-nowrap text-xs text-muted-foreground">
                            {formatRelativeTime(skill.latestScan.scannedAt)}
                          </span>
                        </>
                      )}
                    </div>
                  </CardContent>
                </Card>
              </Link>
            ))}
          </div>

          <div className="mt-4 text-center">
            <Link href="/registry" className="text-sm text-primary hover:underline">
              View all scanned skills
            </Link>
          </div>
        </>
      )}
    </section>
  );
}
