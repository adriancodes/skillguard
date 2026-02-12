import { Shield, BarChart3, TrendingUp } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { GradeBarChart } from "./grade-bar-chart";

interface StatsCardsProps {
  stats: {
    totalSkills: number;
    totalScans: number;
    avgScore: number;
    gradeDistribution: Record<string, number>;
  };
}

const GRADES = ["A", "B", "C", "D", "F"] as const;

const gradeBarColor: Record<string, string> = {
  A: "bg-green-500",
  B: "bg-green-500",
  C: "bg-amber-500",
  D: "bg-red-500",
  F: "bg-red-500",
};

export function StatsCards({ stats }: StatsCardsProps) {
  const maxGradeCount = Math.max(
    1,
    ...GRADES.map((g) => stats.gradeDistribution[g] ?? 0),
  );

  return (
    <div>
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {/* Skills Scanned */}
        <Card>
          <CardContent className="flex flex-col items-center gap-2 pt-6 text-center">
            <Shield className="h-5 w-5 text-muted-foreground" />
            <p className="text-sm text-muted-foreground">Skills Scanned</p>
            <p className="text-3xl font-bold">{stats.totalSkills}</p>
          </CardContent>
        </Card>

        {/* Total Scans */}
        <Card>
          <CardContent className="flex flex-col items-center gap-2 pt-6 text-center">
            <BarChart3 className="h-5 w-5 text-muted-foreground" />
            <p className="text-sm text-muted-foreground">Total Scans</p>
            <p className="text-3xl font-bold">{stats.totalScans}</p>
          </CardContent>
        </Card>

        {/* Average Score */}
        <Card>
          <CardContent className="flex flex-col items-center gap-2 pt-6 text-center">
            <TrendingUp className="h-5 w-5 text-muted-foreground" />
            <p className="text-sm text-muted-foreground">Average Score</p>
            <p className="text-3xl font-bold">
              {stats.avgScore.toFixed(0)}
              <span className="text-lg text-muted-foreground">/100</span>
            </p>
          </CardContent>
        </Card>

        {/* Grade Distribution */}
        <Card>
          <CardContent className="pt-6">
            <p className="mb-3 text-center text-sm text-muted-foreground">
              Grade Distribution
            </p>
            <div className="flex items-end justify-center gap-2">
              {GRADES.map((grade) => {
                const count = stats.gradeDistribution[grade] ?? 0;
                const heightPercent = (count / maxGradeCount) * 100;
                return (
                  <div key={grade} className="flex flex-col items-center gap-1">
                    <span className="text-xs text-muted-foreground">{count}</span>
                    <div
                      className={`w-6 rounded-t ${gradeBarColor[grade]}`}
                      style={{
                        height: `${Math.max(4, heightPercent * 0.4)}px`,
                      }}
                    />
                    <span className="text-xs font-semibold">{grade}</span>
                  </div>
                );
              })}
            </div>
          </CardContent>
        </Card>
      </div>

      {Object.keys(stats.gradeDistribution).length > 0 && (
        <div className="mt-4">
          <p className="mb-2 text-xs font-medium uppercase tracking-wide text-muted-foreground">
            Grade Distribution
          </p>
          <GradeBarChart distribution={stats.gradeDistribution} />
        </div>
      )}
    </div>
  );
}
