"use client";

import { Line, LineChart, ResponsiveContainer, Tooltip } from "recharts";
import type { Scan } from "@/lib/db/schema";

interface ScoreSparklineProps {
  scans: Scan[];
}

export function ScoreSparkline({ scans }: ScoreSparklineProps) {
  // Oldest first so the line reads left-to-right chronologically
  const data = [...scans].reverse().map((scan) => ({
    score: scan.score,
    date: new Date(scan.scannedAt).toLocaleDateString(),
  }));

  return (
    <ResponsiveContainer width="100%" height={40}>
      <LineChart data={data}>
        <Tooltip
          contentStyle={{ fontSize: 11 }}
          formatter={(v: number) => [`${v}`, "Score"]}
          labelFormatter={(label: string) => label}
        />
        <Line
          type="monotone"
          dataKey="score"
          stroke="hsl(var(--primary))"
          strokeWidth={1.5}
          dot={false}
          activeDot={{ r: 3 }}
        />
      </LineChart>
    </ResponsiveContainer>
  );
}
