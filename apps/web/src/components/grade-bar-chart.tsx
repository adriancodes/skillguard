"use client";

import { Bar, BarChart, XAxis, YAxis, Cell } from "recharts";
import {
  ChartContainer,
  ChartTooltip,
  ChartTooltipContent,
} from "@/components/ui/chart";
import type { ChartConfig } from "@/components/ui/chart";

const GRADE_COLORS: Record<string, string> = {
  A: "#44cc11",
  B: "#97CA00",
  C: "#dfb317",
  D: "#fe7d37",
  F: "#e05d44",
};

interface GradeBarChartProps {
  distribution: Record<string, number>;
}

export function GradeBarChart({ distribution }: GradeBarChartProps) {
  const data = ["A", "B", "C", "D", "F"].map((grade) => ({
    grade,
    count: distribution[grade] ?? 0,
  }));

  const config: ChartConfig = Object.fromEntries(
    Object.entries(GRADE_COLORS).map(([grade, color]) => [
      grade,
      { label: `Grade ${grade}`, color },
    ])
  );

  return (
    <ChartContainer config={config} className="h-[120px] w-full">
      <BarChart data={data} margin={{ top: 4, right: 4, bottom: 4, left: 4 }}>
        <XAxis
          dataKey="grade"
          axisLine={false}
          tickLine={false}
          tick={{ fontSize: 12 }}
        />
        <YAxis hide />
        <ChartTooltip content={<ChartTooltipContent />} />
        <Bar dataKey="count" radius={[4, 4, 0, 0]}>
          {data.map(({ grade }) => (
            <Cell key={grade} fill={GRADE_COLORS[grade] ?? "#9f9f9f"} />
          ))}
        </Bar>
      </BarChart>
    </ChartContainer>
  );
}
