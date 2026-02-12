import { Badge } from "@/components/ui/badge";
import { cn, gradeColor, gradeLabel } from "@/lib/utils";

interface GradeChipProps {
  grade: string;
  size?: "sm" | "md" | "lg";
}

export function GradeChip({ grade, size = "md" }: GradeChipProps) {
  const colorClass = gradeColor[grade] ?? "border-border bg-secondary text-secondary-foreground";
  const label = gradeLabel[grade] ?? "Unknown";

  return (
    <Badge
      variant="outline"
      className={cn(
        colorClass,
        size === "sm" && "text-xs px-1.5 py-0",
        size === "lg" && "text-sm px-3 py-1",
      )}
    >
      {grade} &mdash; {label}
    </Badge>
  );
}
