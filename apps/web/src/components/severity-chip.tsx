import { Badge } from "@/components/ui/badge";
import { cn, severityColor } from "@/lib/utils";

interface SeverityChipProps {
  severity: string;
  size?: "sm" | "md" | "lg";
  count?: number;
}

export function SeverityChip({ severity, size = "sm", count }: SeverityChipProps) {
  const colorClass = severityColor[severity] ?? "border-border bg-secondary text-secondary-foreground";

  return (
    <Badge
      variant="outline"
      className={cn(
        colorClass,
        size === "sm" && "text-xs px-1.5 py-0",
        size === "lg" && "text-sm px-3 py-1",
      )}
    >
      {severity}{count != null ? ` (${count})` : ""}
    </Badge>
  );
}
