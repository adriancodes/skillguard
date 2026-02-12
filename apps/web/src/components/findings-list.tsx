import type { FindingRow } from "@/lib/db/schema";
import { SeverityChip } from "./severity-chip";
import { FindingCard } from "./finding-card";

interface FindingsListProps {
  findings: FindingRow[];
}

const SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] as const;

export function FindingsList({ findings }: FindingsListProps) {
  const grouped = new Map<string, FindingRow[]>();

  for (const sev of SEVERITY_ORDER) {
    const items = findings.filter((f) => f.severity === sev);
    if (items.length > 0) {
      grouped.set(sev, items);
    }
  }

  // Catch any findings with unknown severity
  const knownSeverities = new Set<string>(SEVERITY_ORDER);
  const unknown = findings.filter((f) => !knownSeverities.has(f.severity));
  if (unknown.length > 0) {
    grouped.set("OTHER", unknown);
  }

  if (findings.length === 0) {
    return (
      <div className="rounded-lg border border-border p-8 text-center">
        <p className="text-lg font-medium text-green-600 dark:text-green-400">No findings detected</p>
        <p className="mt-1 text-sm text-muted-foreground">
          This skill passed all security checks.
        </p>
      </div>
    );
  }

  return (
    <div className="flex flex-col gap-6">
      {Array.from(grouped.entries()).map(([severity, items]) => (
        <section key={severity}>
          <div className="mb-3 flex items-center gap-2">
            <SeverityChip severity={severity} size="md" />
            <span className="text-sm text-muted-foreground">
              {items.length} {items.length === 1 ? "finding" : "findings"}
            </span>
          </div>
          <div className="flex flex-col gap-3">
            {items.map((finding) => (
              <FindingCard key={finding.id} finding={finding} />
            ))}
          </div>
        </section>
      ))}
    </div>
  );
}
