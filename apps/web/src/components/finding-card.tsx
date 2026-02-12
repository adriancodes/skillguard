import Link from "next/link";
import { Card, CardHeader, CardContent, CardFooter } from "@/components/ui/card";
import type { FindingRow } from "@/lib/db/schema";
import { SeverityChip } from "./severity-chip";

interface FindingCardProps {
  finding: FindingRow;
}

export function FindingCard({ finding }: FindingCardProps) {
  const fileRef = finding.line
    ? `${finding.file}:${finding.line}`
    : finding.file;

  return (
    <Card>
      <CardHeader className="flex flex-row items-center gap-2 pb-3">
        <SeverityChip severity={finding.severity} />
        <span className="font-semibold">{finding.title}</span>
      </CardHeader>

      <CardContent className="flex flex-col gap-3 pt-0">
        <p className="text-sm text-foreground/80">{finding.description}</p>

        {finding.evidence && (
          <pre className="overflow-x-auto rounded-md bg-zinc-950 px-4 py-3 text-xs font-mono leading-relaxed text-zinc-100 dark:bg-zinc-900">
            <code>{finding.evidence}</code>
          </pre>
        )}

        <p className="text-xs text-muted-foreground">
          <span className="font-medium">File:</span>{" "}
          <code className="rounded bg-muted px-1 py-0.5">{fileRef}</code>
          {finding.analyzer && (
            <>
              {" "}
              <span className="font-medium">Analyzer:</span>{" "}
              <Link
                href={`/about#${finding.analyzer}`}
                className="rounded bg-muted px-1 py-0.5 font-mono hover:bg-muted/70 hover:underline"
              >
                {finding.analyzer}
              </Link>
            </>
          )}
        </p>
      </CardContent>

      <CardFooter className="pt-0">
        <p className="text-sm text-muted-foreground">
          <span className="font-medium">Recommendation:</span>{" "}
          {finding.recommendation}
        </p>
      </CardFooter>
    </Card>
  );
}
