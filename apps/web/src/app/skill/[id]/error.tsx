"use client";

import { useEffect } from "react";
import Link from "next/link";
import { AlertTriangle } from "lucide-react";
import { Button } from "@/components/ui/button";

export default function SkillDetailError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    console.error("Skill detail error:", error);
  }, [error]);

  return (
    <div className="mx-auto flex max-w-md flex-col items-center gap-6 px-4 py-20 text-center">
      <AlertTriangle className="h-12 w-12 text-destructive" />
      <h2 className="text-2xl font-bold">Failed to load skill report</h2>
      <p className="text-muted-foreground">
        We couldn&apos;t load this skill&apos;s scan report. The skill may have
        been removed or there was a server error.
      </p>
      {error.digest && (
        <p className="text-xs text-muted-foreground/70">Error ID: {error.digest}</p>
      )}
      <div className="flex gap-3">
        <Button variant="default" onClick={reset}>
          Try again
        </Button>
        <Link href="/registry">
          <Button variant="secondary">Browse Registry</Button>
        </Link>
      </div>
    </div>
  );
}
