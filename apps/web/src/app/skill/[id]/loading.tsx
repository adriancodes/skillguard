export default function SkillDetailLoading() {
  return (
    <div className="mx-auto max-w-4xl px-4 py-10" role="status" aria-label="Loading skill report">
      {/* Header skeleton */}
      <div className="mb-8 flex flex-col gap-4">
        <div className="h-8 w-64 animate-pulse rounded-lg bg-muted" />
        <div className="h-5 w-96 animate-pulse rounded-lg bg-muted/60" />
      </div>

      {/* Score + grade skeleton */}
      <div className="mb-8 flex items-center gap-6">
        <div className="h-24 w-24 animate-pulse rounded-full bg-muted" />
        <div className="flex flex-col gap-2">
          <div className="h-6 w-32 animate-pulse rounded-lg bg-muted" />
          <div className="h-4 w-48 animate-pulse rounded-lg bg-muted/60" />
        </div>
      </div>

      {/* Findings skeleton */}
      <div className="flex flex-col gap-4">
        {Array.from({ length: 3 }).map((_, i) => (
          <div
            key={i}
            className="h-32 animate-pulse rounded-xl bg-muted/60"
          />
        ))}
      </div>
    </div>
  );
}
