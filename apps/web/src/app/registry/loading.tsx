export default function RegistryLoading() {
  return (
    <div className="mx-auto max-w-6xl px-4 py-10" role="status" aria-label="Loading registry">
      <div className="mb-6 h-9 w-48 animate-pulse rounded-lg bg-muted" />

      {/* Search input skeleton */}
      <div className="mb-4 h-10 w-80 animate-pulse rounded-lg bg-muted/60" />

      {/* Table skeleton */}
      <div className="overflow-x-auto rounded-lg border border-border">
        <div className="w-full">
          {/* Header */}
          <div className="flex gap-4 border-b border-border bg-muted/50 px-4 py-3">
            {Array.from({ length: 6 }).map((_, i) => (
              <div
                key={i}
                className="h-5 flex-1 animate-pulse rounded bg-muted"
              />
            ))}
          </div>
          {/* Rows */}
          {Array.from({ length: 5 }).map((_, i) => (
            <div
              key={i}
              className="flex gap-4 border-b border-border/50 px-4 py-3"
            >
              {Array.from({ length: 6 }).map((_, j) => (
                <div
                  key={j}
                  className="h-5 flex-1 animate-pulse rounded bg-muted/60"
                />
              ))}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
