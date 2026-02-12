interface ScoreGaugeProps {
  score: number;
  grade: string;
}

const gradeStrokeColor: Record<string, string> = {
  A: "#22c55e",
  B: "#22c55e",
  C: "#f59e0b",
  D: "#ef4444",
  F: "#ef4444",
};

export function ScoreGauge({ score, grade }: ScoreGaugeProps) {
  const strokeColor = gradeStrokeColor[grade] ?? "#889096";

  // SVG arc parameters
  const size = 120;
  const strokeWidth = 10;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const clampedScore = Math.max(0, Math.min(100, score));
  const dashOffset = circumference - (clampedScore / 100) * circumference;

  return (
    <div className="inline-flex flex-col items-center">
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${size} ${size}`}
        className="-rotate-90"
      >
        {/* Background circle */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="currentColor"
          strokeWidth={strokeWidth}
          className="text-muted"
        />
        {/* Score arc — animates from empty to final value via CSS */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={strokeColor}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={circumference}
          className="gauge-arc"
          style={
            {
              "--gauge-circumference": circumference,
              "--gauge-dashoffset": dashOffset,
            } as React.CSSProperties
          }
        />
      </svg>
      {/* Centered text overlay */}
      <div
        className="flex flex-col items-center justify-center"
        style={{
          marginTop: -size * 0.65,
          height: size * 0.5,
        }}
      >
        <span className="text-2xl font-bold">{clampedScore}</span>
        <span
          className="text-sm font-semibold"
          style={{ color: strokeColor }}
        >
          {grade}
        </span>
      </div>
    </div>
  );
}
