import { ImageResponse } from "next/og";

export const runtime = "edge";
export const alt = "SkillGuard — AI Skill Security Scanner";
export const size = { width: 1200, height: 630 };
export const contentType = "image/png";

export default function OpenGraphImage() {
  return new ImageResponse(
    (
      <div
        style={{
          height: "100%",
          width: "100%",
          display: "flex",
          flexDirection: "column",
          alignItems: "center",
          justifyContent: "center",
          backgroundColor: "#0a0a0a",
          padding: "80px",
        }}
      >
        <svg
          width="88"
          height="88"
          viewBox="0 0 24 24"
          fill="none"
          stroke="#3b82f6"
          stroke-width="1.5"
          stroke-linecap="round"
          stroke-linejoin="round"
          style={{ marginBottom: "32px" }}
        >
          <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
        </svg>

        <div
          style={{
            fontSize: "80px",
            fontWeight: "700",
            color: "#ffffff",
            marginBottom: "20px",
            letterSpacing: "-3px",
          }}
        >
          SkillGuard
        </div>

        <div
          style={{
            fontSize: "30px",
            color: "#94a3b8",
            textAlign: "center",
            maxWidth: "700px",
            lineHeight: "1.4",
          }}
        >
          AI Skill Security Scanner
        </div>

        <div
          style={{
            marginTop: "48px",
            display: "flex",
            gap: "24px",
          }}
        >
          {["Prompt Injection", "Data Exfiltration", "Supply Chain"].map(
            (label) => (
              <div
                key={label}
                style={{
                  padding: "8px 20px",
                  borderRadius: "999px",
                  border: "1px solid #1e3a5f",
                  backgroundColor: "#0f2744",
                  color: "#60a5fa",
                  fontSize: "18px",
                }}
              >
                {label}
              </div>
            ),
          )}
        </div>
      </div>
    ),
    { ...size },
  );
}
