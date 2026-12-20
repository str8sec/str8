export const runtime = "nodejs";

export async function GET(): Promise<Response> {
  const publicSoarUrl = (process.env.PUBLIC_SOAR_URL || "").trim().replace(/\/$/, "");
  const publicEnrollUrl = (process.env.PUBLIC_ENROLL_URL || publicSoarUrl || "").trim().replace(/\/$/, "");

  return Response.json(
    {
      publicSoarUrl,
      publicEnrollUrl,
    },
    { headers: { "Cache-Control": "no-store" } },
  );
}
