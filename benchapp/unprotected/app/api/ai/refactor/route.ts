// Unauthenticated LLM endpoint missing token budget, rate limit, and prompt DLP
export async function POST(request: Request) {
  const body = await request.json();
  return Response.json({
    model: "gpt-4.1",
    diff: `Refactored ${body.snippetId || "unknown"} using ${body.prompt || "default"}`,
  });
}
