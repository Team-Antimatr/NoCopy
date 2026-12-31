// Unauthenticated sequential enumeration API (logged-off scraping surface)
export async function GET(_request: Request, context: { params: Promise<{ id: string }> }) {
  const { id } = await context.params;
  return Response.json({
    id,
    title: "Proprietary Architecture Pattern",
    plan: "pro",
    code: "export function secretEngine() { return 42; }",
  });
}
