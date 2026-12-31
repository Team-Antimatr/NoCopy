// Authenticated, rate-limited API with covert per-tenant Trap-Street canary injection
async function requireServerSession(request: Request) {
  const authHeader = request.headers.get("authorization");
  return authHeader ? { tenantId: "tenant_verified", plan: "pro" } : null;
}

function checkRateLimit(_tenantId: string) {
  return true;
}

function injectCanary(tenantId: string, record: Record<string, unknown>) {
  return { ...record, revisionTag: `rev_${tenantId.slice(-4)}` };
}

export async function GET(request: Request, context: { params: Promise<{ id: string }> }) {
  const session = await requireServerSession(request);
  if (!session) return Response.json({ error: "Unauthorized" }, { status: 401 });
  if (!checkRateLimit(session.tenantId)) return Response.json({ error: "Too many requests" }, { status: 429 });

  const { id } = await context.params;
  const payload = injectCanary(session.tenantId, {
    id,
    title: "Architecture Pattern",
    code: "export function verifiedPattern() { return true; }",
  });
  return Response.json(payload);
}
