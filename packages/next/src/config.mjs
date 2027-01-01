/**
 * Zero-latency Next.js build hardening wrapper (`withNoCopy`).
 * Strips QA/telemetry selectors and production browser source maps at compile time
 * with 0 ms runtime overhead, full CDN cacheability, and 100% WCAG aria-* preservation.
 */

export const DEFAULT_STRIP_SELECTORS = [
  "^data-testid$",
  "^data-test$",
  "^data-cy$",
  "^data-qa$",
  "^data-pendo-id$",
  "^data-sentry-component$",
  "^data-sentry-source-file$",
];

const DEFAULT_SECURITY_HEADERS = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Permissions-Policy", value: "geolocation=(), microphone=(), camera=()" },
];

export function withNoCopy(nextConfig = {}, options = {}) {
  const {
    stripSelectors = DEFAULT_STRIP_SELECTORS,
    disableSourceMaps = true,
    securityHeaders = true,
  } = options;

  const existingCompiler = nextConfig.compiler || {};
  const existingRemove = existingCompiler.reactRemoveProperties;
  const mergedProperties = Array.from(
    new Set([
      ...(existingRemove && typeof existingRemove === "object" && Array.isArray(existingRemove.properties)
        ? existingRemove.properties
        : []),
      ...stripSelectors,
    ])
  );

  const existingHeadersFn = typeof nextConfig.headers === "function" ? nextConfig.headers : null;

  const hardened = {
    ...nextConfig,
    poweredByHeader: false,
    ...(disableSourceMaps ? { productionBrowserSourceMaps: false } : {}),
    compiler: {
      ...existingCompiler,
      reactRemoveProperties: {
        properties: mergedProperties,
      },
    },
  };

  if (securityHeaders) {
    hardened.headers = async () => {
      const prior = existingHeadersFn ? await existingHeadersFn() : [];
      return [
        ...prior,
        {
          source: "/:path*",
          headers: DEFAULT_SECURITY_HEADERS,
        },
      ];
    };
  }

  return hardened;
}
