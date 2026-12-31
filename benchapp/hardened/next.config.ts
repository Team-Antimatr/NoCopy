import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  productionBrowserSourceMaps: false,
  compiler: {
    reactRemoveProperties: {
      properties: [
        "^data-testid$",
        "^data-test$",
        "^data-cy$",
        "^data-qa$",
        "^data-pendo-id$",
        "^data-sentry-component$",
      ],
    },
  },
};

export default nextConfig;
