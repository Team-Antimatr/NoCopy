import type { NextConfig } from "next";

// Intentionally insecure baseline for NoCopy BenchApp before/after audits
const nextConfig: NextConfig = {
  productionBrowserSourceMaps: true,
};

export default nextConfig;
