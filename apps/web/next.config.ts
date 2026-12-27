import type { NextConfig } from 'next';

const nextConfig: NextConfig = {
  ...(process.env.NEXT_STATIC_EXPORT === '1'
    ? { output: 'export', images: { unoptimized: true } }
    : {}),
  productionBrowserSourceMaps: false,
  poweredByHeader: false,
  transpilePackages: ['@aegis/shared'],
};

export default nextConfig;
