export const SERVER_NAME: string;
export const SERVER_VERSION: string;
export const PUBLISHER_NAME: string;
export const PUBLISHER_FULL: string;
export const SUPPORT_EMAIL: string;
export const HOMEPAGE_URL: string;
export const REPO_URL: string;
export const BASE_MAINNET_CAIP2: string;
export const BASE_USDC_CONTRACT: string;
export const BASE_RECIPIENT_EIP55: string;

export const MCPIZE_PAID_TOOLS: Record<
  string,
  { priceUsdc: string; priceUsd: number; description: string }
>;
export const CAPABILITY_CATALOG: Record<string, Record<string, unknown>>;
export function getMcpizeBillingInfo(): Record<string, unknown>;
