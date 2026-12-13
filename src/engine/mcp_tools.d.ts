export const MCP_PROTOCOL_VERSION: string;
export const SUPPORTED_PROTOCOL_VERSIONS: Set<string>;
export const FREE_PREVIEW_MCP_TOOL: string;
export const CATALOG_CAPABILITIES_MCP_TOOL: string;
export const MCP_SERVER_INSTRUCTIONS: string;

export interface McpToolDefinition {
  name: string;
  description: string;
  annotations: {
    title: string;
    readOnlyHint: boolean;
    destructiveHint: boolean;
    idempotentHint: boolean;
    openWorldHint: boolean;
  };
  inputSchema: Record<string, unknown>;
}

export function getMcpToolDefinitions(): McpToolDefinition[];
export function isKnownMcpTool(toolName: string): boolean;
export function buildCapabilitiesCatalog(opts?: {
  category?: string;
  maxPriceUsd?: number | null;
  includeSchemas?: boolean;
}): Record<string, unknown>;
export function executeMcpTool(
  toolName: string,
  args?: Record<string, unknown>
): Promise<unknown>;
