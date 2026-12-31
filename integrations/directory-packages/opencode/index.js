// OpenCode plugin entry point for a4sx Mesh.
// Pairs with opencode.json (mcp.servers.a4sx-mesh) and skills/a4sx-mesh/SKILL.md.

export const pluginMetadata = Object.freeze({
  id: "a4sx-mesh",
  name: "a4sx Mesh",
  version: "0.1.0",
  mcpServer: {
    type: "local",
    command: ["a4sx", "mcp-plugin", "mcp", "--harness", "opencode"],
  },
});

export default {
  id: pluginMetadata.id,
  name: pluginMetadata.name,
  version: pluginMetadata.version,
  async setup() {
    return {
      mcp: {
        servers: {
          "a4sx-mesh": {
            type: "local",
            command: ["a4sx", "mcp-plugin", "mcp", "--harness", "opencode"],
            enabled: true,
          },
        },
      },
    };
  },
};
