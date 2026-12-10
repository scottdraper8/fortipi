export const customSchemaIds = {
  toolInput: "https://fortipi.dev/internal/worker/tool-input.schema.json",
  toolContext: "https://fortipi.dev/internal/worker/tool-context.schema.json",
  treeInput: "https://fortipi.dev/internal/worker/tree-input.schema.json",
  executorWorkspaceAccess:
    "https://fortipi.dev/internal/worker/executor-workspace-access.schema.json",
} as const;

export const toolParameters = {
  type: "object",
  additionalProperties: false,
  properties: {
    tool: { type: "string", enum: ["shell", "javascript"], minLength: 1, maxLength: 128 },
    arguments: {
      type: "object",
      additionalProperties: true,
      properties: {
        command: { type: "string", maxLength: 65536 },
        source: { type: "string", maxLength: 65536 },
        input: {},
      },
    },
    workspaceId: { type: "string", minLength: 1, maxLength: 128 },
    baseRevision: { type: "string", minLength: 1, maxLength: 128 },
    target: {
      oneOf: [
        {
          type: "object",
          additionalProperties: false,
          properties: {
            kind: { const: "executor" },
            executorId: { type: "string" },
            generation: { type: "integer", minimum: 1 },
          },
          required: ["kind", "executorId", "generation"],
        },
        {
          type: "object",
          additionalProperties: false,
          properties: {
            kind: { const: "backend" },
            backendId: { type: "string" },
            generation: { type: "integer", minimum: 1 },
          },
          required: ["kind", "backendId", "generation"],
        },
      ],
    },
    capabilities: { type: "array", items: { type: "string" }, maxItems: 100 },
  },
  required: ["tool", "arguments", "workspaceId", "baseRevision", "capabilities"],
} as const;

export const toolContextParameters = {
  type: "object",
  additionalProperties: false,
  properties: {
    tool: toolParameters.properties.tool,
    capabilities: toolParameters.properties.capabilities,
    workspaceId: toolParameters.properties.workspaceId,
    pageToken: { type: "string", maxLength: 1024 },
    executorPageToken: { type: "string", maxLength: 1024 },
    limit: { type: "integer", minimum: 1, maximum: 100 },
    target: toolParameters.properties.target,
  },
  required: ["tool", "capabilities"],
} as const;

export const treeParameters = {
  type: "object",
  additionalProperties: false,
  properties: {
    action: {
      type: "string",
      enum: ["launch", "queue", "steer", "status", "interrupt", "close", "reply"],
    },
    nodeId: { type: "string", maxLength: 128 },
    content: { type: "string", maxLength: 65536 },
    pendingRequestId: { type: "string", maxLength: 128 },
    expectedVersion: { type: "integer", minimum: 0, maximum: Number.MAX_SAFE_INTEGER },
    reply: { type: "string", enum: ["approve", "reject", "resume", "next-submit"] },
    title: { type: "string", maxLength: 256 },
  },
  required: ["action"],
} as const;

export const executorWorkspaceAccessSchema = {
  type: "object",
  additionalProperties: false,
  required: ["assignment", "lease"],
  properties: {
    assignment: {
      $ref: "https://fortipi.dev/schemas/1.0.0/executor-messages.schema.json#/$defs/Assignment",
    },
    lease: {
      $ref: "https://fortipi.dev/schemas/1.0.0/workspaces.schema.json#/$defs/Lease",
    },
  },
} as const;
