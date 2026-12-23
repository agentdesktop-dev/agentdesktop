import {
  emptyUsageTotals,
  type UsageBucket,
  type UsageGroup,
  type UsageTotals,
} from "@agentdesktop/ui";

import type {
  AuditEvent,
  ControllerSettings,
  DaemonConfigDocument,
  Device,
  DeviceDetail,
  Overview,
  UsageReport,
} from "../types";

const now = Math.floor(Date.now() / 1000);

export const macDevice: Device = {
  id: "device-mac-12345678",
  hostname: "dev-mac",
  os: "macos",
  architecture: "arm64",
  agent_version: "0.1.0",
  created_at: now - 86400 * 14,
  last_seen_at: now - 12,
  enrolled_by_issuer: "https://issuer.example",
  enrolled_by_subject: "developer@example.com",
  enrolled_by_name: "developer@example.com",
  enrollment_token_issuer: null,
  labels: { department: "Engineering", ring: "pilot" },
  daemon_config_name: "engineering-next",
  config_revision: 4,
  config_state: 1,
  config_error: null,
  config_updated_at: now - 45,
  discovery_count: 2,
  installed_tools: ["vscode", "claude-code", "codex"],
};

export const linuxDevice: Device = {
  ...macDevice,
  id: "device-linux-87654321",
  hostname: "build-linux",
  os: "linux",
  architecture: "x86_64",
  // Enrolled with an identity that carries no readable name: the row must still render.
  enrolled_by_name: null,
  labels: {},
  daemon_config_name: null,
  last_seen_at: null,
  config_revision: null,
  config_state: null,
  config_updated_at: null,
  installed_tools: ["opencode"],
};

export const failedDevice: Device = {
  ...macDevice,
  id: "device-failed-13572468",
  hostname: "design-windows",
  os: "windows",
  architecture: "x86_64",
  config_state: 2,
  config_error: "The managed configuration contains an unsupported key.",
};

export const genericNameDevice: Device = {
  ...macDevice,
  id: "device-generic-24681357",
  hostname: "Mac.lan",
  enrolled_by_subject: "00u-generic",
  enrolled_by_name: "sam.okafor@example.com",
};

// Enrolled by a device management system with an enrollment token: no user.
export const tokenDevice: Device = {
  ...macDevice,
  id: "device-token-11223344",
  hostname: "kiosk-01",
  enrolled_by_issuer: "",
  enrolled_by_subject: "",
  enrolled_by_name: null,
  enrollment_token_issuer: "jamf",
  enrollment_token_id: "batch-2026-11",
};

// The device's local policy (daemon.controllerLimits) refused the controller's
// configuration.
export const rejectedDevice: Device = {
  ...macDevice,
  id: "device-rejected-97531864",
  hostname: "limits-device",
  os: "linux",
  architecture: "x86_64",
  enrolled_by_subject: "ops-00u",
  enrolled_by_name: "ops@example.com",
  config_state: 3,
  config_error:
    "configuration is outside the local limits: llmGateway.url origin https://other.example.com is not in daemon.controllerLimits.allowedGatewayOrigins",
};

export const devices = [
  macDevice,
  linuxDevice,
  failedDevice,
  rejectedDevice,
  genericNameDevice,
];

/** A deterministic fleet large enough to need filters. */
export function largeFleet(size: number): Device[] {
  const now = Math.floor(Date.now() / 1000);
  let seed = 7;
  const next = () => {
    seed = (seed * 16807) % 2147483647;
    return seed / 2147483647;
  };
  const pick = <T>(weighted: Array<[T, number]>) => {
    let roll = next();
    for (const [value, weight] of weighted) {
      roll -= weight;
      if (roll <= 0) return value;
    }
    return weighted[weighted.length - 1][0];
  };
  const tools = [
    "claude-code",
    "claude-desktop",
    "cursor",
    "codex",
    "vscode",
    "copilot-cli",
  ];
  return Array.from({ length: size }, (_, index) => {
    const [os, architecture] = pick<[string, string]>([
      [["macos", "arm64"], 0.82],
      [["macos", "x86_64"], 0.1],
      [["windows", "x86_64"], 0.06],
      [["linux", "x86_64"], 0.02],
    ]);
    const name = `user${String(index + 1).padStart(3, "0")}`;
    return {
      ...macDevice,
      id: `${(0x3c00a000 + index * 7919).toString(16)}-fleet-device`,
      hostname: `${os === "macos" ? "MAC" : os === "windows" ? "WIN" : "LNX"}-${name.toUpperCase()}`,
      os,
      architecture,
      agent_version: pick([
        ["0.8.0", 0.55],
        ["0.7.0", 0.3],
        ["0.6.2", 0.1],
        ["", 0.05],
      ]),
      last_seen_at:
        next() < 0.62 ? now - 20 : now - Math.round(next() * 864000),
      enrolled_by_name: `${name}@example.com`,
      config_state: pick([
        [1, 0.86],
        [2, 0.04],
        [3, 0.02],
        [null, 0.08],
      ]),
      installed_tools: tools.filter(
        (tool) => next() < (tool === "claude-code" ? 0.8 : 0.35),
      ),
    };
  });
}

export const overview: Overview = {
  total_devices: 4,
  online_devices: 3,
  offline_devices: 1,
  config_failures: 1,
  active_revision: 4,
  recent_devices: devices,
};

const deviceMcpServers = [
  {
    name: "github-enterprise",
    transport: "stdio",
    command: "/usr/local/bin/github-mcp-server --read-only",
    enabled: true,
    source: "VS Code settings",
  },
  {
    name: "workspace-files",
    transport: "stdio",
    command:
      "npx -y @modelcontextprotocol/server-filesystem /Users/developer/projects",
    enabled: true,
    source: "User settings",
  },
  {
    name: "linear",
    transport: "streamable-http",
    url: "https://mcp.linear.app/mcp",
    enabled: true,
    source: "Organization policy",
  },
  {
    name: "sentry-production",
    transport: "sse",
    url: "https://mcp.sentry.example.internal/events/production",
    enabled: true,
    source: "Workspace settings",
  },
  {
    name: "postgres-readonly",
    transport: "stdio",
    command:
      "uvx postgres-mcp --access-mode=restricted --profile=analytics-replica",
    enabled: false,
    source: "Organization policy",
  },
  {
    name: "kubernetes-staging",
    transport: "stdio",
    command:
      "docker run --rm -i company/kubernetes-mcp:stable --context staging-us-east-1",
    enabled: true,
    source: "Dev container configuration",
  },
  {
    name: "notion-engineering",
    transport: "streamable-http",
    url: "https://mcp.notion.com/engineering-workspace",
    enabled: true,
    source: "User settings",
  },
];

const deviceSkills = [
  {
    path: "/Users/developer/.agents/skills/release/SKILL.md",
    frontMatter: {
      name: "Release workflow",
      description:
        "Coordinates versioning, validation, release notes, and rollout across repositories.",
    },
  },
  {
    path: "/Users/developer/.agents/skills/incident-response/SKILL.md",
    frontMatter: {
      name: "Incident response",
      description:
        "Triages production incidents and prepares evidence for the incident commander.",
    },
  },
  {
    path: "/Users/developer/.agents/skills/architecture-review/SKILL.md",
    frontMatter: {
      name: "Architecture review",
      description:
        "Reviews module boundaries, coupling, and operational tradeoffs.",
    },
  },
  {
    path: "/Users/developer/.agents/skills/security-audit/SKILL.md",
    frontMatter: {
      name: "Security audit",
      description:
        "Checks authentication, authorization, secret handling, and dependency risk.",
    },
  },
  {
    path: "/Users/developer/.agents/skills/migration-planner/SKILL.md",
    frontMatter: {
      name: "Migration planner",
      description:
        "Builds staged migrations with compatibility gates and rollback points.",
    },
  },
  {
    path: "/Users/developer/.agents/skills/performance-diagnosis/SKILL.md",
    frontMatter: {
      name: "Performance diagnosis",
      description:
        "Captures profiles and validates improvements against a reproducible baseline.",
    },
  },
  {
    path: "/Users/developer/.agents/skills/accessibility-review/SKILL.md",
    frontMatter: {
      name: "Accessibility review",
      description:
        "Audits keyboard flow, semantics, contrast, reflow, and screen reader behavior.",
    },
  },
  {
    path: "/Users/developer/.agents/skills/api-design/SKILL.md",
    frontMatter: {
      name: "API design",
      description:
        "Shapes stable contracts, error models, pagination, and compatibility expectations.",
    },
  },
  {
    path: "/Users/developer/.agents/skills/dependency-upgrade/SKILL.md",
    frontMatter: {
      name: "Dependency upgrade",
      description:
        "Plans and validates framework upgrades while minimizing unrelated churn.",
    },
  },
  {
    path: "/Users/developer/.agents/skills/documentation/SKILL.md",
    frontMatter: {
      name: "Documentation maintenance",
      description:
        "Keeps setup guides, examples, and architecture references current.",
    },
  },
  {
    path: "/Users/developer/.agents/skills/onboarding/SKILL.md",
    frontMatter: {
      name: "Onboarding review",
      description:
        "Tests first-run workflows and improves defaults and recovery guidance.",
    },
  },
];

/** Every program the agent scans, each found or not. */
const allDiscovered: NonNullable<DeviceDetail["discovery_programs"]> = [
  "claude-code",
  "claude-desktop",
  "codex",
  "copilot",
  "cursor",
  "grok",
  "ollama",
  "omp",
  "opencode",
  "pi",
  "vscode",
].map((program) => ({
  program,
  state:
    program === "claude-code" || program === "vscode" || program === "ollama"
      ? "found"
      : "not_found",
  last_scanned_at: now - 60,
  reason: "",
}));

export const deviceDetail: DeviceDetail = {
  ...macDevice,
  discovery_programs: allDiscovered,
  programs: [
    {
      program: "claude-code",
      state: "applied",
      detail: "",
      revision: 12,
      updated_at: now - 60,
    },
    {
      program: "vscode",
      state: "unchanged",
      detail: "",
      revision: 12,
      updated_at: now - 60,
    },
    {
      program: "copilot",
      state: "removed",
      detail: "",
      revision: 12,
      updated_at: now - 60,
    },
  ],
  programs_reported: true,
  discoveries: [
    {
      kind: "vscode",
      version: "1.104.0",
      path: "/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code",
      mcp_servers: deviceMcpServers,
      skills: deviceSkills,
    },
    {
      kind: "claude-code",
      version: "2.1.3",
      path: "/Users/developer/.local/bin/claude",
      mcp_servers: deviceMcpServers.slice(0, 3),
      skills: deviceSkills.slice(0, 5),
    },
  ],
  model_runtimes: [
    {
      kind: "ollama",
      models: [{ name: "gemma3:4b" }, { name: "qwen3:8b" }],
    },
  ],
  recent_events: [
    {
      id: "event-session",
      timestamp_unix_ms: (now - 15) * 1000,
      event_type: "session.new",
      payload: { clientId: "vscode", sessionId: "session-123" },
    },
    {
      id: "event-tool",
      timestamp_unix_ms: (now - 30) * 1000,
      event_type: "tool.use",
      payload: {
        clientId: "claude-code",
        toolName: "Read",
        toolUseId: "tool-456",
        toolInput: { path: "/workspace/src/main.rs" },
      },
    },
  ],
};

export const failedDeviceDetail: DeviceDetail = {
  ...deviceDetail,
  ...failedDevice,
  programs: [
    {
      program: "claude-code",
      state: "blocked",
      detail: "not applied: vscode conflicted",
      revision: 12,
      updated_at: now - 60,
    },
    {
      program: "copilot",
      state: "inactive",
      detail:
        "local LLM proxy not available; see llmProxy.error in daemon-info, or set daemon.llmProxy.listen; the managed entries stay and the tool fails until the proxy is back (whenProxyUnavailable: failClosed)",
      revision: 12,
      updated_at: now - 60,
    },
    {
      program: "vscode",
      state: "conflict",
      detail:
        "settings at /Users/developer/Library/Application Support/Code/User/settings.json: conflicting or invalid existing configuration",
      revision: 12,
      updated_at: now - 60,
    },
    {
      program: "codex",
      state: "failed",
      detail: "multiple providers plan to modify /etc/codex/config.toml",
      revision: 12,
      updated_at: now - 60,
    },
    {
      program: "grok",
      state: "unspecified",
      detail: "",
      revision: 12,
      updated_at: now - 60,
    },
  ],
};

export const optedOutDeviceDetail: DeviceDetail = {
  ...deviceDetail,
  programs: [
    {
      program: "claude-code",
      state: "applied",
      detail: "",
      revision: 12,
      updated_at: now - 60,
    },
    {
      program: "codex",
      state: "opted_out",
      detail: "",
      revision: 12,
      updated_at: now - 60,
    },
  ],
};

// A rejected configuration was not applied, so the device reports the
// programs of the configuration still in effect, stamped with the rejected
// revision.
export const rejectedDeviceDetail: DeviceDetail = {
  ...deviceDetail,
  ...rejectedDevice,
  programs: [
    {
      program: "claude-code",
      state: "unchanged",
      detail: "",
      revision: 4,
      updated_at: now - 60,
    },
  ],
  programs_reported: true,
};

export const oldAgentDeviceDetail: DeviceDetail = {
  ...deviceDetail,
  programs: [],
  programs_reported: false,
};

/**
 * Two programs whose latest discovery on the device did not finish, from an
 * agent that does not scan Grok Build or Pi.
 */
export const staleDiscoveryDeviceDetail: DeviceDetail = {
  ...deviceDetail,
  discovery_programs: allDiscovered
    .filter((item) => item.program !== "grok" && item.program !== "pi")
    .map((item) =>
      item.program === "vscode"
        ? {
            ...item,
            state: "stale",
            last_scanned_at: now - 2 * 3600,
            reason: "timed out after 60s",
          }
        : item.program === "cursor"
          ? {
              ...item,
              state: "stale",
              last_scanned_at: null,
              reason: "still running from an earlier scan",
            }
          : item,
    ),
};

export const emptyDeviceDetail: DeviceDetail = {
  ...deviceDetail,
  discoveries: [],
  model_runtimes: [],
  recent_events: [],
  programs: [],
  programs_reported: true,
};

export const controllerSettings: ControllerSettings = {
  version: "0.1.1",
  fleet_listen: "0.0.0.0:8080",
  admin_listen: "127.0.0.1:8081",
  oidc_enabled: true,
  tls_enabled: true,
  gateway_jwt_enabled: true,
  usage_enabled: true,
};

const day = 86400;
const startOfToday = (() => {
  const date = new Date();
  date.setHours(0, 0, 0, 0);
  return Math.floor(date.getTime() / 1000);
})();

function usageTotals(totals: Partial<UsageTotals>): UsageTotals {
  return { ...emptyUsageTotals, ...totals };
}

function sumUsage(items: Array<{ totals: UsageTotals }>): UsageTotals {
  const sum = { ...emptyUsageTotals };
  for (const { totals } of items) {
    for (const key of Object.keys(sum) as Array<keyof UsageTotals>) {
      sum[key] += totals[key];
    }
  }
  return sum;
}

const dailyCost = [4.12, 6.8, 5.35, 9.9, 7.45, 3.2, 8.15];

export const usageBuckets: UsageBucket[] = dailyCost.map((cost, index) => ({
  startUnixSeconds: startOfToday - (dailyCost.length - 1 - index) * day,
  totals: usageTotals({
    requests: Math.round(cost * 41),
    errors: index === 3 ? 4 : 0,
    inputTokens: Math.round(cost * 205_000),
    outputTokens: Math.round(cost * 19_500),
    cacheReadTokens: Math.round(cost * 140_000),
    costUsd: cost,
    subscriptionCostUsd: Math.round(cost * 38) / 100,
    subscriptionRequests: Math.round(cost * 9),
    unpricedRequests: index === dailyCost.length - 1 ? 12 : 0,
  }),
}));

const usageTools: UsageGroup[] = [
  {
    key: "claude-code",
    totals: usageTotals({
      requests: 1102,
      inputTokens: 6_420_000,
      outputTokens: 512_000,
      costUsd: 21.84,
      subscriptionCostUsd: 17.4,
      subscriptionRequests: 405,
    }),
  },
  {
    key: "codex",
    totals: usageTotals({
      requests: 401,
      inputTokens: 2_210_000,
      outputTokens: 240_000,
      costUsd: 12.1,
    }),
  },
  {
    key: "vscode-copilot",
    totals: usageTotals({
      requests: 260,
      inputTokens: 1_190_000,
      outputTokens: 96_000,
      costUsd: 6.03,
    }),
  },
  {
    key: "",
    totals: usageTotals({
      requests: 12,
      inputTokens: 61_000,
      outputTokens: 4_200,
      unpricedRequests: 12,
    }),
  },
];

export const usageReport: UsageReport = {
  enabled: true,
  range: "7d",
  fromUnixSeconds: usageBuckets[0].startUnixSeconds,
  toUnixSeconds: startOfToday + day,
  bucketSeconds: day,
  totals: sumUsage(usageBuckets),
  previousTotals: usageTotals({
    requests: 1630,
    inputTokens: 8_100_000,
    outputTokens: 742_000,
    costUsd: 38.4,
    subscriptionCostUsd: 14.1,
    subscriptionRequests: 300,
  }),
  activeUsers: 3,
  activeDevices: 4,
  buckets: usageBuckets,
  breakdowns: {
    user: [
      {
        key: "user-maria",
        label: "maria@example.com",
        totals: usageTotals({
          requests: 941,
          inputTokens: 5_300_000,
          outputTokens: 420_000,
          costUsd: 19.6,
          subscriptionCostUsd: 17.4,
          subscriptionRequests: 405,
        }),
      },
      {
        key: "developer@example.com",
        label: "developer@example.com",
        totals: usageTotals({
          requests: 822,
          inputTokens: 4_520_000,
          outputTokens: 428_000,
          costUsd: 20.37,
        }),
      },
      {
        key: "",
        totals: usageTotals({
          requests: 12,
          inputTokens: 61_000,
          outputTokens: 4_200,
          unpricedRequests: 12,
        }),
      },
    ],
    device: [
      {
        key: macDevice.id,
        label: macDevice.hostname,
        totals: usageTotals({
          requests: 1210,
          inputTokens: 6_900_000,
          outputTokens: 560_000,
          costUsd: 26.2,
          subscriptionCostUsd: 17.4,
          subscriptionRequests: 405,
        }),
      },
      {
        key: linuxDevice.id,
        label: linuxDevice.hostname,
        totals: usageTotals({
          requests: 553,
          inputTokens: 2_920_000,
          outputTokens: 288_000,
          costUsd: 13.77,
        }),
      },
      {
        key: "5f0c2a8e-2d6b-4f43-9a51-3c8e0f7d2b19",
        totals: usageTotals({
          requests: 12,
          inputTokens: 61_000,
          outputTokens: 4_200,
          unpricedRequests: 12,
        }),
      },
    ],
    tool: usageTools,
    model: [
      {
        key: "claude-sonnet-4-5-20250929",
        totals: usageTotals({
          requests: 1102,
          inputTokens: 6_420_000,
          outputTokens: 512_000,
          costUsd: 21.84,
          subscriptionCostUsd: 17.4,
          subscriptionRequests: 405,
        }),
      },
      {
        key: "gpt-5-codex",
        totals: usageTotals({
          requests: 661,
          inputTokens: 3_400_000,
          outputTokens: 336_000,
          costUsd: 18.13,
        }),
      },
      {
        key: "llama-3.3-70b",
        totals: usageTotals({
          requests: 12,
          inputTokens: 61_000,
          outputTokens: 4_200,
          unpricedRequests: 12,
        }),
      },
    ],
    provider: [
      {
        key: "anthropic",
        totals: usageTotals({
          requests: 1102,
          inputTokens: 6_420_000,
          outputTokens: 512_000,
          costUsd: 21.84,
          subscriptionCostUsd: 17.4,
          subscriptionRequests: 405,
        }),
      },
      {
        key: "openai",
        totals: usageTotals({
          requests: 673,
          inputTokens: 3_461_000,
          outputTokens: 340_200,
          costUsd: 18.13,
          unpricedRequests: 12,
        }),
      },
    ],
  },
  filterOptions: {
    user: [
      { key: "user-maria", label: "maria@example.com" },
      { key: "developer@example.com", label: "developer@example.com" },
      { key: "user-sam", label: "sam@example.com" },
      { key: "" },
    ],
    device: [
      { key: macDevice.id, label: macDevice.hostname },
      { key: linuxDevice.id, label: linuxDevice.hostname },
      { key: "5f0c2a8e-2d6b-4f43-9a51-3c8e0f7d2b19" },
    ],
  },
};

export const emptyUsageReport: UsageReport = {
  ...usageReport,
  totals: emptyUsageTotals,
  previousTotals: emptyUsageTotals,
  activeUsers: 0,
  activeDevices: 0,
  buckets: usageBuckets.map((bucket) => ({
    ...bucket,
    totals: emptyUsageTotals,
  })),
  breakdowns: {
    user: [],
    device: [],
    tool: [],
    model: [],
    provider: [],
  },
  filterOptions: { user: [], device: [] },
};

export const disabledUsageReport: UsageReport = {
  ...emptyUsageReport,
  enabled: false,
};

export const deviceUsageReport: UsageReport = {
  ...usageReport,
  range: "30d",
  totals: sumUsage(usageTools),
  breakdowns: {
    tool: usageTools,
    model: usageReport.breakdowns.model,
  },
};

export const activeDaemonConfig: DaemonConfigDocument = {
  llmGateway: {
    url: "https://gateway.example.internal",
    authentication: { type: "controllerJwt", audience: "agentgateway" },
  },
  telemetry: { events: ["session.new", "tool.use.input"] },
  programs: {
    claudeCode: { permissions: { defaultMode: "plan" } },
    openCode: { useLlmGateway: false, autoupdate: false },
  },
};

export const copilotFailOpenDaemonConfig: DaemonConfigDocument = {
  llmGateway: {
    url: "https://gateway.example.internal",
    proxyUrl: "https://gateway.example.internal/copilot-proxy",
    whenProxyUnavailable: "failOpen",
    authentication: { type: "controllerJwt", audience: "agentgateway" },
  },
  programs: {
    copilot: { models: { "gpt-4.1": {} } },
    vscode: { copilotChat: "githubModels" },
  },
};

export const programSelectionDaemonConfig: DaemonConfigDocument = {
  programSelection: { allowUserChoice: true },
  programs: {
    claudeCode: {},
    codex: {},
  },
};

export const sandboxDaemonConfig: DaemonConfigDocument = {
  sandbox: {
    network: {
      allowedDomains: ["api.github.com", "registry.npmjs.org"],
    },
    filesystem: {
      writable: ["/tmp/build-cache", "/opt/project/output"],
      denied: ["~/.ssh", "~/.aws"],
    },
  },
  programs: {
    claudeCode: {},
    codex: {},
  },
};

const auditRequest = {
  id: "5b0f3c1e-7a2d-4f53-9a1e-0c6c2f1b9d01",
  method: "DELETE",
  path: `/api/v1/devices/${linuxDevice.id}`,
  peer: "10.0.4.17:51822",
  user_agent: "Mozilla/5.0",
};

const operator = {
  kind: "human" as const,
  issuer: "https://login.example.com",
  subject: "00u1operator",
  claims_verified_at: now - 300,
  email: "ops.lead@example.com",
};

export const auditEvents: AuditEvent[] = [
  {
    schema: "agentdesktop.audit.v1",
    id: "e6",
    seq: 6,
    time: new Date((now - 10) * 1000).toISOString(),
    event: "action.completed",
    actor: { kind: "device", issuer: "device-ca", subject: linuxDevice.id },
    action: "devices.renew_certificate",
    target: { class: "devices", id: linuxDevice.id },
    outcome: "succeeded",
    request: {
      id: "9a8b7c6d-5e4f-4a3b-8c2d-1e0f9a8b7c6d",
      method: "POST",
      path: "/agentdesktop.fleet.v1.FleetAgent/RenewDeviceCertificate",
      peer: "198.51.100.7:40122",
    },
  },
  {
    schema: "agentdesktop.audit.v1",
    id: "e5",
    seq: 5,
    time: new Date((now - 30) * 1000).toISOString(),
    event: "action.completed",
    actor: {
      kind: "human",
      issuer: "https://login.example.com",
      subject: "00u1developer",
      email: "developer@example.com",
    },
    action: "devices.enroll",
    target: { class: "devices", id: macDevice.id, name: macDevice.hostname },
    outcome: "succeeded",
    request: {
      id: "2f6c1d3e-4b5a-4c7d-8e9f-0a1b2c3d4e5f",
      method: "POST",
      path: "/agentdesktop.fleet.v1.FleetAgent/EnrollDevice",
      peer: "203.0.113.24:50412",
    },
  },
  {
    schema: "agentdesktop.audit.v1",
    id: "e4",
    seq: 4,
    time: new Date((now - 60) * 1000).toISOString(),
    event: "authorization.denied",
    actor: {
      kind: "human",
      issuer: "https://login.example.com",
      subject: "00u1viewer",
      claims_verified_at: now - 900,
      email: "sam.okafor@example.com",
    },
    action: "devices.delete",
    target: { class: "devices", id: macDevice.id },
    outcome: "denied",
    reason: "forbidden",
    request: {
      ...auditRequest,
      id: "8c7d2b4a-1f0e-4d6b-a3c5-9e8f7a6b5c4d",
      path: `/api/v1/devices/${macDevice.id}`,
    },
  },
  {
    schema: "agentdesktop.audit.v1",
    id: "e3",
    seq: 3,
    time: new Date((now - 3600) * 1000).toISOString(),
    event: "action.completed",
    actor: operator,
    action: "devices.delete",
    target: { class: "devices", id: linuxDevice.id },
    outcome: "succeeded",
    request: auditRequest,
  },
  {
    schema: "agentdesktop.audit.v1",
    id: "e1",
    seq: 1,
    time: new Date((now - 7200) * 1000).toISOString(),
    event: "auth.login",
    actor: operator,
    action: null,
    target: null,
    outcome: "succeeded",
  },
];
