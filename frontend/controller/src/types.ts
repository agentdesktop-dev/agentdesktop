import type {
  UsageBucket,
  UsageDimension,
  UsageGroup,
  UsageTotals,
} from "@agentdesktop/ui";

export type AdminSession = {
  mode: "local" | "authenticated";
  authenticated: boolean;
  role: "viewer" | "operator" | null;
  subject: string | null;
  assurance: string | null;
  recent_auth_required: boolean;
  permissions?: string[];
};

export type Device = {
  id: string;
  hostname: string;
  os: string;
  architecture: string;
  agent_version: string;
  created_at: number;
  last_seen_at: number | null;
  enrolled_by_issuer: string;
  enrolled_by_subject: string;
  /**
   * Readable name of the user who enrolled the device, when the IdP gave one.
   * On a device enrolled with an enrollment token, the user signed in on it.
   */
  enrolled_by_name?: string | null;
  /** Issuer of the enrollment token the device enrolled with, if any. */
  enrollment_token_issuer?: string | null;
  /** ID (`jti`) of the enrollment token the device enrolled with, if any. */
  enrollment_token_id?: string | null;
  /**
   * Every claim of the enrollment token the device enrolled with, verified at
   * enrollment; null for devices enrolled without a token or before the
   * controller kept the claims.
   */
  enrollment_token_claims?: Record<string, unknown> | null;
  /**
   * Labels the device reported when it last connected (`controller.labels` in
   * its local configuration file). As trustworthy as that file.
   */
  labels?: Record<string, string>;
  /**
   * Name of the daemon configuration the controller last sent the device: the
   * assignment it matched, or `default`. Null until one is sent.
   */
  daemon_config_name?: string | null;
  config_revision: number | null;
  config_state: number | null;
  config_error: string | null;
  config_updated_at: number | null;
  discovery_count: number;
  installed_tools: string[];
};

export type ProgramStatus = {
  program: string;
  state:
    | "applied"
    | "unchanged"
    | "removed"
    | "conflict"
    | "inactive"
    | "blocked"
    | "opted_out"
    | "failed"
    | "unspecified";
  detail: string;
  revision: number;
  updated_at: number;
};

export type ProgramDiscovery = {
  /** Program id, the `kind` of its discoveries and model runtimes. */
  program: string;
  state: "found" | "not_found" | "stale";
  /**
   * Unix seconds when the program's inventory was last known to be current;
   * null when it never has been.
   */
  last_scanned_at: number | null;
  /** For a stale program, as the agent reported it, e.g. "timed out after 60s". */
  reason: string;
};

export type DeviceDetail = Device & {
  programs: ProgramStatus[];
  programs_reported: boolean | null;
  discoveries: Array<{
    kind: string;
    version: string;
    path: string;
    mcp_servers?: Array<{
      name: string;
      transport: string;
      command?: string;
      url?: string;
      enabled: boolean;
      source: string;
    }>;
    skills?: Array<{
      path: string;
      frontMatter: Record<string, unknown>;
    }>;
  }>;
  model_runtimes: Array<{
    kind: string;
    models: Array<{ name: string }>;
  }>;
  /**
   * How the latest discovery of each program the device's agent scans went.
   * A stale program's part of the inventory is from an earlier scan. Absent
   * from older controllers.
   */
  discovery_programs?: ProgramDiscovery[];
  recent_events: Array<{
    id: string;
    timestamp_unix_ms: number;
    event_type: string;
    payload: {
      clientId?: string;
      toolName?: string;
      toolUseId?: string;
      toolInput?: unknown;
      sessionId?: string;
    };
  }>;
};

export type Overview = {
  total_devices: number;
  online_devices: number;
  offline_devices: number;
  config_failures: number;
  active_revision: number | null;
  recent_devices: Device[];
};

export type ControllerSettings = {
  version: string;
  fleet_listen: string;
  admin_listen: string;
  oidc_enabled: boolean;
  tls_enabled: boolean;
  gateway_jwt_enabled: boolean;
  usage_enabled: boolean;
};

export type UsageRange = "24h" | "7d" | "30d" | "90d";

/** `GET /api/v1/usage`. Unlike other admin endpoints, this one is camelCase. */
export type UsageReport = {
  enabled: boolean;
  range: UsageRange;
  fromUnixSeconds: number;
  toUnixSeconds: number;
  bucketSeconds: number;
  totals: UsageTotals;
  previousTotals: UsageTotals;
  activeUsers: number;
  activeDevices: number;
  buckets: UsageBucket[];
  breakdowns: Partial<Record<UsageDimension, UsageGroup[]>>;
  /** Users whatever the user and device filters; devices of the chosen user. */
  filterOptions: Record<"user" | "device", UsageFilterOption[]>;
};

export type UsageFilterOption = Pick<UsageGroup, "key" | "label">;

export type AgentKind =
  | "claudeCode"
  | "claudeDesktop"
  | "codex"
  | "openCode"
  | "grok"
  | "cursor"
  | "copilot"
  | "vscode"
  | "pi"
  | "omp";

export type AgentDraft = {
  kind: AgentKind;
  useGateway: boolean;
  settings: string;
};

export type SandboxConfigDocument = {
  network?: {
    allowedDomains?: string[];
  };
  filesystem?: {
    writable?: string[];
    denied?: string[];
  };
};

export type DaemonConfigDocument = {
  llmGateway?: {
    url: string;
    proxyUrl?: string;
    whenProxyUnavailable?: "failClosed" | "failOpen";
    authentication?: {
      type: string;
      audience?: string;
    };
  };
  sandbox?: SandboxConfigDocument;
  telemetry?: {
    events?: string[];
  };
  programs?: Partial<Record<AgentKind, Record<string, unknown>>>;
  programSelection?: {
    allowUserChoice?: boolean;
  };
};

/** A named configuration and the CEL selector that assigns it to devices. */
export type DaemonConfigAssignment = {
  name: string;
  match: string;
  yaml: string;
};

export type SaveDaemonConfig = {
  base_revision: number;
  /** Saves only the document of this configuration, given as `yaml`. */
  config?: string;
  yaml: string;
  assignments?: DaemonConfigAssignment[];
  message?: string;
};

export type ActiveDaemonConfig = {
  controller_version?: string;
  /** The default configuration, for devices no assignment matches. */
  config: DaemonConfigDocument | null;
  yaml: string | null;
  /** The named configurations, in the order their selectors are tried. */
  assignments?: DaemonConfigAssignment[];
  revision: number | null;
  sha256: string | null;
  source: "file" | "database" | null;
  writable: boolean;
  created_at: number | null;
  author: DaemonConfigAuthor | null;
  message: string | null;
  served_revision?: number | null;
  reload_error: string | null;
  changed?: boolean;
};

export type DaemonConfigAuthor = {
  kind: "local" | "human" | "service" | "seed" | "file";
  issuer: string;
  subject: string;
  client_id: string | null;
  display: string | null;
};

/** The new state after a save, as far as the response tells it. */
export type SavedDaemonConfig = Pick<ActiveDaemonConfig, "revision"> &
  Partial<ActiveDaemonConfig>;

export type DaemonConfigRevisionSummary = {
  revision: number;
  sha256: string;
  created_at: number;
  author: DaemonConfigAuthor;
  message: string;
};

export type DaemonConfigRevision = DaemonConfigRevisionSummary & {
  yaml: string;
  assignments?: DaemonConfigAssignment[];
};

export type DaemonConfigRevisionList = {
  revisions: DaemonConfigRevisionSummary[];
};

export type AuditOutcome =
  "denied" | "succeeded" | "failed" | "not_found" | "unaudited";

/** One stored `agentdesktop.audit.v1` event, as the audit API serves it. */
export type AuditEvent = {
  schema: string;
  id: string;
  seq: number;
  time: string;
  event: string;
  actor: {
    kind: "local" | "human" | "service" | "device" | "enrollment_token";
    issuer: string;
    subject: string;
    client_id?: string;
    claims_verified_at?: number;
    email?: string;
    name?: string;
  };
  action: string | null;
  target: { class: string; id: string | null; name?: string } | null;
  outcome: AuditOutcome;
  reason?: string;
  status?: number;
  request?: {
    id: string;
    method: string;
    path: string;
    peer?: string;
    forwarded_for?: string;
    user_agent?: string;
  };
};

export type AuditPage = {
  events: AuditEvent[];
  next_before: number | null;
};
