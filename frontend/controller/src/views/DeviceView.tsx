import {
  CardHeader,
  friendlyModelRuntime,
  friendlyTool,
  ModelRuntimeInventory,
  ToolIcon,
  ToolInventory,
  UsageBreakdownTable,
  UsageMetrics,
  UsageNotes,
} from "@agentdesktop/ui";
import {
  ArrowLeft,
  Box,
  ChartColumn,
  ChevronRight,
  CircleAlert,
  Code2,
  Cpu,
  KeyRound,
  Tag,
  Trash2,
  TriangleAlert,
} from "lucide-react";
import { useEffect, useRef } from "react";

import {
  ConfigBadge,
  DefinitionList,
  OnlineBadge,
} from "../components/DeviceTable";
import {
  formatDate,
  formatTime,
  formatTimeMilliseconds,
  friendlyOs,
} from "../format";
import { Link } from "../router";
import type {
  DeviceDetail,
  ProgramDiscovery,
  ProgramStatus,
  UsageReport,
} from "../types";

export interface DeviceViewProps {
  canDelete?: boolean;
  reauthenticate?: boolean;
  deleteError: string | null;
  deleteOpen: boolean;
  deleting: boolean;
  device: DeviceDetail;
  onDeleteCancel: () => void;
  onDeleteConfirm: () => void;
  onDeleteRequest: () => void;
  /** This device's last 30 days, when the controller has usage. */
  usage?: UsageReport | null;
}

export function DeviceView({
  canDelete = true,
  reauthenticate = false,
  deleteError,
  deleteOpen,
  deleting,
  device,
  onDeleteCancel,
  onDeleteConfirm,
  onDeleteRequest,
  usage,
}: DeviceViewProps) {
  const modelCount = device.model_runtimes.reduce(
    (total, runtime) => total + runtime.models.length,
    0,
  );
  // A device enrolled with an enrollment token has no user of its own; the
  // user fields name whoever is signed in on it.
  const tokenIssuer = device.enrollment_token_issuer;
  // Shown only when the identity provider gave a readable name.
  const enrolledBy: Array<[string, string]> = device.enrolled_by_name
    ? [
        [
          tokenIssuer ? "Signed-in user" : "Enrolled by",
          device.enrolled_by_name,
        ],
      ]
    : [];
  const labels = Object.entries(device.labels ?? {});
  const tokenClaims = device.enrollment_token_claims
    ? Object.entries(device.enrollment_token_claims).map(
        ([name, value]): [string, string] => [
          name,
          typeof value === "string" ? value : JSON.stringify(value),
        ],
      )
    : null;
  // A rejected configuration was not applied: the programs are those of the
  // configuration still in effect.
  const rejected = device.config_state === 3;
  return (
    <div className="stack">
      <Link href="/devices" className="back-link">
        <ArrowLeft size={15} /> Back to devices
      </Link>
      <section className="device-hero">
        <div className="device-identity">
          <div>
            <h2>{device.hostname}</h2>
            <OnlineBadge timestamp={device.last_seen_at} />
          </div>
          <p>{device.id}</p>
        </div>
      </section>
      <div className="detail-grid">
        <section className="card detail-card">
          <CardHeader
            title="Device information"
            description="Reported by the local agent"
          />
          <DefinitionList
            entries={[
              ["Operating system", friendlyOs(device.os)],
              ["Architecture", device.architecture || "Unknown"],
              ["Agent version", device.agent_version || "Unknown"],
              ["Last seen", formatTime(device.last_seen_at)],
              ["Enrolled", formatDate(device.created_at)],
              ...enrolledBy,
            ]}
          />
        </section>
        <section className="card detail-card">
          <CardHeader
            title="Configuration state"
            description="Latest reconciliation reported by the agent"
          />
          <div className="config-state-large">
            <ConfigBadge
              state={device.config_state}
              revision={device.config_revision}
            />
          </div>
          <DefinitionList
            entries={[
              ["Assigned configuration", device.daemon_config_name ?? "—"],
              ["Last update", formatTime(device.config_updated_at)],
              [
                "Desired revision",
                device.config_revision
                  ? `Revision ${device.config_revision}`
                  : "Not reported",
              ],
            ]}
          />
          {device.config_error && (
            <div className="error-callout">
              <CircleAlert size={16} />
              <span>{device.config_error}</span>
            </div>
          )}
        </section>
      </div>
      {device.programs_reported !== null && (
        <section className="card table-card">
          <CardHeader
            title="Managed programs"
            description={
              rejected
                ? `Revision ${device.config_revision} was not applied. Outcome of the configuration still in effect, per program`
                : "Outcome of the latest apply, per program"
            }
          />
          {!device.programs_reported ? (
            <p className="empty-state compact">
              Per-program status is not reported by this agent version
            </p>
          ) : device.programs.length ? (
            <div className="event-list">
              {device.programs.map((program) => (
                <div className="event-row" key={program.program}>
                  <span className="event-source">
                    <ToolIcon kind={program.program} />
                    <strong>{friendlyTool(program.program)}</strong>
                  </span>
                  <span className="program-state">
                    <ProgramBadge state={program.state} />
                    {program.detail && (
                      <code title={program.detail}>{program.detail}</code>
                    )}
                  </span>
                  <time>
                    {program.revision !== device.config_revision
                      ? `r${program.revision} · `
                      : ""}
                    {formatTime(program.updated_at)}
                  </time>
                </div>
              ))}
            </div>
          ) : (
            <p className="empty-state compact">No managed programs</p>
          )}
        </section>
      )}
      {usage && (usage.enabled || usage.totals.requests > 0) ? (
        <DeviceUsage deviceId={device.id} usage={usage} />
      ) : null}
      <section className="card table-card">
        <CardHeader
          title="Recent activity"
          description={`${device.recent_events.length} recent telemetry event${device.recent_events.length === 1 ? "" : "s"}`}
        />
        {device.recent_events.length ? (
          <div className="event-list">
            {device.recent_events.map((event) => (
              <div className="event-row" key={event.id}>
                <span className="event-source">
                  <ToolIcon kind={event.payload.clientId ?? ""} />
                  <span>
                    <strong>
                      {event.payload.toolName ??
                        friendlyEvent(event.event_type)}
                    </strong>
                    <small>
                      {friendlyTool(event.payload.clientId ?? "Unknown")}
                    </small>
                  </span>
                </span>
                <code title={telemetryDetail(event.payload)}>
                  {telemetryDetail(event.payload)}
                </code>
                <time
                  dateTime={new Date(event.timestamp_unix_ms).toISOString()}
                >
                  {formatTimeMilliseconds(event.timestamp_unix_ms)}
                </time>
              </div>
            ))}
          </div>
        ) : (
          <div className="empty-inline">
            <Code2 size={20} />
            <span>No telemetry has been reported by this device.</span>
          </div>
        )}
      </section>
      <section className="card table-card">
        <CardHeader
          title="Discovered developer tools"
          description={`${device.discoveries.length} installation${device.discoveries.length === 1 ? "" : "s"} reported`}
        />
        <ProgramDiscoveryNotes programs={device.discovery_programs ?? []} />
        {device.discoveries.length ? (
          <div className="tool-inventory">
            {device.discoveries.map((item) => (
              <ToolInventory
                key={`${item.kind}-${item.path}`}
                discovery={item}
              />
            ))}
          </div>
        ) : (
          <div className="empty-inline">
            <Box size={20} />
            <span>No tools have been reported by this device.</span>
          </div>
        )}
      </section>
      <section className="card table-card">
        <CardHeader
          title="Local models"
          description={`${modelCount} model${modelCount === 1 ? "" : "s"} reported`}
        />
        {device.model_runtimes.length ? (
          <div className="model-runtime-inventory">
            {device.model_runtimes.map((runtime) => (
              <ModelRuntimeInventory key={runtime.kind} runtime={runtime} />
            ))}
          </div>
        ) : (
          <div className="empty-inline">
            <Cpu size={20} />
            <span>No local models have been reported by this device.</span>
          </div>
        )}
      </section>
      <section className="card detail-card">
        <CardHeader
          title="Labels"
          description="From the device's local configuration file, sent when it connects"
        />
        {labels.length ? (
          <DefinitionList entries={labels} />
        ) : (
          <div className="empty-inline">
            <Tag size={20} />
            <span>This device reports no labels.</span>
          </div>
        )}
      </section>
      {tokenIssuer && (
        <section className="card detail-card">
          <CardHeader
            title="Enrollment token claims"
            description="Signed by the token's issuer, stored when the device enrolled"
          />
          {tokenClaims?.length ? (
            <DefinitionList entries={tokenClaims} />
          ) : (
            <div className="empty-inline">
              <KeyRound size={20} />
              <span>
                No claims were stored: the device enrolled before the controller
                kept them.
              </span>
            </div>
          )}
        </section>
      )}
      <section className="card detail-card">
        <CardHeader
          title="Enrollment identity"
          description="Identity captured when this device joined the fleet"
        />
        <DefinitionList entries={enrollmentIdentity(device)} />
      </section>
      {canDelete && (
        <section className="danger-zone">
          <div>
            <h3>Delete device</h3>
            <p>
              Remove this device, its credential, inventory, telemetry, and
              configuration status.
            </p>
          </div>
          <button
            type="button"
            className="destructive-button"
            onClick={onDeleteRequest}
          >
            <Trash2 size={14} /> Delete device
          </button>
        </section>
      )}
      {canDelete && deleteOpen && (
        <DeleteDeviceDialog
          hostname={device.hostname}
          deleting={deleting}
          error={deleteError}
          reauthenticate={reauthenticate}
          onCancel={onDeleteCancel}
          onConfirm={onDeleteConfirm}
        />
      )}
    </div>
  );
}

/**
 * Programs this controller knows agents to discover. One the device's agent
 * does not list is not scanned by that agent version, which is not the same
 * as not installed.
 */
const knownPrograms = [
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
];

/**
 * One warning per program whose latest discovery did not finish on the device
 * (what the inventory shows for it is from an earlier scan, or missing), and a
 * note naming known programs the device's agent does not scan.
 */
function ProgramDiscoveryNotes({ programs }: { programs: ProgramDiscovery[] }) {
  if (!programs.length) return null;
  const stale = programs.filter((item) => item.state === "stale");
  const listed = new Set(programs.map((item) => item.program));
  const unscanned = knownPrograms.filter((program) => !listed.has(program));
  return (
    <>
      {stale.length > 0 && (
        <ul className="stale-discovery" aria-label="Out-of-date inventory">
          {stale.map((item) => (
            <li className="warning-callout" key={item.program}>
              <TriangleAlert size={16} />
              <span>{staleDiscoveryMessage(item)}</span>
            </li>
          ))}
        </ul>
      )}
      {unscanned.length > 0 && (
        <p className="discovery-note">
          Not scanned by this agent version:{" "}
          {unscanned.map(programName).join(", ")}
        </p>
      )}
    </>
  );
}

/** Local model runtimes (Ollama) are discovered like developer tools. */
function programName(program: string) {
  const tool = friendlyTool(program);
  return tool === program ? friendlyModelRuntime(program) : tool;
}

function staleDiscoveryMessage(item: ProgramDiscovery) {
  const program = programName(item.program);
  return item.last_scanned_at
    ? `${program} inventory is from ${formatTime(item.last_scanned_at)}: discovery ${item.reason}`
    : `${program} has not been inventoried since the agent started: discovery ${item.reason}`;
}

function DeviceUsage({
  deviceId,
  usage,
}: {
  deviceId: string;
  usage: UsageReport;
}) {
  const tools = usage.breakdowns.tool ?? [];
  const models = usage.breakdowns.model ?? [];
  return (
    <section className="card table-card device-usage">
      <CardHeader
        title="Usage"
        description="Last 30 days"
        action={
          <Link
            href={`/usage?${new URLSearchParams({ range: "30d", device: deviceId })}`}
            className="text-link"
          >
            View in Usage <ChevronRight size={14} />
          </Link>
        }
      />
      {usage.totals.requests ? (
        <>
          <UsageMetrics totals={usage.totals} />
          <UsageNotes totals={usage.totals} />
          <UsageBreakdownTable
            dimension="tool"
            label="Usage by tool"
            rows={tools}
          />
          <UsageBreakdownTable
            dimension="model"
            label="Usage by model"
            rows={models}
          />
        </>
      ) : (
        <div className="empty-inline">
          <ChartColumn size={20} />
          <span>No LLM gateway usage in the last 30 days.</span>
        </div>
      )}
    </section>
  );
}

function DeleteDeviceDialog({
  hostname,
  deleting,
  error,
  reauthenticate,
  onCancel,
  onConfirm,
}: {
  hostname: string;
  deleting: boolean;
  error: string | null;
  reauthenticate: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    dialog.current?.showModal();
    return () => dialog.current?.close();
  }, []);
  return (
    <dialog
      ref={dialog}
      className="delete-dialog"
      aria-labelledby="delete-device-title"
      onCancel={(event) => {
        event.preventDefault();
        onCancel();
      }}
    >
      <div className="dialog-body">
        <h2 id="delete-device-title">Delete {hostname || "this device"}?</h2>
        <p>
          This removes the device credential and all controller inventory. A
          running agent will be rejected the next time it connects and must be
          re-enrolled.
        </p>
        {error && (
          <div className="dialog-error" role="alert">
            {error}
          </div>
        )}
      </div>
      <div className="dialog-actions">
        <button
          type="button"
          className="button secondary"
          disabled={deleting}
          onClick={onCancel}
        >
          Cancel
        </button>
        {reauthenticate ? (
          <a className="button primary" href="/auth/login?reauthenticate=true">
            Sign in again
          </a>
        ) : (
          <button
            type="button"
            className="destructive-button"
            disabled={deleting}
            onClick={onConfirm}
          >
            {deleting ? "Deleting…" : "Delete device"}
          </button>
        )}
      </div>
    </dialog>
  );
}

function enrollmentIdentity(device: DeviceDetail): Array<[string, string]> {
  if (device.enrollment_token_id) {
    const signedInUser: Array<[string, string]> = device.enrolled_by_subject
      ? [
          ["Signed-in user issuer", device.enrolled_by_issuer],
          ["Signed-in user subject", device.enrolled_by_subject],
        ]
      : [["Signed-in user", "None"]];
    return [
      ["Method", "Enrollment token"],
      ["Token issuer", device.enrollment_token_issuer ?? "Unknown"],
      ["Token ID", device.enrollment_token_id],
      ...signedInUser,
    ];
  }
  if (device.enrolled_by_issuer && device.enrolled_by_subject) {
    return [
      ["Method", "User sign-in"],
      ["Issuer", device.enrolled_by_issuer],
      ["Subject", device.enrolled_by_subject],
    ];
  }
  return [
    ["Issuer", device.enrolled_by_issuer || "Enrollment token"],
    ["Subject", device.enrolled_by_subject || "Device credential"],
  ];
}

function friendlyEvent(kind: string) {
  const names: Record<string, string> = {
    "session.new": "New session",
    "tool.use": "Tool use",
    sessionNew: "New session",
    toolUse: "Tool use",
  };
  return names[kind] ?? kind;
}

function telemetryDetail(
  payload: DeviceDetail["recent_events"][number]["payload"],
) {
  if (payload.sessionId) return payload.sessionId;
  const value = payload.toolInput;
  if (value === undefined) return "No input reported";
  const encoded = JSON.stringify(value);
  return encoded.length > 180 ? `${encoded.slice(0, 177)}…` : encoded;
}

const programStateLabels: Record<ProgramStatus["state"], string> = {
  applied: "Applied",
  unchanged: "Unchanged",
  removed: "Removed",
  conflict: "Conflict",
  inactive: "Inactive",
  blocked: "Blocked",
  opted_out: "Opted out",
  failed: "Failed",
  unspecified: "Unknown",
};

const programStateDescriptions: Partial<
  Record<ProgramStatus["state"], string>
> = {
  opted_out: "The device user opted out of this program",
};

function ProgramBadge({ state }: { state: ProgramStatus["state"] }) {
  const tone =
    state === "conflict" || state === "failed" || state === "blocked"
      ? "danger"
      : state === "inactive"
        ? "warning"
        : "neutral";
  return (
    <span className={`badge ${tone}`} title={programStateDescriptions[state]}>
      {programStateLabels[state] ?? state}
    </span>
  );
}
