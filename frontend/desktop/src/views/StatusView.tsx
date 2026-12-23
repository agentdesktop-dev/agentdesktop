import {
  AlertCircle,
  Check,
  Copy,
  Gauge,
  Laptop,
  LoaderCircle,
  LogIn,
  LogOut,
  ShieldCheck,
  UserRound,
  Waypoints,
} from "lucide-react";
import type { ReactNode } from "react";
import { useState } from "react";

import { DaemonInformation } from "../components/DaemonInformation";
import type {
  Bootstrap,
  ConnectorSnapshot,
  ControllerConnectionError,
  Discovery,
  ManagedDeviceSnapshot,
} from "../types";

export interface StatusViewProps {
  bootstrap: Bootstrap | null;
  connector: ConnectorSnapshot | null;
  discovery: Discovery | null;
  isLoggingOut: boolean;
  isSigningIn: boolean;
  managedDevice: ManagedDeviceSnapshot | null;
  onCopy: () => void;
  onLogout: () => void;
  onSignIn: () => void;
}

function humanize(value: string | undefined): string {
  if (!value) return "Unavailable";
  if (value === "macos") return "macOS";
  return value
    .split("-")
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

function gatewayIsConfigured(gateway: string | undefined): boolean {
  return gateway === "reachable" || gateway === "configured";
}

function formatRelativeTime(unixSeconds: number | undefined): string | null {
  if (!unixSeconds) return null;
  const elapsedSeconds = Math.max(
    0,
    Math.round(Date.now() / 1000 - unixSeconds),
  );
  if (elapsedSeconds < 60) return "just now";
  const minutes = Math.round(elapsedSeconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.round(hours / 24)}d ago`;
}

function describeControllerError(
  error: ControllerConnectionError | undefined,
): string {
  switch (error) {
    case "unreachable":
      return "Controller is unreachable; retrying";
    case "identityRejected":
      return "Device identity was rejected; re-enrolling";
    case "sessionExpired":
      return "Organization session expired; re-enrolling";
    case "tokenNotAccepted":
      return "This device's enrollment token is no longer accepted; retrying";
    case "localError":
      return "agentdesktop hit a local error; restarting the controller session";
    default:
      return "Reconnecting to your organization's controller";
  }
}

function Definition({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="definition-row">
      <dt>{label}</dt>
      <dd>{value}</dd>
    </div>
  );
}

export function StatusView({
  bootstrap,
  connector,
  managedDevice,
  discovery,
  isLoggingOut,
  isSigningIn,
  onCopy,
  onLogout,
  onSignIn,
}: StatusViewProps) {
  const runtime = connector?.runtime;
  const managed =
    runtime?.mode === "managed" || Boolean(managedDevice?.configured);
  const enrolled = !managed || managedDevice?.enrollment === "approved";
  const daemonReady = connector?.state !== "offline" && Boolean(runtime);
  const statusUnavailable =
    !connector || !discovery || (runtime?.mode === "managed" && !managedDevice);
  const ready = !statusUnavailable && daemonReady && enrolled;
  const gatewayConfigured = gatewayIsConfigured(runtime?.gateway);
  const controllerConnection = managed ? runtime?.controller : undefined;
  const controllerConnected = controllerConnection?.connected ?? false;
  const controllerLastSeen = formatRelativeTime(
    controllerConnection?.lastSeenUnixSeconds,
  );
  const [confirmingLogout, setConfirmingLogout] = useState(false);
  // Set on a device enrolled with an enrollment token: the device is
  // enrolled without a user, and a user signs in and out separately.
  const user = enrolled ? (managedDevice?.user ?? null) : null;
  // The device's user is another account on this computer: only that
  // account, or an administrator, can sign in or out.
  const anotherAccount = managedDevice?.anotherLocalAccount ?? false;
  const agents = discovery?.agents ?? [];
  const capabilityCount = agents.reduce(
    (total, agent) =>
      total + (agent.mcpServers?.length ?? 0) + (agent.skills?.length ?? 0),
    0,
  );

  return (
    <div className="page-stack status-page">
      <div className="status-hero">
        <span className={`status-hero-icon ${ready ? "ready" : "attention"}`}>
          {ready ? <Check size={22} /> : <AlertCircle size={22} />}
        </span>
        <div>
          <p className="eyebrow">Local device</p>
          <h2>
            {statusUnavailable
              ? "Some status is unavailable"
              : ready
                ? "Agent Desktop is running"
                : "Agent Desktop needs attention"}
          </h2>
          <p>
            {statusUnavailable
              ? "Refresh to retry. Available information is shown below."
              : ready
                ? "Your organization settings and local tool inventory are active."
                : (connector?.detail ?? "Review the status below.")}
          </p>
        </div>
      </div>

      <section className="card status-overview">
        {managed ? (
          <div className="status-row">
            <span
              className={`status-row-icon ${managedDevice ? "success" : "neutral"}`}
            >
              <ShieldCheck size={17} />
            </span>
            <div>
              <strong>Organization access</strong>
              <span>
                {managedDevice?.organizationName ?? "Managed organization"}
              </span>
            </div>
            <span
              className={`badge ${managedDevice ? (enrolled ? "success" : "warning") : "neutral"}`}
            >
              {!managedDevice
                ? "Unavailable"
                : enrolled
                  ? "Approved"
                  : humanize(managedDevice.enrollment)}
            </span>
          </div>
        ) : null}
        {user ? (
          <div className="status-row">
            <span
              className={`status-row-icon ${user === "signedIn" ? "success" : "neutral"}`}
            >
              <UserRound size={17} />
            </span>
            <div>
              <strong>User</strong>
              <span>
                {anotherAccount
                  ? user === "signedIn"
                    ? "Another account on this computer is signed in"
                    : "Another account on this computer is signing in"
                  : user === "signedIn"
                    ? "Signed in for LLM gateway access"
                    : user === "awaitingAuthentication"
                      ? managedDevice?.userCode
                        ? `Confirm the code ${managedDevice.userCode} in your browser`
                        : "Continue signing in in your browser"
                      : "Sign in to use the LLM gateway"}
              </span>
            </div>
            {anotherAccount ? (
              <span className="badge neutral">Other account</span>
            ) : user === "signedIn" ? (
              <span className="badge success">Signed in</span>
            ) : (
              <button
                className="button button-secondary"
                type="button"
                onClick={onSignIn}
                disabled={isSigningIn}
              >
                {isSigningIn ? (
                  <LoaderCircle className="spin" size={13} />
                ) : (
                  <LogIn size={13} />
                )}
                {user === "awaitingAuthentication"
                  ? "Open sign-in again"
                  : "Sign in"}
              </button>
            )}
          </div>
        ) : null}
        <div className="status-row">
          <span
            className={`status-row-icon ${!connector ? "neutral" : daemonReady ? "success" : "danger"}`}
          >
            <Gauge size={17} />
          </span>
          <div>
            <strong>Local daemon</strong>
            <span>Discovery and configuration on this device</span>
          </div>
          <span
            className={`badge ${!connector ? "neutral" : daemonReady ? "success" : "danger"}`}
          >
            {!connector ? "Unavailable" : daemonReady ? "Running" : "Offline"}
          </span>
        </div>
        {managed ? (
          <div className="status-row">
            <span
              className={`status-row-icon ${!controllerConnection ? "neutral" : controllerConnected ? "success" : "warning"}`}
            >
              <Waypoints size={17} />
            </span>
            <div>
              <strong>Controller connection</strong>
              <span>
                {!controllerConnection
                  ? "Live status is unavailable"
                  : controllerConnected
                    ? "Reporting device status to your organization"
                    : describeControllerError(controllerConnection.lastError)}
              </span>
            </div>
            <span
              className={`badge ${!controllerConnection ? "neutral" : controllerConnected ? "success" : "warning"}`}
            >
              {!controllerConnection
                ? "Unavailable"
                : controllerConnected
                  ? "Connected"
                  : controllerLastSeen
                    ? `Reconnecting (seen ${controllerLastSeen})`
                    : "Reconnecting"}
            </span>
          </div>
        ) : null}
        <div className="status-row">
          <span
            className={`status-row-icon ${runtime && gatewayConfigured ? "success" : "neutral"}`}
          >
            <Waypoints size={17} />
          </span>
          <div>
            <strong>LLM gateway</strong>
            <span>Optional routing for managed AI traffic</span>
          </div>
          <span
            className={`badge ${runtime && gatewayConfigured ? "success" : "neutral"}`}
          >
            {!runtime
              ? "Unavailable"
              : gatewayConfigured
                ? "Configured"
                : "Not configured"}
          </span>
        </div>
        <div className="status-row">
          <span
            className={`status-row-icon ${discovery && agents.length ? "success" : "neutral"}`}
          >
            <Laptop size={17} />
          </span>
          <div>
            <strong>Discovered tools</strong>
            <span>
              {discovery
                ? `${agents.length} agent${agents.length === 1 ? "" : "s"} discovered · ${capabilityCount} MCP servers and skills found`
                : "Tool inventory is unavailable"}
            </span>
          </div>
          <span
            className={`badge ${discovery && agents.length ? "success" : "neutral"}`}
          >
            {discovery ? `${agents.length} found` : "Unavailable"}
          </span>
        </div>
      </section>

      <details className="card runtime-card">
        <summary>
          <span>
            <strong>Runtime</strong>
            <small>Local application and daemon information</small>
          </span>
          <span>View</span>
        </summary>
        <div className="runtime-card-body">
          <div className="runtime-card-actions">
            <button
              className="button button-secondary"
              type="button"
              onClick={onCopy}
            >
              <Copy size={13} /> Copy diagnostics
            </button>
          </div>
          <dl className="runtime-grid">
            <Definition label="Mode" value={humanize(runtime?.mode)} />
            <Definition
              label="Operating system"
              value={humanize(runtime?.platform.os ?? bootstrap?.platform)}
            />
            <Definition
              label="Desktop version"
              value={bootstrap?.version ?? "Unavailable"}
            />
            <Definition
              label="Daemon version"
              value={runtime?.daemon.version ?? "Unavailable"}
            />
          </dl>
        </div>
      </details>

      <details className="card advanced-config">
        <summary>
          <span>
            <strong>Advanced</strong>
            <small>Daemon information and session controls</small>
          </span>
          <span>View</span>
        </summary>
        <div className="advanced-config-body">
          <DaemonInformation info={runtime?.daemon} />

          {managed && enrolled && user !== "signedOut" && !anotherAccount ? (
            <section
              className="advanced-danger-zone"
              aria-labelledby="logout-heading"
            >
              <div>
                <p className="eyebrow">Danger zone</p>
                <h3 id="logout-heading">
                  {user ? "Sign out" : "Sign out of this organization"}
                </h3>
                <p>
                  {user
                    ? "Signs you out on this device and stops LLM gateway access. The device stays enrolled in your organization."
                    : "Removes this device’s local organization credentials and stops managed access. It does not revoke the device record in the controller."}
                </p>
              </div>
              {confirmingLogout ? (
                <div className="logout-confirmation">
                  <strong>Are you sure?</strong>
                  <div>
                    <button
                      className="button button-secondary"
                      type="button"
                      onClick={() => setConfirmingLogout(false)}
                      disabled={isLoggingOut}
                    >
                      Cancel
                    </button>
                    <button
                      className="button button-danger"
                      type="button"
                      onClick={onLogout}
                      disabled={isLoggingOut}
                    >
                      {isLoggingOut ? (
                        <LoaderCircle className="spin" size={13} />
                      ) : (
                        <LogOut size={13} />
                      )}
                      {isLoggingOut ? "Signing out…" : "Yes, sign out"}
                    </button>
                  </div>
                </div>
              ) : (
                <button
                  className="button button-danger"
                  type="button"
                  onClick={() => setConfirmingLogout(true)}
                >
                  <LogOut size={13} /> Sign out
                </button>
              )}
            </section>
          ) : null}
        </div>
      </details>
    </div>
  );
}
