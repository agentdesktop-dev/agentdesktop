import {
  AboutVersion,
  AppearancePreference,
  CardHeader,
  parseProductVersion,
} from "@agentdesktop/ui";

import { ErrorState, PageSkeleton } from "../components/ViewStates";
import type { ControllerSettings } from "../types";

export function SettingsView({
  data,
  loading = false,
  error,
  authMode,
  aboutScrollRequest,
}: {
  data?: ControllerSettings | null;
  loading?: boolean;
  error?: string | null;
  authMode?: "local" | "authenticated";
  /** Each new value scrolls to the About card. */
  aboutScrollRequest?: number;
}) {
  return (
    <div className="stack">
      <section className="card">
        <CardHeader
          heading="h2"
          title="Appearance"
          description="Personalize the fleet UI in this browser."
        />
        <AppearancePreference description="System follows your device’s appearance. Saved in this browser only." />
      </section>
      <section className="section-intro">
        <div>
          <h2>Controller settings</h2>
          <p>Runtime capabilities for this controller instance.</p>
        </div>
      </section>
      {loading ? (
        <PageSkeleton />
      ) : error || !data ? (
        <ErrorState message={error} />
      ) : (
        <section className="settings-list">
          <SettingRow
            title="Fleet API"
            description={data.fleet_listen}
            enabled
          />
          <SettingRow
            title="Admin UI"
            description={data.admin_listen}
            enabled
          />
          <SettingRow
            title="TLS"
            description="Encrypted fleet transport"
            enabled={data.tls_enabled}
          />
          <SettingRow
            title="OIDC enrollment"
            description="Interactive SSO-based device enrollment"
            enabled={data.oidc_enabled}
          />
          <SettingRow
            title="Gateway JWT issuer"
            description="Short-lived LLM gateway credentials"
            enabled={data.gateway_jwt_enabled}
          />
          <SettingRow
            title="Usage collection"
            description="Token and cost records from agentgateway"
            enabled={data.usage_enabled}
          />
        </section>
      )}
      <section className="local-notice">
        <div>
          <strong>
            {authMode === "authenticated"
              ? "Authenticated access"
              : "Local mode"}
          </strong>
          <span>
            {authMode === "authenticated"
              ? "Access follows assigned permissions. Sessions end after a period without foreground interaction; sensitive actions may require signing in again."
              : "The admin interface is available on loopback interfaces without organization sign-in."}
          </span>
        </div>
      </section>
      {/* Outside the loading branch so the scroll target exists right away. */}
      <AboutVersion
        version={loading ? null : parseProductVersion(data?.version)}
        commit={data?.commit}
        commitDate={data?.commit_date}
        scrollRequest={aboutScrollRequest}
      />
    </div>
  );
}

function SettingRow({
  title,
  description,
  enabled,
}: {
  title: string;
  description: string;
  enabled: boolean;
}) {
  return (
    <div className="setting-row">
      <div>
        <strong>{title}</strong>
        <span>{description}</span>
      </div>
      <span className={`badge ${enabled ? "success" : "neutral"}`}>
        {enabled ? "Enabled" : "Disabled"}
      </span>
    </div>
  );
}
