import type { Meta, StoryObj } from "@storybook/react-vite";
import { expect, fireEvent, spyOn, userEvent, waitFor } from "storybook/test";

import { App } from "./App";
import { navigate } from "./router";
import { controllerSettings, macDevice } from "./stories/fixtures";
import type { ActiveDaemonConfig, AdminSession } from "./types";

const session: AdminSession = {
  mode: "local",
  authenticated: true,
  role: "operator",
  subject: null,
  assurance: null,
  recent_auth_required: false,
};

const active: ActiveDaemonConfig = {
  config: { programs: {} },
  yaml: "programs: {}\n",
  revision: 7,
  sha256: "a".repeat(64),
  source: "database",
  writable: true,
  created_at: null,
  author: null,
  message: null,
  reload_error: null,
};

let reported = false;
let devicesFail = false;
let activeRequests = 0;
let deviceRequests = 0;
let settingsRequests = 0;

const meta = {
  title: "Controller/Configuration page",
  component: App,
  parameters: { layout: "fullscreen" },
  tags: ["test"],
  beforeEach: () => {
    const previousUrl = window.location.href;
    const previousState = window.history.state;
    window.history.replaceState(previousState, "", "/configuration");
    reported = false;
    devicesFail = false;
    activeRequests = 0;
    deviceRequests = 0;
    settingsRequests = 0;
    const interval = globalThis.setInterval.bind(globalThis);
    const timer = spyOn(globalThis, "setInterval").mockImplementation(
      (handler, timeout, ...args) =>
        interval(handler, timeout === 10_000 ? 50 : timeout, ...args),
    );
    const fetch = spyOn(globalThis, "fetch").mockImplementation(
      async (input, init) => {
        const path = new URL(String(input), window.location.origin).pathname;
        if (path === "/auth/session") return Response.json(session);
        if (path === "/api/v1/settings") {
          settingsRequests += 1;
          return session.permissions?.includes("settings.read") === false
            ? Response.json({ error: "forbidden" }, { status: 403 })
            : Response.json(controllerSettings);
        }
        if (path === "/api/v1/devices") {
          deviceRequests += 1;
          if (devicesFail) {
            return Response.json(
              { error: "devices_unavailable" },
              { status: 503 },
            );
          }
          return Response.json([
            {
              ...macDevice,
              config_revision: reported ? 8 : 7,
              config_state: 1,
            },
          ]);
        }
        if (path === "/api/v1/daemon-config/revisions") {
          return Response.json({ revisions: [] });
        }
        if (path === "/api/v1/daemon-config" && init?.method === "PUT") {
          const input = JSON.parse(String(init.body)) as { yaml: string };
          return Response.json({ ...active, revision: 8, yaml: input.yaml });
        }
        if (path === "/api/v1/daemon-config") {
          activeRequests += 1;
          return Response.json(active);
        }
        return Response.json({ error: "not_found" }, { status: 404 });
      },
    );
    return () => {
      fetch.mockRestore();
      timer.mockRestore();
      window.history.replaceState(previousState, "", previousUrl);
    };
  },
} satisfies Meta<typeof App>;

export default meta;
type Story = StoryObj<typeof meta>;

export const RefreshesRolloutWithoutUnmountingEditor: Story = {
  play: async ({ canvas }) => {
    const editor = await canvas.findByRole("textbox", {
      name: "Daemon configuration YAML",
    });
    fireEvent.change(editor, { target: { value: "programs:\n  codex: {}\n" } });
    await userEvent.click(
      canvas.getByRole("button", { name: "Review changes" }),
    );
    await userEvent.click(
      canvas.getByRole("button", { name: "Save configuration" }),
    );
    await expect(await canvas.findByText("Revision 8 saved")).toBeVisible();
    await expect(canvas.getByText("1 not reported")).toBeVisible();
    devicesFail = true;
    await expect(
      await canvas.findByText(/Could not refresh device status/),
    ).toBeVisible();
    await expect(canvas.getByText("Revision 8 saved")).toBeVisible();
    devicesFail = false;
    reported = true;
    await expect(await canvas.findByText("1 applied")).toBeVisible();
    await expect(canvas.getByText("Revision 8 saved")).toBeVisible();
    await expect(activeRequests).toBe(1);
    const requestsAfterRollout = deviceRequests;
    await new Promise((resolve) => setTimeout(resolve, 300));
    await expect(deviceRequests).toBe(requestsAfterRollout);
  },
};

export const ReportsRevisionThisReplicaServes: Story = {
  beforeEach: () => {
    Object.assign(active, {
      served_revision: 6,
      reload_error: "validate stored daemon configuration: unknown field",
    });
    return () => {
      Object.assign(active, { served_revision: undefined, reload_error: null });
    };
  },
  play: async ({ canvas }) => {
    await expect(
      await canvas.findByText(/still serving revision 6: validate stored/),
    ).toBeVisible();
  },
};

export const GuardsBackAndForward: Story = {
  play: async ({ canvas }) => {
    await canvas.findByRole("textbox", { name: "Daemon configuration YAML" });
    navigate("/configuration?history=1");
    navigate("/configuration?history=2");
    window.history.back();
    await waitFor(() => expect(window.location.search).toBe("?history=1"));
    fireEvent.change(
      canvas.getByRole("textbox", { name: "Daemon configuration YAML" }),
      { target: { value: "programs:\n  codex: {}\n" } },
    );
    const confirm = spyOn(window, "confirm").mockReturnValue(false);
    try {
      window.history.back();
      await waitFor(() => expect(confirm).toHaveBeenCalledTimes(1));
      await waitFor(() => expect(window.location.search).toBe("?history=1"));
      window.history.forward();
      await waitFor(() => expect(confirm).toHaveBeenCalledTimes(2));
      await waitFor(() => expect(window.location.search).toBe("?history=1"));
      await expect(
        canvas.getByRole("textbox", { name: "Daemon configuration YAML" }),
      ).toHaveValue("programs:\n  codex: {}\n");
    } finally {
      confirm.mockRestore();
    }
  },
};

export const SkipsVersionWithoutSettingsPermission: Story = {
  beforeEach: () => {
    session.permissions = ["daemon-config.read", "devices.list"];
    return () => {
      delete session.permissions;
    };
  },
  play: async ({ canvas }) => {
    await canvas.findByRole("textbox", { name: "Daemon configuration YAML" });
    await expect(settingsRequests).toBe(0);
    await expect(canvas.queryByRole("button", { name: /^Version/ })).toBeNull();
    await expect(canvas.queryByRole("alert")).toBeNull();
    // Settings still asks for itself, so its 403 shows only there.
    navigate("/settings");
    await waitFor(() => expect(settingsRequests).toBe(1));
    await expect(await canvas.findByRole("alert")).toBeVisible();
  },
};
