import type { Meta, StoryObj } from "@storybook/react-vite";
import { expect, fn, userEvent, within } from "storybook/test";

import { ControllerStoryFrame } from "../stories/ControllerStoryFrame";
import {
  deviceDetail,
  deviceUsageReport,
  emptyDeviceDetail,
  emptyUsageReport,
  failedDeviceDetail,
  oldAgentDeviceDetail,
  optedOutDeviceDetail,
  rejectedDeviceDetail,
  staleDiscoveryDeviceDetail,
} from "../stories/fixtures";
import { DeviceView } from "./DeviceView";

const meta = {
  title: "Controller/Device details",
  component: DeviceView,
  decorators: [
    (Story) => (
      <ControllerStoryFrame path="/devices/device-mac-12345678">
        <Story />
      </ControllerStoryFrame>
    ),
  ],
  parameters: { layout: "fullscreen" },
  tags: ["test"],
  args: {
    deleteError: null,
    deleteOpen: false,
    deleting: false,
    device: deviceDetail,
    onDeleteCancel: fn(),
    onDeleteConfirm: fn(),
    onDeleteRequest: fn(),
  },
} satisfies Meta<typeof DeviceView>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Healthy: Story = {
  play: async ({ canvas }) => {
    await expect(canvas.getByText("Ollama")).toBeVisible();
    await expect(canvas.getByText("qwen3:8b")).toBeVisible();
  },
};

export const ShowsWhoEnrolledTheDevice: Story = {
  play: async ({ canvas }) => {
    await expect(canvas.getByText("Enrolled by")).toBeVisible();
    // The owner appears in the device information list.
    await expect(
      canvas.getAllByText("developer@example.com").length,
    ).toBeGreaterThan(0);
  },
};

export const OmitsEnrolledByWithoutAReadableName: Story = {
  args: { device: { ...deviceDetail, enrolled_by_name: null } },
  play: async ({ canvas }) => {
    await expect(canvas.queryByText("Enrolled by")).not.toBeInTheDocument();
    // Everything else on the page is unaffected.
    await expect(canvas.getByText("Device information")).toBeVisible();
  },
};

export const ShowsAUserSignIn: Story = {
  play: async ({ canvas }) => {
    await expect(canvas.getByText("User sign-in")).toBeVisible();
    await expect(canvas.getByText("https://issuer.example")).toBeVisible();
  },
};

export const ShowsTheEnrollmentToken: Story = {
  args: {
    device: {
      ...deviceDetail,
      enrolled_by_issuer: "",
      enrolled_by_subject: "",
      enrolled_by_name: null,
      enrollment_token_issuer: "jamf",
      enrollment_token_id: "batch-2026-11",
    },
  },
  play: async ({ canvas }) => {
    await expect(canvas.getByText("Enrollment token")).toBeVisible();
    await expect(canvas.getByText("jamf")).toBeVisible();
    await expect(canvas.getByText("batch-2026-11")).toBeVisible();
    await expect(canvas.queryByText("Enrolled by")).not.toBeInTheDocument();
  },
};

export const ShowsTheEnrollmentTokenClaims: Story = {
  args: {
    device: {
      ...deviceDetail,
      enrolled_by_issuer: "",
      enrolled_by_subject: "",
      enrolled_by_name: null,
      enrollment_token_issuer: "jamf",
      enrollment_token_id: "engineering-2026-12",
      enrollment_token_claims: {
        iss: "jamf",
        jti: "engineering-2026-12",
        team: "Mobile",
        rings: ["canary", "pilot"],
      },
    },
  },
  play: async ({ canvas }) => {
    await expect(canvas.getByText("Enrollment token claims")).toBeVisible();
    await expect(canvas.getByText("team")).toBeVisible();
    await expect(canvas.getByText("Mobile")).toBeVisible();
    await expect(canvas.getByText('["canary","pilot"]')).toBeVisible();
  },
};

export const ShowsNoClaimsForATokenEnrolledBeforeTheyWereKept: Story = {
  args: {
    device: {
      ...deviceDetail,
      enrollment_token_issuer: "jamf",
      enrollment_token_id: "batch-2026-11",
      enrollment_token_claims: null,
    },
  },
  play: async ({ canvas }) => {
    await expect(canvas.getByText(/No claims were stored/)).toBeVisible();
  },
};

export const ShowsTheAssignedConfiguration: Story = {
  args: { device: deviceDetail },
  play: async ({ canvas }) => {
    await expect(canvas.getByText("Assigned configuration")).toBeVisible();
    await expect(canvas.getByText("engineering-next")).toBeVisible();
  },
};

export const ShowsNoAssignedConfigurationBeforeOneIsSent: Story = {
  args: { device: { ...deviceDetail, daemon_config_name: null } },
  play: async ({ canvas }) => {
    await expect(canvas.getByText("Assigned configuration")).toBeVisible();
    await expect(
      canvas.queryByText("engineering-next"),
    ).not.toBeInTheDocument();
  },
};

export const ShowsNoTokenClaimsForAUserEnrolledDevice: Story = {
  args: { device: deviceDetail },
  play: async ({ canvas }) => {
    await expect(
      canvas.queryByText("Enrollment token claims"),
    ).not.toBeInTheDocument();
  },
};

export const ShowsTheUserSignedInOnATokenEnrolledDevice: Story = {
  args: {
    device: {
      ...deviceDetail,
      enrollment_token_issuer: "fleet-operator",
      enrollment_token_id: "batch-2026-11",
    },
  },
  play: async ({ canvas }) => {
    await expect(canvas.getByText("Signed-in user")).toBeVisible();
    await expect(canvas.queryByText("Enrolled by")).not.toBeInTheDocument();
    await expect(canvas.getByText("fleet-operator")).toBeVisible();
  },
};

export const ShowsNoUserOnASignedOutTokenEnrolledDevice: Story = {
  args: {
    device: {
      ...deviceDetail,
      enrolled_by_issuer: "",
      enrolled_by_subject: "",
      enrolled_by_name: null,
      enrollment_token_issuer: "fleet-operator",
      enrollment_token_id: "batch-2026-11",
    },
  },
  play: async ({ canvas }) => {
    await expect(canvas.queryByText("Enrolled by")).not.toBeInTheDocument();
    await expect(canvas.getByText("Signed-in user")).toBeVisible();
    await expect(canvas.getByText("None")).toBeVisible();
  },
};

export const BrowsesDiscoveredCapabilities: Story = {
  play: async ({ canvas }) => {
    await userEvent.click(
      canvas.getByText("VS Code", { selector: ".tool-inventory-item strong" }),
    );
    await expect(
      canvas.getByRole("tab", { name: "MCP servers 7" }),
    ).toHaveAttribute("aria-selected", "true");
    await userEvent.click(canvas.getByRole("tab", { name: "Skills 11" }));
    const skillsPanel = within(
      await canvas.findByRole("tabpanel", { name: "Skills 11" }),
    );
    await expect(skillsPanel.getByText("Release workflow")).toBeVisible();
    await userEvent.click(
      skillsPanel.getByRole("button", { name: "Next Skills page" }),
    );
    await expect(skillsPanel.getByText("Performance diagnosis")).toBeVisible();
  },
};

export const ConfigurationFailed: Story = {
  args: { device: failedDeviceDetail },
  play: async ({ canvas }) => {
    await expect(canvas.getByText("Managed programs")).toBeVisible();
    await expect(canvas.getByText("Conflict")).toBeVisible();
    await expect(canvas.getByText("Blocked")).toBeVisible();
    await expect(
      canvas.getByText("not applied: vscode conflicted"),
    ).toBeVisible();
  },
};

export const ConfigurationRejected: Story = {
  args: { device: rejectedDeviceDetail },
  play: async ({ canvas }) => {
    await expect(
      canvas.getByTitle(
        "Refused by the device's local policy (daemon.controllerLimits)",
      ),
    ).toHaveTextContent("Rejected · r4");
    await expect(
      canvas.getByText(
        /is not in daemon\.controllerLimits\.allowedGatewayOrigins/,
      ),
    ).toBeVisible();
    // The programs still in effect are listed, under a note that the
    // rejected revision was not applied.
    await expect(
      canvas.getByText(/^Revision 4 was not applied\./),
    ).toBeVisible();
    const programs = within(
      canvas
        .getByRole("heading", { name: "Managed programs" })
        .closest("section") as HTMLElement,
    );
    await expect(programs.getByText("Claude Code")).toBeVisible();
  },
};

export const ProgramOptedOut: Story = {
  args: { device: optedOutDeviceDetail },
  play: async ({ canvas }) => {
    await expect(canvas.getByText("Opted out")).toHaveAttribute(
      "title",
      "The device user opted out of this program",
    );
    await expect(canvas.getByText("Applied")).not.toHaveAttribute("title");
  },
};

export const OlderAgentWithoutProgramStatus: Story = {
  args: { device: oldAgentDeviceDetail },
  play: async ({ canvas }) => {
    await expect(
      canvas.getByText(
        "Per-program status is not reported by this agent version",
      ),
    ).toBeVisible();
  },
};

export const StaleDiscovery: Story = {
  args: { device: staleDiscoveryDeviceDetail },
  play: async ({ canvas }) => {
    const stale = within(
      canvas.getByRole("list", { name: "Out-of-date inventory" }),
    );
    await expect(
      stale.getByText(
        "VS Code inventory is from 2h ago: discovery timed out after 60s",
      ),
    ).toBeVisible();
    await expect(
      stale.getByText(
        "Cursor has not been inventoried since the agent started: discovery still running from an earlier scan",
      ),
    ).toBeVisible();
    await expect(
      canvas.getByText("Not scanned by this agent version: Grok Build, Pi"),
    ).toBeVisible();
  },
};

export const FreshDiscoveryHasNoStaleWarning: Story = {
  play: async ({ canvas }) => {
    await expect(
      canvas.queryByRole("list", { name: "Out-of-date inventory" }),
    ).not.toBeInTheDocument();
    await expect(
      canvas.queryByText(/Not scanned by this agent version/),
    ).not.toBeInTheDocument();
  },
};

export const NoActivityOrTools: Story = {
  args: { device: emptyDeviceDetail },
};

export const RequestsDeletion: Story = {
  play: async ({ args, canvas }) => {
    await userEvent.click(
      canvas.getByRole("button", { name: "Delete device" }),
    );
    await expect(args.onDeleteRequest).toHaveBeenCalledOnce();
  },
};

export const DeleteConfirmation: Story = {
  args: { deleteOpen: true },
  play: async ({ args, canvas }) => {
    const dialog = within(canvas.getByRole("dialog"));
    await expect(
      dialog.getByRole("heading", { name: "Delete dev-mac?" }),
    ).toBeVisible();
    await userEvent.click(
      dialog.getByRole("button", { name: "Delete device" }),
    );
    await expect(args.onDeleteConfirm).toHaveBeenCalledOnce();
  },
};

export const DeleteFailed: Story = {
  args: {
    deleteError: "The controller could not remove this device.",
    deleteOpen: true,
  },
};

export const ViewerCannotDelete: Story = {
  args: { canDelete: false },
  play: async ({ canvas }) => {
    await expect(
      canvas.queryByRole("button", { name: "Delete device" }),
    ).not.toBeInTheDocument();
  },
};

export const RecentAuthenticationRequired: Story = {
  args: {
    deleteOpen: true,
    deleteError: "Sign in again before deleting this device.",
    reauthenticate: true,
  },
  play: async ({ canvas }) => {
    const dialog = within(canvas.getByRole("dialog"));
    await expect(
      dialog.getByRole("link", { name: "Sign in again" }),
    ).toHaveAttribute("href", "/auth/login?reauthenticate=true");
    await expect(
      dialog.queryByRole("button", { name: "Delete device" }),
    ).not.toBeInTheDocument();
    await expect(canvas.getByRole("button", { name: "Cancel" })).toBeEnabled();
  },
};

export const Deleting: Story = {
  args: { deleteOpen: true, deleting: true },
};

export const WithUsage: Story = {
  args: { usage: deviceUsageReport },
  play: async ({ canvas }) => {
    await expect(canvas.getByRole("heading", { name: "Usage" })).toBeVisible();
    const tools = within(canvas.getByRole("table", { name: "Usage by tool" }));
    await expect(tools.getByText("Claude Code")).toBeVisible();
    await expect(
      canvas.getByRole("link", { name: "View in Usage" }),
    ).toHaveAttribute("href", "/usage?range=30d&device=device-mac-12345678");
  },
};

export const WithoutRecentUsage: Story = {
  args: { usage: emptyUsageReport },
  play: async ({ canvas }) => {
    await expect(
      canvas.getByText("No LLM gateway usage in the last 30 days."),
    ).toBeVisible();
  },
};

export const Dark: Story = {
  ...BrowsesDiscoveredCapabilities,
  globals: { colorMode: "dark" },
};

export const DarkStaleDiscovery: Story = {
  ...StaleDiscovery,
  globals: { colorMode: "dark" },
};

export const DarkDeleteFailed: Story = {
  ...DeleteFailed,
  globals: { colorMode: "dark" },
};
