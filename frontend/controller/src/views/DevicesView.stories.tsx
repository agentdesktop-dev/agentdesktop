import type { Meta, StoryObj } from "@storybook/react-vite";
import { expect, userEvent } from "storybook/test";

import { emptyDeviceQuery } from "../deviceFilters";
import { ControllerStoryFrame } from "../stories/ControllerStoryFrame";
import { devices, largeFleet, tokenDevice } from "../stories/fixtures";
import { DevicesView } from "./DevicesView";

const meta = {
  title: "Controller/Devices",
  component: DevicesView,
  decorators: [
    (Story) => (
      <ControllerStoryFrame path="/devices">
        <Story />
      </ControllerStoryFrame>
    ),
  ],
  parameters: { layout: "fullscreen" },
  tags: ["test"],
  args: { devices },
} satisfies Meta<typeof DevicesView>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Populated: Story = {};

export const SearchesDevices: Story = {
  play: async ({ canvas }) => {
    await userEvent.type(
      canvas.getByRole("textbox", { name: "Search devices" }),
      "linux",
    );
    await expect(canvas.getByText("build-linux")).toBeVisible();
    await expect(canvas.queryByText("dev-mac")).not.toBeInTheDocument();
  },
};

export const ShowsWhoEnrolledEachDevice: Story = {
  play: async ({ canvas }) => {
    // Two Macs can be told apart even when the OS name is generic.
    await expect(canvas.getByText("Mac.lan")).toBeVisible();
    await expect(canvas.getByText("sam.okafor@example.com")).toBeVisible();
    // The fixture Mac and the failed-config device share an owner, so expect both rows.
    await expect(canvas.getAllByText("developer@example.com")).toHaveLength(2);
  },
};

export const ShowsARejectedConfiguration: Story = {
  play: async ({ canvas }) => {
    await expect(
      canvas.getByTitle(
        "Refused by the device's local policy (daemon.controllerLimits)",
      ),
    ).toHaveTextContent("Rejected · r4");
  },
};

export const SearchesByOwner: Story = {
  play: async ({ canvas }) => {
    await userEvent.type(
      canvas.getByRole("textbox", { name: "Search devices" }),
      "okafor",
    );
    await expect(canvas.getByText("Mac.lan")).toBeVisible();
    await expect(canvas.queryByText("build-linux")).not.toBeInTheDocument();
  },
};

export const DeviceWithoutAReadableOwnerStillRenders: Story = {
  play: async ({ canvas }) => {
    await expect(canvas.getByText("build-linux")).toBeVisible();
  },
};

export const ShowsTheEnrollmentTokenOfATokenDevice: Story = {
  args: { devices: [...devices, tokenDevice] },
  play: async ({ canvas }) => {
    await expect(canvas.getByText("Token batch-2026-11")).toBeVisible();
  },
};

export const SearchesByEnrollmentToken: Story = {
  args: { devices: [...devices, tokenDevice] },
  play: async ({ canvas }) => {
    await userEvent.type(
      canvas.getByRole("textbox", { name: "Search devices" }),
      "batch-2026",
    );
    await expect(canvas.getByText("kiosk-01")).toBeVisible();
    await expect(canvas.queryByText("dev-mac")).not.toBeInTheDocument();
  },
};

export const NoMatches: Story = {
  play: async ({ canvas }) => {
    await userEvent.type(
      canvas.getByRole("textbox", { name: "Search devices" }),
      "not-a-device",
    );
    await expect(canvas.getByText("No matching devices")).toBeVisible();
  },
};

export const FiltersByStatus: Story = {
  play: async ({ canvas }) => {
    await userEvent.click(
      canvas.getByRole("button", { name: "Status filter" }),
    );
    await userEvent.click(canvas.getByRole("checkbox", { name: /Offline/ }));
    await expect(canvas.getByText("build-linux")).toBeVisible();
    await expect(canvas.queryByText("dev-mac")).not.toBeInTheDocument();
    await expect(
      canvas.getByRole("button", { name: "Status filter, 1 selected" }),
    ).toHaveAttribute("title", "Offline");
  },
};

export const CombinesSelectionsWithinAFilter: Story = {
  play: async ({ canvas }) => {
    await userEvent.click(
      canvas.getByRole("button", { name: "Platform filter" }),
    );
    await userEvent.click(canvas.getByRole("checkbox", { name: /Linux/ }));
    await userEvent.click(canvas.getByRole("checkbox", { name: /Windows/ }));
    await expect(canvas.getByText("build-linux")).toBeVisible();
    await expect(canvas.getByText("design-windows")).toBeVisible();
    await expect(canvas.queryByText("dev-mac")).not.toBeInTheDocument();
    await expect(canvas.getByRole("status")).toHaveTextContent("3 of 5");
  },
};

export const MatchesAllSelectedTools: Story = {
  args: {
    devices: [
      ...devices,
      { ...tokenDevice, installed_tools: ["claude-code", "cursor"] },
    ],
  },
  play: async ({ canvas }) => {
    await userEvent.click(canvas.getByRole("button", { name: "Tools filter" }));
    await userEvent.click(
      canvas.getByRole("checkbox", { name: /Claude Code/ }),
    );
    await userEvent.click(canvas.getByRole("checkbox", { name: /Cursor/ }));
    // Any selected tool: every Mac fixture has Claude Code.
    await expect(canvas.getByText("dev-mac")).toBeVisible();
    await userEvent.click(canvas.getByRole("button", { name: "All" }));
    await expect(canvas.getByText("kiosk-01")).toBeVisible();
    await expect(canvas.queryByText("dev-mac")).not.toBeInTheDocument();
  },
};

export const FiltersByConfigurationState: Story = {
  play: async ({ canvas }) => {
    await userEvent.click(
      canvas.getByRole("button", { name: "Configuration filter" }),
    );
    await userEvent.click(canvas.getByRole("checkbox", { name: /Failed/ }));
    await userEvent.click(canvas.getByRole("checkbox", { name: /Rejected/ }));
    await expect(canvas.getByText("design-windows")).toBeVisible();
    await expect(canvas.getByText("limits-device")).toBeVisible();
    await expect(canvas.queryByText("dev-mac")).not.toBeInTheDocument();
    await expect(canvas.queryByText("build-linux")).not.toBeInTheDocument();
  },
};

export const ClosesTheFilterMenuWithEscape: Story = {
  play: async ({ canvas }) => {
    const trigger = canvas.getByRole("button", { name: "Agent filter" });
    await userEvent.click(trigger);
    await expect(
      canvas.getByRole("group", { name: "Agent options" }),
    ).toBeVisible();
    await userEvent.keyboard("{Escape}");
    await expect(
      canvas.queryByRole("group", { name: "Agent options" }),
    ).not.toBeInTheDocument();
    await expect(trigger).toHaveFocus();
  },
};

export const ClearsFiltersFromTheEmptyState: Story = {
  args: { initialQuery: { ...emptyDeviceQuery, search: "not-a-device" } },
  play: async ({ canvas }) => {
    await userEvent.click(
      canvas.getByRole("button", { name: "Clear search and filters" }),
    );
    await expect(canvas.getByText("dev-mac")).toBeVisible();
    await expect(
      canvas.getByRole("textbox", { name: "Search devices" }),
    ).toHaveValue("");
  },
};

export const LargeFleet: Story = {
  // Built at render time: devices seen 20 seconds before load would otherwise
  // turn offline once the story has been open for a minute.
  render: (args) => <DevicesView {...args} devices={largeFleet(352)} />,
};

export const Empty: Story = {
  args: { devices: [] },
};

export const Loading: Story = {
  args: { devices: [], loading: true },
};

export const LoadError: Story = {
  args: { devices: [], error: "The controller is unavailable." },
};

export const MobileReflow: Story = {
  globals: { viewport: { value: "mobile", isRotated: false } },
  play: async ({ canvasElement }) => {
    const documentElement = canvasElement.ownerDocument.documentElement;
    const viewportWidth = canvasElement.ownerDocument.defaultView?.innerWidth;
    await expect(documentElement.scrollWidth).toBeLessThanOrEqual(
      viewportWidth ?? 0,
    );
  },
};
