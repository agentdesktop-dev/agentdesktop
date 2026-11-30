import type { Meta, StoryObj } from "@storybook/react-vite";
import { expect, userEvent } from "storybook/test";

import { ControllerStoryFrame } from "../stories/ControllerStoryFrame";
import { devices, tokenDevice } from "../stories/fixtures";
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
