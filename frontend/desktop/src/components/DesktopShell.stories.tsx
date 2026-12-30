import { parseProductVersion } from "@agentdesktop/ui";
import type { Meta, StoryObj } from "@storybook/react-vite";
import { expect, fn, userEvent } from "storybook/test";

import { DesktopShell } from "./DesktopShell";
import { StatusLoading } from "./StatusLoading";

const meta = {
  title: "Desktop/Shell",
  component: DesktopShell,
  parameters: { layout: "fullscreen" },
  tags: ["test"],
  args: {
    children: <StatusLoading view="home" />,
    fullWidth: false,
    isRefreshing: false,
    notice: null,
    onNavigate: fn(),
    onRefresh: fn(),
    pageTitle: "Status",
    refreshError: null,
    view: "home",
  },
} satisfies Meta<typeof DesktopShell>;

export default meta;
type Story = StoryObj<typeof meta>;

export const CheckingStatus: Story = {
  play: async ({ args, canvas }) => {
    await expect(
      canvas.getByRole("heading", { name: "Checking status" }),
    ).toBeVisible();
    await userEvent.click(canvas.getByRole("button", { name: "Tools" }));
    await expect(args.onNavigate).toHaveBeenCalledWith("tools");
    await userEvent.click(canvas.getByRole("button", { name: "Settings" }));
    await expect(args.onNavigate).toHaveBeenCalledWith("settings");
  },
};

export const DiscoveringTools: Story = {
  args: {
    children: <StatusLoading view="tools" />,
    pageTitle: "Tools",
    view: "tools",
  },
};

export const ManagedDeviceNavigation: Story = {
  args: { showUsage: true },
  play: async ({ args, canvas }) => {
    await userEvent.click(canvas.getByRole("button", { name: "Usage" }));
    await expect(args.onNavigate).toHaveBeenCalledWith("usage");
  },
};

export const VersionChip: Story = {
  args: { version: parseProductVersion("0.8.0") },
  play: async ({ args, canvas }) => {
    const chip = canvas.getByRole("button", { name: "Version v0.8.0" });
    await expect(chip).not.toHaveAttribute("aria-describedby");
    await expect(canvas.queryByRole("tooltip", { hidden: true })).toBeNull();
    await userEvent.click(chip);
    await expect(args.onNavigate).toHaveBeenCalledWith("settings", "about");
  },
};

export const LocalVersionChip: Story = {
  args: { version: parseProductVersion("0.8.0-4-g3f9c2ab") },
  play: async ({ canvas }) => {
    const chip = canvas.getByRole("button", {
      name: "Version v0.8.0-4-g3f9c2ab",
    });
    await expect(chip).toHaveAccessibleDescription(
      "Version: v0.8.0-4-g3f9c2ab (local build)",
    );
    chip.focus();
    await userEvent.keyboard("{Escape}");
    await expect(canvas.getByRole("tooltip", { hidden: true })).toHaveAttribute(
      "hidden",
    );
  },
};

export const TopBarVersionChip: Story = {
  args: { version: parseProductVersion("0.8.0-4-g3f9c2ab") },
  globals: { viewport: { value: "reflow", isRotated: false } },
  play: async ({ canvas, canvasElement }) => {
    const root = canvasElement.ownerDocument.documentElement;
    const chip = canvas.getByRole("button", {
      name: "Version v0.8.0-4-g3f9c2ab",
    });
    chip.focus();
    const chipBox = chip.getBoundingClientRect();
    const tipBox = canvas.getByRole("tooltip").getBoundingClientRect();
    // In the top bar, with the tooltip below the chip and inside the window.
    await expect(chipBox.width).toBeGreaterThan(40);
    await expect(chipBox.bottom).toBeLessThan(60);
    await expect(tipBox.top).toBeGreaterThan(chipBox.bottom);
    await expect(tipBox.left).toBeGreaterThanOrEqual(0);
    await expect(tipBox.right).toBeLessThanOrEqual(root.clientWidth);
    await expect(root.scrollWidth).toBeLessThanOrEqual(root.clientWidth);
  },
};

export const TruncatedVersionChip: Story = {
  args: { version: parseProductVersion("1.0.0-rc.1+build.20261218.abcdef") },
  play: async ({ canvas }) => {
    const chip = canvas.getByRole("button", {
      name: "Version v1.0.0-rc.1+build.20261218.abcdef",
    });
    await expect(chip).toHaveAccessibleDescription(
      "Version: v1.0.0-rc.1+build.20261218.abcdef",
    );
  },
};

export const UnknownVersion: Story = {
  args: { version: parseProductVersion("unknown") },
  play: async ({ canvas }) => {
    await expect(canvas.queryByText("Version")).toBeNull();
  },
};

export const LoadingVersion: Story = {
  args: { version: null },
  play: async ({ canvas }) => {
    await expect(canvas.queryByRole("button", { name: /^Version/ })).toBeNull();
  },
};

export const StandaloneHasNoUsage: Story = {
  play: async ({ canvas }) => {
    await expect(canvas.queryByRole("button", { name: "Usage" })).toBeNull();
  },
};

export const Refreshing: Story = {
  args: { isRefreshing: true },
};

export const PartialRefreshError: Story = {
  args: {
    refreshError:
      "Couldn’t refresh tool inventory. Showing available or last known information.",
  },
};

export const EnrollmentSettings: Story = {
  args: { fullWidth: true, pageTitle: "Enrollment" },
  play: async ({ args, canvas }) => {
    await userEvent.click(canvas.getByRole("button", { name: "Settings" }));
    await expect(args.onNavigate).toHaveBeenCalledWith("settings");
  },
};

export const DarkError: Story = {
  ...PartialRefreshError,
  globals: { colorMode: "dark" },
};
