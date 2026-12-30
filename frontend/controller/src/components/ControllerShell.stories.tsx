import { parseProductVersion } from "@agentdesktop/ui";
import type { Meta, StoryObj } from "@storybook/react-vite";
import { Puzzle } from "lucide-react";
import { expect, fn, userEvent } from "storybook/test";

import { controllerSettings } from "../stories/fixtures";
import { ControllerShell } from "./ControllerShell";
import { ErrorState, NotFound, PageSkeleton } from "./ViewStates";

const meta = {
  title: "Controller/Shell",
  component: ControllerShell,
  parameters: { layout: "fullscreen" },
  tags: ["test"],
  args: {
    children: <PageSkeleton />,
    onRefresh: fn(),
    path: "/",
    version: parseProductVersion(controllerSettings.version),
  },
} satisfies Meta<typeof ControllerShell>;

export default meta;
type Story = StoryObj<typeof meta>;

export const LoadingOverview: Story = {};

export const LoadingDevices: Story = {
  args: { children: <PageSkeleton rows={5} />, path: "/devices" },
};

export const ControllerError: Story = {
  args: {
    children: <ErrorState message="The controller is unavailable." />,
    path: "/devices",
  },
};

export const UnknownRoute: Story = {
  args: { children: <NotFound />, path: "/missing" },
};

export const VersionChip: Story = {
  args: { version: parseProductVersion("0.8.0") },
  play: async ({ canvas }) => {
    const chip = canvas.getByRole("button", { name: "Version v0.8.0" });
    await expect(chip).not.toHaveAttribute("aria-describedby");
    const storyUrl = window.location.href;
    await userEvent.click(chip);
    await expect(window.location.pathname).toBe("/settings");
    await expect(window.location.hash).toBe("#about");
    window.history.replaceState(null, "", storyUrl);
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

export const TopBarVersionChip: Story = {
  args: { version: parseProductVersion("0.8.0-4-g3f9c2ab") },
  globals: { viewport: { value: "compact", isRotated: false } },
  play: async ({ canvas, canvasElement }) => {
    const root = canvasElement.ownerDocument.documentElement;
    const chip = canvas.getByRole("button", {
      name: "Version v0.8.0-4-g3f9c2ab",
    });
    chip.focus();
    const chipBox = chip.getBoundingClientRect();
    const tipBox = canvas.getByRole("tooltip").getBoundingClientRect();
    // In the top bar, with the tooltip below the chip and inside the window.
    await expect(chipBox.bottom).toBeLessThan(60);
    await expect(tipBox.top).toBeGreaterThan(chipBox.bottom);
    await expect(tipBox.left).toBeGreaterThanOrEqual(0);
    await expect(tipBox.right).toBeLessThanOrEqual(root.clientWidth);
    await expect(root.scrollWidth).toBeLessThanOrEqual(root.clientWidth);
  },
};

export const TopBarKeepsVersionAt320: Story = {
  args: { version: parseProductVersion("0.8.0") },
  globals: { viewport: { value: "mobile", isRotated: false } },
  play: async ({ canvas, canvasElement }) => {
    const root = canvasElement.ownerDocument.documentElement;
    await expect(
      canvas.getByRole("button", { name: "Version v0.8.0" }),
    ).toBeVisible();
    await expect(root.scrollWidth).toBeLessThanOrEqual(root.clientWidth);
  },
};

export const TopBarWithExtensions: Story = {
  args: {
    version: parseProductVersion("0.8.0"),
    extensions: ["Reports", "Policies"].map((label) => ({
      path: `/${label.toLowerCase()}`,
      label,
      permission: "admin.read",
      icon: Puzzle,
      component: PageSkeleton,
    })),
  },
  globals: { viewport: { value: "mobile", isRotated: false } },
  play: async ({ canvas, canvasElement }) => {
    const root = canvasElement.ownerDocument.documentElement;
    const nav = canvas.getByRole("navigation", { name: "Primary navigation" });
    // Eight items do not fit at 320px, so the nav scrolls instead of the page.
    await expect(nav.querySelectorAll("a")).toHaveLength(8);
    await expect(nav.scrollWidth).toBeGreaterThan(nav.clientWidth);
    await expect(root.scrollWidth).toBeLessThanOrEqual(root.clientWidth);
    const chip = canvas.getByRole("button", { name: "Version v0.8.0" });
    await expect(chip).toBeVisible();
    await expect(chip.getBoundingClientRect().right).toBeLessThanOrEqual(
      root.clientWidth,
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
