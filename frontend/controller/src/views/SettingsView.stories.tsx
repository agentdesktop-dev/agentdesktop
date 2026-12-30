import type { Meta, StoryObj } from "@storybook/react-vite";
import { expect, spyOn, userEvent, within } from "storybook/test";

import { ControllerStoryFrame } from "../stories/ControllerStoryFrame";
import { controllerSettings } from "../stories/fixtures";
import { SettingsView } from "./SettingsView";

const meta = {
  title: "Controller/Settings",
  component: SettingsView,
  decorators: [
    (Story) => (
      <ControllerStoryFrame path="/settings">
        <Story />
      </ControllerStoryFrame>
    ),
  ],
  parameters: { layout: "fullscreen" },
  tags: ["test"],
  args: { data: controllerSettings },
} satisfies Meta<typeof SettingsView>;

export default meta;
type Story = StoryObj<typeof meta>;

function about(canvasElement: HTMLElement) {
  return within(within(canvasElement).getByRole("region", { name: "About" }));
}

export const AllCapabilities: Story = {
  play: async ({ canvasElement }) => {
    const card = about(canvasElement);
    await expect(card.getByText("Version Information")).toBeVisible();
    await expect(card.getByText("v0.1.1")).toBeVisible();
    // The controller reports no commit or date, so those rows stay hidden.
    await expect(card.queryByText("Commit")).toBeNull();
    await expect(card.queryByText("Build Date")).toBeNull();
  },
};

export const AboutCopiesVersion: Story = {
  args: { data: { ...controllerSettings, version: "0.8.0" } },
  play: async ({ canvasElement }) => {
    const card = about(canvasElement);
    const writeText = spyOn(navigator.clipboard, "writeText").mockResolvedValue(
      undefined,
    );
    await userEvent.click(card.getByRole("button", { name: "Copy version" }));
    await expect(writeText).toHaveBeenCalledWith("v0.8.0");
    await expect(card.getByRole("button", { name: "Copied" })).toBeVisible();
    await expect(
      card.getByText("version copied", { selector: "[role=status]" }),
    ).toBeInTheDocument();
    writeText.mockRestore();
  },
};

export const AboutWithBuildInfo: Story = {
  args: {
    data: {
      ...controllerSettings,
      version: "0.8.0-3-g50e84d1",
      commit: "50e84d1759eb8869f2e61d4b2a7a4a07a9af8473",
      commit_date: "2026-12-03",
    },
  },
  play: async ({ canvasElement }) => {
    const card = about(canvasElement);
    await expect(card.getByText("v0.8.0-3-g50e84d1")).toBeVisible();
    const commit = "50e84d1759eb8869f2e61d4b2a7a4a07a9af8473";
    await expect(card.getByText(commit)).toBeVisible();
    await expect(card.getByText("2026-12-03")).toBeVisible();
    const writeText = spyOn(navigator.clipboard, "writeText").mockResolvedValue(
      undefined,
    );
    await userEvent.click(card.getByRole("button", { name: "Copy commit" }));
    await expect(writeText).toHaveBeenCalledWith(commit);
    writeText.mockRestore();
  },
};

export const AboutUnknownVersion: Story = {
  args: { data: { ...controllerSettings, version: "" } },
  play: async ({ canvasElement }) => {
    const card = about(canvasElement);
    await expect(card.getByText("Version unknown.")).toBeVisible();
    await expect(card.queryByRole("button")).toBeNull();
  },
};

export const ScrollsToAbout: Story = {
  args: { aboutScrollRequest: 1 },
  play: async ({ canvasElement }) => {
    const section = within(canvasElement).getByRole("region", {
      name: "About",
    });
    await expect(section).toHaveFocus();
    await expect(section).toHaveAttribute("id", "about");
    const card = section.getBoundingClientRect();
    await expect(card.top).toBeGreaterThanOrEqual(0);
    await expect(card.bottom).toBeLessThanOrEqual(window.innerHeight);
  },
};

export const AuthenticatedAccess: Story = {
  args: { authMode: "authenticated" },
  play: async ({ canvas }) => {
    await expect(canvas.getByText("Authenticated access")).toBeVisible();
    await expect(
      canvas.queryByText("Local access only"),
    ).not.toBeInTheDocument();
  },
};

export const OptionalCapabilitiesDisabled: Story = {
  args: {
    data: {
      ...controllerSettings,
      gateway_jwt_enabled: false,
      oidc_enabled: false,
      tls_enabled: false,
    },
  },
};

export const ChangesColorMode: Story = {
  play: async ({ canvas, canvasElement }) => {
    const select = canvas.getByRole("combobox", { name: "Color mode" });
    await expect(select).toHaveValue("system");
    await userEvent.selectOptions(select, "dark");
    await expect(canvasElement.ownerDocument.documentElement).toHaveAttribute(
      "data-theme",
      "dark",
    );
    await expect(canvas.getByAltText("Agentdesktop")).toHaveAttribute(
      "src",
      expect.stringContaining("logo-light"),
    );
    await userEvent.selectOptions(select, "light");
    await expect(canvasElement.ownerDocument.documentElement).toHaveAttribute(
      "data-theme",
      "light",
    );
  },
};

export const LoadingCapabilities: Story = {
  args: { data: null, loading: true },
  play: async ({ canvas, canvasElement }) => {
    await expect(
      canvas.getByRole("combobox", { name: "Color mode" }),
    ).toBeEnabled();
    // The About card holds its space while loading.
    const card = about(canvasElement);
    await expect(card.queryByText("Version unknown.")).toBeNull();
    await expect(card.queryByRole("button")).toBeNull();
  },
};

export const UnavailableCapabilities: Story = {
  args: { data: null, error: "The controller is unavailable." },
  play: async ({ canvas, canvasElement }) => {
    await userEvent.selectOptions(
      canvas.getByRole("combobox", { name: "Color mode" }),
      "dark",
    );
    await expect(canvasElement.ownerDocument.documentElement).toHaveAttribute(
      "data-theme",
      "dark",
    );
  },
};

export const Dark: Story = {
  globals: { colorMode: "dark" },
};

export const DarkReflow: Story = {
  globals: {
    colorMode: "dark",
    viewport: { value: "mobile", isRotated: false },
  },
};
