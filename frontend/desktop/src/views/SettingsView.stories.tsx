import { parseProductVersion, SYSTEM_THEME_QUERY } from "@agentdesktop/ui";
import type { Meta, StoryObj } from "@storybook/react-vite";
import { expect, fn, spyOn, userEvent, within } from "storybook/test";

import { DesktopStoryFrame } from "../stories/DesktopStoryFrame";
import {
  allProgramsManaged,
  bootstrap,
  noConfiguredPrograms,
  noProgramsManaged,
  organizationManagedPrograms,
  selectedProgramsManaged,
} from "../stories/fixtures";
import { SettingsView } from "./SettingsView";

const meta = {
  title: "Desktop/Settings",
  component: SettingsView,
  decorators: [
    (Story) => (
      <DesktopStoryFrame pageTitle="Settings" view="settings">
        <Story />
      </DesktopStoryFrame>
    ),
  ],
  tags: ["test"],
  args: {
    settings: bootstrap.settings,
    disabled: false,
    onStartupChange: fn(),
    programManagement: allProgramsManaged,
    programsLoading: false,
    savingPrograms: false,
    onProgramChoiceChange: fn(),
    version: parseProductVersion(bootstrap.version),
    commit: bootstrap.commit,
    commitDate: bootstrap.commitDate,
  },
} satisfies Meta<typeof SettingsView>;

export default meta;
type Story = StoryObj<typeof meta>;

export const System: Story = {
  play: async ({ canvas, canvasElement }) => {
    await expect(
      canvas.getByRole("combobox", { name: "Color mode" }),
    ).toHaveValue("system");
    await expect(canvasElement.ownerDocument.documentElement).toHaveAttribute(
      "data-theme",
      window.matchMedia(SYSTEM_THEME_QUERY).matches ? "dark" : "light",
    );
  },
};

export const ChangesColorMode: Story = {
  play: async ({ canvas, canvasElement }) => {
    const select = canvas.getByRole("combobox", { name: "Color mode" });
    const root = canvasElement.ownerDocument.documentElement;
    for (const mode of ["dark", "light", "system"]) {
      await userEvent.selectOptions(select, mode);
      const theme =
        mode === "system"
          ? window.matchMedia(SYSTEM_THEME_QUERY).matches
            ? "dark"
            : "light"
          : mode;
      await expect(select).toHaveValue(mode);
      await expect(root).toHaveAttribute("data-theme", theme);
      await expect(root).toHaveStyle({ colorScheme: theme });
    }
  },
};

export const ChangesStartupPreference: Story = {
  play: async ({ args, canvas }) => {
    await userEvent.click(
      canvas.getByRole("checkbox", { name: "Open window at startup" }),
    );
    await expect(args.onStartupChange).toHaveBeenCalledWith(false);
  },
};

export const Saving: Story = {
  args: { disabled: true },
  play: async ({ canvas }) => {
    await expect(
      canvas.getByRole("combobox", { name: "Color mode" }),
    ).toBeDisabled();
    await expect(
      canvas.getByRole("checkbox", { name: "Open window at startup" }),
    ).toBeDisabled();
  },
};

export const Dark: Story = {
  globals: { colorMode: "dark" },
};

export const DarkReflow: Story = {
  globals: {
    colorMode: "dark",
    viewport: { value: "reflow", isRotated: false },
  },
};

function managedTools(canvasElement: HTMLElement) {
  const heading = within(canvasElement).getByRole("heading", {
    name: "Managed tools",
  });
  const card = heading.closest("section");
  if (!card) throw new Error("Managed tools card not found");
  return within(card);
}

export const ManagesAllTools: Story = {
  play: async ({ canvasElement }) => {
    const card = managedTools(canvasElement);
    await expect(card.getByRole("radio", { name: "All" })).toBeChecked();
    for (const name of ["Claude Code", "Codex", "VS Code"]) {
      const program = card.getByRole("checkbox", { name });
      await expect(program).toBeChecked();
      await expect(program).toBeDisabled();
    }
    await expect(
      card.getByRole("checkbox", { name: "VS Code" }),
    ).toHaveAccessibleDescription(
      "Conflict settings.json already sets a value Agent Desktop manages",
    );
  },
};

export const ManagesSelectedTools: Story = {
  args: { programManagement: selectedProgramsManaged },
  play: async ({ canvasElement }) => {
    const card = managedTools(canvasElement);
    await expect(card.getByRole("radio", { name: "Only these" })).toBeChecked();
    await expect(
      card.getByRole("checkbox", { name: "Claude Code" }),
    ).toBeChecked();
    const codex = card.getByRole("checkbox", { name: "Codex" });
    await expect(codex).not.toBeChecked();
    await expect(codex).toBeEnabled();
    await expect(codex).toHaveAccessibleDescription("Opted out");
  },
};

export const ManagesNoTools: Story = {
  args: { programManagement: noProgramsManaged },
  play: async ({ canvasElement }) => {
    const card = managedTools(canvasElement);
    await expect(card.getByRole("radio", { name: "None" })).toBeChecked();
    for (const name of ["Claude Code", "Codex", "VS Code"]) {
      await expect(card.getByRole("checkbox", { name })).not.toBeChecked();
    }
    await expect(card.getAllByText("Opted out")).toHaveLength(3);
  },
};

export const ChoosesManagedTools: Story = {
  args: { programManagement: selectedProgramsManaged },
  play: async ({ args, canvasElement }) => {
    const card = managedTools(canvasElement);
    await userEvent.click(card.getByRole("checkbox", { name: "Codex" }));
    await expect(args.onProgramChoiceChange).toHaveBeenLastCalledWith({
      mode: "selected",
      programs: ["claude-code", "codex", "vscode"],
    });
    await userEvent.click(card.getByRole("checkbox", { name: "VS Code" }));
    await expect(args.onProgramChoiceChange).toHaveBeenLastCalledWith({
      mode: "selected",
      programs: ["claude-code"],
    });
    await userEvent.click(card.getByRole("radio", { name: "None" }));
    await expect(args.onProgramChoiceChange).toHaveBeenLastCalledWith({
      mode: "none",
    });
    await userEvent.click(card.getByRole("radio", { name: "All" }));
    await expect(args.onProgramChoiceChange).toHaveBeenLastCalledWith({
      mode: "all",
    });
  },
};

export const ChoosesOnlyTheseFromAll: Story = {
  play: async ({ args, canvasElement }) => {
    const card = managedTools(canvasElement);
    await userEvent.click(card.getByRole("radio", { name: "Only these" }));
    await expect(args.onProgramChoiceChange).toHaveBeenCalledWith({
      mode: "selected",
      programs: ["claude-code", "codex", "vscode"],
    });
  },
};

export const ManagedByOrganization: Story = {
  args: { programManagement: organizationManagedPrograms },
  play: async ({ canvasElement }) => {
    const card = managedTools(canvasElement);
    const list = card.getByRole("list", {
      name: "Managed by your organization",
    });
    await expect(within(list).getAllByRole("listitem")).toHaveLength(3);
    await expect(within(list).getByText("Grok Build")).toBeVisible();
    await expect(within(list).getByText("Pending")).toBeVisible();
    await expect(card.queryByRole("radio")).toBeNull();
    await expect(card.queryByRole("checkbox")).toBeNull();
  },
};

export const SavingManagedTools: Story = {
  args: { programManagement: selectedProgramsManaged, savingPrograms: true },
  play: async ({ canvasElement }) => {
    const card = managedTools(canvasElement);
    await expect(card.getByRole("status")).toHaveTextContent("Saving…");
    for (const radio of card.getAllByRole("radio")) {
      await expect(radio).toBeDisabled();
    }
    for (const checkbox of card.getAllByRole("checkbox")) {
      await expect(checkbox).toBeDisabled();
    }
  },
};

export const NoConfiguredTools: Story = {
  args: { programManagement: noConfiguredPrograms },
  play: async ({ canvasElement }) => {
    const card = managedTools(canvasElement);
    await expect(card.getByText("No tools are configured")).toBeVisible();
    await expect(card.queryByRole("list")).toBeNull();
  },
};

export const ManagedToolsUnavailable: Story = {
  args: { programManagement: null },
  play: async ({ canvasElement }) => {
    const card = managedTools(canvasElement);
    await expect(card.getByText("Managed tools are unavailable")).toBeVisible();
  },
};

function about(canvasElement: HTMLElement) {
  const heading = within(canvasElement).getByRole("heading", {
    name: "About",
  });
  const card = heading.closest("section");
  if (!card) throw new Error("About card not found");
  return within(card);
}

export const AboutRelease: Story = {
  args: { version: parseProductVersion("0.8.0") },
  play: async ({ canvasElement }) => {
    const card = about(canvasElement);
    const writeText = spyOn(navigator.clipboard, "writeText").mockResolvedValue(
      undefined,
    );
    await expect(card.getByText("Version Information")).toBeVisible();
    await expect(card.getByText("v0.8.0")).toBeVisible();
    await expect(card.queryByRole("link")).toBeNull();
    await expect(card.getByText("50e84d1")).toBeVisible();
    await expect(card.getByText("2026-12-03")).toBeVisible();
    // Build Date has no button but sits in the same value column.
    const valueEdges = ["v0.8.0", "50e84d1", "2026-12-03"].map((text) =>
      Math.round(card.getByText(text).getBoundingClientRect().right),
    );
    await expect(new Set(valueEdges).size).toBe(1);
    await userEvent.click(card.getByRole("button", { name: "Copy version" }));
    await expect(writeText).toHaveBeenCalledWith("v0.8.0");
    await expect(card.getByRole("button", { name: "Copied" })).toBeVisible();
    await expect(
      card.getByText("version copied", { selector: "[role=status]" }),
    ).toBeInTheDocument();
    await userEvent.click(card.getByRole("button", { name: "Copy commit" }));
    await expect(writeText).toHaveBeenLastCalledWith(
      "50e84d1759eb8869f2e61d4b2a7a4a07a9af8473",
    );
    await expect(
      card.getByText("commit copied", { selector: "[role=status]" }),
    ).toBeInTheDocument();
    writeText.mockRestore();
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
    const footer = canvasElement.ownerDocument.querySelector(".desktop-footer");
    const footerTop = footer?.getBoundingClientRect().top ?? window.innerHeight;
    const card = section.getBoundingClientRect();
    await expect(card.top).toBeGreaterThanOrEqual(0);
    await expect(card.bottom).toBeLessThanOrEqual(footerTop);
  },
};

export const AboutWithoutBuildInfo: Story = {
  args: {
    version: parseProductVersion("0.8.0"),
    commit: "",
    commitDate: "",
  },
  play: async ({ canvasElement }) => {
    const card = about(canvasElement);
    await expect(card.getByText("v0.8.0")).toBeVisible();
    await expect(card.queryByText("Commit")).toBeNull();
    await expect(card.queryByText("Build Date")).toBeNull();
    await expect(
      card.queryByRole("button", { name: "Copy commit" }),
    ).toBeNull();
  },
};

export const AboutCopyFails: Story = {
  args: { version: parseProductVersion("0.8.0") },
  play: async ({ canvasElement }) => {
    const card = about(canvasElement);
    const writeText = spyOn(navigator.clipboard, "writeText").mockRejectedValue(
      new Error("denied"),
    );
    const execCommand = spyOn(document, "execCommand").mockReturnValue(false);
    await userEvent.click(card.getByRole("button", { name: "Copy version" }));
    await expect(
      card.getByRole("button", { name: "Copy failed" }),
    ).toBeVisible();
    await expect(
      card.getByText("Copy failed", { selector: "[role=status]" }),
    ).toBeInTheDocument();
    writeText.mockRestore();
    execCommand.mockRestore();
  },
};

export const AboutNightly: Story = {
  args: { version: parseProductVersion("0.0.0-alpha.3f9c2ab") },
  play: async ({ canvasElement }) => {
    const card = about(canvasElement);
    await expect(card.getByText("v0.0.0-alpha.3f9c2ab")).toBeVisible();
  },
};

export const AboutUnknown: Story = {
  args: { version: parseProductVersion(undefined), commit: "", commitDate: "" },
  play: async ({ canvasElement }) => {
    const card = about(canvasElement);
    await expect(card.getByText("Version unknown.")).toBeVisible();
    await expect(card.queryByRole("button")).toBeNull();
  },
};

export const AboutDarkReflow: Story = {
  args: { version: parseProductVersion("0.8.0-12-g3f9c2ab0e1d2c3b4a5f6") },
  globals: {
    colorMode: "dark",
    viewport: { value: "reflow", isRotated: false },
  },
};

export const ManagedToolsDarkReflow: Story = {
  args: { programManagement: selectedProgramsManaged },
  globals: {
    colorMode: "dark",
    viewport: { value: "reflow", isRotated: false },
  },
};
