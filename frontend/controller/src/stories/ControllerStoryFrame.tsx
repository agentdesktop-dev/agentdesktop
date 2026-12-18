import { type ProductVersion, parseProductVersion } from "@agentdesktop/ui";
import type { ReactNode } from "react";

import { ControllerShell } from "../components/ControllerShell";
import { controllerSettings } from "./fixtures";

export function ControllerStoryFrame({
  children,
  path,
  version = parseProductVersion(controllerSettings.version),
}: {
  children: ReactNode;
  path: string;
  version?: ProductVersion | null;
}) {
  return (
    <ControllerShell path={path} onRefresh={() => undefined} version={version}>
      {children}
    </ControllerShell>
  );
}
