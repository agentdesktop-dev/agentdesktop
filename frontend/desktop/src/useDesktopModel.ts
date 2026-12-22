import type { ColorMode } from "@agentdesktop/ui";
import {
  startTransition,
  useCallback,
  useEffect,
  useOptimistic,
  useRef,
  useState,
  useTransition,
} from "react";

import {
  desktopReady,
  getBootstrap,
  getConnectorStatus,
  getDiscovery,
  getManagedDeviceStatus,
  getProgramManagement,
  logoutManagedDevice,
  saveSettings,
  setProgramChoice as sendProgramChoice,
  setupManagedDevice,
  signInManagedDevice,
} from "./backend";
import type {
  Bootstrap,
  ConnectorSnapshot,
  Discovery,
  ManagedDeviceSnapshot,
  ProgramChoice,
  ProgramManagement,
  Settings,
} from "./types";

export type View = "home" | "tools" | "usage" | "settings";
export type Notice = { tone: "success" | "error"; message: string } | null;
/** A section to scroll to; `key` changes on every request so repeats still scroll. */
export type SectionRequest = { section: "about"; key: number } | null;

type StatusSource = "connector" | "managedDevice" | "discovery" | "programs";
type StatusErrors = Partial<Record<StatusSource, string>>;
type StatusUpdate = {
  connector: PromiseSettledResult<ConnectorSnapshot>;
  managedDevice: PromiseSettledResult<ManagedDeviceSnapshot>;
  discovery: PromiseSettledResult<Discovery>;
  programs: PromiseSettledResult<ProgramManagement>;
};

const loadingSettings: Settings = { openOnStartup: true, colorMode: "system" };

const statusSourceLabels: Record<StatusSource, string> = {
  connector: "local daemon status",
  managedDevice: "organization status",
  discovery: "tool inventory",
  programs: "managed tools",
};

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

async function getStatusUpdate(): Promise<StatusUpdate> {
  const [connector, managedDevice, discovery, programs] =
    await Promise.allSettled([
      getConnectorStatus(),
      getManagedDeviceStatus(),
      getDiscovery(),
      getProgramManagement(),
    ]);
  return { connector, managedDevice, discovery, programs };
}

function statusErrorMessage(errors: StatusErrors): string | null {
  const sources = Object.keys(errors) as StatusSource[];
  if (!sources.length) return null;
  const labels = sources.map((source) => statusSourceLabels[source]);
  const subject =
    labels.length === 1 ? labels[0] : `some information (${labels.join(", ")})`;
  return `Couldn’t refresh ${subject}. Showing available or last known information.`;
}

export function useDesktopModel() {
  const [view, setView] = useState<View>("home");
  const [sectionRequest, setSectionRequest] = useState<SectionRequest>(null);
  const [bootstrap, setBootstrap] = useState<Bootstrap | null>(null);
  const [hasLoadedBootstrap, setHasLoadedBootstrap] = useState(false);
  const [settings, setSettings] = useState<Settings>(loadingSettings);
  const [connector, setConnector] = useState<ConnectorSnapshot | null>(null);
  const [managedDevice, setManagedDevice] =
    useState<ManagedDeviceSnapshot | null>(null);
  const [discovery, setDiscovery] = useState<Discovery | null>(null);
  const [programManagement, setProgramManagement] =
    useState<ProgramManagement | null>(null);
  // Shows a choice being saved until the daemon answers.
  const [shownProgramManagement, showProgramChoice] = useOptimistic(
    programManagement,
    (current, choice: ProgramChoice) => current && { ...current, choice },
  );
  // Advanced when a program choice change starts and when it is saved, so a
  // status update read before or during the change cannot replace its result.
  const programChanges = useRef(0);
  const [notice, setNotice] = useState<Notice>(null);
  const [statusErrors, setStatusErrors] = useState<StatusErrors>({});
  const [hasLoadedStatus, setHasLoadedStatus] = useState(false);
  const [isRefreshing, startRefreshing] = useTransition();
  const [isManaging, startManaging] = useTransition();
  const [isSaving, startSaving] = useTransition();
  const savingSettings = useRef(false);
  const [isLoggingOut, startLoggingOut] = useTransition();
  const [isChangingPrograms, startChangingPrograms] = useTransition();
  const needsEnrollment = Boolean(
    managedDevice?.configured && managedDevice.enrollment !== "approved",
  );
  // Usage comes from the controller of an enrolled device, or from the
  // daemon itself when a gateway on this machine reports to it.
  const showUsage =
    Boolean(
      managedDevice?.configured && managedDevice.enrollment === "approved",
    ) || Boolean(connector?.runtime?.daemon.usageReceiver);

  useEffect(() => {
    if (view === "usage" && hasLoadedStatus && !showUsage) setView("home");
  }, [view, hasLoadedStatus, showUsage]);

  /** `programChange` is `programChanges` from before `update` was read. */
  const applyStatusUpdate = useCallback(
    (update: StatusUpdate, programChange: number) => {
      const nextErrors: StatusErrors = {};
      startTransition(() => {
        if (update.connector.status === "fulfilled") {
          setConnector(update.connector.value);
        } else {
          nextErrors.connector = errorMessage(update.connector.reason);
        }
        if (update.managedDevice.status === "fulfilled") {
          setManagedDevice(update.managedDevice.value);
        } else {
          nextErrors.managedDevice = errorMessage(update.managedDevice.reason);
        }
        if (update.discovery.status === "fulfilled") {
          setDiscovery(update.discovery.value);
        } else {
          nextErrors.discovery = errorMessage(update.discovery.reason);
        }
        if (programChange === programChanges.current) {
          if (update.programs.status === "fulfilled") {
            setProgramManagement(update.programs.value);
          } else {
            nextErrors.programs = errorMessage(update.programs.reason);
          }
        }
        setStatusErrors(nextErrors);
        setHasLoadedStatus(true);
      });
    },
    [],
  );

  useEffect(() => {
    let active = true;
    getBootstrap()
      .then((nextBootstrap) => {
        if (!active) return;
        setBootstrap(nextBootstrap);
        setSettings(nextBootstrap.settings);
      })
      .catch((error: unknown) => {
        if (active) setNotice({ tone: "error", message: errorMessage(error) });
      })
      .finally(() => {
        if (active) setHasLoadedBootstrap(true);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (!hasLoadedBootstrap) return;
    // ThemeProvider's layout effect has applied the restored mode before showing.
    desktopReady().catch((error: unknown) => {
      setNotice({ tone: "error", message: errorMessage(error) });
    });
  }, [hasLoadedBootstrap]);

  const managedEnrollment = managedDevice?.enrollment;
  const managedUser = managedDevice?.user;
  useEffect(() => {
    if (
      managedEnrollment === undefined ||
      (!["pending", "issuing"].includes(managedEnrollment) &&
        managedUser !== "awaitingAuthentication")
    )
      return;
    const wasSigningIn = managedUser === "awaitingAuthentication";
    let active = true;
    let timeout: number | undefined;
    let polling = false;
    const stopPolling = () => {
      if (timeout === undefined) return;
      window.clearTimeout(timeout);
      timeout = undefined;
    };
    const schedulePoll = () => {
      stopPolling();
      if (active && !document.hidden) {
        timeout = window.setTimeout(pollApproval, 5000);
      }
    };
    const pollApproval = async () => {
      if (polling) return;
      polling = true;
      try {
        const nextManagedDevice = await getManagedDeviceStatus();
        if (active) {
          setStatusErrors((current) => {
            if (!current.managedDevice) return current;
            const next = { ...current };
            delete next.managedDevice;
            return next;
          });
          startTransition(() => {
            setManagedDevice(nextManagedDevice);
          });
          if (wasSigningIn) {
            if (nextManagedDevice.user === "signedIn") {
              setNotice({ tone: "success", message: "Signed in" });
            }
          } else if (nextManagedDevice.enrollment === "approved") {
            setNotice({
              tone: "success",
              message: "Organization access is ready",
            });
          }
        }
      } catch (error: unknown) {
        if (active) {
          setStatusErrors((current) => ({
            ...current,
            managedDevice: errorMessage(error),
          }));
        }
      } finally {
        polling = false;
        schedulePoll();
      }
    };
    const refreshWhenVisible = () => {
      if (document.hidden) {
        stopPolling();
      } else {
        pollApproval();
      }
    };
    schedulePoll();
    document.addEventListener("visibilitychange", refreshWhenVisible);
    return () => {
      active = false;
      stopPolling();
      document.removeEventListener("visibilitychange", refreshWhenVisible);
    };
  }, [managedEnrollment, managedUser]);

  useEffect(() => {
    let active = true;
    let interval: number | undefined;
    const refreshStatus = async () => {
      const programChange = programChanges.current;
      const update = await getStatusUpdate();
      if (active) applyStatusUpdate(update, programChange);
    };
    const stopPolling = () => {
      if (interval === undefined) return;
      window.clearInterval(interval);
      interval = undefined;
    };
    const startPolling = () => {
      if (interval === undefined) {
        interval = window.setInterval(refreshStatus, 5000);
      }
    };
    refreshStatus();
    const refreshWhenVisible = () => {
      if (document.hidden) {
        stopPolling();
      } else {
        refreshStatus();
        startPolling();
      }
    };
    if (!document.hidden) startPolling();
    document.addEventListener("visibilitychange", refreshWhenVisible);
    return () => {
      active = false;
      stopPolling();
      document.removeEventListener("visibilitychange", refreshWhenVisible);
    };
  }, [applyStatusUpdate]);

  function refresh() {
    setNotice(null);
    startRefreshing(async () => {
      const programChange = programChanges.current;
      applyStatusUpdate(await getStatusUpdate(), programChange);
    });
  }

  function enroll() {
    setNotice(null);
    startManaging(async () => {
      try {
        const nextManagedDevice = await setupManagedDevice();
        setManagedDevice(nextManagedDevice);
        const approved = nextManagedDevice.enrollment === "approved";
        setNotice({
          tone: "success",
          message: approved
            ? "Organization access is ready"
            : "Enrollment is starting; continue in your browser when prompted",
        });
        setConnector(await getConnectorStatus());
      } catch (error: unknown) {
        setNotice({ tone: "error", message: errorMessage(error) });
      }
    });
  }

  function signIn() {
    setNotice(null);
    startManaging(async () => {
      try {
        const nextManagedDevice = await signInManagedDevice();
        setManagedDevice(nextManagedDevice);
        setNotice({
          tone: "success",
          message:
            nextManagedDevice.user === "signedIn"
              ? "Signed in"
              : nextManagedDevice.userCode
                ? `Confirm the code ${nextManagedDevice.userCode} in your browser`
                : "Continue signing in in your browser",
        });
      } catch (error: unknown) {
        setNotice({ tone: "error", message: errorMessage(error) });
      }
    });
  }

  function logout() {
    setNotice(null);
    // On a device enrolled with an enrollment token, this signs the user out
    // and the device stays enrolled.
    const signingOutUser = managedDevice?.user != null;
    startLoggingOut(async () => {
      try {
        await logoutManagedDevice();
        const [nextConnector, nextManagedDevice] = await Promise.all([
          getConnectorStatus(),
          getManagedDeviceStatus(),
        ]);
        setConnector(nextConnector);
        setManagedDevice(nextManagedDevice);
        setView("home");
        setNotice({
          tone: "success",
          message: signingOutUser
            ? "Signed out"
            : "Signed out of the organization on this device",
        });
      } catch (error: unknown) {
        setNotice({ tone: "error", message: errorMessage(error) });
      }
    });
  }

  function setProgramChoice(choice: ProgramChoice) {
    setNotice(null);
    programChanges.current += 1;
    startChangingPrograms(async () => {
      showProgramChoice(choice);
      try {
        const nextProgramManagement = await sendProgramChoice(choice);
        programChanges.current += 1;
        startTransition(() => {
          setProgramManagement(nextProgramManagement);
        });
        setNotice({ tone: "success", message: "Managed tools updated" });
      } catch (error: unknown) {
        setNotice({ tone: "error", message: errorMessage(error) });
      }
    });
  }

  function updateSettings(patch: Partial<Settings>) {
    if (!bootstrap || savingSettings.current) return;
    savingSettings.current = true;
    const previous = settings;
    const next = { ...settings, ...patch };
    setSettings(next);
    setNotice(null);
    startSaving(async () => {
      try {
        setSettings(await saveSettings(next));
      } catch (error: unknown) {
        setSettings(previous);
        setNotice({ tone: "error", message: errorMessage(error) });
      } finally {
        savingSettings.current = false;
      }
    });
  }

  function setOpenOnStartup(checked: boolean) {
    updateSettings({ openOnStartup: checked });
  }

  function setColorMode(colorMode: ColorMode) {
    updateSettings({ colorMode });
  }

  async function copyDiagnostics() {
    try {
      const managed = managedDevice
        ? {
            configured: managedDevice.configured,
            organizationName: managedDevice.organizationName,
            enrollment: managedDevice.enrollment,
          }
        : null;
      await navigator.clipboard.writeText(
        JSON.stringify({ desktop: bootstrap, connector, managed }, null, 2),
      );
      setNotice({ tone: "success", message: "Diagnostics copied" });
    } catch (error: unknown) {
      setNotice({ tone: "error", message: errorMessage(error) });
    }
  }

  function navigate(nextView: View, section?: "about") {
    setView(nextView);
    setNotice(null);
    setSectionRequest((current) =>
      section ? { section, key: (current?.key ?? 0) + 1 } : null,
    );
    // Without a section, every page opens at the top.
    if (!section) window.scrollTo({ top: 0, behavior: "instant" });
  }

  const pageTitle =
    view === "settings"
      ? "Settings"
      : needsEnrollment
        ? "Enrollment"
        : view === "home"
          ? "Status"
          : view === "usage"
            ? "Usage"
            : "Tools";

  return {
    bootstrap,
    connector,
    copyDiagnostics,
    discovery,
    enroll,
    hasLoadedBootstrap,
    hasLoadedStatus,
    isChangingPrograms,
    isLoggingOut,
    isManaging,
    isRefreshing,
    isSaving,
    logout,
    managedDevice,
    navigate,
    needsEnrollment,
    notice,
    pageTitle,
    programManagement: shownProgramManagement,
    refresh,
    refreshError: statusErrorMessage(statusErrors),
    sectionRequest,
    setColorMode,
    setOpenOnStartup,
    setProgramChoice,
    settings,
    showUsage,
    signIn,
    view,
  };
}

export type DesktopModel = ReturnType<typeof useDesktopModel>;
