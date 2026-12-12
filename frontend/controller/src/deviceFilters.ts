import { friendlyTool } from "@agentdesktop/ui";

import { friendlyOs, isOnline } from "./format";
import type { Device } from "./types";

export type DeviceFacet = "status" | "platform" | "agent" | "tool" | "config";
export type ToolMatch = "any" | "all";

export type DeviceQuery = {
  search: string;
  status: string[];
  platform: string[];
  agent: string[];
  tool: string[];
  config: string[];
  /** Whether a device needs any or all of the selected tools. */
  toolMatch: ToolMatch;
};

export type FacetOption = {
  value: string;
  label: string;
  detail?: string;
  /** A tool kind reported for this tool, for its icon. */
  kind?: string;
  /** Devices with this value among those matching the search and the other facets. */
  count: number;
};

export const deviceFacets: ReadonlyArray<{
  facet: DeviceFacet;
  label: string;
}> = [
  { facet: "status", label: "Status" },
  { facet: "platform", label: "Platform" },
  { facet: "agent", label: "Agent" },
  { facet: "tool", label: "Tools" },
  { facet: "config", label: "Configuration" },
];

export const emptyDeviceQuery: DeviceQuery = {
  search: "",
  status: [],
  platform: [],
  agent: [],
  tool: [],
  config: [],
  toolMatch: "any",
};

const statusOrder = ["online", "offline"];

/** `config_state` values, as `ConfigBadge` shows them. */
const configStates: Record<number, string> = {
  1: "applied",
  2: "failed",
  3: "rejected",
};
const configLabels: Record<string, string> = {
  applied: "Applied",
  failed: "Failed",
  rejected: "Rejected",
  "": "Not reported",
};
const configOrder = Object.keys(configLabels);

function facetValues(device: Device, facet: DeviceFacet): string[] {
  switch (facet) {
    case "status":
      return [isOnline(device.last_seen_at) ? "online" : "offline"];
    case "platform":
      return [
        `${friendlyOs(device.os)} ${device.architecture || "unknown"}`.toLowerCase(),
      ];
    case "agent":
      return [device.agent_version];
    case "tool": {
      // Aliases such as `claude_code` and `claude-code` are one tool.
      const tools = [...new Set(device.installed_tools.map(friendlyTool))];
      // An empty value stands for devices that report no tools.
      return tools.length ? tools : [""];
    }
    case "config":
      // An empty value stands for devices that have not reported a state.
      return [configStates[device.config_state ?? 0] ?? ""];
  }
}

function describe(
  device: Device,
  facet: DeviceFacet,
  value: string,
): Pick<FacetOption, "label" | "detail" | "kind"> {
  switch (facet) {
    case "status":
      return { label: value === "online" ? "Online" : "Offline" };
    case "platform":
      return {
        label: friendlyOs(device.os),
        detail: device.architecture || "Unknown architecture",
      };
    case "agent":
      return { label: value || "Unknown" };
    case "tool":
      return !value
        ? { label: "No tools" }
        : {
            label: value,
            kind: device.installed_tools.find(
              (kind) => friendlyTool(kind) === value,
            ),
          };
    case "config":
      return { label: configLabels[value] ?? value };
  }
}

function matchesSearch(device: Device, search: string) {
  if (!search) return true;
  return `${device.hostname} ${device.enrolled_by_name ?? ""} ${device.enrollment_token_id ?? ""} ${device.os} ${device.agent_version}`
    .toLowerCase()
    .includes(search.toLowerCase());
}

function matchesFacet(device: Device, facet: DeviceFacet, query: DeviceQuery) {
  const selected = query[facet];
  if (!selected.length) return true;
  const values = facetValues(device, facet);
  return facet === "tool" && query.toolMatch === "all"
    ? selected.every((value) => values.includes(value))
    : selected.some((value) => values.includes(value));
}

function matches(device: Device, query: DeviceQuery, except?: DeviceFacet) {
  return (
    matchesSearch(device, query.search) &&
    deviceFacets.every(
      ({ facet }) => facet === except || matchesFacet(device, facet, query),
    )
  );
}

export function filterDevices(devices: Device[], query: DeviceQuery) {
  return devices.filter((device) => matches(device, query));
}

export function activeFilterCount(query: DeviceQuery) {
  return deviceFacets.reduce(
    (count, { facet }) => count + query[facet].length,
    0,
  );
}

/**
 * Every value in the fleet, so options stay put as filters change, with
 * counts that reflect the search and the other facets' selections.
 */
export function facetOptions(
  devices: Device[],
  query: DeviceQuery,
  facet: DeviceFacet,
): FacetOption[] {
  const options = new Map<string, FacetOption & { total: number }>();
  for (const device of devices) {
    const counted = matches(device, query, facet);
    for (const value of facetValues(device, facet)) {
      const option = options.get(value) ?? {
        value,
        ...describe(device, facet, value),
        count: 0,
        total: 0,
      };
      option.total += 1;
      if (counted) option.count += 1;
      options.set(value, option);
    }
  }
  for (const value of query[facet]) {
    if (!options.has(value)) {
      options.set(value, {
        value,
        label:
          facet === "config"
            ? (configLabels[value] ?? value)
            : value || (facet === "tool" ? "No tools" : "Unknown"),
        count: 0,
        total: 0,
      });
    }
  }
  return [...options.values()]
    .sort((left, right) => compareOptions(facet, left, right))
    .map(({ total: _total, ...option }) => option);
}

function compareOptions(
  facet: DeviceFacet,
  left: FacetOption & { total: number },
  right: FacetOption & { total: number },
) {
  if (facet === "status") {
    return statusOrder.indexOf(left.value) - statusOrder.indexOf(right.value);
  }
  if (facet === "config") {
    return configOrder.indexOf(left.value) - configOrder.indexOf(right.value);
  }
  // Unknown versions and devices without tools come last.
  if (!left.value || !right.value) {
    return Number(!left.value) - Number(!right.value);
  }
  if (facet === "agent") {
    // Newest version first.
    return right.value.localeCompare(left.value, undefined, { numeric: true });
  }
  // Largest groups first, by the fleet total so options don't reorder.
  return right.total - left.total || left.label.localeCompare(right.label);
}

/** The query lives in the page's query string so a filtered view can be linked. */
export function readDeviceQuery(search: string): DeviceQuery {
  const params = new URLSearchParams(search);
  return {
    search: params.get("q") ?? "",
    status: params.getAll("status"),
    platform: params.getAll("platform"),
    agent: params.getAll("agent"),
    tool: params.getAll("tool"),
    config: params.getAll("config"),
    toolMatch: params.get("toolMatch") === "all" ? "all" : "any",
  };
}

export function writeDeviceQuery(query: DeviceQuery) {
  const params = new URLSearchParams();
  if (query.search) params.set("q", query.search);
  for (const { facet } of deviceFacets) {
    for (const value of query[facet]) params.append(facet, value);
  }
  if (query.toolMatch === "all") params.set("toolMatch", "all");
  return params.toString();
}
