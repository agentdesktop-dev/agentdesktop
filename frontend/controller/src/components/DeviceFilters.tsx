import { ToolIcon, UsageSegmented } from "@agentdesktop/ui";
import { ChevronDown, Search, X } from "lucide-react";
import {
  type ReactNode,
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
} from "react";

import {
  activeFilterCount,
  type DeviceFacet,
  type DeviceQuery,
  deviceFacets,
  emptyDeviceQuery,
  type FacetOption,
  facetOptions,
  type ToolMatch,
} from "../deviceFilters";
import type { Device } from "../types";

const toolMatches: ReadonlyArray<{ value: ToolMatch; label: string }> = [
  { value: "any", label: "Any" },
  { value: "all", label: "All" },
];

export function DeviceFilterBar({
  devices,
  query,
  onChange,
}: {
  devices: Device[];
  query: DeviceQuery;
  onChange: (query: DeviceQuery) => void;
}) {
  const [open, setOpen] = useState<DeviceFacet | null>(null);

  return (
    <fieldset className="device-filters">
      <legend className="sr-only">Filters</legend>
      {deviceFacets.map(({ facet, label }) => (
        <FilterMenu
          key={facet}
          facet={facet}
          label={label}
          options={facetOptions(devices, query, facet)}
          selected={query[facet]}
          open={open === facet}
          onOpenChange={(next) => setOpen(next ? facet : null)}
          onChange={(selected) => onChange({ ...query, [facet]: selected })}
          footer={
            facet === "tool" ? (
              <div className="filter-menu-match">
                <span>Match</span>
                <UsageSegmented
                  label="Match tools"
                  options={toolMatches}
                  value={query.toolMatch}
                  onChange={(toolMatch) => onChange({ ...query, toolMatch })}
                />
              </div>
            ) : null
          }
        />
      ))}
      {activeFilterCount(query) > 0 && (
        <button
          type="button"
          className="filter-clear"
          aria-label="Clear filters"
          title="Clear filters"
          onClick={() =>
            onChange({ ...emptyDeviceQuery, search: query.search })
          }
        >
          <X size={14} />
        </button>
      )}
    </fieldset>
  );
}

function FilterMenu({
  facet,
  label,
  options,
  selected,
  open,
  onOpenChange,
  onChange,
  footer,
}: {
  facet: DeviceFacet;
  label: string;
  options: FacetOption[];
  selected: string[];
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onChange: (selected: string[]) => void;
  footer: ReactNode;
}) {
  const menuId = useId();
  const root = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLFieldSetElement>(null);
  const [optionSearch, setOptionSearch] = useState("");
  const [alignEnd, setAlignEnd] = useState(false);
  const searchable = options.length > 8;
  const visible = optionSearch
    ? options.filter((option) =>
        `${option.label} ${option.detail ?? ""}`
          .toLowerCase()
          .includes(optionSearch.toLowerCase()),
      )
    : options;
  const selectedLabels = options
    .filter((option) => selected.includes(option.value))
    .map((option) => [option.label, option.detail].filter(Boolean).join(" "))
    .join(", ");

  const latestOnOpenChange = useRef(onOpenChange);
  latestOnOpenChange.current = onOpenChange;

  // A menu that would overflow the viewport opens towards the left instead.
  useLayoutEffect(() => {
    if (!open || !panel.current) return;
    const { right } = panel.current.getBoundingClientRect();
    setAlignEnd(right > document.documentElement.clientWidth);
  }, [open]);

  useEffect(() => {
    if (!open) {
      setOptionSearch("");
      setAlignEnd(false);
      return;
    }
    panel.current?.querySelector<HTMLInputElement>("input")?.focus();
    const close = (event: PointerEvent) => {
      if (!root.current?.contains(event.target as Node)) {
        latestOnOpenChange.current(false);
      }
    };
    const closeOnEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        latestOnOpenChange.current(false);
        trigger.current?.focus();
      }
    };
    document.addEventListener("pointerdown", close);
    document.addEventListener("keydown", closeOnEscape);
    return () => {
      document.removeEventListener("pointerdown", close);
      document.removeEventListener("keydown", closeOnEscape);
    };
  }, [open]);

  function toggle(value: string, checked: boolean) {
    onChange(
      checked
        ? [...selected, value]
        : selected.filter((current) => current !== value),
    );
  }

  return (
    <div className="filter-menu-root" ref={root}>
      <button
        ref={trigger}
        type="button"
        className={`filter-trigger${selected.length ? " active" : ""}`}
        aria-expanded={open}
        aria-controls={menuId}
        aria-label={`${label} filter${selected.length ? `, ${selected.length} selected` : ""}`}
        title={selectedLabels || undefined}
        onClick={() => onOpenChange(!open)}
      >
        <span>{label}</span>
        {selected.length > 0 && (
          <span className="filter-trigger-count">{selected.length}</span>
        )}
        <ChevronDown size={14} className="filter-trigger-chevron" />
      </button>
      {open && (
        <fieldset
          ref={panel}
          className={`filter-menu${alignEnd ? " align-end" : ""}`}
          id={menuId}
        >
          <legend className="sr-only">{label} options</legend>
          {searchable && (
            <div className="filter-menu-search">
              <Search size={14} />
              <input
                value={optionSearch}
                onChange={(event) => setOptionSearch(event.target.value)}
                placeholder={`Search ${label.toLowerCase()}…`}
                aria-label={`Search ${label.toLowerCase()} options`}
              />
            </div>
          )}
          <div className="filter-options">
            {visible.map((option) => {
              const checked = selected.includes(option.value);
              return (
                <label
                  key={option.value}
                  className={`filter-option${!checked && option.count === 0 ? " unavailable" : ""}`}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={(event) =>
                      toggle(option.value, event.target.checked)
                    }
                  />
                  <OptionIcon facet={facet} option={option} />
                  <span className="filter-option-label">
                    <span className="filter-option-name">{option.label}</span>
                    {option.detail && <small>{option.detail}</small>}
                  </span>
                  <span className="filter-option-count">{option.count}</span>
                </label>
              );
            })}
            {!visible.length && (
              <p className="filter-menu-empty">No matching options</p>
            )}
          </div>
          <div className="filter-menu-footer">
            {footer}
            <button
              type="button"
              className="text-button"
              disabled={!selected.length}
              onClick={() => onChange([])}
            >
              Clear
            </button>
          </div>
        </fieldset>
      )}
    </div>
  );
}

function OptionIcon({
  facet,
  option,
}: {
  facet: DeviceFacet;
  option: FacetOption;
}) {
  if (facet === "status" || facet === "config") {
    return <span className={`filter-status-dot ${option.value}`} />;
  }
  if (facet === "tool" && option.kind) {
    return (
      <span className="tool-avatar">
        <ToolIcon kind={option.kind} />
      </span>
    );
  }
  return null;
}
