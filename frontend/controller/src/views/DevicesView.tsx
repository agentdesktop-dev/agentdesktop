import { Search, X } from "lucide-react";
import { useMemo, useState } from "react";

import { DeviceFilterBar } from "../components/DeviceFilters";
import { DeviceTable, EmptyDevices } from "../components/DeviceTable";
import { ErrorState, PageSkeleton } from "../components/ViewStates";
import {
  activeFilterCount,
  type DeviceQuery,
  emptyDeviceQuery,
  filterDevices,
} from "../deviceFilters";
import type { Device } from "../types";

export function DevicesView({
  devices,
  error = null,
  loading = false,
  initialQuery = emptyDeviceQuery,
  onQueryChange,
}: {
  devices: Device[];
  error?: string | null;
  loading?: boolean;
  initialQuery?: DeviceQuery;
  onQueryChange?: (query: DeviceQuery) => void;
}) {
  const [query, setQuery] = useState(initialQuery);
  const filtered = useMemo(
    () => filterDevices(devices, query),
    [devices, query],
  );
  const filtering = Boolean(query.search) || activeFilterCount(query) > 0;

  function update(next: DeviceQuery) {
    setQuery(next);
    onQueryChange?.(next);
  }

  return (
    <div className="stack">
      <section className="section-intro devices-intro">
        <div className="device-intro-text">
          <div className="device-heading">
            <h2>Managed devices</h2>
            {!loading && !error && devices.length > 0 && (
              <output className="device-count" aria-live="polite">
                {filtering
                  ? `${filtered.length} of ${devices.length}`
                  : devices.length}
                <span className="sr-only"> devices</span>
              </output>
            )}
          </div>
          <p>
            Inventory, connectivity, and rollout state for every enrolled
            machine.
          </p>
        </div>
        <div className="device-toolbar">
          {!loading && !error && devices.length > 0 && (
            <DeviceFilterBar
              devices={devices}
              query={query}
              onChange={update}
            />
          )}
          <div className="search-box">
            <Search size={16} />
            <input
              value={query.search}
              onChange={(event) =>
                update({ ...query, search: event.target.value })
              }
              placeholder="Search devices…"
              aria-label="Search devices"
            />
            {query.search && (
              <button
                type="button"
                className="search-clear"
                aria-label="Clear search"
                onClick={() => update({ ...query, search: "" })}
              >
                <X size={14} />
              </button>
            )}
          </div>
        </div>
      </section>
      <section className="card table-card">
        {loading ? (
          <PageSkeleton rows={5} />
        ) : error ? (
          <ErrorState message={error} />
        ) : filtered.length ? (
          <DeviceTable devices={filtered} />
        ) : (
          <EmptyDevices
            searching={filtering}
            onClear={
              filtering ? () => update({ ...emptyDeviceQuery }) : undefined
            }
          />
        )}
      </section>
    </div>
  );
}
