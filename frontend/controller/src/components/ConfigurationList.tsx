import { ArrowDown, ArrowUp, Plus, Trash2 } from "lucide-react";

import { type ConfigurationSet, DEFAULT_CONFIG } from "../configurationSet";
import type { Device } from "../types";

/** The configurations of a set, in the order their selectors are tried. */
export function ConfigurationList({
  set,
  selected,
  devices,
  canUpdate,
  onSelect,
  onAdd,
  onMove,
  onRemove,
}: {
  set: ConfigurationSet;
  /** Key of the selected assignment; null for the default configuration. */
  selected: string | null;
  devices: Device[] | null;
  canUpdate: boolean;
  onSelect: (key: string | null) => void;
  onAdd: () => void;
  onMove: (key: string, offset: -1 | 1) => void;
  onRemove: (key: string) => void;
}) {
  const deviceCount = (name: string) => {
    if (!devices) return null;
    const count = devices.filter(
      (device) => device.daemon_config_name === name,
    ).length;
    return count === 1 ? "1 device" : `${count} devices`;
  };
  return (
    <section className="config-set" aria-label="Configurations">
      <header className="config-editor-header">
        <div>
          <h3>Configurations</h3>
          <p>A device gets the first one it matches.</p>
        </div>
        {canUpdate && (
          <button type="button" className="button secondary" onClick={onAdd}>
            <Plus size={14} /> Add configuration
          </button>
        )}
      </header>
      <ol className="config-set-list">
        {set.assignments.map(({ key, name, match }, index) => (
          <li key={key} className={selected === key ? "selected" : ""}>
            <button
              type="button"
              className="config-set-select"
              aria-pressed={selected === key}
              onClick={() => onSelect(key)}
            >
              <strong>{name || "Unnamed"}</strong>
              <code>{match || "No match expression"}</code>
              <small>{deviceCount(name)}</small>
            </button>
            {canUpdate && (
              <span className="config-set-actions">
                <button
                  type="button"
                  aria-label={`Move ${name || "unnamed"} up`}
                  disabled={index === 0}
                  onClick={() => onMove(key, -1)}
                >
                  <ArrowUp size={14} />
                </button>
                <button
                  type="button"
                  aria-label={`Move ${name || "unnamed"} down`}
                  disabled={index === set.assignments.length - 1}
                  onClick={() => onMove(key, 1)}
                >
                  <ArrowDown size={14} />
                </button>
                <button
                  type="button"
                  aria-label={`Remove ${name || "unnamed"}`}
                  onClick={() => onRemove(key)}
                >
                  <Trash2 size={14} />
                </button>
              </span>
            )}
          </li>
        ))}
        <li className={selected === null ? "selected" : ""}>
          <button
            type="button"
            className="config-set-select"
            aria-pressed={selected === null}
            onClick={() => onSelect(null)}
          >
            <strong>{DEFAULT_CONFIG}</strong>
            <span>Devices that match no other configuration</span>
            <small>{deviceCount(DEFAULT_CONFIG)}</small>
          </button>
        </li>
      </ol>
    </section>
  );
}
