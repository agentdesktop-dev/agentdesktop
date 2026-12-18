import { useId, useLayoutEffect, useRef, useState } from "react";

import type { ProductVersion } from "./product-version";

/**
 * The version chip at the bottom of the sidebar. `null` holds the space while
 * loading; an unknown version shows nothing.
 */
export function SidebarVersion({
  version,
  onOpen,
}: {
  version: ProductVersion | null;
  onOpen: () => void;
}) {
  const id = useId();
  const textRef = useRef<HTMLSpanElement>(null);
  const [truncated, setTruncated] = useState(false);
  const [dismissed, setDismissed] = useState(false);
  const label = version?.label ?? "";

  useLayoutEffect(() => {
    const text = textRef.current;
    if (!text || !label) return;
    const measure = () => setTruncated(text.scrollWidth > text.clientWidth);
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(text);
    return () => observer.disconnect();
  }, [label]);

  if (!version) {
    return (
      <div
        className="sidebar-version sidebar-version-loading"
        aria-hidden="true"
      >
        <span className="sidebar-version-label">Version</span>
        <span className="version-chip">v0.0.0</span>
      </div>
    );
  }
  if (version.kind === "unknown") return null;

  const tooltip =
    version.kind === "local"
      ? `Version: ${label} (local build)`
      : truncated
        ? `Version: ${label}`
        : null;

  return (
    <div className="sidebar-version">
      <span className="sidebar-version-label" id={`${id}-label`}>
        Version
      </span>
      <span className="version-chip-anchor">
        <button
          type="button"
          className="version-chip"
          aria-labelledby={`${id}-label ${id}-text`}
          aria-describedby={tooltip ? `${id}-tooltip` : undefined}
          onClick={onOpen}
          onBlur={() => setDismissed(false)}
          onMouseLeave={() => setDismissed(false)}
          onKeyDown={(event) => {
            if (event.key === "Escape") setDismissed(true);
          }}
        >
          <span className="version-chip-text" id={`${id}-text`} ref={textRef}>
            {label}
          </span>
        </button>
        {tooltip ? (
          <span
            className="version-tooltip"
            id={`${id}-tooltip`}
            role="tooltip"
            hidden={dismissed}
          >
            {tooltip}
          </span>
        ) : null}
      </span>
    </div>
  );
}
