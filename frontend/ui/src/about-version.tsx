import { Check, Copy, X } from "lucide-react";
import { useEffect, useLayoutEffect, useRef, useState } from "react";

import { copyText } from "./copy-text";
import { CardHeader } from "./primitives";
import type { ProductVersion } from "./product-version";

type CopyState = "idle" | "copied" | "failed";

function CopyButton({ name, value }: { name: string; value: string }) {
  const [state, setState] = useState<CopyState>("idle");

  useEffect(() => {
    if (state === "idle") return;
    const timeout = window.setTimeout(() => setState("idle"), 2000);
    return () => window.clearTimeout(timeout);
  }, [state]);

  async function copy() {
    try {
      await copyText(value);
      setState("copied");
    } catch {
      setState("failed");
    }
  }

  // The live region sits after the button: a button's children are presentational.
  return (
    <>
      <button
        type="button"
        className={`about-copy-button ${state}`}
        aria-label={state === "idle" ? `Copy ${name}` : undefined}
        onClick={copy}
      >
        {state === "copied" ? (
          <Check size={13} aria-hidden="true" />
        ) : state === "failed" ? (
          <X size={13} aria-hidden="true" />
        ) : (
          <Copy size={13} aria-hidden="true" />
        )}
        {state === "copied"
          ? "Copied"
          : state === "failed"
            ? "Copy failed"
            : "Copy"}
      </button>
      <span className="about-sr-only" role="status" aria-atomic="true">
        {state === "copied"
          ? `${name} copied`
          : state === "failed"
            ? "Copy failed"
            : ""}
      </span>
    </>
  );
}

/**
 * The About card in Settings. `null` keeps the card's space while loading.
 * Rows with an empty value are hidden.
 */
export function AboutVersion({
  version,
  commit = "",
  commitDate = "",
  scrollRequest,
}: {
  version: ProductVersion | null;
  commit?: string;
  commitDate?: string;
  /** Each new value scrolls the card into view and focuses it. */
  scrollRequest?: number;
}) {
  const sectionRef = useRef<HTMLElement>(null);
  const loaded = version !== null;
  const known = loaded && version.kind !== "unknown";

  // Waits until loaded, since content above may still change height.
  useLayoutEffect(() => {
    const section = sectionRef.current;
    if (!scrollRequest || !section || !loaded) return;
    section.scrollIntoView({ block: "nearest", behavior: "instant" });
    section.focus({ preventScroll: true });
  }, [scrollRequest, loaded]);

  return (
    <section
      className="card about-version"
      id="about"
      aria-label="About"
      tabIndex={-1}
      ref={sectionRef}
    >
      <CardHeader
        heading="h2"
        title="About"
        description="Version Information"
      />
      {!version ? (
        <div className="about-version-body" aria-hidden="true" />
      ) : !known && !commit && !commitDate ? (
        <p className="about-version-unknown">Version unknown.</p>
      ) : (
        <div className="about-version-body">
          <dl className="about-version-rows">
            {known ? (
              <div className="about-version-row">
                <dt>Version</dt>
                <dd>
                  <span className="about-version-value">{version.label}</span>
                  <CopyButton name="version" value={version.label} />
                </dd>
              </div>
            ) : null}
            {commit ? (
              <div className="about-version-row">
                <dt>Commit</dt>
                <dd>
                  <span className="about-version-value" title={commit}>
                    {commit.slice(0, 7)}
                  </span>
                  <CopyButton name="commit" value={commit} />
                </dd>
              </div>
            ) : null}
            {commitDate ? (
              <div className="about-version-row">
                <dt>Build Date</dt>
                <dd>
                  <span className="about-version-value">{commitDate}</span>
                </dd>
              </div>
            ) : null}
          </dl>
        </div>
      )}
    </section>
  );
}
