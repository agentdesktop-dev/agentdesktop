import { CardHeader, copyText, type ProductVersion } from "@agentdesktop/ui";
import { Check, Copy, X } from "lucide-react";
import { useEffect, useState } from "react";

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

/** The About card in Settings. `null` keeps the card's space while loading. */
export function AboutVersion({ version }: { version: ProductVersion | null }) {
  return (
    <section className="card about-version">
      <CardHeader
        heading="h2"
        title="About"
        description="Version Information"
      />
      {!version ? (
        <div className="about-version-body" aria-hidden="true" />
      ) : version.kind === "unknown" ? (
        <p className="about-version-unknown">Version unknown.</p>
      ) : (
        <div className="about-version-body">
          <dl className="about-version-rows">
            <div className="about-version-row">
              <dt>Version</dt>
              <dd>
                <span className="about-version-value">{version.label}</span>
                <CopyButton name="version" value={version.label} />
              </dd>
            </div>
          </dl>
        </div>
      )}
    </section>
  );
}
