import { afterEach, describe, expect, it, vi } from "vitest";

import { copyText } from "./copy-text";

// The unit project runs in Node, so this is a minimal stand-in for the DOM.
function stubDocument(execCommandResult: boolean) {
  const textarea = {
    value: "",
    style: {} as Record<string, string>,
    setAttribute: vi.fn(),
    select: vi.fn(),
    remove: vi.fn(),
  };
  let copied: string | null = null;
  const document = {
    activeElement: null,
    body: { append: vi.fn() },
    createElement: vi.fn(() => textarea),
    execCommand: vi.fn(() => {
      copied = textarea.value;
      return execCommandResult;
    }),
  };
  vi.stubGlobal("document", document);
  vi.stubGlobal("HTMLElement", class {});
  return { document, textarea, copied: () => copied };
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("copyText", () => {
  it("writes with the Clipboard API", async () => {
    const writeText = vi.fn(() => Promise.resolve());
    vi.stubGlobal("navigator", { clipboard: { writeText } });
    const dom = stubDocument(true);

    await copyText("v0.8.0");

    expect(writeText).toHaveBeenCalledWith("v0.8.0");
    expect(dom.document.execCommand).not.toHaveBeenCalled();
  });

  it("falls back to execCommand when the Clipboard API is missing", async () => {
    vi.stubGlobal("navigator", {});
    const dom = stubDocument(true);

    await copyText("v0.8.0");

    expect(dom.copied()).toBe("v0.8.0");
    expect(dom.textarea.remove).toHaveBeenCalled();
  });

  it("falls back to execCommand when the Clipboard API rejects", async () => {
    vi.stubGlobal("navigator", {
      clipboard: { writeText: () => Promise.reject(new Error("denied")) },
    });
    const dom = stubDocument(true);

    await copyText("0.8.0");

    expect(dom.copied()).toBe("0.8.0");
  });

  it("rejects when both methods fail", async () => {
    vi.stubGlobal("navigator", {});
    const dom = stubDocument(false);

    await expect(copyText("0.8.0")).rejects.toThrow("Copy failed");
    expect(dom.textarea.remove).toHaveBeenCalled();
  });
});
