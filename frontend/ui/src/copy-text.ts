/**
 * Copies text with the Clipboard API, then falls back to a hidden textarea and
 * `execCommand`, which still works where the Clipboard API is missing or denied.
 */
export async function copyText(text: string): Promise<void> {
  try {
    if (!navigator.clipboard) throw new Error("Clipboard API unavailable");
    await navigator.clipboard.writeText(text);
    return;
  } catch {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.setAttribute("readonly", "");
    textarea.style.position = "fixed";
    textarea.style.opacity = "0";
    document.body.append(textarea);
    const focused =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;
    textarea.select();
    try {
      if (!document.execCommand("copy")) throw new Error("Copy failed");
    } finally {
      textarea.remove();
      focused?.focus();
    }
  }
}
