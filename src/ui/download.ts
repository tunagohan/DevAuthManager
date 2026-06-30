// Trigger a JSON file download from an export object. Uses a Blob URL and
// revokes it immediately afterward (spec requirement). No clipboard, no logging.

import type { ExportFile } from "../types.js";

export function downloadJson(file: ExportFile, fileName: string): void {
  const blob = new Blob([JSON.stringify(file, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  try {
    const a = document.createElement("a");
    a.href = url;
    a.download = fileName;
    a.style.display = "none";
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    // Revoke on the next tick so the download has a chance to start.
    setTimeout(() => URL.revokeObjectURL(url), 0);
  }
}
