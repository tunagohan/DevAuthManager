// URL helpers used for validation and conflict detection.

export function isHttpUrl(value: string): boolean {
  let u: URL;
  try {
    u = new URL(value);
  } catch {
    return false;
  }
  return u.protocol === "http:" || u.protocol === "https:";
}

/** Origin (scheme://host[:port]) or null if not a valid http(s) URL. */
export function originOf(value: string): string | null {
  try {
    const u = new URL(value);
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    return u.origin;
  } catch {
    return null;
  }
}

/**
 * Canonical form for equality checks: lowercased origin + path, default ports
 * dropped, query and fragment removed, trailing slash trimmed.
 */
export function normalizeUrl(value: string): string | null {
  let u: URL;
  try {
    u = new URL(value);
  } catch {
    return null;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return null;
  const path = u.pathname.replace(/\/+$/, "");
  return `${u.origin.toLowerCase()}${path}`;
}

/** chrome.permissions origin pattern for an env URL, e.g. "https://host/*". */
export function originPattern(value: string): string | null {
  const origin = originOf(value);
  return origin ? `${origin}/*` : null;
}
