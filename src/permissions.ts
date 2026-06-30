// Host-permission helpers. Host permissions themselves are never exported (they
// are Chrome-managed, not data); after import we derive the origins each env
// needs and request them in one batch.

import { originPattern } from "./url.js";

/** Deduped chrome.permissions origin patterns ("https://host/*") for the URLs. */
export function requiredOrigins(urls: string[]): string[] {
  const set = new Set<string>();
  for (const url of urls) {
    const p = originPattern(url);
    if (p) set.add(p);
  }
  return [...set];
}

/** Request a batch of origins; resolves true if the user granted them all. */
export async function requestOrigins(origins: string[]): Promise<boolean> {
  if (origins.length === 0) return true;
  return chrome.permissions.request({ origins });
}

export async function hasOrigin(origin: string): Promise<boolean> {
  return chrome.permissions.contains({ origins: [origin] });
}
