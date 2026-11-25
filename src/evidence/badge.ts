/**
 * Parse infraweaver's public "terraform health" badge SVG into structured data.
 *
 * The badge (`/api/badge/{owner}/{repo}`) is the only UNAUTHENTICATED signal of a
 * public repo's posture, and it's aggregate-only by design (a score + a posture
 * word, never finding detail). The SVG carries the meaning verbatim in its
 * `aria-label`, e.g. `terraform health: 82 · advisory`, so we read that rather
 * than scrape geometry.
 */

const LABEL_PREFIX = "terraform health: ";

const POSTURE_BY_LABEL: Record<string, string> = {
  clean: "clean",
  advisory: "advisory",
  "action required": "action-required",
  "no public report": "unknown",
  // The latest status could not be decided (no review, or an inconclusive one).
  "not verified": "not-verified",
};

interface ParsedBadge {
  /** The body carried a `terraform health:` label at all. False for anything else
   *  (an HTML page, an error body, the wrong server). */
  isBadge: boolean;
  hasReport: boolean;
  score: number | null;
  posture: string;
  postureLabel: string;
}

function extractAriaLabel(svg: string): string | null {
  const aria = svg.match(/aria-label="([^"]*)"/);
  if (aria?.[1]) return decodeXml(aria[1]);
  const title = svg.match(/<title>([^<]*)<\/title>/);
  if (title?.[1]) return decodeXml(title[1]);
  return null;
}

function decodeXml(s: string): string {
  return s
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, "&");
}

export function parseHealthBadge(svg: string): ParsedBadge {
  const aria = extractAriaLabel(svg);
  const value = aria?.startsWith(LABEL_PREFIX)
    ? aria.slice(LABEL_PREFIX.length).trim()
    : null;

  if (value === null) {
    return { isBadge: false, hasReport: false, score: null, posture: "unknown", postureLabel: "not a badge" };
  }

  if (!value || value === "no public report") {
    return {
      isBadge: true,
      hasReport: false,
      score: null,
      posture: "unknown",
      postureLabel: "no public report",
    };
  }

  // "82 · advisory" or just "advisory"
  const parts = value.split("·").map((p) => p.trim());
  let score: number | null = null;
  let postureLabel = value;
  if (parts.length === 2) {
    const n = Number.parseInt(parts[0] ?? "", 10);
    score = Number.isFinite(n) ? n : null;
    postureLabel = parts[1] ?? value;
  }

  return {
    isBadge: true,
    hasReport: true,
    score,
    posture: POSTURE_BY_LABEL[postureLabel] ?? "unknown",
    postureLabel,
  };
}
