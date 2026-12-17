export type VersionRelation = "same" | "patch" | "skew" | "unknown";

const SEMVER_RE = /^v?(\d+)\.(\d+)(?:\.(\d+))?(?:[-+].*)?$/;

export interface ParsedVersion {
  major: number;
  minor: number;
  patch: number;
}

export function parseVersion(input?: string | null): ParsedVersion | null {
  if (!input) return null;
  const m = SEMVER_RE.exec(input.trim());
  if (!m) return null;
  return {
    major: Number(m[1]),
    minor: Number(m[2]),
    patch: m[3] == null ? 0 : Number(m[3]),
  };
}

/** 比较两个二进制版本：MAJOR/MINOR 不同为 skew，仅 PATCH 不同为 patch，其余 same/unknown。 */
export function versionRelation(a?: string | null, b?: string | null): VersionRelation {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  if (!pa || !pb) return "unknown";
  if (pa.major !== pb.major || pa.minor !== pb.minor) return "skew";
  if (pa.patch !== pb.patch) return "patch";
  return "same";
}

export function displayVersion(v?: string | null): string {
  return v && v.trim() ? v.trim() : "unknown";
}
