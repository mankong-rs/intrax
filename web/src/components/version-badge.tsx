import { Badge } from "@/components/ui/badge";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import { displayVersion, versionRelation } from "@/lib/version";
import { useAppStore } from "@/store/app";

export function VersionBadge({ className }: { className?: string }) {
  const meta = useAppStore((s) => s.meta);
  const { t } = useI18n();
  if (!meta) return null;
  const role = meta.role === "client" ? "client" : meta.role === "server" ? "server" : "unknown";
  return (
    <a
      href="/system"
      title={t("version.badgeTitle")}
      className={cn(
        "inline-flex items-center gap-1 rounded-md border border-border/60 px-2 py-0.5 font-mono text-xs text-muted-foreground transition-colors hover:bg-muted hover:text-foreground",
        className,
      )}
    >
      <span>{role}</span>
      <span>·</span>
      <span>v{displayVersion(meta.version)}</span>
      <span>·</span>
      <span>
        {t("overview.protoBadge", {
          version: meta.protocol_version ?? t("common.unknown"),
        })}
      </span>
    </a>
  );
}

export function VersionSkewBadge({
  localVersion,
  remoteVersion,
  className,
}: {
  localVersion?: string | null;
  remoteVersion?: string | null;
  className?: string;
}) {
  const { t } = useI18n();
  const relation = versionRelation(localVersion, remoteVersion);
  if (relation === "unknown") {
    return (
      <Badge variant="secondary" className={className}>
        {t("version.unknown")}
      </Badge>
    );
  }
  if (relation === "same") {
    return (
      <Badge
        variant="outline"
        className={cn(
          "border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/15 dark:text-emerald-300",
          className,
        )}
      >
        {t("version.match")}
      </Badge>
    );
  }
  if (relation === "patch") {
    return (
      <Badge variant="outline" className={className}>
        {t("version.patch")}
      </Badge>
    );
  }
  return (
    <Badge
      variant="outline"
      className={cn(
        "border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/15 dark:text-amber-300",
        className,
      )}
    >
      {t("version.skew")}
    </Badge>
  );
}
