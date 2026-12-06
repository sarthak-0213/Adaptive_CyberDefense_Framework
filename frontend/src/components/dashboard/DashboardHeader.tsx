import { RefreshCw, ShieldCheck, ShieldAlert } from "lucide-react";
import { useState } from "react";

interface DashboardHeaderProps {
  onRefresh?: () => Promise<void> | void;
  mtdEnabled?: boolean;
  systemRiskLevel?: string;
}

export default function DashboardHeader({
  onRefresh,
  mtdEnabled = false,
  systemRiskLevel = "LOW",
}: DashboardHeaderProps) {
  const [isRefreshing, setIsRefreshing] = useState(false);

  const handleRefresh = async () => {
    setIsRefreshing(true);
    try {
      if (onRefresh) await onRefresh();
    } finally {
      setTimeout(() => setIsRefreshing(false), 350);
    }
  };

  const isHealthy = systemRiskLevel === "LOW";

  return (
    <div className="flex min-w-0 flex-col gap-3 border-b border-[var(--border)] pb-4 md:flex-row md:items-center md:justify-between">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2.5">
          <h1 className="text-xl font-semibold tracking-tight text-[var(--brand-navy)]">
            Adaptive Cyber Defense Command
          </h1>
          <span
            className={`inline-flex shrink-0 items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-mono font-semibold ${
              isHealthy
                ? "border-[#B6D7CA] bg-[var(--surface-sage)] text-[#236B4D]"
                : "border-[#E7CCA4] bg-[var(--surface-amber)] text-[#B86A1B]"
            }`}
          >
            <span
              className={`h-1.5 w-1.5 rounded-full ${
                isHealthy ? "bg-[#2E8B63]" : "bg-[#D4832A]"
              }`}
            />
            RISK: {systemRiskLevel}
          </span>
        </div>
        <p className="mt-1 text-xs text-[var(--text-secondary)]">
          Live security telemetry, threat correlation, and Moving Target Defense (MTD) status.
        </p>
      </div>

      <div className="flex shrink-0 flex-wrap items-center gap-2.5">
        <div className="hidden items-center gap-2 rounded-lg border border-[#C9DAF5] bg-[var(--surface-blue)] px-3 py-1.5 text-xs text-[var(--brand-navy)] sm:flex">
          {mtdEnabled ? (
            <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[#2E8B63]" />
          ) : (
            <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-[#D4832A]" />
          )}
          <span className="text-[11px]">
            MTD:{" "}
            <strong className={`font-mono ${mtdEnabled ? "text-[#236B4D]" : "text-[#B86A1B]"}`}>
              {mtdEnabled ? "ACTIVE" : "STANDBY"}
            </strong>
          </span>
        </div>

        <button
          onClick={handleRefresh}
          disabled={isRefreshing}
          className="flex items-center gap-1.5 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-3 py-1.5 text-xs font-medium text-[var(--brand-navy)] transition hover:border-[var(--border-strong)] hover:bg-[var(--surface-blue)] disabled:opacity-50 shadow-2xs"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 text-[var(--accent-blue)] ${isRefreshing ? "animate-spin" : ""}`}
          />
          Refresh
        </button>
      </div>
    </div>
  );
}
