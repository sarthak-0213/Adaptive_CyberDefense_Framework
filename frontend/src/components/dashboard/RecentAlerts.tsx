import { Link } from "react-router-dom";
import { AlertCircle, ArrowUpRight, CheckCircle2, Clock } from "lucide-react";
import type { Alert } from "../../types/dashboard";

interface RecentAlertsProps {
  alerts: Alert[];
}

export default function RecentAlerts({ alerts }: RecentAlertsProps) {
  const getSeverityBadge = (severity: Alert["severity"]) => {
    switch (severity) {
      case "critical":
        return "bg-[#FBE5E7] text-[#B92B36] border-[#F2B8BE]";
      case "high":
        return "bg-[#FCEFE3] text-[#B86A1B] border-[#ECCBA8]";
      case "medium":
        return "bg-[#FAF4DF] text-[#9A7118] border-[#E8D59C]";
      case "low":
      default:
        return "bg-[var(--surface-blue)] text-[#2B54A3] border-[#BFD3F5]";
    }
  };

  return (
    <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5 shadow-[var(--shadow-card)]">
      <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
        <div className="flex items-center gap-2">
          <AlertCircle className="h-4 w-4 text-[#D4832A]" />
          <h2 className="text-sm font-semibold text-[var(--brand-navy)]">Recent Security Alerts</h2>
        </div>
        <Link
          to="/alerts"
          className="flex items-center gap-1 text-xs font-medium text-[var(--accent-blue)] hover:underline"
        >
          View all
          <ArrowUpRight className="h-3.5 w-3.5" />
        </Link>
      </div>

      <div className="mt-2 divide-y divide-[var(--border)]/60">
        {alerts.slice(0, 5).map((alert) => (
          <div
            key={alert.id}
            className="flex flex-col justify-between py-2.5 sm:flex-row sm:items-center gap-2"
          >
            <div className="space-y-0.5 min-w-0">
              <div className="flex items-center gap-2 flex-wrap">
                <span
                  className={`rounded-md border px-1.5 py-0.5 text-[10px] font-mono font-semibold tracking-wide uppercase ${getSeverityBadge(
                    alert.severity
                  )}`}
                >
                  {alert.severity}
                </span>
                <h3 className="text-xs font-medium text-[var(--brand-navy)] truncate">
                  {alert.title}
                </h3>
              </div>
              {alert.description && (
                <p className="text-xs text-[var(--text-secondary)] max-w-xl truncate">
                  {alert.description}
                </p>
              )}
            </div>

            <div className="flex items-center justify-between sm:justify-end gap-3 text-xs shrink-0">
              <span className="flex items-center gap-1 text-[var(--text-secondary)] font-mono text-[11px] tabular-nums">
                <Clock className="h-3 w-3 text-[#7484A0]" />
                {alert.timestamp}
              </span>
              <span
                className={`flex items-center gap-1 rounded-md px-1.5 py-0.5 font-mono font-medium text-[10px] uppercase ${
                  alert.status === "resolved"
                    ? "bg-[var(--surface-sage)] text-[#236B4D]"
                    : alert.status === "active"
                    ? "bg-[#FBE5E7] text-[#B92B36]"
                    : "bg-[var(--surface-amber)] text-[#B86A1B]"
                }`}
              >
                {alert.status === "resolved" && <CheckCircle2 className="h-3 w-3" />}
                {alert.status}
              </span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}
