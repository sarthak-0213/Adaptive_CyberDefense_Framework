import { useEffect, useMemo, useState } from "react";
import {
  ShieldAlert,
  CheckCircle2,
  Clock,
  Loader2,
  RefreshCw,
  Search,
  Bell,
  WifiOff,
  Eye,
} from "lucide-react";
import { getAlerts, resolveAlert } from "../api/alerts";
import { getNotificationConfig, type NotificationConfig } from "../api/notifications";
import { getApiErrorMessage } from "../api/client";
import { useAuthStore } from "../store/authStore";
import type { Alert } from "../types/dashboard";
import { toast } from "sonner";

export default function Alerts() {
  const user = useAuthStore((state) => state.user);
  const isAdmin = user?.role === "admin";
  const canResolve = user?.role === "admin" || user?.role === "analyst";

  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [notifConfig, setNotifConfig] = useState<NotificationConfig | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [updatingId, setUpdatingId] = useState<string | number | null>(null);

  // Filters & client-side read tracking (backend does not persist is_read)
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [statusFilter, setStatusFilter] = useState<string>("all");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [readIds, setReadIds] = useState<Record<string, boolean>>({});

  const fetchAlerts = async () => {
    try {
      setError(null);
      const [data, cfg] = await Promise.all([
        getAlerts(),
        isAdmin ? getNotificationConfig().catch(() => null) : Promise.resolve(null),
      ]);
      setAlerts(data);
      if (cfg) setNotifConfig(cfg);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Failed to fetch alerts from backend."));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAlerts();
    const interval = setInterval(fetchAlerts, 8000);
    return () => clearInterval(interval);
  }, []);

  const handleStatusUpdate = async (
    alertId: string | number,
    newStatus: "investigating" | "resolved"
  ) => {
    setUpdatingId(alertId);
    try {
      await resolveAlert(alertId, newStatus);
      setReadIds((prev) => ({ ...prev, [String(alertId)]: true }));
      toast.success(
        newStatus === "investigating"
          ? "Alert acknowledged (marked investigating)"
          : "Alert resolved successfully"
      );
      await fetchAlerts();
    } catch (err: unknown) {
      toast.error(getApiErrorMessage(err, "Failed to update alert status"));
    } finally {
      setUpdatingId(null);
    }
  };

  const markAsRead = (alertId: string | number) => {
    setReadIds((prev) => ({ ...prev, [String(alertId)]: true }));
  };

  const filteredAlerts = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return alerts.filter((alert) => {
      if (severityFilter !== "all" && alert.severity !== severityFilter) return false;
      if (statusFilter !== "all" && alert.status !== statusFilter) return false;
      if (
        q &&
        !alert.title.toLowerCase().includes(q) &&
        !(alert.description || "").toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [alerts, severityFilter, statusFilter, searchQuery]);

  const getSeverityBadge = (severity: string) => {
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

  const getStatusBadge = (status: string) => {
    switch (status) {
      case "resolved":
        return "bg-[var(--surface-sage)] text-[#236B4D] border-[#B6D7CA]";
      case "active":
        return "bg-[#FBE5E7] text-[#B92B36] border-[#F2B8BE]";
      case "investigating":
        return "bg-[var(--surface-amber)] text-[#B86A1B] border-[#E7CCA4]";
      default:
        return "bg-[var(--surface-elevated)] text-[var(--text-secondary)] border-[var(--border)]";
    }
  };

  const activeCount = alerts.filter((a) => a.status === "active").length;
  const investigatingCount = alerts.filter((a) => a.status === "investigating").length;
  const resolvedCount = alerts.filter((a) => a.status === "resolved").length;
  const unreadCount = alerts.filter(
    (a) => a.status !== "resolved" && !readIds[String(a.id)]
  ).length;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between border-b border-[var(--border)] pb-4">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-xl font-semibold text-slate-900 tracking-tight">
              Security Alerts & Notifications
            </h1>
            <span
              className={`rounded border px-2 py-0.5 text-[11px] font-mono font-medium ${
                error
                  ? "border-red-500/20 bg-red-500/10 text-red-400"
                  : "border-emerald-500/20 bg-emerald-500/10 text-emerald-400"
              }`}
            >
              {error ? "Disconnected" : "Connected"}
            </span>
          </div>
          <p className="mt-1 text-sm text-slate-400">
            Security incident alerts, severity triage, acknowledgement, and notification dispatch status.
          </p>
        </div>

        <button
          onClick={fetchAlerts}
          className="flex items-center gap-2 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-3.5 py-2 text-xs font-semibold text-slate-800 hover:border-blue-500/50 hover:bg-[var(--surface-elevated)] self-start md:self-auto"
        >
          <RefreshCw className="h-3.5 w-3.5 text-blue-400" />
          Refresh
        </button>
      </div>

      {/* Error State Banner */}
      {error && (
        <div
          role="alert"
          className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-xs text-red-300"
        >
          <div className="flex items-center gap-3">
            <WifiOff className="h-5 w-5 text-red-400 shrink-0" />
            <div>
              <p className="font-semibold text-red-200">Unable to load alerts</p>
              <p className="text-[11px] text-red-400 mt-0.5">{error}</p>
            </div>
          </div>
          <button
            onClick={fetchAlerts}
            className="rounded-lg bg-red-600 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-500"
          >
            Retry
          </button>
        </div>
      )}

      {/* Notification Provider Summary (Admin) */}
      {notifConfig && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[var(--border)] bg-[var(--surface)] px-4 py-3 text-xs">
          <div className="flex items-center gap-2 text-slate-700">
            <Bell className="h-4 w-4 text-blue-400" />
            <span className="font-semibold">Notification Dispatch:</span>
            <span
              className={
                notifConfig.global_dispatch_enabled ? "text-emerald-400 font-semibold" : "text-slate-400"
              }
            >
              {notifConfig.global_dispatch_enabled ? "Enabled" : "Disabled"}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-4 text-slate-400">
            <span>
              Email:{" "}
              <strong className={notifConfig.providers.email.enabled ? "text-emerald-400" : "text-slate-500"}>
                {notifConfig.providers.email.enabled ? "Active" : "Off"}
              </strong>
            </span>
            <span>
              Slack:{" "}
              <strong className={notifConfig.providers.slack.enabled ? "text-emerald-400" : "text-slate-500"}>
                {notifConfig.providers.slack.enabled ? "Active" : "Off"}
              </strong>
            </span>
            <span>Cooldown: {notifConfig.cooldown_seconds}s</span>
          </div>
        </div>
      )}

      {/* KPI strip */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        <div className="rounded-xl border border-[#C9DAF5] bg-[var(--surface-blue)] p-4 shadow-[var(--shadow-card)]">
          <p className="text-xs text-[#2B54A3] uppercase font-semibold">Total Alerts</p>
          <p className="mt-1.5 text-2xl font-bold text-[var(--brand-navy)]">{alerts.length}</p>
        </div>
        <div className="rounded-xl border border-[#F0C8CE] bg-[var(--surface-rose)] p-4 shadow-[var(--shadow-card)]">
          <p className="text-xs text-[#B92B36] uppercase font-semibold">Active</p>
          <p className="mt-1.5 text-2xl font-bold text-[#B92B36]">{activeCount}</p>
        </div>
        <div className="rounded-xl border border-[#EAD7BB] bg-[var(--surface-amber)] p-4 shadow-[var(--shadow-card)]">
          <p className="text-xs text-[#B86A1B] uppercase font-semibold">Investigating</p>
          <p className="mt-1.5 text-2xl font-bold text-[#B86A1B]">{investigatingCount}</p>
        </div>
        <div className="rounded-xl border border-[#C4DDD3] bg-[var(--surface-sage)] p-4 shadow-[var(--shadow-card)]">
          <p className="text-xs text-[#236B4D] uppercase font-semibold">Resolved</p>
          <p className="mt-1.5 text-2xl font-bold text-[#236B4D]">{resolvedCount}</p>
        </div>
      </div>

      {/* Filters Bar */}
      <div className="flex flex-col sm:flex-row gap-3 items-stretch sm:items-center justify-between rounded-xl border border-[var(--border)] bg-[var(--surface)] p-4">
        <div className="relative flex-1 max-w-md">
          <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search alerts by title or description..."
            aria-label="Search alerts"
            className="w-full rounded-lg border border-[var(--border)] bg-[var(--background)] pl-9 pr-3 py-2 text-xs text-slate-900 placeholder-slate-500 focus:border-blue-500 focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            aria-label="Filter by severity"
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            className="rounded-lg border border-[var(--border)] bg-[var(--background)] px-3 py-2 text-xs text-slate-800 focus:border-blue-500 focus:outline-none"
          >
            <option value="all">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>

          <select
            aria-label="Filter by status"
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value)}
            className="rounded-lg border border-[var(--border)] bg-[var(--background)] px-3 py-2 text-xs text-slate-800 focus:border-blue-500 focus:outline-none"
          >
            <option value="all">All Statuses</option>
            <option value="active">Active</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
          </select>

          <span className="text-[11px] text-slate-400 font-mono">
            {unreadCount} unread (session)
          </span>
        </div>
      </div>

      {/* Alerts Table */}
      {loading ? (
        <div className="flex flex-col items-center justify-center rounded-xl border border-[var(--border)] bg-[var(--surface)] p-12 space-y-3">
          <Loader2 className="h-7 w-7 animate-spin text-blue-400" />
          <p className="text-sm text-slate-400">Loading security alerts...</p>
        </div>
      ) : filteredAlerts.length > 0 ? (
        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[var(--border)] text-slate-400 font-semibold uppercase">
                  <th className="py-3 px-4">Severity</th>
                  <th className="py-3 px-4">Alert Details</th>
                  <th className="py-3 px-4">Timestamp</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredAlerts.map((alert) => {
                  const isUnread = alert.status !== "resolved" && !readIds[String(alert.id)];
                  return (
                    <tr
                      key={alert.id}
                      onClick={() => markAsRead(alert.id)}
                      className={`hover:bg-slate-50 transition-colors ${
                        isUnread ? "bg-blue-500/[0.03]" : ""
                      }`}
                    >
                      <td className="py-3 px-4">
                        <span
                          className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[10px] font-bold tracking-wide uppercase ${getSeverityBadge(
                            alert.severity
                          )}`}
                        >
                          {isUnread && <span className="h-1.5 w-1.5 rounded-full bg-blue-400" />}
                          {alert.severity}
                        </span>
                      </td>
                      <td className="py-3 px-4">
                        <span className="font-semibold text-slate-800 text-sm">{alert.title}</span>
                        {alert.description && (
                          <p className="mt-0.5 text-xs text-slate-400 max-w-md">
                            {alert.description}
                          </p>
                        )}
                      </td>
                      <td className="py-3 px-4">
                        <span className="flex items-center gap-1.5 text-slate-400 font-mono text-[11px]">
                          <Clock className="h-3.5 w-3.5 text-slate-500" />
                          {alert.timestamp}
                        </span>
                      </td>
                      <td className="py-3 px-4">
                        <span
                          className={`inline-flex items-center gap-1 rounded-md border px-2 py-0.5 font-medium uppercase text-[10px] ${getStatusBadge(
                            alert.status
                          )}`}
                        >
                          {alert.status === "resolved" && <CheckCircle2 className="h-3 w-3" />}
                          {alert.status}
                        </span>
                      </td>
                      <td className="py-3 px-4 text-right">
                        <div className="flex items-center justify-end gap-2">
                          {isUnread && (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                markAsRead(alert.id);
                              }}
                              className="inline-flex items-center gap-1 rounded border border-slate-300 bg-slate-100 px-2 py-1 text-[10px] font-semibold text-slate-700 hover:text-white"
                              title="Mark as read in current session"
                            >
                              <Eye className="h-3 w-3" />
                              Read
                            </button>
                          )}
                          {canResolve && alert.status === "active" && (
                            <button
                              type="button"
                              disabled={updatingId === alert.id}
                              onClick={(e) => {
                                e.stopPropagation();
                                handleStatusUpdate(alert.id, "investigating");
                              }}
                              className="rounded bg-orange-500/15 border border-orange-500/30 px-2.5 py-1 text-[10px] font-bold text-orange-300 hover:bg-orange-500/25 disabled:opacity-50"
                            >
                              Acknowledge
                            </button>
                          )}
                          {canResolve && alert.status !== "resolved" && (
                            <button
                              type="button"
                              disabled={updatingId === alert.id}
                              onClick={(e) => {
                                e.stopPropagation();
                                handleStatusUpdate(alert.id, "resolved");
                              }}
                              className="rounded bg-emerald-500/15 border border-emerald-500/30 px-2.5 py-1 text-[10px] font-bold text-emerald-400 hover:bg-emerald-500/25 disabled:opacity-50"
                            >
                              Resolve
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        <div className="flex flex-col items-center justify-center rounded-xl border border-[var(--border)] bg-[var(--surface)] p-12 text-center space-y-3">
          <div className="flex h-14 w-14 items-center justify-center rounded-full bg-slate-100 text-slate-400">
            <ShieldAlert className="h-7 w-7" />
          </div>
          <h3 className="text-lg font-bold text-slate-900">No Matching Security Alerts</h3>
          <p className="text-xs text-slate-400 max-w-md">
            {alerts.length === 0
              ? "Security alerts will appear here when threats or violation incidents are detected."
              : "Try adjusting your search query or severity/status filters."}
          </p>
        </div>
      )}
    </div>
  );
}
