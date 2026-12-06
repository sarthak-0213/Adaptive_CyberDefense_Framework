import { useEffect, useState } from "react";
import {
  Shield,
  RefreshCw,
  Zap,
  CheckCircle,
  AlertTriangle,
  Lock,
  Layers,
  Eye,
  Monitor,
  Clock,
  Info,
} from "lucide-react";
import { getMTDStatus, triggerMTDRotation, type MTDStatusResponse } from "../api/mtd";
import { getHoneypotLogs, type HoneypotLogEntry } from "../api/security";
import {
  getThreats,
  getGatewayLogs,
  type ThreatScore,
  type GatewayLog,
} from "../api/securityAnalytics";
import { getApiErrorMessage } from "../api/client";
import { useAuthStore } from "../store/authStore";
import { formatLocalDateTime, formatLocalTime } from "../utils/date";

export default function Security() {
  const user = useAuthStore((state) => state.user);
  const isAdmin = user?.role === "admin";

  const [mtdStatus, setMtdStatus] = useState<MTDStatusResponse | null>(null);
  const [honeypotLogs, setHoneypotLogs] = useState<HoneypotLogEntry[]>([]);
  const [threats, setThreats] = useState<ThreatScore[]>([]);
  const [gatewayLogs, setGatewayLogs] = useState<GatewayLog[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [isRotating, setIsRotating] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [rotateMessage, setRotateMessage] = useState<string | null>(null);

  const fetchStatus = async () => {
    try {
      setError(null);
      const [statusData, logsData, threatsData, gwLogs] = await Promise.all([
        getMTDStatus(),
        getHoneypotLogs(),
        getThreats().catch(() => []),
        getGatewayLogs(25).catch(() => []),
      ]);
      setMtdStatus(statusData);
      setHoneypotLogs(logsData);
      setThreats(threatsData);
      setGatewayLogs(gwLogs);
    } catch (err: unknown) {
      setError(getApiErrorMessage(err, "Failed to fetch live threat monitoring & MTD status."));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchStatus();
    const interval = setInterval(fetchStatus, 10000);
    return () => clearInterval(interval);
  }, []);

  const handleManualRotation = async () => {
    setIsRotating(true);
    setRotateMessage(null);
    setError(null);
    try {
      const res = await triggerMTDRotation();
      setMtdStatus(res.status);
      setRotateMessage(res.message || "MTD address space rotated successfully.");
    } catch (err: unknown) {
      setError("Rotation failed: " + getApiErrorMessage(err, "Unable to trigger rotation."));
    } finally {
      setIsRotating(false);
    }
  };

  const getThreatLevelBadge = (level: string) => {
    switch (level.toUpperCase()) {
      case "CRITICAL":
        return "bg-red-50 text-red-700 border-red-200";
      case "HIGH":
        return "bg-orange-50 text-orange-700 border-orange-200";
      case "MEDIUM":
        return "bg-amber-50 text-amber-700 border-amber-200";
      default:
        return "bg-emerald-50 text-emerald-700 border-emerald-200";
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between border-b border-[var(--border)] pb-4">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="text-xl font-semibold text-slate-900 tracking-tight">
              Threat Monitoring &amp; MTD Command
            </h1>
            <span
              className={`rounded border px-2 py-0.5 text-[11px] font-mono font-medium ${
                mtdStatus?.mtd_enabled
                  ? "border-emerald-200 bg-emerald-50 text-emerald-700"
                  : "border-amber-200 bg-amber-50 text-amber-700"
              }`}
            >
              {mtdStatus?.mtd_enabled ? "MTD ACTIVE" : "MTD STANDBY"}
            </span>
          </div>
          <p className="mt-1 text-xs text-slate-500">
            Monitored client nodes, Moving Target Defense (MTD) dynamic route rotation &amp; honeypot telemetry.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={fetchStatus}
            disabled={loading}
            className="flex items-center gap-1.5 rounded-md border border-[var(--border)] bg-[var(--surface)] px-3 py-1.5 text-xs font-medium text-slate-700 hover:border-slate-300 hover:bg-[var(--surface-elevated)] disabled:opacity-50"
          >
            <RefreshCw className="h-3.5 w-3.5 text-slate-500" />
            Refresh
          </button>

          {isAdmin && (
            <button
              onClick={handleManualRotation}
              disabled={isRotating || loading}
              className="flex items-center gap-1.5 rounded-md bg-[var(--accent-blue)] px-3.5 py-1.5 text-xs font-medium text-white transition hover:bg-[var(--accent-blue-hover)] disabled:opacity-50"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${isRotating ? "animate-spin" : ""}`} />
              Rotate MTD Routes
            </button>
          )}
        </div>
      </div>

      {/* Notifications */}
      {error && (
        <div
          role="alert"
          className="rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-xs text-red-400 flex items-center gap-2.5"
        >
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}
      {rotateMessage && (
        <div
          role="status"
          className="rounded-xl border border-emerald-500/30 bg-emerald-500/10 p-4 text-xs text-emerald-400 flex items-center gap-2.5"
        >
          <CheckCircle className="h-4 w-4 shrink-0" />
          <span>{rotateMessage}</span>
        </div>
      )}

      {/* MTD Status KPI Cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              MTD Protection Status
            </span>
            <Zap className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-3">
            <span className="text-2xl font-bold text-slate-900">
              {loading ? "Loading..." : mtdStatus?.mtd_enabled ? "Enabled" : "Disabled"}
            </span>
          </div>
          <p className="mt-1.5 text-xs text-slate-400">
            Seed: <span className="font-mono text-blue-400">{mtdStatus?.current_seed || "N/A"}</span>
          </p>
        </div>

        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Rotation Interval
            </span>
            <RefreshCw className="h-4 w-4 text-blue-400" />
          </div>
          <div className="mt-3">
            <span className="text-2xl font-bold text-slate-900">
              {mtdStatus ? `${mtdStatus.rotation_interval_seconds}s` : "N/A"}
            </span>
          </div>
          <p className="mt-1.5 text-xs text-slate-400">Automated cycle period</p>
        </div>

        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Next Rotation In
            </span>
            <Layers className="h-4 w-4 text-orange-400" />
          </div>
          <div className="mt-3">
            <span className="text-2xl font-bold text-orange-400">
              {mtdStatus?.next_rotation_in_seconds != null
                ? `${Math.round(mtdStatus.next_rotation_in_seconds)}s`
                : "N/A"}
            </span>
          </div>
          <p className="mt-1.5 text-xs text-slate-500">
            Last: {mtdStatus?.last_rotation ? formatLocalTime(mtdStatus.last_rotation) : "N/A"}
          </p>
        </div>

        <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-4">
          <div className="flex items-center justify-between">
            <span className="text-xs font-semibold uppercase tracking-wider text-slate-500">
              Active Dynamic Routes
            </span>
            <Shield className="h-4 w-4 text-[var(--accent-blue)]" />
          </div>
          <div className="mt-3 flex items-baseline gap-2">
            <span className="text-2xl font-bold text-slate-900">
              {mtdStatus ? Object.keys(mtdStatus.active_routes).length : 0}
            </span>
            <span className="text-xs font-medium text-slate-500">Protected</span>
          </div>
          <p className="mt-1.5 text-xs text-slate-500">
            {mtdStatus?.decoy_paths.length || 0} Decoy Traps Deployed
          </p>
        </div>
      </div>

      {/* Monitored Client Nodes & Device Telemetry */}
      <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between border-b border-[var(--border)] pb-3 gap-2">
          <div className="flex items-center gap-2">
            <Monitor className="h-4 w-4 text-[var(--accent-blue)]" />
            <h2 className="text-sm font-semibold text-slate-900">
              Monitored Client Nodes &amp; Threat Detection Status
            </h2>
          </div>
          <span className="text-xs text-slate-500 font-mono">
            {threats.length} MONITORED NODES · {gatewayLogs.length} RECENT EVENTS
          </span>
        </div>

        <div className="flex items-start gap-2.5 rounded-md border border-blue-200 bg-blue-50 p-3 text-xs text-slate-700">
          <Info className="h-4 w-4 text-[var(--accent-blue)] shrink-0 mt-0.5" />
          <span>
            Dedicated hardware/camera inventory endpoints (e.g. <code className="font-mono text-blue-700">/api/v1/devices</code>) are not yet implemented in the backend. This panel displays live monitored client IPs and gateway endpoint telemetry from{" "}
            <code className="font-mono text-blue-700">/api/v1/security/threats</code> and{" "}
            <code className="font-mono text-blue-700">/api/v1/security/gateway-logs</code>.
          </span>
        </div>

        {loading ? (
          <p className="text-xs text-slate-500 py-4">Loading monitored node telemetry...</p>
        ) : threats.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[var(--border)] text-slate-500 font-semibold uppercase text-[11px]">
                  <th className="py-2.5 px-3">Client IP / Node</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3">Threat Score</th>
                  <th className="py-2.5 px-3">Severity</th>
                  <th className="py-2.5 px-3">MTD Protection</th>
                  <th className="py-2.5 px-3 text-right">Last Activity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 font-mono">
                {threats.map((node) => (
                  <tr key={node.ip_address} className="hover:bg-slate-50">
                    <td className="py-2.5 px-3 font-semibold text-[var(--accent-blue)]">{node.ip_address}</td>
                    <td className="py-2.5 px-3">
                      {node.active_block_id ? (
                        <span className="rounded bg-red-50 border border-red-200 px-2 py-0.5 text-[10px] font-bold text-red-700">
                          BLOCKED
                        </span>
                      ) : (
                        <span className="rounded bg-emerald-50 border border-emerald-200 px-2 py-0.5 text-[10px] font-bold text-emerald-700">
                          MONITORED
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 px-3 text-slate-900 font-semibold">
                      {node.current_score.toFixed(1)} / 100
                    </td>
                    <td className="py-2.5 px-3">
                      <span
                        className={`rounded border px-2 py-0.5 text-[10px] font-semibold uppercase ${getThreatLevelBadge(
                          node.threat_level
                        )}`}
                      >
                        {node.threat_level}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-slate-700">
                      {mtdStatus?.mtd_enabled ? "Protected (MTD Active)" : "Standard"}
                    </td>
                    <td className="py-2.5 px-3 text-right text-slate-500">
                      <span className="inline-flex items-center gap-1">
                        <Clock className="h-3 w-3" />
                        {formatLocalDateTime(node.last_updated)}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-xs text-slate-500 py-4">No client node threat telemetry recorded yet.</p>
        )}
      </div>

      {/* Active Dynamic Route Registry Table */}
      <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5 space-y-4">
        <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
          <div className="flex items-center gap-2">
            <Lock className="h-4 w-4 text-blue-400" />
            <h2 className="text-sm font-bold text-slate-900">Active Dynamic Route Mappings</h2>
          </div>
          <span className="text-xs text-slate-400 font-mono">LIVE REGISTRY</span>
        </div>

        {loading ? (
          <p className="text-xs text-slate-400">Loading dynamic routes...</p>
        ) : mtdStatus?.active_routes && Object.keys(mtdStatus.active_routes).length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[var(--border)] text-slate-400 font-semibold uppercase text-[11px]">
                  <th className="py-2.5 px-3">Dynamic Path (Client Facing)</th>
                  <th className="py-2.5 px-3">Target Handler (Protected)</th>
                  <th className="py-2.5 px-3 text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {Object.entries(mtdStatus.active_routes).map(([dynPath, target]) => (
                  <tr key={dynPath} className="hover:bg-slate-50 font-mono">
                    <td className="py-2.5 px-3 text-blue-400 font-bold">{dynPath}</td>
                    <td className="py-2.5 px-3 text-slate-700">{target}</td>
                    <td className="py-2.5 px-3 text-right">
                      <span className="rounded-full bg-emerald-500/10 px-2 py-0.5 text-[10px] font-bold text-emerald-400 border border-emerald-500/25">
                        ACTIVE
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-xs text-slate-400">No active dynamic routes found.</p>
        )}
      </div>

      {/* Decoy Paths & Rotation History */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5 space-y-3">
          <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
            <AlertTriangle className="h-4 w-4 text-orange-400" />
            Configured Decoy Paths (Honeypots)
          </h3>
          {mtdStatus?.decoy_paths && mtdStatus.decoy_paths.length > 0 ? (
            <ul className="space-y-2 max-h-60 overflow-y-auto pr-1">
              {mtdStatus.decoy_paths.map((path) => (
                <li
                  key={path}
                  className="flex items-center justify-between rounded-lg border border-[var(--border)] bg-[var(--background)] p-2.5 text-xs font-mono"
                >
                  <span className="text-orange-400 font-medium">{path}</span>
                  <span className="text-[10px] uppercase font-bold text-slate-500">
                    HONEYPOT
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="text-xs text-slate-400">No decoy paths active.</p>
          )}
        </div>

        <div className="rounded-xl border border-[var(--border)] bg-[var(--surface)] p-5 space-y-3">
          <h3 className="text-sm font-bold text-slate-900 flex items-center gap-2">
            <Layers className="h-4 w-4 text-blue-400" />
            Rotation History
          </h3>
          {mtdStatus?.rotation_history && mtdStatus.rotation_history.length > 0 ? (
            <div className="max-h-60 overflow-y-auto space-y-2 pr-1">
              {mtdStatus.rotation_history.map((hist, idx) => (
                <div
                  key={idx}
                  className="flex items-center justify-between rounded-lg border border-[var(--border)] bg-[var(--background)] p-2.5 text-xs font-mono"
                >
                  <div>
                    <p className="text-blue-400 font-semibold">{hist.dynamic_path}</p>
                    <p className="text-slate-500 text-[10px]">Target: {hist.target_handler}</p>
                  </div>
                  <div className="text-right">
                    <span
                      className={`text-[10px] uppercase font-bold px-1.5 py-0.5 rounded ${
                        hist.status === "active"
                          ? "bg-emerald-50 text-emerald-700 border border-emerald-200"
                          : "bg-slate-100 text-slate-600"
                      }`}
                    >
                      {hist.status}
                    </span>
                    <p className="text-slate-500 text-[10px] mt-1">
                      {formatLocalTime(hist.created_at)}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-xs text-slate-500">No rotation history recorded yet.</p>
          )}
        </div>
      </div>

      {/* Honeypot Telemetry Log Table */}
      <div className="rounded-lg border border-[var(--border)] bg-[var(--surface)] p-5 space-y-4">
        <div className="flex items-center justify-between border-b border-[var(--border)] pb-3">
          <div className="flex items-center gap-2">
            <Eye className="h-4 w-4 text-red-600" />
            <h2 className="text-sm font-semibold text-slate-900">Honeypot Intrusion Telemetry</h2>
          </div>
          <span className="text-xs text-slate-500 font-mono">{honeypotLogs.length} EVENTS</span>
        </div>

        {honeypotLogs.length > 0 ? (
          <div className="overflow-x-auto max-h-72 overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[var(--border)] text-slate-500 font-semibold uppercase text-[11px]">
                  <th className="py-2.5 px-3">Decoy Path</th>
                  <th className="py-2.5 px-3">Source IP</th>
                  <th className="py-2.5 px-3">User-Agent</th>
                  <th className="py-2.5 px-3 text-right">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {honeypotLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-50 font-mono">
                    <td className="py-2.5 px-3 text-red-700 font-semibold">{log.decoy_path_triggered}</td>
                    <td className="py-2.5 px-3 text-slate-800">{log.ip_address}</td>
                    <td className="py-2.5 px-3 text-slate-500 max-w-[200px] truncate">
                      {log.user_agent || "N/A"}
                    </td>
                    <td className="py-2.5 px-3 text-right text-slate-500">
                      {formatLocalDateTime(log.timestamp)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="text-xs text-slate-500">No honeypot intrusion events recorded yet.</p>
        )}
      </div>
    </div>
  );
}
