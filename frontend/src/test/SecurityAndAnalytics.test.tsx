import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import Security from "../pages/Security";
import ThreatAnalytics from "../pages/ThreatAnalytics";
import * as mtdApi from "../api/mtd";
import * as secApi from "../api/security";
import * as analyticsApi from "../api/securityAnalytics";
import * as notificationsApi from "../api/notifications";
import * as auditApi from "../api/audit";
import { useAuthStore } from "../store/authStore";

vi.mock("../api/mtd");
vi.mock("../api/security");
vi.mock("../api/securityAnalytics");
vi.mock("../api/notifications");
vi.mock("../api/audit");

describe("Threat Monitoring (MTD) and Security Analytics", () => {
  beforeEach(() => {
    useAuthStore.getState().login(
      { id: 1, email: "soc_admin@defense.com", role: "admin" },
      "token",
      "refresh"
    );
    vi.mocked(notificationsApi.getNotificationLogs).mockResolvedValue([]);
    vi.mocked(auditApi.getAuditLogs).mockResolvedValue({
      items: [],
      total: 0,
      skip: 0,
      limit: 100,
    });
  });

  it("displays MTD status and triggers manual MTD route rotation", async () => {
    const user = userEvent.setup();
    const initialStatus: mtdApi.MTDStatusResponse = {
      mtd_enabled: true,
      current_seed: "seed-initial",
      active_routes: { "/api/v1/d/old123": "/api/v1/auth/me" },
      decoy_paths: ["/api/v1/admin/debug"],
      rotation_interval_seconds: 60,
      last_rotation: new Date().toISOString(),
      next_rotation_in_seconds: 30,
      rotation_history: [],
    };
    const rotatedStatus: mtdApi.MTDStatusResponse = {
      ...initialStatus,
      current_seed: "seed-rotated",
      active_routes: { "/api/v1/d/new999": "/api/v1/auth/me" },
    };

    vi.mocked(mtdApi.getMTDStatus).mockResolvedValue(initialStatus);
    vi.mocked(mtdApi.triggerMTDRotation).mockResolvedValue({
      message: "MTD path rotation triggered successfully",
      status: rotatedStatus,
    });
    vi.mocked(secApi.getHoneypotLogs).mockResolvedValue([]);
    vi.mocked(analyticsApi.getThreats).mockResolvedValue([]);
    vi.mocked(analyticsApi.getGatewayLogs).mockResolvedValue([]);

    render(
      <MemoryRouter>
        <Security />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("/api/v1/d/old123")).toBeInTheDocument();
    });

    await user.click(screen.getByRole("button", { name: /Rotate MTD Routes/i }));

    await waitFor(() => {
      expect(mtdApi.triggerMTDRotation).toHaveBeenCalledTimes(1);
      expect(screen.getByText("/api/v1/d/new999")).toBeInTheDocument();
      expect(screen.getByRole("status")).toHaveTextContent(/MTD path rotation triggered successfully/i);
    });
  });

  it("renders Security Analytics page with charts and threat tables", async () => {
    vi.mocked(analyticsApi.getSecurityMetrics).mockResolvedValue({
      active_blocks: 2,
      critical_threats: 1,
      honeypot_hits_24h: 4,
      failed_logins_24h: 3,
      average_threat_score: 55.2,
      top_offending_ips: [],
      total_gateway_requests: 50,
      successful_requests: 40,
      failed_requests: 10,
      suspicious_requests: 5,
      threat_events_recorded: 8,
      requests_blocked: 2,
      current_system_risk_level: "HIGH",
      current_highest_risk_score: 90,
      mtd_rotations_count: 3,
      avg_gateway_latency_ms: 15,
      recent_gateway_logs: [],
    });
    vi.mocked(analyticsApi.getThreats).mockResolvedValue([
      {
        ip_address: "10.0.0.42",
        current_score: 90,
        threat_level: "CRITICAL",
        last_updated: new Date().toISOString(),
      },
    ]);
    vi.mocked(analyticsApi.getBlocks).mockResolvedValue([]);
    vi.mocked(analyticsApi.getGatewayLogs).mockResolvedValue([]);
    vi.mocked(mtdApi.getMTDStatus).mockResolvedValue({
      mtd_enabled: true,
      current_seed: "seed-1",
      active_routes: {},
      decoy_paths: [],
      rotation_interval_seconds: 60,
      last_rotation: null,
      next_rotation_in_seconds: 60,
      rotation_history: [],
    });

    render(
      <MemoryRouter>
        <ThreatAnalytics />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText(/Security Analytics & Risk Correlation/i)).toBeInTheDocument();
      expect(screen.getByText(/10\.0\.0\.42/)).toBeInTheDocument();
      expect(screen.getByText(/Threat Severity Distribution/i)).toBeInTheDocument();
    });
  });
});
