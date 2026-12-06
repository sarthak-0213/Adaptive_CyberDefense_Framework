import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import Alerts from "../pages/Alerts";
import * as alertsApi from "../api/alerts";
import * as notificationsApi from "../api/notifications";
import { useAuthStore } from "../store/authStore";

vi.mock("../api/alerts");
vi.mock("../api/notifications");

describe("Alerts and Notifications Page", () => {
  beforeEach(() => {
    useAuthStore.getState().login(
      { id: 1, email: "soc_admin@defense.com", role: "admin" },
      "token",
      "refresh"
    );
    vi.mocked(notificationsApi.getNotificationConfig).mockResolvedValue({
      global_dispatch_enabled: true,
      cooldown_seconds: 300,
      providers: {
        email: { enabled: false, configured: false },
        slack: { enabled: false, configured: false },
      },
    });
  });

  it("renders alerts, filters by severity, and resolves an alert", async () => {
    const user = userEvent.setup();
    vi.mocked(alertsApi.getAlerts).mockResolvedValue([
      {
        id: "101",
        title: "SQL Injection Attempt",
        timestamp: "2026-12-05 11:30:00",
        rawTimestamp: 1700000000,
        severity: "critical",
        status: "active",
        description: "Blocked suspicious query",
      },
      {
        id: "102",
        title: "Routine Port Check",
        timestamp: "2026-12-05 11:35:00",
        rawTimestamp: 1700000100,
        severity: "low",
        status: "resolved",
        description: "Low severity scan",
      },
    ]);
    vi.mocked(alertsApi.resolveAlert).mockResolvedValue({
      id: "101",
      title: "SQL Injection Attempt",
      timestamp: "2026-12-05 11:30:00",
      rawTimestamp: 1700000000,
      severity: "critical",
      status: "resolved",
      description: "Blocked suspicious query",
    });

    render(
      <MemoryRouter>
        <Alerts />
      </MemoryRouter>
    );

    await waitFor(() => {
      expect(screen.getByText("SQL Injection Attempt")).toBeInTheDocument();
      expect(screen.getByText("Routine Port Check")).toBeInTheDocument();
    });

    await user.selectOptions(screen.getByLabelText(/Filter by severity/i), "critical");
    expect(screen.getByText("SQL Injection Attempt")).toBeInTheDocument();
    expect(screen.queryByText("Routine Port Check")).not.toBeInTheDocument();

    await user.click(screen.getByRole("button", { name: /^Resolve$/i }));
    await waitFor(() => {
      expect(alertsApi.resolveAlert).toHaveBeenCalledWith("101", "resolved");
    });
  });
});
