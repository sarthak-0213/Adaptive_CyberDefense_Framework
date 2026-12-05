import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import Login from "../pages/Login";
import Register from "../pages/Register";
import * as authApi from "../api/auth";
import { useAuthStore } from "../store/authStore";

vi.mock("../api/auth", async () => {
  const actual = await vi.importActual<typeof import("../api/auth")>("../api/auth");
  return {
    ...actual,
    login: vi.fn(),
    register: vi.fn(),
    getCurrentUser: vi.fn(),
  };
});

describe("Login and Registration Authentication UI", () => {
  beforeEach(() => {
    useAuthStore.getState().logout();
  });

  it("validates empty login fields and toggles password visibility", async () => {
    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <Login />
      </MemoryRouter>
    );

    await user.click(screen.getByRole("button", { name: /Sign In/i }));
    expect(screen.getByRole("alert")).toHaveTextContent(/Please enter both email and password/i);

    const pwdInput = screen.getByLabelText(/^Password$/i);
    expect(pwdInput).toHaveAttribute("type", "password");

    await user.click(screen.getByRole("button", { name: /Show password/i }));
    expect(pwdInput).toHaveAttribute("type", "text");
  });

  it("submits valid login credentials and stores tokens", async () => {
    const user = userEvent.setup();
    vi.mocked(authApi.login).mockResolvedValue({
      access_token: "access-123",
      refresh_token: "refresh-123",
      token_type: "bearer",
    });
    vi.mocked(authApi.getCurrentUser).mockResolvedValue({
      id: 1,
      email: "soc_admin@defense.com",
      role: "admin",
      is_active: true,
    });

    render(
      <MemoryRouter>
        <Login />
      </MemoryRouter>
    );

    await user.type(screen.getByLabelText(/Email Address/i), "soc_admin@defense.com");
    await user.type(screen.getByLabelText(/^Password$/i), "AdminPassword123!");
    await user.click(screen.getByRole("button", { name: /Sign In/i }));

    await waitFor(() => {
      expect(authApi.login).toHaveBeenCalledWith({
        email: "soc_admin@defense.com",
        password: "AdminPassword123!",
      });
    });

    expect(useAuthStore.getState().isAuthenticated).toBe(true);
    expect(useAuthStore.getState().user?.email).toBe("soc_admin@defense.com");
  });

  it("validates registration password length and confirm password mismatch", async () => {
    const user = userEvent.setup();
    render(
      <MemoryRouter>
        <Register />
      </MemoryRouter>
    );

    await user.type(screen.getByLabelText(/Email Address/i), "analyst@defense.com");
    await user.type(screen.getByLabelText(/^Password$/i), "123");
    await user.type(screen.getByLabelText(/^Confirm Password$/i), "123");
    await user.click(screen.getByRole("button", { name: /Create Account/i }));

    expect(screen.getByRole("alert")).toHaveTextContent(/at least 6 characters/i);

    await user.clear(screen.getByLabelText(/^Password$/i));
    await user.clear(screen.getByLabelText(/^Confirm Password$/i));
    await user.type(screen.getByLabelText(/^Password$/i), "securepass123");
    await user.type(screen.getByLabelText(/^Confirm Password$/i), "differentpass");
    await user.click(screen.getByRole("button", { name: /Create Account/i }));

    expect(screen.getByRole("alert")).toHaveTextContent(/Passwords do not match/i);
  });

  it("does not expose a role selector on the registration page", () => {
    render(
      <MemoryRouter>
        <Register />
      </MemoryRouter>
    );

    expect(screen.queryByLabelText(/Role/i)).not.toBeInTheDocument();
    expect(screen.queryByRole("combobox")).not.toBeInTheDocument();
  });

  it("registers a new user via API when form is valid", async () => {
    const user = userEvent.setup();
    vi.mocked(authApi.register).mockResolvedValue({
      id: 2,
      email: "new_user@defense.com",
      role: "user",
      is_active: true,
    });

    render(
      <MemoryRouter>
        <Register />
      </MemoryRouter>
    );

    await user.type(screen.getByLabelText(/Email Address/i), "new_user@defense.com");
    await user.type(screen.getByLabelText(/^Password$/i), "StrongPass123!");
    await user.type(screen.getByLabelText(/^Confirm Password$/i), "StrongPass123!");
    await user.click(screen.getByRole("button", { name: /Create Account/i }));

    await waitFor(() => {
      expect(authApi.register).toHaveBeenCalledWith({
        email: "new_user@defense.com",
        password: "StrongPass123!",
      });
    });

    const submittedPayload = vi.mocked(authApi.register).mock.calls[0][0];
    expect(submittedPayload).not.toHaveProperty("role");
    expect(screen.getByRole("status")).toHaveTextContent(/Account created successfully/i);
  });
});
