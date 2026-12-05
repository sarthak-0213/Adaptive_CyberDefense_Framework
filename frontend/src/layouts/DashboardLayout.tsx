import { Link, Outlet, useLocation, useNavigate } from "react-router-dom";
import { useEffect, useState } from "react";
import {
  LayoutDashboard,
  TriangleAlert,
  Shield,
  Activity,
  FileBarChart,
  Settings,
  LogOut,
  Search,
  ShieldCheck,
  Menu,
  X,
  Bell,
} from "lucide-react";
import { useAuthStore } from "../store/authStore";
import { logoutApi } from "../api/auth";
import { getAlerts } from "../api/alerts";
import { CommandPalette } from "../components/CommandPalette";

const menuItems = [
  { name: "Dashboard", path: "/", icon: LayoutDashboard },
  { name: "Threat Monitoring", path: "/security", icon: Shield },
  { name: "Security Analytics", path: "/threats", icon: Activity },
  { name: "Alerts", path: "/alerts", icon: TriangleAlert },
  { name: "Security Assessment", path: "/security-assessment", icon: ShieldCheck },
  { name: "Reports", path: "/reports", icon: FileBarChart },
  { name: "Settings", path: "/settings", icon: Settings },
];

export default function DashboardLayout() {
  const location = useLocation();
  const navigate = useNavigate();
  const user = useAuthStore((state) => state.user);
  const [cmdOpen, setCmdOpen] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [activeAlertCount, setActiveAlertCount] = useState(0);

  useEffect(() => {
    let mounted = true;
    const loadAlertsCount = async () => {
      try {
        const alerts = await getAlerts();
        if (mounted) {
          setActiveAlertCount(alerts.filter((a) => a.status !== "resolved").length);
        }
      } catch {
        // Silently ignore background badge polling failures
      }
    };
    loadAlertsCount();
    const interval = setInterval(loadAlertsCount, 15000);
    return () => {
      mounted = false;
      clearInterval(interval);
    };
  }, []);

  const handleLogout = async () => {
    await logoutApi();
    navigate("/login");
  };

  const displayEmail = user?.email || "Unknown user";
  const displayRole = user?.role ? user.role.toUpperCase() : "USER";
  const avatarLetter = user?.email ? user.email.charAt(0).toUpperCase() : "U";
  const currentPageTitle =
    menuItems.find((m) => m.path === location.pathname)?.name || "Dashboard";

  return (
    <div className="flex h-screen overflow-hidden bg-[var(--background)] text-[var(--text-primary)]">
      <CommandPalette open={cmdOpen} setOpen={setCmdOpen} />

      {/* Mobile Sidebar Overlay */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/60 backdrop-blur-xs lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      {/* Sidebar Navigation */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 flex w-60 flex-col border-r border-[var(--border)] bg-[var(--sidebar-bg)] transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileMenuOpen ? "translate-x-0" : "-translate-x-full"
        }`}
      >
        {/* Brand */}
        <div className="flex h-14 items-center justify-between border-b border-[var(--border)] px-4">
          <Link to="/" className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-[#D8E5FA] border border-[#BFD3F5] text-[#2B54A3] shadow-2xs">
              <Shield className="h-4 w-4" />
            </div>
            <div className="leading-tight">
              <span className="block text-sm font-semibold tracking-tight text-[var(--brand-navy)]">
                ACDF SOC
              </span>
              <span className="block text-[10px] font-medium uppercase tracking-wider text-[var(--text-secondary)]">
                Security Console
              </span>
            </div>
          </Link>
          <button
            onClick={() => setMobileMenuOpen(false)}
            className="rounded-lg p-1.5 text-[var(--text-secondary)] hover:bg-[#DCE3F0] hover:text-[var(--brand-navy)] lg:hidden"
            aria-label="Close navigation menu"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4" aria-label="Main navigation">
          {menuItems.map((item) => {
            const Icon = item.icon;
            const active = location.pathname === item.path;
            const isAlerts = item.path === "/alerts";
            return (
              <Link
                key={item.path}
                to={item.path}
                onClick={() => setMobileMenuOpen(false)}
                className={`flex items-center justify-between rounded-lg px-3 py-2 text-[13px] font-medium transition-all ${
                  active
                    ? "bg-[#D8E5FA] text-[#1E40AF] border border-[#BFD3F5] shadow-2xs"
                    : "text-[var(--brand-navy)]/85 hover:bg-[#DCE3F0] hover:text-[var(--brand-navy)] border border-transparent"
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon
                    size={16}
                    className={`shrink-0 ${active ? "text-[#2B54A3]" : "text-[#54688A]"}`}
                  />
                  <span>{item.name}</span>
                </span>
                {isAlerts && activeAlertCount > 0 && (
                  <span className="rounded-md px-1.5 py-0.5 text-[10px] font-mono font-semibold bg-[#FBE5E7] border border-[#F2B8BE] text-[#B92B36] tabular-nums">
                    {activeAlertCount}
                  </span>
                )}
              </Link>
            );
          })}
        </nav>

        {/* Logout */}
        <div className="border-t border-[var(--border)] p-3">
          <button
            onClick={handleLogout}
            className="flex w-full items-center gap-2.5 rounded-lg px-3 py-2 text-[13px] font-medium text-[var(--text-secondary)] transition-colors hover:bg-[#FBE5E7] hover:text-[#B92B36]"
            aria-label="Logout"
          >
            <LogOut size={16} className="shrink-0" />
            <span>Sign Out</span>
          </button>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col overflow-hidden bg-[var(--content-bg)]">
        {/* Top Header */}
        <header className="flex h-14 shrink-0 items-center justify-between border-b border-[var(--border)] bg-[var(--topbar-bg)] px-4 sm:px-6 z-20">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileMenuOpen(true)}
              className="rounded-lg p-1.5 text-[var(--text-secondary)] hover:bg-[#E2E8F2] hover:text-[var(--brand-navy)] lg:hidden"
              aria-label="Open navigation menu"
            >
              <Menu className="h-5 w-5" />
            </button>
            <h2 className="truncate text-sm font-semibold text-[var(--brand-navy)]">
              {currentPageTitle}
            </h2>
          </div>

          <div className="flex items-center gap-2.5 sm:gap-4">
            <button
              onClick={() => setCmdOpen(true)}
              className="flex items-center gap-2 rounded-lg border border-[var(--border)] bg-[var(--surface)] px-3 py-1.5 text-xs text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--brand-navy)] transition-colors shadow-2xs"
              aria-label="Open command palette"
            >
              <Search size={13} />
              <span className="hidden sm:inline">Search...</span>
              <kbd className="hidden rounded border border-[var(--border)] bg-[var(--surface-elevated)] px-1.5 py-0.5 text-[10px] font-mono text-[var(--text-secondary)] sm:inline-block">
                Ctrl K
              </kbd>
            </button>

            <Link
              to="/alerts"
              className="relative rounded-lg border border-[var(--border)] bg-[var(--surface)] p-1.5 text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--brand-navy)] transition-colors shadow-2xs"
              aria-label="View alerts"
            >
              <Bell size={15} />
              {activeAlertCount > 0 && (
                <span className="absolute -right-1 -top-1 flex h-4 min-w-[16px] items-center justify-center rounded-full bg-[#D1434B] px-1 text-[10px] font-mono font-semibold text-white tabular-nums">
                  {activeAlertCount > 99 ? "99+" : activeAlertCount}
                </span>
              )}
            </Link>

            {/* User identity */}
            <div className="flex min-w-0 shrink items-center gap-2.5 border-l border-[var(--border)] pl-3 sm:pl-4">
              <div className="min-w-0 text-right hidden sm:block">
                <p
                  className="max-w-[160px] truncate text-xs font-medium text-[var(--brand-navy)]"
                  title={displayEmail}
                >
                  {displayEmail}
                </p>
                <p className="text-[10px] font-mono uppercase tracking-wider text-[var(--text-secondary)]">
                  {displayRole}
                </p>
              </div>
              <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[#C6D2EC] bg-[var(--surface-lavender)] text-xs font-semibold text-[#3B4E7A]">
                {avatarLetter}
              </div>
            </div>
          </div>
        </header>

        {/* Scrollable Page Content */}
        <main className="flex-1 overflow-y-auto overflow-x-hidden">
          <div className="mx-auto w-full max-w-screen-2xl p-4 sm:p-6">
            <Outlet />
          </div>
        </main>
      </div>
    </div>
  );
}
