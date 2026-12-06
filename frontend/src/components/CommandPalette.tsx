import { useEffect } from "react";
import { Command } from "cmdk";
import { useNavigate } from "react-router-dom";
import {
  LayoutDashboard,
  TriangleAlert,
  Shield,
  Activity,
  FileBarChart,
  Settings,
  Search,
  ShieldCheck,
} from "lucide-react";

export function CommandPalette({ open, setOpen }: { open: boolean; setOpen: (open: boolean) => void }) {
  const navigate = useNavigate();

  useEffect(() => {
    const down = (e: KeyboardEvent) => {
      if (e.key === "k" && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        setOpen(true);
      }
      if (e.key === "Escape") {
        setOpen(false);
      }
    };

    document.addEventListener("keydown", down);
    return () => document.removeEventListener("keydown", down);
  }, [setOpen]);

  const runCommand = (command: () => void) => {
    setOpen(false);
    command();
  };

  if (!open) return null;

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center pt-[15vh] px-4">
      <div className="fixed inset-0 bg-[#152033]/25 backdrop-blur-xs" onClick={() => setOpen(false)} />
      <Command
        className="relative z-50 flex w-full max-w-xl flex-col overflow-hidden rounded-xl border border-[var(--border)] bg-[var(--surface)] text-[var(--text-primary)] shadow-lg"
        label="Global Command Menu"
      >
        <div className="flex items-center border-b border-[var(--border)] bg-[var(--topbar-bg)] px-3.5">
          <Search className="mr-2.5 h-4 w-4 shrink-0 text-[var(--text-secondary)]" />
          <Command.Input
            autoFocus
            className="flex h-11 w-full bg-transparent py-2.5 text-sm text-[var(--text-primary)] outline-none placeholder:text-[var(--text-secondary)]"
            placeholder="Search commands or navigate..."
          />
        </div>
        <Command.List className="max-h-[300px] overflow-y-auto overflow-x-hidden p-2">
          <Command.Empty className="py-6 text-center text-xs text-[var(--text-secondary)]">
            No results found.
          </Command.Empty>

          <Command.Group heading="Navigation" className="text-[11px] font-medium uppercase tracking-wider text-[var(--text-secondary)] px-2 py-1">
            <Command.Item onSelect={() => runCommand(() => navigate("/"))} className="flex cursor-pointer items-center gap-2.5 rounded-lg px-2.5 py-2 text-xs font-medium text-[var(--brand-navy)] aria-selected:bg-[var(--surface-blue)] aria-selected:text-[#1E40AF]">
              <LayoutDashboard className="h-3.5 w-3.5 text-[#54688A]" /> Dashboard
            </Command.Item>
            <Command.Item onSelect={() => runCommand(() => navigate("/security"))} className="flex cursor-pointer items-center gap-2.5 rounded-lg px-2.5 py-2 text-xs font-medium text-[var(--brand-navy)] aria-selected:bg-[var(--surface-blue)] aria-selected:text-[#1E40AF]">
              <Shield className="h-3.5 w-3.5 text-[#54688A]" /> Threat Monitoring & MTD
            </Command.Item>
            <Command.Item onSelect={() => runCommand(() => navigate("/threats"))} className="flex cursor-pointer items-center gap-2.5 rounded-lg px-2.5 py-2 text-xs font-medium text-[var(--brand-navy)] aria-selected:bg-[var(--surface-blue)] aria-selected:text-[#1E40AF]">
              <Activity className="h-3.5 w-3.5 text-[#54688A]" /> Security Analytics
            </Command.Item>
            <Command.Item onSelect={() => runCommand(() => navigate("/alerts"))} className="flex cursor-pointer items-center gap-2.5 rounded-lg px-2.5 py-2 text-xs font-medium text-[var(--brand-navy)] aria-selected:bg-[var(--surface-blue)] aria-selected:text-[#1E40AF]">
              <TriangleAlert className="h-3.5 w-3.5 text-[#54688A]" /> Alerts
            </Command.Item>
            <Command.Item onSelect={() => runCommand(() => navigate("/security-assessment"))} className="flex cursor-pointer items-center gap-2.5 rounded-lg px-2.5 py-2 text-xs font-medium text-[var(--brand-navy)] aria-selected:bg-[var(--surface-blue)] aria-selected:text-[#1E40AF]">
              <ShieldCheck className="h-3.5 w-3.5 text-[#54688A]" /> Security Assessment
            </Command.Item>
            <Command.Item onSelect={() => runCommand(() => navigate("/reports"))} className="flex cursor-pointer items-center gap-2.5 rounded-lg px-2.5 py-2 text-xs font-medium text-[var(--brand-navy)] aria-selected:bg-[var(--surface-blue)] aria-selected:text-[#1E40AF]">
              <FileBarChart className="h-3.5 w-3.5 text-[#54688A]" /> Reports
            </Command.Item>
            <Command.Item onSelect={() => runCommand(() => navigate("/settings"))} className="flex cursor-pointer items-center gap-2.5 rounded-lg px-2.5 py-2 text-xs font-medium text-[var(--brand-navy)] aria-selected:bg-[var(--surface-blue)] aria-selected:text-[#1E40AF]">
              <Settings className="h-3.5 w-3.5 text-[#54688A]" /> Settings
            </Command.Item>
          </Command.Group>
        </Command.List>
      </Command>
    </div>
  );
}
