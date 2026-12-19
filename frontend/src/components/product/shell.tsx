import { useState, type ReactNode } from "react";
import { Link, useNavigate, useRouterState } from "@tanstack/react-router";
import {
  Home,
  ScanSearch,
  Cable,
  FileText,
  Settings,
  ChevronsUpDown,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  Bell,
  ChevronRight,
  Menu,
  LogOut,
  ArrowUpRight,
  X,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Brand, Modal } from "./common";
import { useProduct } from "./store";
export function AppShell({ children }: { children: ReactNode }) {
  const product = useProduct();
  const [collapsed, setCollapsed] = useState(false);
  const [mobile, setMobile] = useState(false);
  const [search, setSearch] = useState("");
  const [searchOpen, setSearchOpen] = useState(false);
  const [notifications, setNotifications] = useState(false);
  const [account, setAccount] = useState(false);
  const navigate = useNavigate();
  const path = useRouterState({ select: (s) => s.location.pathname });
  const title = path.includes("/investigations/")
    ? "Investigation workspace"
    : path.endsWith("investigations")
      ? "Investigations"
      : path.endsWith("connectors")
        ? "Connectors"
        : path.endsWith("reports")
          ? "Reports"
          : path.endsWith("settings")
            ? "Settings"
            : "Home";
  if (!product.ready) return <div className="empty-state">Opening workspace…</div>;
  if (!product.profile)
    return (
      <div className="auth-form-wrap min-h-screen">
        <div className="auth-form">
          <Brand />
          <h1 className="mt-8">Open your workspace</h1>
          <p className="body-copy mb-6">Sign in to access your investigation workspace.</p>
          <Button asChild className="w-full">
            <Link to="/login">
              Log in <ChevronRight />
            </Link>
          </Button>
        </div>
      </div>
    );
  const nav = [
    { label: "Home", to: "/app", Icon: Home },
    { label: "Investigations", to: "/app/investigations", Icon: ScanSearch },
    { label: "Connectors", to: "/app/connectors", Icon: Cable },
    { label: "Reports", to: "/app/reports", Icon: FileText },
  ] as const;
  return (
    <div className="app-shell">
      {mobile && <div className="drawer-overlay" onClick={() => setMobile(false)} />}
      <aside className={`sidebar ${collapsed ? "collapsed" : ""} ${mobile ? "mobile-open" : ""}`}>
        <div className="sidebar-top">
          {collapsed ? (
            <span className="text-primary">
              <ScanSearch size={25} />
            </span>
          ) : (
            <Link to="/app">
              <Brand />
            </Link>
          )}
          {!collapsed && (
            <select
              aria-label="Workspace"
              className="workspace-select"
              value={product.workspace}
              onChange={(e) => product.setWorkspace(e.target.value)}
            >
              <option>{product.workspace}</option>
              <option>Sandbox workspace</option>
            </select>
          )}
        </div>
        {!collapsed && <div className="sidebar-label">Workspace</div>}
        <nav className="sidebar-nav">
          {nav.map(({ label, to, Icon }) => (
            <Link
              to={to}
              key={to}
              className="nav-link"
              activeOptions={{ exact: to === "/app" }}
              onClick={() => setMobile(false)}
              title={label}
            >
              <Icon size={17} />
              {!collapsed && label}
            </Link>
          ))}
        </nav>
        <div className="sidebar-bottom">
          {!collapsed && (
            <div className="workspace-plan">
              <div className="flex justify-between mb-2">
                <span className="text-foreground">{product.workspace}</span>
                <ArrowUpRight size={12} />
              </div>
              <p className="text-[10px] leading-relaxed">
                Synthetic investigations.
                <br />
                No live sources connected.
              </p>
            </div>
          )}
          <Link to="/app/settings" className="nav-link" title="Settings">
            <Settings size={16} />
            {!collapsed && "Settings"}
          </Link>
          <Button
            variant="ghost"
            size="sm"
            onClick={() => setCollapsed(!collapsed)}
            title={collapsed ? "Expand sidebar" : "Collapse sidebar"}
            className="w-full justify-start mt-1 mb-4"
          >
            {collapsed ? <PanelLeftOpen /> : <PanelLeftClose />}
            {!collapsed && <span className="text-[10px] text-subtle">Collapse sidebar</span>}
          </Button>
          <div className="profile-button">
            <Button
              variant="ghost"
              onClick={() => setAccount(true)}
              className="px-1 w-full justify-start h-auto"
            >
              <span className="avatar">
                {product.profile.name
                  .split(" ")
                  .map((s) => s[0])
                  .join("")
                  .slice(0, 2)
                  .toUpperCase()}
              </span>
              {!collapsed && (
                <>
                  <span className="text-left flex-1">
                    <span className="block text-[11px]">{product.profile.name}</span>
                    <span className="block text-[9px] text-subtle mt-1">Security analyst</span>
                  </span>
                  <ChevronsUpDown size={12} />
                </>
              )}
            </Button>
          </div>
        </div>
      </aside>
      <div className="app-main">
        <header className="app-topbar">
          <div className="breadcrumb">
            <Button
              variant="ghost"
              size="icon"
              className="mobile-menu"
              aria-label="Open navigation"
              onClick={() => setMobile(true)}
            >
              <Menu />
            </Button>
            <span>{product.workspace}</span>
            <ChevronRight size={12} />
            <span className="text-foreground">{title}</span>
          </div>
          <div className="top-actions">
            <div className="flex items-center">
              <Search size={14} className="text-subtle top-search-icon" />
              <input
                className="top-search"
                placeholder="Search investigations…"
                aria-label="Search workspace"
                value={search}
                onFocus={() => setSearchOpen(true)}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setSearchOpen(true);
                }}
              />
            </div>
            <Button
              size="icon"
              variant="ghost"
              aria-label="Notifications"
              onClick={() => setNotifications(true)}
            >
              <Bell size={16} />
            </Button>
            <Button
              variant="ghost"
              size="icon"
              aria-label="Account menu"
              onClick={() => setAccount(true)}
            >
              <span className="avatar">{product.profile.name.slice(0, 2).toUpperCase()}</span>
            </Button>
          </div>
        </header>
        <main className="page-content">{children}</main>
      </div>
      <Modal open={account} onClose={() => setAccount(false)} title="Your account">
        <p className="body-copy">
          {product.profile.name}
          <br />
          {product.profile.email}
        </p>
        <Button
          variant="outline"
          onClick={() => {
            setAccount(false);
            navigate({ to: "/app/settings" });
          }}
        >
          <Settings />
          Account settings
        </Button>
        <Button
          variant="destructive"
          onClick={async () => {
            await product.logout();
            setAccount(false);
            await navigate({ to: "/login" });
          }}
        >
          <LogOut />
          Log out
        </Button>
      </Modal>
      <Modal open={notifications} onClose={() => setNotifications(false)} title="Notifications">
        <div className="notice">
          INV-0248 completed its synthetic investigation. Three findings are ready for human review.
        </div>
        <Button
          onClick={() => {
            setNotifications(false);
            navigate({ to: "/app/investigations/$id", params: { id: "INV-0248" } });
          }}
        >
          Review investigation <ChevronRight />
        </Button>
      </Modal>
      <Modal open={searchOpen} onClose={() => setSearchOpen(false)} title="Search investigations">
        <input
          autoFocus
          placeholder="Search by title or ID"
          aria-label="Search by title or ID"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        <div className="space-y-2">
          {product.investigations
            .filter((i) => `${i.title} ${i.id}`.toLowerCase().includes(search.toLowerCase()))
            .map((i) => (
              <Button
                className="w-full justify-between h-auto py-3 whitespace-normal text-left"
                variant="ghost"
                key={i.id}
                onClick={() => {
                  setSearchOpen(false);
                  navigate({ to: "/app/investigations/$id", params: { id: i.id } });
                }}
              >
                {i.title}
                <ChevronRight />
              </Button>
            ))}
        </div>
      </Modal>
    </div>
  );
}
