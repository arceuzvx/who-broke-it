import { useState } from "react";
import { Save, Plus, Trash2, Monitor, ShieldCheck, LogOut, Bell } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import { useProduct } from "./store";
import { PageHeading, Modal, Confirm } from "./common";
import { toast } from "sonner";
import { createClient } from "@/lib/supabase/client";
export function SettingsPage() {
  const p = useProduct();
  const [tab, setTab] = useState("Profile");
  const [name, setName] = useState(p.profile?.name ?? "");
  const [email, setEmail] = useState(p.profile?.email ?? "");
  const [workspace, setWorkspace] = useState(p.workspace);
  const [retention, setRetention] = useState("30 days");
  const [notifications, setNotifications] = useState(true);
  const [reports, setReports] = useState(true);
  const [inviting, setInviting] = useState(false);
  const [member, setMember] = useState("");
  const [members, setMembers] = useState(["sam.lee@example.com"]);
  const [deleteMember, setDeleteMember] = useState<string | null>(null);
  const [deleteAll, setDeleteAll] = useState(false);
  const [password, setPassword] = useState(false);
  const [newPassword, setNewPassword] = useState("");
  return (
    <>
      <PageHeading title="Settings" description="Manage your profile, workspace and preferences." />
      <div className="settings-layout">
        <nav className="settings-tabs">
          {["Profile", "Workspace", "Security", "Data management", "Preferences"].map((s) => (
            <Button
              variant={tab === s ? "secondary" : "ghost"}
              className="justify-start text-xs"
              key={s}
              onClick={() => setTab(s)}
            >
              {s}
            </Button>
          ))}
        </nav>
        <div>
          {tab === "Profile" ? (
            <>
              <section className="settings-section">
                <h2>Profile</h2>
                <p>Your identity in this workspace.</p>
                <div className="flex items-center gap-4 mb-6">
                  <span className="avatar size-14 text-base">
                    {name
                      .split(" ")
                      .map((n) => n[0])
                      .join("")
                      .slice(0, 2)
                      .toUpperCase()}
                  </span>
                  <div className="text-xs text-muted-foreground">
                    Initials avatar
                    <span className="block text-subtle text-[10px] mt-2">
                      Photo uploads will be available with account storage.
                    </span>
                  </div>
                </div>
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    const supabase = createClient();
                    const { error } = await supabase.auth.updateUser({
                      data: { full_name: name },
                    });
                    if (error) {
                      toast.error(error.message);
                      return;
                    }
                    toast.success("Profile updated");
                  }}
                >
                  <div className="form-field">
                    <label htmlFor="profile-name">Full name</label>
                    <input
                      id="profile-name"
                      required
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                    />
                  </div>
                  <div className="form-field">
                    <label htmlFor="profile-email">Email address</label>
                    <input
                      id="profile-email"
                      type="email"
                      readOnly
                      value={email}
                      className="opacity-60 cursor-not-allowed"
                    />
                    <span className="text-[10px] text-subtle">
                      Contact support to change your email address.
                    </span>
                  </div>
                  <Button type="submit">
                    <Save />
                    Save changes
                  </Button>
                </form>
              </section>
              <section className="settings-section">
                <h2>Password</h2>
                <p>Change the password for your account.</p>
                <Button variant="outline" onClick={() => setPassword(true)}>
                  <ShieldCheck />
                  Change password
                </Button>
              </section>
            </>
          ) : tab === "Workspace" ? (
            <>
              <section className="settings-section">
                <h2>Workspace</h2>
                <p>Shared investigation environment.</p>
                <div className="form-field">
                  <label htmlFor="workspace-name">Workspace name</label>
                  <input
                    id="workspace-name"
                    value={workspace}
                    onChange={(e) => setWorkspace(e.target.value)}
                  />
                </div>
                <div className="form-field">
                  <label>Workspace identifier</label>
                  <input aria-label="Workspace identifier" readOnly value="ws_demo_acme_001" />
                </div>
                <Button
                  disabled={!workspace.trim()}
                  onClick={() => {
                    p.setWorkspace(workspace.trim());
                    toast.success("Demo workspace updated");
                  }}
                >
                  <Save />
                  Save workspace
                </Button>
              </section>
              <section className="settings-section">
                <div className="flex justify-between">
                  <h2>Members</h2>
                  <Button variant="outline" size="sm" onClick={() => setInviting(true)}>
                    <Plus />
                    Add demo member
                  </Button>
                </div>
                <div className="setting-row">
                  <p>
                    {p.profile?.email}
                    <small>You · Demo owner</small>
                  </p>
                </div>
                {members.map((m) => (
                  <div className="setting-row" key={m}>
                    <p>
                      {m}
                      <small>Demo analyst</small>
                    </p>
                    <Button
                      variant="ghost"
                      size="icon"
                      title={`Remove ${m}`}
                      onClick={() => setDeleteMember(m)}
                    >
                      <Trash2 />
                    </Button>
                  </div>
                ))}
              </section>
            </>
          ) : tab === "Security" ? (
            <>
              <section className="settings-section">
                <h2>Active sessions</h2>
                <p>
                  Only the current browser demonstration session is shown. No server session
                  inventory is available.
                </p>
                <div className="setting-row">
                  <div className="flex gap-3 items-center">
                    <Monitor size={18} />
                    <p>
                      This browser
                      <small>Demonstration session · not production authentication</small>
                    </p>
                  </div>
                  <span className="text-success text-[10px]">Current</span>
                </div>
              </section>
              <section className="settings-section">
                <h2>Authentication settings</h2>
                <p>
                  MFA, SSO and session revocation require the production identity service. These
                  settings are not active in the frontend demonstration.
                </p>
                <div className="notice">
                  No security certification or production checks are claimed.
                </div>
              </section>
              <section className="settings-section">
                <h2>Application permissions</h2>
                {p.connectors.map((c) => (
                  <div className="setting-row" key={c.id}>
                    <p>
                      {c.name}
                      <small>{c.permission}</small>
                    </p>
                    <span className="demo-label">Demo only</span>
                  </div>
                ))}
              </section>
            </>
          ) : tab === "Data management" ? (
            <>
              <section className="settings-section">
                <h2>Data retention</h2>
                <p>
                  Preview the future retention setting. No automatic retention or evidence deletion
                  is performed by this frontend.
                </p>
                <div className="form-field">
                  <label htmlFor="retention">Investigation retention</label>
                  <select
                    id="retention"
                    value={retention}
                    onChange={(e) => setRetention(e.target.value)}
                  >
                    <option>7 days</option>
                    <option>30 days</option>
                    <option>90 days</option>
                    <option>365 days</option>
                  </select>
                </div>
                <Button
                  onClick={() =>
                    toast.success(
                      `Demo preference saved: ${retention}. No automatic deletion is active.`,
                    )
                  }
                >
                  <Save />
                  Save demo preference
                </Button>
              </section>
              <section className="settings-section">
                <h2>Evidence retention</h2>
                <p>
                  Source evidence is immutable in this demonstration. Production retention and
                  deletion policies will be enforced by the backend.
                </p>
              </section>
              <section className="settings-section">
                <h2 className="text-destructive">Delete investigations</h2>
                <p>Remove all investigations from this demonstration session.</p>
                <Button variant="destructive" onClick={() => setDeleteAll(true)}>
                  <Trash2 />
                  Delete all demo investigations
                </Button>
              </section>
            </>
          ) : (
            <>
              <section className="settings-section">
                <h2>Preferences</h2>
                <p>Personal preferences for this demonstration session.</p>
                <div className="setting-row">
                  <p>
                    Theme<small>Professional dark workspace</small>
                  </p>
                  <span className="text-muted-foreground text-xs">Dark</span>
                </div>
                <div className="setting-row">
                  <p>
                    Investigation notifications
                    <small>Updates when an investigation is completed.</small>
                  </p>
                  <Switch
                    aria-label="Investigation notifications"
                    checked={notifications}
                    onCheckedChange={setNotifications}
                  />
                </div>
                <div className="setting-row">
                  <p>
                    Report notifications<small>Updates when a report is ready for review.</small>
                  </p>
                  <Switch
                    aria-label="Report notifications"
                    checked={reports}
                    onCheckedChange={setReports}
                  />
                </div>
                <Button
                  className="mt-6"
                  onClick={() =>
                    toast.success("Demo notification preferences saved; no emails will be sent.")
                  }
                >
                  <Save />
                  Save preferences
                </Button>
              </section>
            </>
          )}
        </div>
      </div>
      <Modal
        open={inviting}
        onClose={() => setInviting(false)}
        title="Add demonstration member"
        description="No invitation email is sent and no real access is granted."
      >
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (members.includes(member)) return;
            setMembers((prev) => [...prev, member]);
            setInviting(false);
            setMember("");
            toast.success("Demo member added");
          }}
        >
          <div className="form-field">
            <label htmlFor="member-email">Email</label>
            <input
              id="member-email"
              type="email"
              required
              value={member}
              onChange={(e) => setMember(e.target.value)}
            />
          </div>
          <Button type="submit">
            <Plus />
            Add demo member
          </Button>
        </form>
      </Modal>
      <Confirm
        open={deleteMember !== null}
        onClose={() => setDeleteMember(null)}
        title="Remove demo member?"
        description="This changes the demonstration member list only."
        onConfirm={() => setMembers((prev) => prev.filter((m) => m !== deleteMember))}
      />
      <Confirm
        open={deleteAll}
        onClose={() => setDeleteAll(false)}
        title="Delete all investigations?"
        description="All investigations will be removed from this demonstration session. Original synthetic evidence fixtures remain immutable."
        onConfirm={() => {
          p.investigations.forEach((i) => p.remove(i.id));
          toast.success("Demonstration investigations deleted");
        }}
      />
      <Modal
        open={password}
        onClose={() => setPassword(false)}
        title="Change password"
        description="Set a new password for your account."
      >
        <form
          onSubmit={async (e) => {
            e.preventDefault();
            if (newPassword.length < 8) {
              toast.error("Password must be at least 8 characters.");
              return;
            }
            const supabase = createClient();
            const { error } = await supabase.auth.updateUser({ password: newPassword });
            if (error) {
              toast.error(error.message);
              return;
            }
            setNewPassword("");
            setPassword(false);
            toast.success("Password updated successfully.");
          }}
        >
          <div className="form-field">
            <label htmlFor="new-password">New password</label>
            <input
              id="new-password"
              type="password"
              required
              minLength={8}
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
            />
          </div>
          <Button type="submit">Update password</Button>
        </form>
      </Modal>
    </>
  );
}
