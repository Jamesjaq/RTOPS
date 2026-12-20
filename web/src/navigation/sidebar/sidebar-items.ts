import {
  Activity,
  Ban,
  Bug,
  ClipboardList,
  LayoutDashboard,
  type LucideIcon,
  Network,
  Plug,
  Radar,
  ScrollText,
  Settings2,
  ShieldAlert,
  Sparkles,
  Target,
  Users,
  Wrench,
} from "lucide-react";

export type NavBadge = "new" | "soon";

export interface NavSubItem {
  id: string;
  title: string;
  url: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

interface NavItemBase {
  id: string;
  title: string;
  icon?: LucideIcon;
  badge?: NavBadge;
  disabled?: boolean;
  newTab?: boolean;
}

export interface NavMainLinkItem extends NavItemBase {
  url: string;
  subItems?: never;
}

export interface NavMainParentItem extends NavItemBase {
  subItems: NavSubItem[];
}

export type NavMainItem = NavMainLinkItem | NavMainParentItem;

export interface NavGroup {
  id: number;
  label?: string;
  items: NavMainItem[];
}

// Info-first navigation: in the OpenCode-driven deployment the console is for
// reading state (targets, findings, evidence, activity), not for operating the
// platform. Configuration pages that only matter to ARTEX's own LLM engine
// (chat, commands, LLM, agents, notifications, ...) are deliberately left out;
// they remain reachable by URL.
export const sidebarItems: NavGroup[] = [
  {
    id: 1,
    label: "Operations",
    items: [
      { id: "dashboard", title: "Dashboard", url: "/dashboard", icon: LayoutDashboard },
      { id: "tasks", title: "Tasks", url: "/function/tasks", icon: Target },
      { id: "findings", title: "Findings", url: "/function/findings", icon: Bug },
      { id: "assets", title: "Assets", url: "/function/assets", icon: Network },
      { id: "traffic", title: "Traffic", url: "/function/traffic", icon: Activity },
    ],
  },
  {
    id: 2,
    label: "Security",
    items: [
      { id: "approvals", title: "Approvals", url: "/system/intercept/approvals", icon: ClipboardList },
      { id: "intercept", title: "Intercept rules", url: "/system/intercept", icon: ShieldAlert },
      { id: "asset-intercept", title: "Asset intercept", url: "/system/intercept/assets", icon: Ban },
      { id: "threat-intel", title: "Threat intel", url: "/system/threat-intel", icon: Radar },
    ],
  },
  {
    id: 3,
    label: "Platform",
    items: [
      { id: "mcp", title: "MCP", url: "/system/mcp", icon: Plug },
      { id: "skills", title: "Skills", url: "/system/skills", icon: Sparkles },
      { id: "tools", title: "Tools", url: "/system/tools", icon: Wrench },
      { id: "users", title: "Users & roles", url: "/system/users", icon: Users },
      { id: "logs", title: "Logs", url: "/system/logs", icon: ScrollText },
      { id: "settings", title: "Settings", url: "/system/settings", icon: Settings2 },
    ],
  },
];
