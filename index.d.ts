// Types for tunnel-sso. The behavior is described in README.md and docs/spec.md; test/types/usage.ts checks the
// README's examples against these declarations.

import type { IncomingMessage, ServerResponse } from 'node:http';

/** Who a protected request belongs to, as `protect` sets it on `req.account`. */
export interface Account {
  /** The signed-in account, or null for the machine itself with no session. */
  user: string | null;
  /** Present and true when the request was born on this machine and did not come through the tunnel. */
  local?: true;
}

declare module 'node:http' {
  interface IncomingMessage {
    /** Set by `protect` before the handler runs. */
    account?: Account;
  }
}

export type Handler = (req: IncomingMessage, res: ServerResponse) => unknown;

export interface ProtectOptions {
  /** Paths (pathname only) served without any check: an icon, a manifest, a health check. */
  public?: RegExp[];
  /** When it returns false the request is passed through untouched (a server that also serves other hosts). */
  onlyHost?: (req: IncomingMessage) => boolean;
}

/** Every word a person may see on the sign-in form and the notices. `{minutes}`, `{user}` and `{app}` are filled in. */
export interface Strings {
  lang: string;
  signIn: string;
  user: string;
  password: string;
  submit: string;
  wrongPassword: string;
  locked: string;
  busy: string;
  badForm: string;
  otherSite: string;
  notAllowed: string;
  expired: string;
  unavailable: string;
  unavailableTitle: string;
  tryAgain: string;
  signedOut: string;
}

/** The colors of those pages, as CSS colors. */
export interface Colors {
  background: string;
  card: string;
  line: string;
  text: string;
  muted: string;
  accent: string;
  error: string;
}

/** A cookie name a previous version of the apps used: a `__Host-` name, or a domain cookie with its domain. */
export type PreviousCookie = string | { name: string; domain: string };

/** The fields of `tunnel-sso.json`. */
export interface ConfigFile {
  name: string;
  title?: string;
  icon?: string;
  accounts?: string[];
  hub: { id: string; origin: string; internal: string; title?: string };
  apps?: Record<string, { origin: string; accounts?: string[]; title?: string }>;
  usage?: { db: string } | false;
  cookies?: {
    hub?: string;
    /** Must contain `{app}`, which becomes each app's id. */
    app?: string;
    previous?: { hub?: PreviousCookie[]; app?: PreviousCookie[] };
  };
}

/** The configuration as it was checked, with every default filled in. */
export interface Config {
  name: string;
  title: string;
  icon: string | null;
  accounts: string[];
  hub: { id: string; origin: string; internal: string; title: string | null };
  apps: Record<string, { origin: string; accounts: string[] | null; title: string | null }>;
  usage: { db: string } | null;
  cookies: {
    hub: string;
    app: string;
    previous: { hub: { name: string; domain: string | null }[]; app: { name: string; domain: string | null }[] };
  };
}

interface CommonOptions {
  /** The installation's directory, where `tunnel-sso.json` lives. */
  dir: string;
  /** Fields that replace the file's, merged one level deep. */
  config?: Partial<ConfigFile>;
  /** Allows http:// origins on loopback and *.localhost names (a demo, tests). */
  insecureOrigins?: boolean;
  strings?: Partial<Strings>;
  colors?: Partial<Colors>;
  /** The clock, in milliseconds. */
  now?: () => number;
  /** Where one-line notices go (refusals, errors). Defaults to console.error. */
  log?: (line: string) => void;
}

export interface HubOptions extends CommonOptions {
  /** How the hub waits before answering a wrong password. */
  wait?: (ms: number) => Promise<void>;
}

export interface AppOptions extends CommonOptions {
  /** The app's id in `tunnel-sso.json`. */
  id: string;
  fetch?: typeof globalThis.fetch;
  sleep?: (ms: number) => Promise<void>;
}

export interface HubSession {
  user: string;
  device: string | null;
  ip: string | null;
  created: number;
  expires: number;
  /** Set-Cookie lines that move a session found under a previous cookie name to the current one. */
  cookies: string[];
}

export interface AppSession {
  user: string;
  expires: number;
  cookies: string[];
}

export interface SessionInfo {
  user: string;
  device: string | null;
  ip: string | null;
  created: number;
  expires: number;
}

export interface Hub {
  config: Config;
  /** Wraps a `node:http` handler: the hub app's own pages behind the login, and the login routes. */
  protect(handler: Handler, options?: ProtectOptions): (req: IncomingMessage, res: ServerResponse) => void;
  /** Answers the hub's routes (`/signin`, `/signout`, `/sso/...`): true when it did. For a server that cannot be wrapped. */
  routes(req: IncomingMessage, res: ServerResponse, url?: URL): Promise<boolean>;
  /** The request's session at the hub, or null. */
  session(req: IncomingMessage): Promise<HubSession | null>;
  /** Logs a request in the access log, as `protect` does. */
  track(req: IncomingMessage, res: ServerResponse, user: string | null, url?: URL): void;
  accounts: {
    setPassword(user: string, password: string): Promise<void>;
    users(): string[];
    sessions(): SessionInfo[];
    /** Ends the sessions of one account, or of every account: the number ended. */
    revoke(user?: string): number;
  };
  close(): void;
}

export interface App {
  config: Config;
  id: string;
  origin: string;
  /** Wraps a `node:http` handler: every page and call of this app behind the installation's login. */
  protect(handler: Handler, options?: ProtectOptions): (req: IncomingMessage, res: ServerResponse) => void;
  /** Answers the app's routes (`/signin`, `/sso/back`, `/signout`): true when it did. */
  routes(req: IncomingMessage, res: ServerResponse, url?: URL): Promise<boolean>;
  /** The request's session, checked with the hub (cached for a minute), or null. Rejects with code TUNNEL_SSO_HUB_DOWN. */
  session(req: IncomingMessage): Promise<AppSession | null>;
  track(req: IncomingMessage, res: ServerResponse, user: string | null, url?: URL): void;
  /** The cookie this app's session lives in. */
  cookieName: string;
  close(): void;
}

/** The hub, in the app the installation's hub lives in. */
export function hub(options: HubOptions): Hub;
/** Any other app of the installation. */
export function app(options: AppOptions): App;

/** The account of the request in progress, anywhere down its call chain; null outside one or for the machine itself. */
export function currentAccount(): string | null;
/** Adds fields to the access log's write row of the request in progress. */
export function detail(fields: Record<string, unknown>): void;

/** True when the request was born on this machine: no tunnel headers, a loopback Host and a loopback socket. */
export function isLocal(req: IncomingMessage): boolean;
/** True when the request is a page a person navigates to (not a fetch, a script or an image). */
export function isPage(req: IncomingMessage): boolean;

export class ConfigError extends Error {
  code: 'TUNNEL_SSO_CONFIG';
}

export interface LastVisit {
  installation: string;
  app: string;
  user: string;
  /** ISO 8601, UTC. */
  last: string;
  device: string | null;
  ip: string | null;
}

export interface Visit {
  id: number;
  installation: string;
  app: string;
  user: string;
  device: string | null;
  ip: string | null;
  first: string;
  last: string;
  requests: number;
  pages: number;
  pageList: { at: string; path: string }[];
}

export interface Write {
  id: number;
  at: string;
  installation: string;
  app: string;
  user: string;
  method: string;
  path: string;
  status: number | null;
  ms: number | null;
  ip: string | null;
  device: string | null;
  detail: Record<string, unknown> | null;
}

export interface UsageFilter {
  /** The access log file (`usage.db` in the installation's directory by default). */
  db: string;
  user?: string | null;
  app?: string | null;
  installation?: string | null;
  days?: number;
  limit?: number;
  now?: number;
}

/** Reading the access log. Every function returns an empty list when the file does not exist. */
export const usage: {
  last(filter: { db: string; installation?: string | null }): LastVisit[];
  visits(filter: UsageFilter & { pages?: number }): Visit[];
  writes(filter: UsageFilter): Write[];
};
