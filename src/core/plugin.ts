/**
 * The plugin contract. Every artifact parser (Registry today, Amcache and
 * others later) implements ArtifactPlugin. The core and the UI only talk to
 * plugins through these types, so adding a parser never changes the core.
 *
 * Integrity rule: plugins receive evidence as read-only bytes. They must
 * never write to those bytes. Any reconstruction (for example applying
 * transaction logs) is done on a separate in-memory copy.
 */

/** One file the examiner supplied. */
export interface EvidenceFile {
  /** File name, e.g. "NTUSER.DAT". */
  name: string;
  /** Path relative to the chosen folder, or the name for loose files. */
  path: string;
  size: number;
  /**
   * Last modified time of the file as the browser sees it (ms since 1970,
   * UTC). This is the opened copy's time, which copying can change.
   */
  lastModified?: number;
  /** Read the first `n` bytes (used for format detection). */
  peek(n: number): Promise<Uint8Array>;
  /** Read the whole file. The result must be treated as read-only. */
  read(): Promise<Uint8Array>;
  /**
   * Read `length` bytes from `offset` (fewer at the end of the file). Used
   * for files too big to hold in memory ($MFT, $J). Read-only.
   */
  readRange(offset: number, length: number): Promise<Uint8Array>;
}

/** A group of files a plugin wants to open together (a hive and its logs). */
export interface Claim {
  pluginId: string;
  /** The main evidence file. */
  primary: EvidenceFile;
  /** Supporting files (transaction logs and so on). */
  related: EvidenceFile[];
  /** Short label shown while loading, e.g. "Registry hive". */
  kind: string;
}

/** Hash record for one evidence file. */
export interface SourceRecord {
  file: EvidenceFile;
  role: string;
  sha256AtLoad: string;
  sha256AtCheck?: string;
  /** true when both hashes are present and equal. */
  unchanged?: boolean;
}

/** A column in a result table. */
export interface Column {
  key: string;
  label: string;
  /** Render in a monospace font. */
  mono?: boolean;
  /**
   * Time zone of a time column, shown as a tag. When left out it is read
   * from the label: "(UTC…)", "(local…)" or "(no time zone…)".
   */
  tz?: TimeZoneTag;
}

/**
 * utc: stored as UTC. local: the computer's local clock. none: date text
 * with no time zone. offset: date text that carries its own UTC offset.
 */
export type TimeZoneTag = 'utc' | 'local' | 'none' | 'offset';

/** A link from a result row to a place in an artifact's tree. */
export interface GotoRef {
  artifactId: string;
  nodeId: string;
  /** Optional row to select once there (e.g. a value name). */
  rowKey?: string;
}

export interface Row {
  /** Stable key within its table. */
  key: string;
  cells: Record<string, string>;
  /** Raw bytes for the hex pane. */
  bytes?: Uint8Array;
  /** Extra decoded details shown under the table. */
  details?: [string, string][];
  goto?: GotoRef;
  /** Visual emphasis for recovered/deleted items. */
  tone?: 'deleted' | 'warn';
  /** Per-cell time zone tag, for text dates whose zone depends on the text itself. */
  cellTz?: Record<string, TimeZoneTag>;
}

export interface ResultTable {
  title: string;
  subtitle?: string;
  columns: Column[];
  rows: Row[];
  /** Notes shown above the table, e.g. how a value was decoded. */
  notes?: string[];
}

/** A node in an artifact's browsable tree. */
export interface TreeNode {
  id: string;
  label: string;
  /** Secondary text, e.g. a last-write time. */
  hint?: string;
  tone?: 'deleted' | 'warn' | 'muted';
  hasChildren: boolean;
  children(): TreeNode[];
  /** The table shown when this node is selected. */
  table(): ResultTable;
}

/** A quick check, e.g. "USB devices". */
export interface Bookmark {
  id: string;
  group: string;
  /** Optional heading within the group (e.g. "Execution", "Network"). */
  section?: string;
  label: string;
  description: string;
  run(): ResultTable;
}

export interface SearchHit {
  goto: GotoRef;
  where: string;
  match: string;
}

/** Status lines shown in the status bar for an artifact. */
export interface StatusItem {
  label: string;
  tone?: 'ok' | 'warn' | 'info';
}

/** An opened artifact (for the Registry plugin: one hive). */
export interface OpenedArtifact {
  id: string;
  pluginId: string;
  title: string;
  subtitle: string;
  /** Group used by the sidebar toggles, e.g. "SYSTEM" or "Other". */
  category?: string;
  sources: SourceRecord[];
  /** Root nodes of the browsable tree. */
  roots(): TreeNode[];
  findNode(nodeId: string): TreeNode | undefined;
  /** Resolve a node path (ancestors first) so the UI can expand to it. */
  pathTo(nodeId: string): string[];
  bookmarks(): Bookmark[];
  /** `scope` limits the search to key names, value names or string value data. */
  search(query: string, limit: number, scope?: 'all' | 'keys' | 'names' | 'data'): SearchHit[];
  status(): StatusItem[];
  /** Facts about the artifact for its overview page. */
  info?(): [string, string][];
  /** Optional alternate views (e.g. "with logs applied" / "raw file"). */
  views?: { id: string; label: string }[];
  activeView?: string;
  setView?(viewId: string): void;
}

export interface PluginContext {
  /** Hash a file's bytes (local computation). */
  hash(bytes: Uint8Array): Promise<string>;
  /** Hash a file by reading it in slices (for files too big to read whole). */
  hashFile?(file: EvidenceFile, onProgress?: (fraction: number) => void | Promise<void>): Promise<string>;
  newId(prefix: string): string;
  /** Report progress to the page: a step description and, if known, a fraction from 0 to 1. */
  progress?(msg: string, fraction?: number): void | Promise<void>;
}

/**
 * How a parser appears on the home page grid. The colour is a tone name
 * (see .tone-* in styles.css) so each theme can pick readable shades.
 */
export interface ToolCard {
  /** Short title on the card, e.g. "Registry". */
  title: string;
  /** One-line summary under the title. */
  summary: string;
  /** SVG path data (24x24 viewBox, stroked). */
  icon: string[];
  tone: ToolTone;
  /** File names or patterns the tool accepts, shown as chips. */
  accepts: string[];
}

export type ToolTone = 'blue' | 'amber' | 'teal' | 'purple' | 'red' | 'green' | 'gray' | 'orange';

export interface ArtifactPlugin {
  id: string;
  name: string;
  description: string;
  /** URL route of the tool page: #/<route>. */
  route: string;
  card: ToolCard;
  /**
   * Tool page layout. 'explorer' (default): tree, table, decoded and hex
   * panes. 'by-app': app list first, used by SRUM. 'dashboard': Dashboard and
   * Data tabs, used by Amcache.
   */
  layout?: 'explorer' | 'by-app' | 'dashboard' | 'ntfs' | 'disk' | 'prefetch';
  /**
   * Look at the batch and claim the files this plugin can open. Claimed
   * files are removed from the batch before the next plugin looks.
   */
  claim(files: EvidenceFile[]): Promise<Claim[]>;
  open(claim: Claim, ctx: PluginContext): Promise<OpenedArtifact>;
}
