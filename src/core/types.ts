/** A single normalized log record. Every parser emits these. */
export interface LogRecord {
  /** Index within its source file (0-based). */
  i: number;
  /** Id of the source file this record came from. */
  file: number;
  /** Epoch milliseconds, if the record carries a timestamp. */
  ts?: number;
  host?: string;
  /** Program / tag, e.g. "sshd", "sudo", "kernel". */
  app?: string;
  pid?: number;
  /** Syslog severity name, when known. */
  level?: string;
  message: string;
  /** Original text (or a rendered form for binary formats). */
  raw: string;
  /** Format-specific extracted fields (user, src_ip, event, ...). */
  fields: Record<string, string | number>;
}

export interface ParseContext {
  fileName: string;
  /** File.lastModified. Informational only: it is never used to guess a missing year. */
  lastModified: number;
  /** Year for formats whose stamps have none (classic syslog, yum.log), set by the user. */
  year?: number;
  fileId: number;
}

export interface ParserPlugin {
  id: string;
  name: string;
  /**
   * Return a confidence 0..1 that this parser handles the data.
   * `head` is the first ~64 KiB of (decompressed) bytes.
   */
  detect(head: Uint8Array, fileName: string): number;
  /** Parse the whole buffer, calling `emit` with batches of records. */
  parse(data: Uint8Array, ctx: ParseContext, emit: (batch: LogRecord[]) => void): void;
}

export interface FileInfo {
  id: number;
  name: string;
  size: number;
  parser: string;
  compressed: string | null;
  records: number;
  errors: number;
  ms: number;
  /** Records whose source stamps carry no year (shown as ????-MM-DD). */
  yearless: number;
  /** Year the user set for this file, if any. */
  year?: number;
}

/* ---- worker protocol ---- */
/** `depth` counts archive nesting (a zip inside a tar …) so a self-containing archive cannot loop. */
export type ToWorker = { type: 'parse'; file: File; fileId: number; parser?: string; depth?: number; year?: number };

export type FromWorker =
  | { type: 'batch'; fileId: number; records: LogRecord[] }
  | { type: 'done'; info: FileInfo }
  /** The file was an archive: its members come back as files to parse in turn. */
  | { type: 'expanded'; fileId: number; name: string; kind: string; depth: number; files: File[]; skipped: Record<string, number> }
  | { type: 'error'; fileId: number; name: string; message: string };
