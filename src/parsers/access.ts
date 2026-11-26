import type { LogRecord, ParserPlugin } from '../core/types';
import { headText, lines, textRatio } from '../core/text';

/**
 * Web server access logs: NCSA common / combined, as written by nginx and Apache,
 * optionally prefixed with "vhost[:port] " (Apache vhost_combined) and followed by extra fields.
 *   203.0.113.9 - bob [01/Mar/2024:10:00:00 +0000] "GET /x HTTP/1.1" 200 512 "ref" "UA"
 */
const RE = /^(?:(\S+?(?::\d+)?) )?(\S+) (\S+) (\S+) \[(\d{2})\/([A-Z][a-z]{2})\/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-]\d{4})\] "((?:[^"\\]|\\.)*)" (\d{3}|-) (\d+|-)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?(.*)$/;
const MON: Record<string, number> = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };

/** Request patterns worth a second look, most severe first. Matched against the URL-decoded request. */
const ATTACKS: [string, RegExp][] = [
  ['log4shell', /\$\{(jndi|\$\{|lower:|upper:|env:)/i],
  ['shellshock', /\(\)\s*\{\s*:;\s*\}/],
  ['rce', /[;|`]\s*(id|whoami|uname|cat\s|wget\s|curl\s|bash|sh\s|nc\s)|\$\((id|whoami|curl|wget)|\b(cmd|exec|command)=[^&]*(id|whoami|ls|cat|wget|curl)\b|\/cgi-bin\/.*\.(sh|cgi)\?|phpunit\/.*eval-stdin/i],
  ['sqli', /\bunion\b.{0,20}\bselect\b|\bor\b\s+['"]?\d+['"]?\s*=\s*['"]?\d+|['"]\s*(or|and)\s+['"]?[\w]+['"]?\s*=|\bsleep\(\d+\)|\bbenchmark\(|information_schema|\bwaitfor\s+delay\b|0x[0-9a-f]{16,}/i],
  ['traversal', /\.\.[/\\]|\/etc\/(passwd|shadow)|\b(boot|win)\.ini\b|\/proc\/self\//i],
  ['xss', /<script|javascript:|on(error|load|mouseover)\s*=|<svg[^>]*on\w+=|alert\(|document\.cookie/i],
  ['file_inclusion', /\b(php|file|data|expect|zip):\/\/|=(https?|ftp):\/\/[^&]*\.(txt|php)\?/i],
  ['webshell', /\/(c99|r57|wso|b374k|shell|cmd|up|uploader)\.php\b|\.(php|jsp|aspx?)\?(cmd|c|exec)=/i],
  ['sensitive_file', /\/\.(env|git|svn|htpasswd|aws|ssh|DS_Store)\b|\/(wp-config\.php|config\.php\.bak|backup\.(zip|tar|sql)|\.bash_history|id_rsa|server-status|phpinfo\.php)\b/i],
  ['admin_probe', /\/(wp-login\.php|wp-admin|xmlrpc\.php|phpmyadmin|pma|adminer|manager\/html|actuator|solr\/admin|hudson|jenkins\/script)\b/i],
];
const SCANNERS = /\b(sqlmap|nikto|nmap|masscan|zgrab|gobuster|dirbuster|dirb|wfuzz|ffuf|feroxbuster|wpscan|nuclei|acunetix|nessus|openvas|w3af|havij|burp|zmeu|httpx|python-requests|go-http-client|curl|wget|libwww-perl)\b/i;
const NOISY_UA = /^(curl|wget|python-requests|go-http-client|libwww-perl|httpx)$/i;

function decode(s: string): string {
  try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch { return s; }
}

export function classifyRequest(req: string, ua: string): string | undefined {
  const d = decode(decode(req));
  for (const [id, re] of ATTACKS) if (re.test(d) || re.test(req)) return id;
  const m = SCANNERS.exec(ua);
  if (m && !NOISY_UA.test(m[1])) return 'scanner';
  return undefined;
}

function toRecord(line: string, i: number, fileId: number): LogRecord {
  const m = RE.exec(line);
  if (!m) return { i, file: fileId, message: line, raw: line, fields: { unparsed: 1 } };
  const [, vhost, ip, ident, auth, dd, mon, yyyy, hh, mi, ss, tz, req, status, bytes, ref, ua, extra] = m;
  const off = (tz[0] === '-' ? -1 : 1) * (+tz.slice(1, 3) * 60 + +tz.slice(3)) * 60_000;
  const ts = Date.UTC(+yyyy, MON[mon] ?? 0, +dd, +hh, +mi, +ss) - off;
  const fields: LogRecord['fields'] = { src_ip: ip };
  const parts = req.split(' ');
  if (parts.length >= 2 && /^[A-Z]{3,10}$/.test(parts[0])) {
    fields.method = parts[0];
    fields.path = parts.slice(1, parts.length > 2 ? -1 : undefined).join(' ');
    if (parts.length > 2) fields.protocol = parts[parts.length - 1];
  } else {
    // Garbage or TLS handshakes sent to a plain-HTTP port are common scanner noise.
    fields.request = req;
  }
  if (status !== '-') fields.status = +status;
  if (bytes !== '-') fields.bytes = +bytes;
  if (auth !== '-') fields.user = auth;
  if (ident !== '-') fields.ident = ident;
  if (vhost) fields.vhost = vhost;
  if (ref && ref !== '-') fields.referer = ref;
  if (ua && ua !== '-') fields.user_agent = ua;
  if (extra?.trim()) fields.extra = extra.trim();

  const attack = classifyRequest(req, ua ?? '');
  if (attack) { fields.event = 'web_attack'; fields.attack = attack; }
  else if (fields.request !== undefined && req && !/^-?$/.test(req)) { fields.event = 'web_attack'; fields.attack = 'malformed'; }
  if (fields.event && +status >= 200 && +status < 400) fields.attack_status = 'served';

  const st = +status;
  return {
    i, file: fileId, ts, host: vhost?.replace(/:\d+$/, ''), app: 'httpd',
    level: st >= 500 ? 'err' : st >= 400 ? 'warning' : 'info',
    message: `${ip} ${req || '-'} → ${status}`, raw: line, fields,
  };
}

export const accessLogParser: ParserPlugin = {
  id: 'access',
  name: 'Web access log (nginx / Apache)',
  detect(head, fileName) {
    if (textRatio(head) < 0.9) return 0;
    const sample = headText(head).slice(0, 200);
    if (!sample.length) return 0;
    const hits = sample.filter((l) => RE.test(l)).length / sample.length;
    if (hits < 0.5) return 0;
    return Math.min(1, hits + (/access|nginx|apache|httpd/i.test(fileName) ? 0.1 : 0.05));
  },
  parse(data, ctx, emit) {
    let batch: LogRecord[] = [];
    let i = 0;
    for (const line of lines(data)) {
      if (!line) continue;
      batch.push(toRecord(line, i++, ctx.fileId));
      if (batch.length >= 5000) { emit(batch); batch = []; }
    }
    if (batch.length) emit(batch);
  },
};
