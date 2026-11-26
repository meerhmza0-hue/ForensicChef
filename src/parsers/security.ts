import type { LogRecord } from '../core/types';
import { TECHNIQUES, classifyCommand } from './commands';

/**
 * Extract security-relevant events from auth-style messages (sshd, sudo, su, PAM,
 * account management). Adds `event`, `user`, `src_ip`, ... to rec.fields in place.
 * Runs on every syslog record, because these lines also appear in /var/log/secure,
 * /var/log/messages and journal exports — not just auth.log.
 */
type Rule = { app: RegExp; re: RegExp; set: (m: RegExpExecArray, f: LogRecord['fields'], app: string) => void };

const SSHD = /^sshd/;
const ANY = /^/;
const OLD_PAM = /^[\w.-]+\(pam_\w+\)$/;
/** "sshd(pam_unix)" -> "sshd" */
const pamService = (app: string) => app.replace(/\(.*$/, '');

const rules: Rule[] = [
  { app: SSHD, re: /^Failed (\S+) for (invalid user )?(\S*) from (\S+) port (\d+)/, set: (m, f) => {
      Object.assign(f, { event: 'ssh_failed', method: m[1], user: m[3], src_ip: m[4], port: +m[5] });
      if (m[2]) f.invalid_user = 1;
    } },
  { app: SSHD, re: /^Accepted (\S+) for (\S+) from (\S+) port (\d+)/, set: (m, f) =>
      Object.assign(f, { event: 'ssh_accepted', method: m[1], user: m[2], src_ip: m[3], port: +m[4] }) },
  { app: SSHD, re: /^Invalid user (.*?) from (\S+)(?: port (\d+))?/, set: (m, f) => {
      Object.assign(f, { event: 'ssh_invalid_user', user: m[1], src_ip: m[2] });
      if (m[3]) f.port = +m[3];
    } },
  { app: SSHD, re: /^error: maximum authentication attempts exceeded for (invalid user )?(\S+) from (\S+) port (\d+)/, set: (m, f) =>
      Object.assign(f, { event: 'ssh_max_attempts', user: m[2], src_ip: m[3], port: +m[4] }) },
  { app: SSHD, re: /^(?:Connection closed|Disconnected) by (?:authenticating|invalid) user (\S*) (\S+) port (\d+)/, set: (m, f) =>
      Object.assign(f, { event: 'ssh_preauth_disconnect', user: m[1], src_ip: m[2], port: +m[3] }) },
  { app: SSHD, re: /^Did not receive identification string from (\S+)/, set: (m, f) =>
      Object.assign(f, { event: 'ssh_scan', src_ip: m[1] }) },
  { app: SSHD, re: /^Received disconnect from (\S+) port (\d+):.*\[preauth\]/, set: (m, f) =>
      Object.assign(f, { event: 'ssh_preauth_disconnect', src_ip: m[1], port: +m[2] }) },
  // Pre-2006 Linux-PAM (RHEL 3/4, Fedora Core): the module is in the tag, "sshd(pam_unix)[pid]:",
  // and messages carry no "pam_unix(service:type):" prefix.
  { app: OLD_PAM, re: /^authentication failure;.*?\bruser=(\S*).*?\brhost=(\S*)(?:\s+user=(\S+))?/, set: (m, f, app) => {
      Object.assign(f, { event: 'auth_failure', service: pamService(app) });
      if (m[3]) f.user = m[3];
      if (m[2]) f.src_ip = m[2];
    } },
  { app: /^su\(pam_unix\)$/, re: /^session opened for user (\S+?) by (\S*?)\(uid=(\d+)\)\s*$/, set: (m, f) =>
      Object.assign(f, { event: 'su_session', target_user: m[1], user: m[2] || `uid=${m[3]}` }) },
  { app: OLD_PAM, re: /^session (opened|closed) for user (\S+?)(?: by (\S*?)\(uid=(\d+)\))?\s*$/, set: (m, f, app) => {
      Object.assign(f, { event: `session_${m[1]}`, service: pamService(app), user: m[2] });
      if (m[3] || m[4]) f.by = m[3] || `uid=${m[4]}`;
    } },
  { app: ANY, re: /^(?:pam_unix\(([^:)]+):auth\): )?check pass; user unknown/, set: (m, f, app) =>
      Object.assign(f, { event: 'auth_unknown_user', service: m[1] ?? pamService(app) }) },
  { app: /^klogind/, re: /^Authentication failed from (\S+) \(([^)]*)\)/, set: (m, f) =>
      Object.assign(f, { event: 'auth_failure', service: 'klogin', src_ip: m[1] }) },
  { app: /^klogind/, re: /^Kerberos authentication failed/, set: (_m, f) =>
      Object.assign(f, { event: 'auth_failure', service: 'klogin' }) },
  { app: /ftpd/, re: /^connection from (\S+) \(([^)]*)\)/, set: (m, f) => {
      Object.assign(f, { event: 'ftp_connection', src_ip: m[1] });
      if (m[2]) f.remote_host = m[2];
    } },
  { app: /ftpd/, re: /^FTP LOGIN FAILED FROM (\S+?),? (\S+)/, set: (m, f) =>
      Object.assign(f, { event: 'auth_failure', service: 'ftp', src_ip: m[1], user: m[2] }) },
  { app: /ftpd/, re: /^ANONYMOUS FTP LOGIN FROM (\S+?),\s*(?:\S+ )?\(([^)]*)\)/, set: (m, f) =>
      Object.assign(f, { event: 'ftp_anonymous_login', src_ip: m[1], user: m[2] || 'anonymous' }) },
  { app: ANY, re: /\bROOT LOGIN\s+ON\s+'?([^'\s]+)'?(?:\s+FROM\s+'?([^'\s]+)'?)?/i, set: (m, f) => {
      Object.assign(f, { event: 'root_login', user: 'root', tty: m[1] });
      if (m[2]) f.src_ip = m[2];
    } },
  { app: /^r?syslogd$/, re: /^restart\b|^\[origin software="rsyslogd".*\] (?:start|restart)/, set: (_m, f) =>
      Object.assign(f, { event: 'syslog_restart' }) },
  { app: ANY, re: /^pam_unix\((\S+?):auth\): authentication failure;.*?\bruser=(\S*).*?\brhost=(\S*)(?:\s+user=(\S+))?/, set: (m, f) => {
      Object.assign(f, { event: 'auth_failure', service: m[1] });
      if (m[4]) f.user = m[4];
      if (m[3]) f.src_ip = m[3];
    } },
  { app: /^sudo/, re: /^\s*(\S+) : (?:(\d+) incorrect password attempts? ; )?(?:(user NOT in sudoers) ; )?(?:TTY=(\S+) ; )?PWD=(.*?) ; USER=(\S+) ;(?: .*?;)? COMMAND=(.*)$/, set: (m, f) => {
      Object.assign(f, { user: m[1], tty: m[4] ?? '', cwd: m[5], target_user: m[6], command: m[7] });
      f.event = m[3] ? 'sudo_denied' : m[2] ? 'sudo_failed' : 'sudo_command';
      if (m[2]) f.attempts = +m[2];
    } },
  { app: /^su$|^su-l$|^su\b/, re: /^pam_unix\(su(?:-l)?:session\): session opened for user (\S+?)(?:\(uid=\d+\))? by (\S*?)(?:\(uid=\d+\))?$/, set: (m, f) =>
      Object.assign(f, { event: 'su_session', target_user: m[1], user: m[2] }) },
  { app: ANY, re: /^pam_unix\((\S+?):session\): session (opened|closed) for user (\S+?)(?:\(uid=\d+\))?(?: by (\S*?)(?:\(uid=\d+\))?)?$/, set: (m, f) => {
      Object.assign(f, { event: `session_${m[2]}`, service: m[1], user: m[3] });
      if (m[4]) f.by = m[4];
    } },
  { app: /^useradd/, re: /^new user: name=([^,]+), UID=(\d+)/, set: (m, f) =>
      Object.assign(f, { event: 'user_created', user: m[1], uid: +m[2] }) },
  { app: /^groupadd/, re: /^new group: name=([^,]+), GID=(\d+)/, set: (m, f) =>
      Object.assign(f, { event: 'group_created', group: m[1], gid: +m[2] }) },
  { app: /^(userdel)/, re: /^delete user '([^']+)'/, set: (m, f) =>
      Object.assign(f, { event: 'user_deleted', user: m[1] }) },
  { app: /^(usermod|gpasswd)/, re: /^(?:add|user) '?([^' ]+)'? (?:to|added by \S+ to) (?:group|shadow group) '?([^' ]+)'?/, set: (m, f) =>
      Object.assign(f, { event: 'group_member_added', user: m[1], group: m[2] }) },
  { app: /^(passwd|chpasswd)/, re: /^pam_unix\(\S+?:chauthtok\): password changed for (\S+)/, set: (m, f) =>
      Object.assign(f, { event: 'password_changed', user: m[1] }) },
];

export function enrichSecurity(rec: LogRecord): void {
  const app = rec.app ?? '';
  for (const r of rules) {
    if (!r.app.test(app)) continue;
    const m = r.re.exec(rec.message);
    if (m) {
      r.set(m, rec.fields, app);
      if (typeof rec.fields.command === 'string') {
        const t = classifyCommand(rec.fields.command);
        if (t) rec.fields.technique = t.id;
      }
      return;
    }
  }
}

const TECH_EVENTS = Object.fromEntries(TECHNIQUES.map((t) => [`cmd_${t.id}`, { label: `cmd: ${t.label}`, tone: t.tone }]));

/** Human-readable labels and a coarse category for UI badges. */
export const EVENT_INFO: Record<string, { label: string; tone: 'bad' | 'good' | 'warn' | 'info' }> = {
  ssh_failed: { label: 'SSH login failed', tone: 'bad' },
  ssh_invalid_user: { label: 'SSH invalid user', tone: 'bad' },
  ssh_max_attempts: { label: 'SSH max attempts', tone: 'bad' },
  ssh_preauth_disconnect: { label: 'SSH pre-auth disconnect', tone: 'warn' },
  ssh_scan: { label: 'SSH probe (no ident)', tone: 'warn' },
  ssh_accepted: { label: 'SSH login accepted', tone: 'good' },
  auth_failure: { label: 'auth failure', tone: 'bad' },
  auth_unknown_user: { label: 'login as unknown user', tone: 'warn' },
  root_login: { label: 'root console login', tone: 'warn' },
  ftp_connection: { label: 'FTP connection', tone: 'info' },
  ftp_anonymous_login: { label: 'anonymous FTP login', tone: 'warn' },
  syslog_restart: { label: 'syslog restarted', tone: 'info' },
  sudo_command: { label: 'sudo command', tone: 'info' },
  sudo_failed: { label: 'sudo bad password', tone: 'bad' },
  sudo_denied: { label: 'sudo denied (not in sudoers)', tone: 'bad' },
  su_session: { label: 'su session', tone: 'info' },
  session_opened: { label: 'session opened', tone: 'info' },
  session_closed: { label: 'session closed', tone: 'info' },
  user_created: { label: 'user created', tone: 'warn' },
  user_deleted: { label: 'user deleted', tone: 'warn' },
  group_created: { label: 'group created', tone: 'warn' },
  group_member_added: { label: 'added to group', tone: 'warn' },
  password_changed: { label: 'password changed', tone: 'warn' },
  login: { label: 'login', tone: 'good' },
  logout: { label: 'logout', tone: 'info' },
  boot: { label: 'system boot', tone: 'info' },
  shutdown: { label: 'shutdown', tone: 'info' },
  runlevel: { label: 'runlevel change', tone: 'info' },
  failed_login: { label: 'failed login (btmp)', tone: 'bad' },
  last_login: { label: 'last login (lastlog)', tone: 'info' },
  // auditd
  audit_login: { label: 'login (audit)', tone: 'good' },
  audit_login_failed: { label: 'login failed (audit)', tone: 'bad' },
  exec: { label: 'exec', tone: 'info' },
  audit_rule_hit: { label: 'audit rule hit', tone: 'warn' },
  audit_anomaly: { label: 'audit anomaly', tone: 'bad' },
  audit_config_change: { label: 'audit rules changed', tone: 'warn' },
  auditd_start: { label: 'auditd started', tone: 'info' },
  auditd_end: { label: 'auditd stopped', tone: 'warn' },
  auditd_abort: { label: 'auditd aborted', tone: 'bad' },
  selinux_denied: { label: 'SELinux denied', tone: 'warn' },
  service_start: { label: 'service started', tone: 'info' },
  service_stop: { label: 'service stopped', tone: 'info' },
  kernel_module: { label: 'kernel module loaded', tone: 'warn' },
  account_modified: { label: 'account modified', tone: 'warn' },
  group_deleted: { label: 'group deleted', tone: 'warn' },
  role_changed: { label: 'role changed', tone: 'warn' },
  // web
  web_attack: { label: 'web attack pattern', tone: 'bad' },
  // packages
  pkg_install: { label: 'package installed', tone: 'info' },
  pkg_upgrade: { label: 'package upgraded', tone: 'info' },
  pkg_downgrade: { label: 'package downgraded', tone: 'warn' },
  pkg_remove: { label: 'package removed', tone: 'warn' },
  pkg_purge: { label: 'package purged', tone: 'warn' },
  pkg_transaction: { label: 'package transaction', tone: 'info' },
  // passwd / shadow / group
  uid0_account: { label: 'extra UID 0 account', tone: 'bad' },
  gid0_group: { label: 'extra GID 0 group', tone: 'bad' },
  passwd_hash_inline: { label: 'hash in /etc/passwd', tone: 'bad' },
  system_account_shell: { label: 'system account with shell', tone: 'warn' },
  empty_password: { label: 'empty password', tone: 'bad' },
  weak_password_hash: { label: 'weak password hash', tone: 'bad' },
  password_set: { label: 'password set', tone: 'info' },
  privileged_group: { label: 'admin group members', tone: 'warn' },
  // shell history
  ...TECH_EVENTS,
};
