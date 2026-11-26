/**
 * Classify a shell command line by attacker technique. Shared by shell-history,
 * auditd EXECVE and sudo records so the same command is flagged the same way
 * wherever it was recorded. Returns the first (most severe) match.
 */
export interface Technique { id: string; label: string; tone: 'bad' | 'warn' | 'info' }

const T = (id: string, label: string, tone: Technique['tone'], re: RegExp) => ({ t: { id, label, tone }, re });
// A shell invoked by name or by path: sh, bash, /bin/bash, /usr/bin/zsh …
const SH = String.raw`(?:\/[\w./-]*\/)?(?:ba|z|da|k)?sh\b`;

// Ordered: most specific / most severe first.
const RULES = [
  T('reverse_shell', 'reverse shell', 'bad',
    /\/dev\/(tcp|udp)\/|\b(nc|ncat|netcat)\b[^|;]*\s-[a-z]*[ec]\b|\bsocat\b.*\bexec:|\bmkfifo\b.*\b(nc|ncat|sh|bash)\b|\bbash -i\b.*[>&]|\bpython[23]?\b.*\bsocket\b.*\b(connect|dup2)\b|\bperl\b.*\bsocket\b|\bphp\b.*\bfsockopen\b/i),
  T('download_exec', 'download & execute', 'bad',
    new RegExp(String.raw`\b(curl|wget|fetch)\b[^|;]*\|\s*(sudo\s+)?${SH}|\b(curl|wget)\b[^;]*;\s*(chmod \+x|${SH}\s)|${SH}\s+<\(\s*(curl|wget)\b`, 'i')),
  T('encoded_exec', 'decode & execute', 'bad',
    new RegExp(String.raw`\bbase64\s+(-d|--decode)\b[^;]*\|\s*(sudo\s+)?${SH}|\becho\s+[A-Za-z0-9+/=]{24,}\s*\|\s*base64\b|\b(python[23]?|perl)\s+-[ce]\s.*\b(b64decode|exec|eval)\b`, 'i')),
  T('history_tamper', 'history tampering', 'bad',
    /\bhistory\s+-[cw]\b|\bunset\s+HISTFILE\b|\bHISTFILE=\/dev\/null|\bHIST(FILE)?SIZE=0\b|\bset \+o history\b|(rm|shred)\b[^;]*\.(bash|zsh)_history|\bln\s+-sf?\s+\/dev\/null\s+\S*_history/i),
  T('log_wipe', 'log wiping', 'bad',
    /\b(rm|shred|truncate)\b[^;]*\/var\/log\b|>\s*\/var\/log\/\S+|\bjournalctl\b.*--vacuum|\b(echo|cat)\b[^;]*>\s*\/var\/log\/(wtmp|btmp|lastlog|auth\.log|secure)|\butmpdump\b.*-r/i),
  T('defense_evasion', 'security disabled', 'bad',
    /\bsetenforce\s+0\b|\biptables\s+-F\b|\bufw\s+disable\b|\bsystemctl\s+(stop|disable|mask)\s+(auditd|firewalld|apparmor|rsyslog|syslog)|\bauditctl\s+-D\b|\bservice\s+auditd\s+stop\b/i),
  T('credential_access', 'credential access', 'bad',
    /\/etc\/(shadow|gshadow)\b|\.ssh\/id_[a-z0-9]+\b(?!\.pub)|\b(mimipenguin|lazagne|unshadow|john|hashcat)\b|\/proc\/\d+\/mem\b/i),
  T('persistence', 'persistence', 'warn',
    /\bcrontab\s+(-e|-l\s*\|)|\/etc\/cron|\bauthorized_keys\b|\/etc\/rc\.local|\bsystemctl\s+enable\b|\/etc\/systemd\/system\/|\/etc\/profile|\.bashrc\b|\/etc\/ld\.so\.preload|\bLD_PRELOAD=/i),
  T('account_change', 'account change', 'warn',
    /\b(useradd|adduser|userdel|usermod|groupadd|chpasswd|passwd)\b|\/etc\/(passwd|sudoers)\b|\bvisudo\b/i),
  T('setuid', 'setuid / exec perms', 'warn',
    /\bchmod\s+([ugo]*\+s|[0-7]?[4-7][0-7]{3}\b)|\bchmod\s+\+x\s+\/(tmp|dev\/shm|var\/tmp)\//i),
  T('tunnel', 'tunnel / proxy', 'warn',
    /\bssh\b[^;|]*\s-[a-zA-Z]*[RDL]\s|\b(chisel|ngrok|frpc|gost)\b|\bsocat\b.*\b(tcp-listen|tcp4-listen)\b/i),
  T('transfer', 'file transfer', 'info',
    /\b(scp|rsync|sftp)\b|\b(curl|wget)\b[^|;]*\b(https?|ftp):\/\/|\bnc\b.*<|\bpython[23]?\s+-m\s+http\.server\b/i),
  T('recon', 'reconnaissance', 'info',
    /^(sudo\s+)?(whoami|id|uname\s+-a|hostname|w|last|ifconfig|ip\s+a(ddr)?|netstat|ss\s+-[a-z]*[tlnp]|ps\s+(aux|-ef)|sudo\s+-l)\b|\bfind\s+\/\s.*-perm\s+-?[0-7]*4000|\bcat\s+\/etc\/(passwd|issue|os-release|hosts)\b|\b(linpeas|linenum|pspy|nmap|masscan)\b/i),
];

export function classifyCommand(cmd: string): Technique | undefined {
  const c = cmd.trim();
  if (!c) return undefined;
  for (const r of RULES) if (r.re.test(c)) return r.t;
  return undefined;
}

export const TECHNIQUES: Technique[] = RULES.map((r) => r.t);
