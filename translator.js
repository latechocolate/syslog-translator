'use strict';

const FACILITIES = [
  'kern', 'user', 'mail', 'daemon', 'auth', 'syslog', 'lpr', 'news',
  'uucp', 'cron', 'authpriv', 'ftp', 'ntp', 'security', 'console', 'solaris-cron',
  'local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7',
];

const FACILITY_DE = {
  kern: 'Kernel',
  user: 'User-Prozess',
  mail: 'Mailsystem',
  daemon: 'System-Daemon',
  auth: 'Authentifizierung',
  syslog: 'Syslog selbst',
  lpr: 'Druckersystem',
  news: 'News-System',
  uucp: 'UUCP',
  cron: 'Cron / Scheduler',
  authpriv: 'Authentifizierung (privat)',
  ftp: 'FTP-Daemon',
  ntp: 'Zeit-Daemon (NTP)',
  security: 'Sicherheits-Audit',
  console: 'Konsole',
  'solaris-cron': 'Solaris Cron',
  local0: 'Lokal 0', local1: 'Lokal 1', local2: 'Lokal 2', local3: 'Lokal 3',
  local4: 'Lokal 4', local5: 'Lokal 5', local6: 'Lokal 6', local7: 'Lokal 7',
};

const SEVERITIES = [
  { name: 'Emergency', de: 'Notfall – System unbrauchbar', level: 'critical' },
  { name: 'Alert', de: 'Alarm – sofort handeln', level: 'critical' },
  { name: 'Critical', de: 'Kritisch', level: 'critical' },
  { name: 'Error', de: 'Fehler', level: 'error' },
  { name: 'Warning', de: 'Warnung', level: 'warning' },
  { name: 'Notice', de: 'Hinweis (Notice)', level: 'notice' },
  { name: 'Informational', de: 'Information', level: 'info' },
  { name: 'Debug', de: 'Debug', level: 'debug' },
];

function decodePriority(pri) {
  const facilityIdx = Math.floor(pri / 8);
  const severityIdx = pri % 8;
  const facility = FACILITIES[facilityIdx] || `unknown(${facilityIdx})`;
  const sev = SEVERITIES[severityIdx] || { name: 'Unknown', de: 'Unbekannt', level: 'info' };
  return {
    pri,
    facility,
    facilityHuman: FACILITY_DE[facility] || facility,
    severityCode: severityIdx,
    severityName: sev.name,
    severityHuman: sev.de,
    level: sev.level,
  };
}

const RFC5424 = /^<(\d{1,3})>(\d)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\[[^\]]*\]|-)\s*(.*)$/;
const RFC3164_PRI = /^<(\d{1,3})>([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$/;
const RFC3164_NOPRI = /^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$/;
const ISO_LINE = /^(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+\-]\d{2}:?\d{2})?)\s+(\S+)\s+(.*)$/;
const PRI_ONLY = /^<(\d{1,3})>\s*(.*)$/;

function splitProgramAndMsg(rest) {
  const m = rest.match(/^([\w.\-\/]+?)(?:\[(\d+)\])?:\s*(.*)$/);
  if (m) return { program: m[1], pid: m[2] ? Number(m[2]) : null, message: m[3] };
  return { program: null, pid: null, message: rest };
}

function parse(line) {
  const trimmed = line.trim();
  let m;

  if ((m = trimmed.match(RFC5424))) {
    const pri = decodePriority(Number(m[1]));
    return {
      format: 'RFC 5424',
      priority: pri,
      version: Number(m[2]),
      timestamp: m[3] === '-' ? null : m[3],
      hostname: m[4] === '-' ? null : m[4],
      program: m[5] === '-' ? null : m[5],
      pid: m[6] === '-' ? null : m[6],
      msgid: m[7] === '-' ? null : m[7],
      structuredData: m[8] === '-' ? null : m[8],
      message: m[9] || '',
    };
  }
  if ((m = trimmed.match(RFC3164_PRI))) {
    const pri = decodePriority(Number(m[1]));
    const { program, pid, message } = splitProgramAndMsg(m[4]);
    return {
      format: 'RFC 3164 (mit Priority)',
      priority: pri,
      timestamp: m[2],
      hostname: m[3],
      program, pid, message,
    };
  }
  if ((m = trimmed.match(RFC3164_NOPRI))) {
    const { program, pid, message } = splitProgramAndMsg(m[3]);
    return {
      format: 'RFC 3164 (ohne Priority)',
      priority: null,
      timestamp: m[1],
      hostname: m[2],
      program, pid, message,
    };
  }
  if ((m = trimmed.match(ISO_LINE))) {
    const { program, pid, message } = splitProgramAndMsg(m[3]);
    return {
      format: 'ISO-Timestamp',
      priority: null,
      timestamp: m[1],
      hostname: m[2],
      program, pid, message,
    };
  }
  if ((m = trimmed.match(PRI_ONLY))) {
    const pri = decodePriority(Number(m[1]));
    const { program, pid, message } = splitProgramAndMsg(m[2]);
    const isKernel = pri.facility === 'kern';
    return {
      format: 'PRI + Message (Kernel-Style)',
      priority: pri,
      timestamp: null,
      hostname: null,
      program: program || (isKernel ? 'kernel' : null),
      pid,
      message: program ? message : m[2],
    };
  }
  return {
    format: 'Unbekannt / Plaintext',
    priority: null,
    timestamp: null,
    hostname: null,
    program: null,
    pid: null,
    message: trimmed,
  };
}

const RULES = [
  // sshd
  { program: 'sshd', match: /Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)/i,
    explain: m => `Fehlgeschlagener SSH-Login: Versuch als Benutzer "${m[1]}" von ${m[2]}:${m[3]}.`,
    tags: ['security', 'ssh', 'auth-failure'] },
  { program: 'sshd', match: /Accepted (\S+) for (\S+) from (\S+) port (\d+)/i,
    explain: m => `Erfolgreicher SSH-Login als "${m[2]}" von ${m[3]}:${m[4]} (Methode: ${m[1]}).`,
    tags: ['ssh', 'auth-success'] },
  { program: 'sshd', match: /Invalid user (\S+) from (\S+)/i,
    explain: m => `SSH-Login mit nicht existierendem User "${m[1]}" von ${m[2]} – typischer Brute-Force-Versuch.`,
    tags: ['security', 'ssh', 'scan'] },
  { program: 'sshd', match: /Disconnect(?:ed)? from (?:authenticating|invalid)? ?user (\S+) (\S+) port (\d+)/i,
    explain: m => `SSH-Verbindung getrennt – User "${m[1]}" von ${m[2]}:${m[3]}.`,
    tags: ['ssh'] },
  { program: 'sshd', match: /Connection closed by (\S+) port (\d+)/i,
    explain: m => `SSH-Verbindung von ${m[1]}:${m[2]} wurde geschlossen.`,
    tags: ['ssh'] },

  // sudo
  { program: 'sudo', match: /(\S+)\s*:\s*TTY=(\S+)\s*;\s*PWD=(\S+)\s*;\s*USER=(\S+)\s*;\s*COMMAND=(.+)$/,
    explain: m => `${m[1]} führte via sudo als ${m[4]} aus: "${m[5]}" (TTY ${m[2]}, in ${m[3]}).`,
    tags: ['security', 'sudo'] },
  { program: 'sudo', match: /authentication failure.*user=(\S+)/i,
    explain: m => `sudo-Authentifizierung fehlgeschlagen für User "${m[1]}".`,
    tags: ['security', 'sudo', 'auth-failure'] },

  // kernel / OOM
  { program: 'kernel', match: /Out of memory: Killed process (\d+) \(([^)]+)\)/i,
    explain: m => `OOM-Killer hat Prozess "${m[2]}" (PID ${m[1]}) beendet – System hatte zu wenig RAM.`,
    tags: ['kernel', 'oom', 'critical'] },
  { program: 'kernel', match: /\[UFW BLOCK\].*SRC=(\S+).*DST=(\S+).*PROTO=(\S+)(?:.*?DPT=(\d+))?/i,
    explain: m => `UFW hat Paket geblockt: ${m[1]} → ${m[2]}, Protokoll ${m[3]}${m[4] ? `, Zielport ${m[4]}` : ''}.`,
    tags: ['firewall', 'ufw', 'block'] },
  { program: 'kernel', match: /segfault at \S+ ip \S+ sp \S+ error \d+ in (\S+)/i,
    explain: m => `Programm in "${m[1]}" hat Speicherzugriffsfehler (segfault) ausgelöst und wurde beendet.`,
    tags: ['kernel', 'crash'] },

  // systemd
  { program: 'systemd', match: /Started (.+)\.$/i,
    explain: m => `systemd hat Unit "${m[1]}" gestartet.`, tags: ['systemd'] },
  { program: 'systemd', match: /Stopped (.+)\.$/i,
    explain: m => `systemd hat Unit "${m[1]}" gestoppt.`, tags: ['systemd'] },
  { program: 'systemd', match: /(.+):\s*Failed with result '([^']+)'/i,
    explain: m => `systemd-Unit "${m[1]}" ist fehlgeschlagen (Ergebnis: ${m[2]}).`,
    tags: ['systemd', 'failure'] },

  // cron
  { program: /^cron|^CRON$/i, match: /\((\S+)\) CMD \((.+)\)$/,
    explain: m => `Cron hat als User "${m[1]}" ausgeführt: ${m[2]}`,
    tags: ['cron'] },

  // PAM
  { program: null, match: /pam_unix\([^)]+\):\s*authentication failure.*?user=(\S+).*?rhost=(\S+)/i,
    explain: m => `PAM-Authentifizierung fehlgeschlagen für User "${m[1]}" von Host ${m[2]}.`,
    tags: ['security', 'pam', 'auth-failure'] },
  { program: null, match: /pam_unix\([^)]+\):\s*session opened for user (\S+)/i,
    explain: m => `PAM-Sitzung geöffnet für User "${m[1]}".`, tags: ['pam', 'session'] },
  { program: null, match: /pam_unix\([^)]+\):\s*session closed for user (\S+)/i,
    explain: m => `PAM-Sitzung geschlossen für User "${m[1]}".`, tags: ['pam', 'session'] },

  // nginx / apache
  { program: /nginx|apache2|httpd/i, match: /(\d+\.\d+\.\d+\.\d+).*"(GET|POST|PUT|DELETE|PATCH|HEAD) ([^"]+) HTTP\/[\d.]+" (\d{3}) (\d+|-)/,
    explain: m => `HTTP-Request von ${m[1]}: ${m[2]} ${m[3]} → Status ${m[4]}, ${m[5]} Bytes.`,
    tags: ['http'] },

  // generic auth-failure fallback
  { program: null, match: /authentication failure/i,
    explain: () => 'Authentifizierung fehlgeschlagen.', tags: ['security', 'auth-failure'] },
  { program: null, match: /permission denied/i,
    explain: () => 'Zugriff verweigert (Permission denied).', tags: ['error'] },
  { program: null, match: /connection refused/i,
    explain: () => 'Verbindung abgelehnt – Zielport hat keinen Listener.', tags: ['network'] },
  { program: null, match: /timed? ?out/i,
    explain: () => 'Timeout – Antwort kam nicht rechtzeitig.', tags: ['network'] },
];

function explain(parsed) {
  const { program, message } = parsed;
  const matches = [];
  for (const r of RULES) {
    if (r.program) {
      if (r.program instanceof RegExp) {
        if (!program || !r.program.test(program)) continue;
      } else if (program !== r.program) continue;
    }
    const m = (message || '').match(r.match);
    if (m) {
      matches.push({ text: r.explain(m), tags: r.tags });
      if (r.program) break;
    }
  }
  return matches;
}

function translate(rawLine) {
  const parsed = parse(rawLine);
  const explanations = explain(parsed);
  return { raw: rawLine, parsed, explanations };
}

module.exports = { translate, parse, explain, decodePriority };
