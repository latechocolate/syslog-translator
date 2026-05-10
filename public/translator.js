(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.SyslogTranslator = factory();
}(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const FACILITIES = [
    'kern', 'user', 'mail', 'daemon', 'auth', 'syslog', 'lpr', 'news',
    'uucp', 'cron', 'authpriv', 'ftp', 'ntp', 'security', 'console', 'solaris-cron',
    'local0', 'local1', 'local2', 'local3', 'local4', 'local5', 'local6', 'local7',
  ];

  const FACILITY_DE = {
    kern: 'Kernel-Meldungen', user: 'Allg. User-Prozesse', mail: 'Mail-System',
    daemon: 'System-Daemons', auth: 'Authentifizierung & Autorisierung',
    syslog: 'Syslog-Daemon selbst', lpr: 'Druck-Subsystem', news: 'Netnews-Subsystem',
    uucp: 'UUCP-Subsystem', cron: 'Cron / Scheduler',
    authpriv: 'Auth (privat, sensible Inhalte)', ftp: 'FTP-Daemon',
    ntp: 'Zeit-Daemon (NTP)', security: 'Sicherheits-Audit', console: 'Konsole',
    'solaris-cron': 'Solaris-spezifisches Cron',
    local0: 'Lokal 0 (frei)', local1: 'Lokal 1 (frei)', local2: 'Lokal 2 (frei)',
    local3: 'Lokal 3 (frei)', local4: 'Lokal 4 (frei)', local5: 'Lokal 5 (frei)',
    local6: 'Lokal 6 (frei)', local7: 'Lokal 7 (frei)',
  };

  const SEVERITIES = [
    { name: 'Emergency',     short: 'emerg',  de: 'Notfall – System unbrauchbar', long: 'Höchste Stufe. Das System ist komplett ausgefallen oder unbenutzbar.', level: 'critical' },
    { name: 'Alert',         short: 'alert',  de: 'Alarm – sofort handeln',       long: 'Sofortiges Eingreifen erforderlich, sonst droht Schaden.',                level: 'critical' },
    { name: 'Critical',      short: 'crit',   de: 'Kritischer Fehler',            long: 'Kritisches Problem (Hardware, Auth-Fehlschlag, Datenverlust).',          level: 'critical' },
    { name: 'Error',         short: 'err',    de: 'Fehler',                       long: 'Normaler Fehler – Funktion fehlgeschlagen, System läuft aber weiter.',  level: 'error' },
    { name: 'Warning',       short: 'warn',   de: 'Warnung',                      long: 'Warnung – ungewöhnlich, aber kein direkter Fehler.',                     level: 'warning' },
    { name: 'Notice',        short: 'notice', de: 'Hinweis',                      long: 'Bemerkenswertes Ereignis im normalen Betrieb (z. B. Login).',            level: 'notice' },
    { name: 'Informational', short: 'info',   de: 'Information',                  long: 'Reine Status-/Info-Meldung.',                                            level: 'info' },
    { name: 'Debug',         short: 'debug',  de: 'Debug',                        long: 'Detailinfo zur Fehlersuche, im Normalbetrieb meist deaktiviert.',        level: 'debug' },
  ];

  function decodePriority(pri) {
    const facilityIdx = Math.floor(pri / 8);
    const severityIdx = pri % 8;
    const facility = FACILITIES[facilityIdx] || `unknown(${facilityIdx})`;
    const sev = SEVERITIES[severityIdx] || { name: 'Unknown', short: '?', de: 'Unbekannt', long: '', level: 'info' };
    return {
      pri,
      formula: `${facilityIdx} × 8 + ${severityIdx} = ${pri}`,
      facilityCode: facilityIdx,
      facility,
      facilityHuman: FACILITY_DE[facility] || facility,
      severityCode: severityIdx,
      severityName: sev.name,
      severityShort: sev.short,
      severityHuman: sev.de,
      severityLong: sev.long,
      level: sev.level,
    };
  }

  const RFC5424     = /^<(\d{1,3})>(\d)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\[[^\]]*\]|-)\s*(.*)$/;
  const RFC3164_PRI = /^<(\d{1,3})>([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$/;
  const RFC3164_NOPRI = /^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(.*)$/;
  const ISO_LINE    = /^(\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+\-]\d{2}:?\d{2})?)\s+(\S+)\s+(.*)$/;
  const PRI_ONLY    = /^<(\d{1,3})>\s*(.*)$/;

  function splitProgramAndMsg(rest) {
    const m = rest.match(/^([\w.\-\/]+?)(?:\[(\d+)\])?:\s*(.*)$/);
    if (m) return { program: m[1], pid: m[2] ? Number(m[2]) : null, message: m[3] };
    return { program: null, pid: null, message: rest };
  }

  function normalizeTimestamp(ts) {
    if (!ts) return null;
    const iso = ts.match(/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}/);
    if (iso) {
      const d = new Date(ts);
      return isNaN(d.getTime()) ? { raw: ts, iso: null } : { raw: ts, iso: d.toISOString() };
    }
    const m = ts.match(/^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})$/);
    if (m) {
      const months = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6, Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
      const year = new Date().getFullYear();
      const d = new Date(year, months[m[1]], Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]));
      return { raw: ts, iso: isNaN(d.getTime()) ? null : d.toISOString(), note: 'Jahr nicht im Log – aktuelles Jahr angenommen' };
    }
    return { raw: ts, iso: null };
  }

  function parse(line) {
    const trimmed = line.trim();
    let m;
    let res;

    if ((m = trimmed.match(RFC5424))) {
      res = {
        format: 'RFC 5424',
        priority: decodePriority(Number(m[1])),
        version: Number(m[2]),
        timestamp: m[3] === '-' ? null : m[3],
        hostname: m[4] === '-' ? null : m[4],
        program: m[5] === '-' ? null : m[5],
        pid: m[6] === '-' ? null : m[6],
        msgid: m[7] === '-' ? null : m[7],
        structuredData: m[8] === '-' ? null : m[8],
        message: m[9] || '',
      };
    } else if ((m = trimmed.match(RFC3164_PRI))) {
      const sp = splitProgramAndMsg(m[4]);
      res = { format: 'RFC 3164 (mit Priority)', priority: decodePriority(Number(m[1])),
              timestamp: m[2], hostname: m[3], ...sp };
    } else if ((m = trimmed.match(RFC3164_NOPRI))) {
      const sp = splitProgramAndMsg(m[3]);
      res = { format: 'RFC 3164 (ohne Priority)', priority: null,
              timestamp: m[1], hostname: m[2], ...sp };
    } else if ((m = trimmed.match(ISO_LINE))) {
      const sp = splitProgramAndMsg(m[3]);
      res = { format: 'ISO-Timestamp', priority: null, timestamp: m[1], hostname: m[2], ...sp };
    } else if ((m = trimmed.match(PRI_ONLY))) {
      const pri = decodePriority(Number(m[1]));
      const sp = splitProgramAndMsg(m[2]);
      const isKernel = pri.facility === 'kern';
      res = {
        format: 'PRI + Message (Kernel-Style)',
        priority: pri, timestamp: null, hostname: null,
        program: sp.program || (isKernel ? 'kernel' : null),
        pid: sp.pid,
        message: sp.program ? sp.message : m[2],
      };
    } else {
      res = { format: 'Unbekannt / Plaintext', priority: null, timestamp: null,
              hostname: null, program: null, pid: null, message: trimmed };
    }

    res.timestampParsed = normalizeTimestamp(res.timestamp);
    return res;
  }

  // ─── IP / Port helpers ─────────────────────────────────────────────────────
  function classifyIPv4(ip) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
    if (!m) return null;
    const o = m.slice(1, 5).map(Number);
    if (o.some(x => x > 255)) return null;
    if (o[0] === 127) return 'Loopback';
    if (o[0] === 10) return 'Privat (RFC 1918, 10/8)';
    if (o[0] === 172 && o[1] >= 16 && o[1] <= 31) return 'Privat (RFC 1918, 172.16/12)';
    if (o[0] === 192 && o[1] === 168) return 'Privat (RFC 1918, 192.168/16)';
    if (o[0] === 169 && o[1] === 254) return 'Link-local (APIPA)';
    if (o[0] === 100 && o[1] >= 64 && o[1] <= 127) return 'CGNAT (100.64/10)';
    if (o[0] >= 224 && o[0] <= 239) return 'Multicast';
    if (o[0] === 0) return 'This network (unspec.)';
    return 'Öffentlich';
  }

  const PORTS = {
    20: 'FTP-Data', 21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
    53: 'DNS', 67: 'DHCP-Server', 68: 'DHCP-Client', 69: 'TFTP',
    80: 'HTTP', 110: 'POP3', 119: 'NNTP', 123: 'NTP', 143: 'IMAP',
    161: 'SNMP', 162: 'SNMP-Trap', 389: 'LDAP', 443: 'HTTPS',
    445: 'SMB', 465: 'SMTPS', 514: 'Syslog', 587: 'SMTP-Submission',
    636: 'LDAPS', 873: 'rsync', 993: 'IMAPS', 995: 'POP3S',
    1433: 'MSSQL', 1521: 'Oracle', 1723: 'PPTP', 2049: 'NFS',
    2375: 'Docker (unverschl.)', 2376: 'Docker (TLS)', 3306: 'MySQL/MariaDB',
    3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC', 5901: 'VNC',
    6379: 'Redis', 8080: 'HTTP-Alt', 8443: 'HTTPS-Alt', 9200: 'Elasticsearch',
    11211: 'memcached', 27017: 'MongoDB',
  };
  function portInfo(port) {
    const p = Number(port);
    if (!Number.isFinite(p)) return null;
    return PORTS[p] || (p < 1024 ? 'Privilegierter Port' : p < 49152 ? 'Registered Port' : 'Dynamic/Ephemeral');
  }

  // ─── Rules ────────────────────────────────────────────────────────────────
  const RULES = [
    // sshd
    { program: 'sshd', match: /Failed password for (?:invalid user )?(\S+) from (\S+) port (\d+)/i,
      explain: m => ({
        text: `Fehlgeschlagener SSH-Login: Versuch als Benutzer "${m[1]}" von ${m[2]}:${m[3]}.`,
        details: { 'Benutzername': m[1], 'Quell-IP': m[2], 'Quell-IP-Typ': classifyIPv4(m[2]) || 'unbekannt', 'Quellport': m[3], 'Methode': 'Passwort', 'Hinweis': 'Wiederholungen in kurzer Folge → Brute-Force-Verdacht (fail2ban prüfen)' },
        tags: ['security', 'ssh', 'auth-failure'],
      }) },
    { program: 'sshd', match: /Accepted (\S+) for (\S+) from (\S+) port (\d+)/i,
      explain: m => ({
        text: `Erfolgreicher SSH-Login als "${m[2]}" von ${m[3]}:${m[4]} (Methode: ${m[1]}).`,
        details: { 'Benutzer': m[2], 'Auth-Methode': m[1], 'Quell-IP': m[3], 'Quell-IP-Typ': classifyIPv4(m[3]) || 'unbekannt', 'Quellport': m[4] },
        tags: ['ssh', 'auth-success'],
      }) },
    { program: 'sshd', match: /Invalid user (\S+) from (\S+)/i,
      explain: m => ({
        text: `SSH-Login mit nicht existierendem User "${m[1]}" von ${m[2]} – typischer Brute-Force-Versuch.`,
        details: { 'Versuchter Benutzer': m[1], 'Quell-IP': m[2], 'Quell-IP-Typ': classifyIPv4(m[2]) || 'unbekannt' },
        tags: ['security', 'ssh', 'scan'],
      }) },
    { program: 'sshd', match: /Connection closed by (?:invalid user \S+ )?(\S+) port (\d+)/i,
      explain: m => ({
        text: `SSH-Verbindung von ${m[1]}:${m[2]} wurde geschlossen.`,
        details: { 'Quell-IP': m[1], 'Quell-IP-Typ': classifyIPv4(m[1]) || 'unbekannt', 'Quellport': m[2] },
        tags: ['ssh'],
      }) },

    // sudo
    { program: 'sudo', match: /(\S+)\s*:\s*TTY=(\S+)\s*;\s*PWD=(\S+)\s*;\s*USER=(\S+)\s*;\s*COMMAND=(.+)$/,
      explain: m => ({
        text: `${m[1]} führte via sudo als ${m[4]} aus: "${m[5]}" (TTY ${m[2]}, in ${m[3]}).`,
        details: { 'Aufrufender User': m[1], 'TTY': m[2], 'Arbeitsverzeichnis': m[3], 'Ziel-User': m[4], 'Befehl': m[5] },
        tags: ['security', 'sudo'],
      }) },
    { program: 'sudo', match: /authentication failure.*user=(\S+)/i,
      explain: m => ({
        text: `sudo-Authentifizierung fehlgeschlagen für User "${m[1]}".`,
        details: { 'Benutzer': m[1] },
        tags: ['security', 'sudo', 'auth-failure'],
      }) },

    // kernel / OOM
    { program: 'kernel', match: /Out of memory: Killed process (\d+) \(([^)]+)\)(.*)/i,
      explain: m => ({
        text: `OOM-Killer hat Prozess "${m[2]}" (PID ${m[1]}) beendet – System hatte zu wenig RAM.`,
        details: { 'PID': m[1], 'Prozessname': m[2], 'Zusatz': (m[3] || '').trim() || '–' },
        tags: ['kernel', 'oom', 'critical'],
      }) },
    { program: 'kernel', match: /\[UFW (BLOCK|ALLOW|AUDIT)\](.*)/i,
      explain: m => {
        const action = m[1].toUpperCase();
        const fields = {};
        const re = /(\w+)=([^\s]*)/g;
        let mm;
        while ((mm = re.exec(m[2])) !== null) fields[mm[1]] = mm[2];
        const src = fields.SRC, dst = fields.DST, proto = fields.PROTO,
              spt = fields.SPT, dpt = fields.DPT;
        const verb = action === 'BLOCK' ? 'geblockt' : action === 'ALLOW' ? 'durchgelassen' : 'protokolliert';
        const text = `UFW hat Paket ${verb}: ${src || '?'} → ${dst || '?'}, Protokoll ${proto || '?'}${dpt ? `, Zielport ${dpt}${portInfo(dpt) ? ` (${portInfo(dpt)})` : ''}` : ''}.`;
        const details = {
          'Aktion': action,
          'Eingangs-Interface': fields.IN || '–',
          'Ausgangs-Interface': fields.OUT || '–',
          'MAC (Header)': fields.MAC || '–',
          'Quell-IP': src ? `${src} (${classifyIPv4(src) || 'unbekannt'})` : '–',
          'Ziel-IP': dst ? `${dst} (${classifyIPv4(dst) || 'unbekannt'})` : '–',
          'Paketlänge': fields.LEN ? `${fields.LEN} Bytes` : '–',
          'TTL': fields.TTL || '–',
          'Protokoll': proto || '–',
          'Quellport': spt ? `${spt}${portInfo(spt) ? ` (${portInfo(spt)})` : ''}` : '–',
          'Zielport': dpt ? `${dpt}${portInfo(dpt) ? ` (${portInfo(dpt)})` : ''}` : '–',
          'TCP-Flags': [fields.SYN === undefined ? null : 'SYN', fields.ACK === undefined ? null : 'ACK', fields.FIN === undefined ? null : 'FIN', fields.RST === undefined ? null : 'RST'].filter(Boolean).join(' ') || '–',
        };
        const tags = ['firewall', 'ufw', action.toLowerCase()];
        if (fields.SYN !== undefined && action === 'BLOCK') tags.push('connection-attempt');
        return { text, details, tags };
      } },
    { program: 'kernel', match: /segfault at (\S+) ip (\S+) sp (\S+) error (\d+) in (\S+)/i,
      explain: m => ({
        text: `Programm "${m[5]}" hat Speicherzugriffsfehler (Segmentation Fault) – Prozess wurde beendet.`,
        details: { 'Fehler-Adresse': m[1], 'Instruction Pointer': m[2], 'Stack Pointer': m[3], 'Error-Code': m[4], 'Modul': m[5] },
        tags: ['kernel', 'crash'],
      }) },

    // systemd
    { program: 'systemd', match: /Started (.+)\.$/i,
      explain: m => ({ text: `systemd hat Unit "${m[1]}" gestartet.`, details: { 'Unit': m[1] }, tags: ['systemd'] }) },
    { program: 'systemd', match: /Stopped (.+)\.$/i,
      explain: m => ({ text: `systemd hat Unit "${m[1]}" gestoppt.`, details: { 'Unit': m[1] }, tags: ['systemd'] }) },
    { program: 'systemd', match: /(.+):\s*Failed with result '([^']+)'/i,
      explain: m => ({
        text: `systemd-Unit "${m[1]}" ist fehlgeschlagen (Ergebnis: ${m[2]}).`,
        details: { 'Unit': m[1], 'Ergebnis': m[2] },
        tags: ['systemd', 'failure'],
      }) },

    // cron
    { program: /^cron|^CRON$/i, match: /\((\S+)\) CMD \((.+)\)$/,
      explain: m => ({
        text: `Cron hat als User "${m[1]}" ausgeführt: ${m[2]}`,
        details: { 'User': m[1], 'Befehl': m[2] },
        tags: ['cron'],
      }) },

    // PAM
    { program: null, match: /pam_unix\(([^)]+)\):\s*authentication failure.*?user=(\S+).*?rhost=(\S+)/i,
      explain: m => ({
        text: `PAM-Authentifizierung fehlgeschlagen für User "${m[2]}" von Host ${m[3]}.`,
        details: { 'PAM-Service': m[1], 'Benutzer': m[2], 'Remote-Host': m[3], 'Remote-Host-Typ': classifyIPv4(m[3]) || 'unbekannt' },
        tags: ['security', 'pam', 'auth-failure'],
      }) },
    { program: null, match: /pam_unix\(([^)]+)\):\s*session opened for user (\S+)/i,
      explain: m => ({
        text: `PAM-Sitzung geöffnet für User "${m[2]}".`,
        details: { 'PAM-Service': m[1], 'Benutzer': m[2] },
        tags: ['pam', 'session'],
      }) },
    { program: null, match: /pam_unix\(([^)]+)\):\s*session closed for user (\S+)/i,
      explain: m => ({
        text: `PAM-Sitzung geschlossen für User "${m[2]}".`,
        details: { 'PAM-Service': m[1], 'Benutzer': m[2] },
        tags: ['pam', 'session'],
      }) },

    // nginx / apache
    { program: /nginx|apache2|httpd/i, match: /(\d+\.\d+\.\d+\.\d+).*"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) ([^"]+) HTTP\/[\d.]+" (\d{3}) (\d+|-)/,
      explain: m => ({
        text: `HTTP-Request von ${m[1]}: ${m[2]} ${m[3]} → Status ${m[4]}, ${m[5]} Bytes.`,
        details: { 'Client-IP': m[1], 'Client-IP-Typ': classifyIPv4(m[1]) || 'unbekannt', 'Methode': m[2], 'Pfad': m[3], 'HTTP-Status': m[4], 'Antwortgröße': m[5] === '-' ? '–' : `${m[5]} Bytes` },
        tags: ['http'],
      }) },

    // generic fallbacks
    { program: null, match: /authentication failure/i,
      explain: () => ({ text: 'Authentifizierung fehlgeschlagen.', details: {}, tags: ['security', 'auth-failure'] }) },
    { program: null, match: /permission denied/i,
      explain: () => ({ text: 'Zugriff verweigert (Permission denied).', details: {}, tags: ['error'] }) },
    { program: null, match: /connection refused/i,
      explain: () => ({ text: 'Verbindung abgelehnt – Zielport hat keinen Listener.', details: {}, tags: ['network'] }) },
    { program: null, match: /timed? ?out/i,
      explain: () => ({ text: 'Timeout – Antwort kam nicht rechtzeitig.', details: {}, tags: ['network'] }) },
  ];

  function explain(parsed) {
    const { program, message } = parsed;
    const matches = [];
    for (const r of RULES) {
      if (r.program) {
        if (r.program instanceof RegExp) { if (!program || !r.program.test(program)) continue; }
        else if (program !== r.program) continue;
      }
      const m = (message || '').match(r.match);
      if (m) {
        matches.push(r.explain(m));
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

  function translateMany(input) {
    const lines = String(input || '').split(/\r?\n/).filter(l => l.trim().length > 0);
    return { count: lines.length, results: lines.map(translate) };
  }

  return { translate, translateMany, parse, explain, decodePriority, classifyIPv4, portInfo };
}));
