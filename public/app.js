(() => {
  const inputEl = document.getElementById('input');
  const resultsEl = document.getElementById('results');
  const translateBtn = document.getElementById('translate-btn');
  const exampleBtn = document.getElementById('example-btn');
  const clearBtn = document.getElementById('clear-btn');

  const EXAMPLES = [
    '<34>Oct 11 22:14:15 mymachine sshd[1234]: Failed password for root from 192.168.1.5 port 22',
    '<86>Apr  5 14:02:11 lx-home sudo:    leon : TTY=pts/0 ; PWD=/home/leon ; USER=root ; COMMAND=/usr/bin/apt update',
    '<13>1 2026-05-10T10:11:12Z lx-home sshd 4711 ID47 - Accepted publickey for leon from 10.0.0.5 port 51234',
    'May 10 08:30:01 lx-home CRON[8123]: (leon) CMD (/home/leon/scripts/backup.sh)',
    '<4>Out of memory: Killed process 23311 (chrome) total-vm:2105484kB',
    '<4>May 10 16:12:48 lx-home kernel: [UFW BLOCK] IN=eth0 OUT= MAC=aa:bb:cc:dd:ee:ff:11:22:33:44:55:66:08:00 SRC=185.220.101.47 DST=192.168.1.20 LEN=480 TOS=0x00 PREC=0x00 TTL=52 ID=43217 PROTO=TCP SPT=51234 DPT=443 WINDOW=29200 RES=0x00 SYN URGP=0',
    '<86>May 10 17:00:01 lx-home sshd[9991]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.55  user=root',
  ];

  const escapeHtml = s => String(s ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[c]);

  function fieldHtml(label, value, mono = false) {
    if (value === null || value === undefined || value === '') return '';
    return `<div><div class="f-label">${escapeHtml(label)}</div><div class="f-value${mono ? ' mono' : ''}">${escapeHtml(value)}</div></div>`;
  }

  function detailsTable(obj) {
    const rows = Object.entries(obj || {})
      .filter(([, v]) => v !== null && v !== undefined && v !== '')
      .map(([k, v]) => `<tr><th>${escapeHtml(k)}</th><td>${escapeHtml(v)}</td></tr>`)
      .join('');
    return rows ? `<table class="details">${rows}</table>` : '';
  }

  function priorityBlock(p) {
    if (!p) return '';
    return `
      <div class="prio-block">
        <div class="prio-header">
          <span class="badge sev-${escapeHtml(p.level)}">${escapeHtml(p.severityName)} (${p.severityCode}, ${escapeHtml(p.severityShort)})</span>
          <span class="badge">${escapeHtml(p.facilityHuman)} (${escapeHtml(p.facility)}, code ${p.facilityCode})</span>
          <span class="badge">PRI ${p.pri} = ${escapeHtml(p.formula)}</span>
        </div>
        <div class="prio-long">${escapeHtml(p.severityLong)}</div>
      </div>
    `;
  }

  function timestampLine(p) {
    if (!p?.timestampParsed) return '';
    const tp = p.timestampParsed;
    const parts = [];
    parts.push(`<span class="ts-raw">${escapeHtml(tp.raw)}</span>`);
    if (tp.iso) parts.push(`<span class="ts-iso">→ ${escapeHtml(tp.iso)}</span>`);
    if (tp.note) parts.push(`<span class="ts-note">(${escapeHtml(tp.note)})</span>`);
    return `<div class="ts-line">${parts.join(' ')}</div>`;
  }

  function renderEntry(entry) {
    const p = entry.parsed;
    const level = p.priority?.level || 'unknown';

    const fields = [
      fieldHtml('Hostname', p.hostname, true),
      fieldHtml('Programm', p.program, true),
      fieldHtml('PID', p.pid, true),
      fieldHtml('Message-ID', p.msgid, true),
      fieldHtml('Structured Data', p.structuredData, true),
    ].filter(Boolean).join('');

    const message = `<div class="msg-block"><div class="f-label">Message</div><div class="f-value mono msg">${escapeHtml(p.message || '')}</div></div>`;

    let explainHtml;
    if (entry.explanations.length === 0) {
      explainHtml = `<div class="explain empty">Keine Klartext-Übersetzung für dieses Muster hinterlegt.</div>`;
    } else {
      const items = entry.explanations.map(e => {
        const tags = (e.tags || []).map(t => `<span class="badge tag">${escapeHtml(t)}</span>`).join(' ');
        return `
          <div class="explain-item">
            <div class="explain-text">${escapeHtml(e.text)}</div>
            ${detailsTable(e.details)}
            ${tags ? `<div class="badges">${tags}</div>` : ''}
          </div>
        `;
      }).join('');
      explainHtml = `<div class="explain">${items}</div>`;
    }

    return `
      <article class="entry level-${escapeHtml(level)}">
        <div class="raw">${escapeHtml(entry.raw)}</div>
        <div class="badges"><span class="badge format">${escapeHtml(p.format)}</span></div>
        ${priorityBlock(p.priority)}
        ${timestampLine(p)}
        <div class="fields">${fields}</div>
        ${message}
        ${explainHtml}
      </article>
    `;
  }

  function translateNow() {
    const input = inputEl.value;
    if (!input.trim()) {
      resultsEl.innerHTML = `<div class="summary">Keine Eingabe.</div>`;
      return;
    }
    const data = SyslogTranslator.translateMany(input);
    const html = data.results.map(renderEntry).join('');
    resultsEl.innerHTML = `<div class="summary">${data.count} Zeile(n) verarbeitet.</div>${html}`;
  }

  translateBtn.addEventListener('click', translateNow);
  exampleBtn.addEventListener('click', () => {
    inputEl.value = EXAMPLES.join('\n');
    inputEl.focus();
  });
  clearBtn.addEventListener('click', () => {
    inputEl.value = '';
    resultsEl.innerHTML = '';
    inputEl.focus();
  });
  inputEl.addEventListener('keydown', e => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') translateNow();
  });
})();
