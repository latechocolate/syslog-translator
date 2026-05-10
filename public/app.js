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
    '<4>[UFW BLOCK] IN=eth0 OUT= MAC=... SRC=203.0.113.5 DST=192.168.1.10 LEN=60 PROTO=TCP DPT=22',
  ];

  function escapeHtml(s) {
    return String(s ?? '').replace(/[&<>"']/g, c => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
    })[c]);
  }

  function fieldHtml(label, value, mono = false) {
    if (value === null || value === undefined || value === '') return '';
    return `<div><div class="f-label">${escapeHtml(label)}</div><div class="f-value${mono ? ' mono' : ''}">${escapeHtml(value)}</div></div>`;
  }

  function renderEntry(entry) {
    const p = entry.parsed;
    const level = p.priority?.level || 'unknown';
    const badges = [];
    badges.push(`<span class="badge">${escapeHtml(p.format)}</span>`);
    if (p.priority) {
      badges.push(`<span class="badge sev-${escapeHtml(p.priority.level)}">${escapeHtml(p.priority.severityName)} (${p.priority.severityCode})</span>`);
      badges.push(`<span class="badge">${escapeHtml(p.priority.facilityHuman)} (${escapeHtml(p.priority.facility)})</span>`);
    }

    const fields = [
      fieldHtml('Zeitstempel', p.timestamp, true),
      fieldHtml('Hostname', p.hostname, true),
      fieldHtml('Programm', p.program, true),
      fieldHtml('PID', p.pid, true),
      fieldHtml('Message-ID', p.msgid, true),
      fieldHtml('Structured Data', p.structuredData, true),
      fieldHtml('Priority-Wert', p.priority ? `${p.priority.pri}` : null, true),
    ].filter(Boolean).join('');

    const message = `<div><div class="f-label">Message</div><div class="f-value mono">${escapeHtml(p.message || '')}</div></div>`;

    let explainHtml;
    if (entry.explanations.length === 0) {
      explainHtml = `<div class="explain empty">Keine Klartext-Übersetzung für dieses Muster hinterlegt.</div>`;
    } else {
      const items = entry.explanations.map(e => {
        const tags = (e.tags || []).map(t => `<span class="badge">${escapeHtml(t)}</span>`).join(' ');
        return `<li>${escapeHtml(e.text)}${tags ? `<div class="badges" style="margin-top:4px">${tags}</div>` : ''}</li>`;
      }).join('');
      explainHtml = `<div class="explain"><ul>${items}</ul></div>`;
    }

    return `
      <article class="entry level-${escapeHtml(level)}">
        <div class="raw">${escapeHtml(entry.raw)}</div>
        <div class="badges">${badges.join('')}</div>
        <div class="fields">${fields}${message}</div>
        ${explainHtml}
      </article>
    `;
  }

  async function translate() {
    const input = inputEl.value;
    if (!input.trim()) {
      resultsEl.innerHTML = `<div class="summary">Keine Eingabe.</div>`;
      return;
    }
    translateBtn.disabled = true;
    translateBtn.textContent = 'Übersetze…';
    try {
      const res = await fetch('/api/translate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ input }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const data = await res.json();
      const html = data.results.map(renderEntry).join('');
      resultsEl.innerHTML = `<div class="summary">${data.count} Zeile(n) verarbeitet.</div>${html}`;
    } catch (err) {
      resultsEl.innerHTML = `<div class="summary">Fehler: ${escapeHtml(err.message)}</div>`;
    } finally {
      translateBtn.disabled = false;
      translateBtn.textContent = 'Übersetzen';
    }
  }

  translateBtn.addEventListener('click', translate);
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
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') translate();
  });
})();
