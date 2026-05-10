# Syslog Translator

Eine Webapp, die rohe Syslog-Zeilen einliest, sie in ihre Bestandteile zerlegt
(Priority/Facility/Severity, Timestamp, Hostname, Programm, PID, Message) und bei
bekannten Mustern eine ausführliche Klartext-Erklärung auf Deutsch liefert.

Die Übersetzung läuft **komplett im Browser** — keine Daten verlassen den Client.

## Features

- Unterstützte Formate: **RFC 5424**, **RFC 3164** (mit/ohne Priority),
  **ISO-Timestamp-Logs**, nackte `<PRI>message`-Kernel-Zeilen, freier Plaintext
- Priority-Aufschlüsselung mit Formel (`facility × 8 + severity = PRI`),
  Severity-Langtext, Facility-Beschreibung
- Zeitstempel-Normalisierung auf ISO 8601
- Reichhaltige Detail-Tabellen pro Pattern (UFW: Interface/MAC/TTL/Flags;
  sshd: User/Methode/IP-Klassifikation; sudo: TTY/Working-Dir/Ziel-User; …)
- IP-Klassifikation (privat/öffentlich/loopback/CGNAT/multicast)
- Port→Service-Mapping (SSH, HTTPS, MySQL, Redis, …)
- Erkennung u. a. von **sshd**, **sudo**, **kernel** (OOM, UFW-Block, segfault),
  **systemd**, **cron**, **PAM**, **nginx/apache**

## Stack

`public/translator.js` ist ein UMD-Modul, das im Browser **und** in Node läuft.
`server.js` ist ein optionaler Express-Wrapper für lokale Nutzung mit JSON-API.

## Lokal starten (mit Server)

```bash
npm install
npm start          # Port 8095 (per PORT-Env überschreibbar)
```

API: `POST /api/translate` mit `{ "input": "<syslog-zeilen>" }` → JSON.

## Hostinger / Static-Hosting Deployment

Da die Übersetzung clientseitig läuft, reicht **reines Webhosting** —
kein Node.js, kein VPS, keine Datenbank.

1. Im Hostinger-Panel → **Dateiverwaltung** öffnen
2. In das `public_html`-Verzeichnis (oder eine Subdomain) wechseln
3. **Inhalt** des Ordners `public/` hochladen — also die Dateien:
   - `index.html`
   - `style.css`
   - `app.js`
   - `translator.js`
4. Im Browser die Domain aufrufen — fertig

> Lade nur den **Inhalt** von `public/` hoch, nicht den Ordner selbst,
> damit `index.html` direkt im Webroot liegt.

Alternativ via SFTP/SSH:

```bash
scp public/* USER@HOST:~/public_html/
```

## Eigene Regeln hinzufügen

Erkennungsregeln stehen in `public/translator.js` als Array `RULES`. Pro Eintrag:

```js
{
  program: 'sshd',                  // String, RegExp oder null (egal welches Programm)
  match: /Failed password .../i,    // Regex auf der Message
  explain: m => ({
    text: `Klartext-Beschreibung mit ${m[1]}`,
    details: { 'Feld': m[1], 'Anderes Feld': m[2] },
    tags: ['security', 'ssh'],
  }),
}
```

Detail-Felder erscheinen automatisch als Tabelle in der UI.
