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

- `public/translator.js` — UMD-Modul, läuft im Browser **und** in Node
- `public/index.html`, `public/app.js`, `public/style.css` — Frontend
- `server.js` — optionaler Express-Wrapper für lokale Nutzung mit JSON-API

Keine Build-Pipeline, keine Frameworks, keine externen Abhängigkeiten im Frontend.

## Projektstruktur

```
syslog-translator/
├── public/             ← komplettes statisches Frontend
│   ├── index.html
│   ├── style.css
│   ├── app.js
│   └── translator.js   ← läuft auch unter Node
├── server.js           ← optional: lokaler Express-Server + JSON-API
├── package.json
└── README.md
```

## Lokal nutzen

### Variante A — direkt im Browser öffnen

`public/index.html` einfach im Browser öffnen. Funktioniert ohne Server.

### Variante B — mit Node-Server (inkl. JSON-API)

```bash
npm install
npm start          # Standard-Port: 8095, per PORT-Env überschreibbar
```

JSON-API:

```http
POST /api/translate
Content-Type: application/json

{ "input": "<34>Oct 11 22:14:15 host sshd[1234]: Failed password ..." }
```

## Deployment als statische Website

Da die Übersetzung clientseitig läuft, reicht **jedes Webhosting**, das
statische Dateien ausliefern kann — kein Node.js, kein PHP, keine Datenbank.

Hochzuladen ist immer der **Inhalt** von `public/`:

```
index.html
style.css
app.js
translator.js
```

> Wichtig: nicht den Ordner `public/` selbst, sondern dessen Dateien — damit
> `index.html` direkt im Webroot liegt.

### Beispiele

**Klassisches Webhosting (Hostinger, Netcup, IONOS, All-Inkl, Strato, …)**

Im Hosting-Panel die Dateiverwaltung öffnen und die vier Dateien in
`public_html/` (oder den Subdomain-Webroot) hochladen — fertig.

**Per SFTP/SSH:**

```bash
scp public/* USER@HOST:/pfad/zum/webroot/
```

oder mit `rsync`:

```bash
rsync -av public/ USER@HOST:/pfad/zum/webroot/
```

**GitHub Pages**

`public/`-Ordner pushen und in den Repo-Settings unter *Pages* als Quelle
auswählen, oder den Inhalt von `public/` ins Repo-Root verschieben.

**Netlify / Vercel / Cloudflare Pages**

Repo verbinden, **Publish directory** auf `public` setzen, Build-Command leer
lassen.

**Lokal mit beliebigem Mini-Webserver:**

```bash
cd public
python3 -m http.server 8000
# oder
npx serve .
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

## Lizenz

MIT — frei nutzbar, nutze es wie du willst.
