# Syslog Translator

Eine kleine Webapp, die rohe Syslog-Zeilen einliest, sie in ihre Bestandteile zerlegt
(Priority/Facility/Severity, Timestamp, Hostname, Programm, PID, Message) und bei
bekannten Mustern eine Klartext-Erklärung auf Deutsch liefert.

## Features

- Unterstützt **RFC 5424**, **RFC 3164** (mit/ohne Priority), **ISO-Timestamp-Logs**
  und nackte `<PRI>message`-Kernel-Zeilen
- Klartext-Übersetzung für u. a. **sshd**, **sudo**, **kernel** (OOM, UFW-Block,
  segfault), **systemd**, **cron**, **PAM**, **nginx/apache**
- Mehrere Zeilen gleichzeitig verarbeiten
- Beispielbutton, `Ctrl/Cmd+Enter` zum Übersetzen

## Stack

Node.js (Express) + statisches HTML/CSS/JS — kein Build-Step.

## Lokal starten

```bash
npm install
npm start
```

Standard-Port: `8095` (per `PORT`-Env überschreibbar).

## API

```http
POST /api/translate
Content-Type: application/json

{ "input": "<34>Oct 11 22:14:15 host sshd[1234]: Failed password for root from 1.2.3.4 port 22" }
```

Antwort: JSON mit `count` und `results[]` — pro Zeile `raw`, `parsed`, `explanations`.

## Eigene Regeln

Erkennungsregeln stehen in `translator.js` als Array `RULES` und sind leicht
erweiterbar — pro Eintrag: optionales `program` (String oder RegExp), `match`-Regex
auf der Message, `explain(matchArray)` für den Klartext und `tags`.
