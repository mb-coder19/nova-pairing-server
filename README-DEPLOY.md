# NOVA Pairing-Server — Deploy-Anleitung

Dieser kleine Server verbindet Fernseher und Handy für die QR-Code-Eingabe.
Er speichert **nichts dauerhaft**: Sessions leben nur im Arbeitsspeicher,
laufen nach 5 Minuten ab und werden nach der Übergabe sofort gelöscht.
Die Zugangsdaten werden auf dem Handy verschlüsselt (ChaCha20-Poly1305);
der Schlüssel steht nur im QR-Code. Der Server sieht nie Klartext.

## Warum muss der Server öffentlich laufen?

Handy und Fernseher müssen beide dieselbe Adresse erreichen. Das Handy ist
unterwegs evtl. nicht im selben WLAN, und der Fernseher kann selbst keinen
Server bereitstellen. Deshalb braucht es eine kleine öffentliche
HTTPS-Adresse. Es gibt **keine** fertige NOVA-URL — du hostest den Server
einmal selbst (kostenlos möglich), danach läuft alles automatisch.

## Option A: Render (kostenlos, am einfachsten)

1. Konto auf render.com erstellen.
2. Diesen Ordner als Git-Repository zu GitHub hochladen
   (oder Render „Public Git Repository“ / manueller Upload, falls angeboten).
3. In Render: **New → Blueprint**, Repository wählen.
   Die mitgelieferte `render.yaml` richtet alles ein.
4. Nach dem Deploy bekommst du eine Adresse wie
   `https://nova-pairing.onrender.com`.
5. Test: `https://nova-pairing.onrender.com/healthz` muss
   `{"ok":true,...}` zeigen.

Hinweis Free-Tier: Der Server schläft nach Inaktivität ein; der erste
QR-Code kann dann ~30–60 Sekunden dauern. Einfach kurz warten oder den
Code neu erstellen.

## Option B: Railway / Fly.io / eigener VPS

- Railway: Neues Projekt aus diesem Ordner, Start-Command `node server.js`.
  Railway setzt `PORT` automatisch und gibt eine HTTPS-Adresse.
- Fly.io: `fly launch` in diesem Ordner (Dockerfile liegt bei), dann
  `fly deploy`. HTTPS ist automatisch dabei.
- Eigener VPS: `node server.js` hinter Caddy/Nginx mit HTTPS stellen,
  z. B. Caddy: `pair.deine-domain.de { reverse_proxy localhost:8787 }`.

## Lokal testen (nur zum Ausprobieren im Heimnetz)

```bash
node server.js          # Port 8787, oder PORT=9000 node server.js
node test.js            # automatischer Komplett-Test aller 4 Typen
```

## Adresse in der App eintragen

1. In NOVA am TV: Quelle hinzufügen → Typ wählen (Stalker/Xtream/M3U/
   Direct link) → **„Mit Handy eingeben (QR)“**.
2. Beim ersten Mal fragt die App nach der Server-Adresse. Dort die
   HTTPS-Adresse von oben eintragen (wird gespeichert, nur einmal nötig).
3. Danach zeigt der TV direkt den QR-Code. Handy-Kamera draufhalten,
   Daten eintragen, **Bestätigen** — der TV übernimmt und verbindet sich.

Tipp: Sag Muse deine Server-Adresse, dann wird sie in die nächste
App-Version fest eingebaut und du musst gar nichts mehr eintragen.
