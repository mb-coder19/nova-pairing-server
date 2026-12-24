/* NOVA phone pairing form. The encryption key and source type arrive in
   the URL fragment (#k=...&t=...), which browsers never send to the
   server. Data is encrypted here, on the phone, before upload. */
(function () {
  'use strict';
  var de = (navigator.language || 'en').toLowerCase().indexOf('de') === 0;
  var T = de ? {
    title: function (t) { return t + ' hinzufügen'; },
    sub: 'Trage deine Daten ein und bestätige. Dein Fernseher übernimmt alles automatisch.',
    confirm: 'Bestätigen', sending: 'Wird gesendet…',
    privacy: 'Deine Daten werden auf diesem Handy verschlüsselt. Der Server sieht nur verschlüsselte Daten und löscht sie sofort nach der Übergabe an deinen Fernseher.',
    doneTitle: 'Fertig!', doneSub: 'Schau auf deinen Fernseher — NOVA verbindet sich jetzt.',
    expiredTitle: 'Code abgelaufen',
    expiredSub: 'Der QR-Code ist nicht mehr gültig. Erstelle am Fernseher einen neuen Code und scanne ihn erneut.',
    errorTitle: 'Das hat nicht geklappt',
    errorSub: 'Prüfe deine Internetverbindung und versuche es noch einmal.',
    fill: function (label) { return 'Bitte ausfüllen: ' + label; },
    mac: 'MAC-Adresse Format: 00:1A:79:00:00:00',
    url: 'Bitte eine gültige Adresse eingeben.',
    labels: { name: 'Name (optional)', url: 'Adresse', portal: 'Portal-URL',
      server: 'Server-URL', playlist: 'Playlist-URL', stream: 'Stream-URL',
      mac: 'MAC-Adresse', username: 'Benutzername', password: 'Passwort',
      tmdbKey: 'TMDB-API-Schlüssel oder Lesezugriffs-Token' },
    tmdbSub: 'Optional: TMDB ergänzt nur Cover und Infos, keine Streams. Trage deinen Schlüssel ein und bestätige — er wird verschlüsselt an deinen Fernseher übergeben.',
    tmdbDone: 'Schau auf deinen Fernseher — TMDB wird geprüft.',
  } : {
    title: function (t) { return 'Add ' + t; },
    sub: 'Enter your details and confirm. Your TV takes over automatically.',
    confirm: 'Confirm', sending: 'Sending…',
    privacy: 'Your details are encrypted on this phone. The server only sees encrypted data and deletes it as soon as your TV has picked it up.',
    doneTitle: 'Done!', doneSub: 'Look at your TV — NOVA is connecting now.',
    expiredTitle: 'Code expired',
    expiredSub: 'This QR code is no longer valid. Create a new code on your TV and scan it again.',
    errorTitle: 'That did not work',
    errorSub: 'Check your internet connection and try again.',
    fill: function (label) { return 'Please fill in: ' + label; },
    mac: 'MAC address format: 00:1A:79:00:00:00',
    url: 'Please enter a valid address.',
    labels: { name: 'Name (optional)', url: 'Address', portal: 'Portal URL',
      server: 'Server URL', playlist: 'Playlist URL', stream: 'Stream URL',
      mac: 'MAC address', username: 'Username', password: 'Password',
      tmdbKey: 'TMDB API key or read access token' },
    tmdbSub: 'Optional: TMDB only adds covers and info, no streams. Enter your key and confirm — it is sent encrypted to your TV.',
    tmdbDone: 'Look at your TV — TMDB is being checked.',
  };
  document.documentElement.lang = de ? 'de' : 'en';

  var FIELDS = {
    'Stalker': [
      ['url', 'portal', 'http://portal.example/c/', 'url'],
      ['mac', 'mac', '00:1A:79:00:00:00', 'text'],
      ['name', 'name', 'Subscription 1', 'text'],
    ],
    'Xtream': [
      ['url', 'server', 'http://server.example:8080', 'url'],
      ['username', 'username', 'Username', 'text'],
      ['password', 'password', 'Password', 'password'],
      ['name', 'name', 'Subscription 1', 'text'],
    ],
    'M3U': [
      ['url', 'playlist', 'https://example.com/playlist.m3u', 'url'],
      ['name', 'name', 'My playlist', 'text'],
    ],
    'Direct link': [
      ['url', 'stream', 'https://example.com/stream.m3u8', 'url'],
      ['name', 'name', 'Direct stream', 'text'],
    ],
    'TMDB': [
      ['key', 'tmdbKey', 'TMDB API key', 'password'],
    ],
  };

  function $(id) { return document.getElementById(id); }
  function showError(expired) {
    $('form').classList.add('hidden');
    $('done').classList.add('hidden');
    $('errorTitle').textContent = expired ? T.expiredTitle : T.errorTitle;
    $('errorSub').textContent = expired ? T.expiredSub : T.errorSub;
    $('error').classList.remove('hidden');
  }

  var idMatch = location.pathname.match(/\/p\/([A-Za-z0-9\-_]+)$/);
  var sessionId = idMatch ? idMatch[1] : '';
  var frag = new URLSearchParams(location.hash.replace(/^#/, ''));
  var keyB64 = frag.get('k') || '';
  var type = frag.get('t') || '';
  /* Remove the key from the visible URL/history right away. */
  try { history.replaceState(null, '', location.pathname); } catch (e) {}

  if (!sessionId || !keyB64 || !FIELDS[type]) { showError(true); return; }
  var key;
  try {
    key = NovaCrypto.b64urlDecode(keyB64);
    if (key.length !== 32) throw new Error('bad key');
  } catch (e) { showError(true); return; }

  $('kicker').textContent = 'NOVA · ' + type;
  $('title').textContent = T.title(type);
  $('sub').textContent = type === 'TMDB' ? T.tmdbSub : T.sub;
  $('confirm').textContent = T.confirm;
  $('privacy').textContent = T.privacy;

  var inputs = {};
  FIELDS[type].forEach(function (field) {
    var name = field[0], labelKey = field[1];
    var wrap = document.createElement('div');
    wrap.className = 'field';
    var label = document.createElement('label');
    label.htmlFor = 'f-' + name;
    label.textContent = T.labels[labelKey];
    var input = document.createElement('input');
    input.id = 'f-' + name;
    input.type = field[3];
    input.placeholder = field[2];
    input.autocomplete = name === 'password' ? 'current-password' : 'off';
    input.autocapitalize = 'off';
    input.setAttribute('autocorrect', 'off');
    input.spellcheck = false;
    if (field[3] === 'url') input.inputMode = 'url';
    wrap.append(label, input);
    $('fields').appendChild(wrap);
    inputs[name] = input;
  });

  $('form').addEventListener('submit', function (event) {
    event.preventDefault();
    var values = { type: type };
    var hint = $('hint');
    hint.textContent = '';
    for (var i = 0; i < FIELDS[type].length; i++) {
      var name = FIELDS[type][i][0];
      var value = inputs[name].value.trim();
      if (name !== 'name' && !value) {
        hint.textContent = T.fill(T.labels[FIELDS[type][i][1]]);
        inputs[name].focus();
        return;
      }
      values[name] = value;
    }
    if (type === 'Stalker' &&
        !/^([0-9a-f]{2}[:\-. ]?){5}[0-9a-f]{2}$/i.test(values.mac)) {
      hint.textContent = T.mac;
      inputs.mac.focus();
      return;
    }
    if (values.url !== undefined &&
        !/^(https?:\/\/)?[^\s]+\.[^\s]+/i.test(values.url)) {
      hint.textContent = T.url;
      inputs.url.focus();
      return;
    }
    var button = $('confirm');
    button.disabled = true;
    button.textContent = T.sending;
    var ciphertext;
    try {
      ciphertext = NovaCrypto.encrypt(key, JSON.stringify(values), sessionId);
    } catch (e) { showError(false); return; }
    fetch('/api/sessions/' + encodeURIComponent(sessionId) + '/payload', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ciphertext: ciphertext }),
    }).then(function (res) {
      if (res.status === 204) {
        $('form').classList.add('hidden');
        $('doneTitle').textContent = T.doneTitle;
        $('doneSub').textContent = type === 'TMDB' ? T.tmdbDone : T.doneSub;
        $('done').classList.remove('hidden');
        return;
      }
      if (res.status === 410 || res.status === 404 || res.status === 409) {
        showError(true);
        return;
      }
      throw new Error('http ' + res.status);
    }).catch(function () {
      button.disabled = false;
      button.textContent = T.confirm;
      hint.textContent = T.errorSub;
    });
  });
})();
