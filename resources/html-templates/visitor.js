(function () {
    'use strict';

    var UI = window.UI;

    var matchLocale = UI.matchLocale;
    var loadStrings = UI.loadStrings;
    var locale = 'en-US';
    var strings = {};

    function pickLocale() {
        return UI.preferredLocale([new URLSearchParams(window.location.search).get('lang')]);
    }

    function applyLocale(tag, table) {
        locale = tag;
        strings = table;
        UI.setDocumentLocale(tag);
        UI.setStrings(table);
        localeListeners.forEach(function (fn) { fn(tag); });
    }

    var localeListeners = [];
    function onLocale(fn) { localeListeners.push(fn); }

    function initLocale() {
        return UI.initialStrings.then(function (pack) { applyLocale(pack.tag, pack.table); return pack.tag; });
    }

    var localeSeq = 0;
    function switchLocale(tag) {
        var found = matchLocale(tag) || 'en-US';
        var seq = ++localeSeq;
        UI.writeStore(function (state) { state.lang = found; });
        return loadStrings(found).then(function (pack) {
            if (seq !== localeSeq) return null;
            applyLocale(pack.tag, pack.table);
            return pack.tag;
        }, function (err) {
            console.log('Language switch failed:', err);
            return null;
        });
    }

    var numberFormats = {};
    function formatNumber(n, minDigits) {
        var key = locale + '/' + (minDigits || 1);
        var format = numberFormats[key] || (numberFormats[key] = new Intl.NumberFormat(locale, { minimumIntegerDigits: minDigits || 1 }));
        return format.format(n);
    }

    function fill(text, vars) {
        if (!vars) return text;
        return text.replace(/\{(\w+)\}/g, function (all, name) {
            if (!Object.prototype.hasOwnProperty.call(vars, name) || vars[name] == null) return all;
            var value = vars[name];
            return typeof value === 'number' ? formatNumber(value) : String(value);
        });
    }

    function t(key, vars) {
        var text = strings[key];
        return fill(typeof text === 'string' ? text : key, vars);
    }

    var pluralRules = {};
    function tn(key, count, vars) {
        var text = strings[key];
        if (typeof text !== 'string') return key;
        var forms = {};
        text.split(';').forEach(function (segment) {
            var at = segment.indexOf('=');
            if (at > 0) forms[segment.slice(0, at)] = segment.slice(at + 1);
        });
        var rules = pluralRules[locale] || (pluralRules[locale] = new Intl.PluralRules(locale));
        var form = forms[rules.select(count)] || forms.other || text;
        var all = { n: formatNumber(count) };
        if (vars) Object.keys(vars).forEach(function (k) { all[k] = vars[k]; });
        return fill(form, all);
    }

    function translateTree(node) {
        var nodes = (node || document).querySelectorAll('[data-t]');
        for (var i = 0; i < nodes.length; i++) nodes[i].textContent = t(nodes[i].getAttribute('data-t'));
        nodes = (node || document).querySelectorAll('[data-t-attr]');
        for (i = 0; i < nodes.length; i++) {
            nodes[i].getAttribute('data-t-attr').split(';').forEach(function (pair) {
                var at = pair.indexOf(':');
                if (at > 0) this.setAttribute(pair.slice(0, at), t(pair.slice(at + 1)));
            }, nodes[i]);
        }
    }

    function languageNameIn(tag) {
        try {
            return new Intl.DisplayNames([locale], { type: 'language' }).of(tag);
        } catch (e) {
            return tag;
        }
    }

    var SHA_K = new Int32Array([
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ]);
    var SHA_INIT = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];

    function shaBlock(state, bytes, offset, w) {
        var i;
        for (i = 0; i < 16; i++) {
            var o = offset + i * 4;
            w[i] = (bytes[o] << 24) | (bytes[o + 1] << 16) | (bytes[o + 2] << 8) | bytes[o + 3];
        }
        for (i = 16; i < 64; i++) {
            var x = w[i - 15];
            var y = w[i - 2];
            w[i] = ((((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) + w[i - 7]
                + (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10)) + w[i - 16]) | 0;
        }
        var a = state[0], b = state[1], c = state[2], d = state[3], e = state[4], f = state[5], g = state[6], k = state[7];
        for (i = 0; i < 64; i++) {
            var t1 = (k + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) + ((e & f) ^ (~e & g)) + SHA_K[i] + w[i]) | 0;
            var t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
            k = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
        }
        state[0] = (state[0] + a) | 0; state[1] = (state[1] + b) | 0; state[2] = (state[2] + c) | 0; state[3] = (state[3] + d) | 0;
        state[4] = (state[4] + e) | 0; state[5] = (state[5] + f) | 0; state[6] = (state[6] + g) | 0; state[7] = (state[7] + k) | 0;
    }

    var POW_CHUNK = 4096;
    var POW_SLICE_MS = 16;

    function powSearch(prefix, difficulty, from, count) {
        var w = new Int32Array(64);
        var mid = new Int32Array(SHA_INIT);
        var full = prefix.length - (prefix.length % 64);
        for (var o = 0; o < full; o += 64) shaBlock(mid, prefix, o, w);
        var tail = prefix.subarray(full);
        var start = tail.length;
        var buf = new Uint8Array(128);
        var state = new Int32Array(8);
        var shift = 32 - difficulty;
        var len = 0;
        var end = 64;
        for (var n = from, last = from + count; n < last; n++) {
            if (len) {
                var j = start + len - 1;
                while (j >= start && buf[j] === 57) buf[j--] = 48;
                if (j >= start) buf[j]++; else len = 0;
            }
            if (!len) {
                var digits = String(n);
                len = digits.length;
                buf.fill(0);
                buf.set(tail, 0);
                for (var i = 0; i < len; i++) buf[start + i] = digits.charCodeAt(i);
                buf[start + len] = 0x80;
                end = start + len + 9 <= 64 ? 64 : 128;
                var bits = (prefix.length + len) * 8;
                buf[end - 5] = Math.floor(bits / 4294967296) & 0xff;
                buf[end - 4] = bits >>> 24;
                buf[end - 3] = (bits >>> 16) & 0xff;
                buf[end - 2] = (bits >>> 8) & 0xff;
                buf[end - 1] = bits & 0xff;
            }
            state.set(mid);
            shaBlock(state, buf, 0, w);
            if (end === 128) shaBlock(state, buf, 64, w);
            if (difficulty === 0 || (state[0] >>> shift) === 0) return n;
        }
        return -1;
    }

    function solveChallenge(challenge, onProgress) {
        var c = challenge && typeof challenge === 'object' ? challenge : {};
        var text = typeof c.challenge === 'string' ? c.challenge : '';
        var difficulty = typeof c.difficulty === 'number' ? Math.min(Math.max(Math.floor(c.difficulty), 0), 32) : 0;
        if (!text) return Promise.reject(new Error('invalid'));
        var prefix = new TextEncoder().encode(text + ':');
        var expected = Math.pow(2, difficulty);
        var started = performance.now();
        return new Promise(function (resolve) {
            var from = 0;
            var channel = new MessageChannel();
            function step() {
                var until = performance.now() + POW_SLICE_MS;
                do {
                    var found = powSearch(prefix, difficulty, from, POW_CHUNK);
                    if (found >= 0) {
                        channel.port1.close();
                        resolve({ challenge: text, nonce: found });
                        return;
                    }
                    from += POW_CHUNK;
                } while (performance.now() < until);
                if (onProgress && onProgress({ tried: from, expected: expected, rate: from / Math.max(performance.now() - started, 1) }) === false) {
                    channel.port1.close();
                    resolve(null);
                    return;
                }
                channel.port2.postMessage(0);
            }
            channel.port1.onmessage = step;
            channel.port2.postMessage(0);
        });
    }

    var formatLocales = {};
    function formatLocale() {
        var found = formatLocales[locale];
        if (found) return found;
        var lang = locale.split('-')[0].toLowerCase();
        found = (navigator.languages || [navigator.language]).filter(function (tag) {
            return tag && tag.split('-')[0].toLowerCase() === lang && Intl.DateTimeFormat.supportedLocalesOf(tag).length;
        })[0] || locale;
        formatLocales[locale] = found;
        return found;
    }

    var listFormats = {};
    function listFormat(type, style) {
        var key = locale + '|' + type + '|' + (style || '');
        if (!Object.prototype.hasOwnProperty.call(listFormats, key)) {
            try {
                listFormats[key] = new Intl.ListFormat(locale, style ? { type: type, style: style } : { type: type });
            } catch (e) {
                listFormats[key] = null;
            }
        }
        return listFormats[key];
    }

    function listSep() {
        return t('common_list_sep', { a: '\u0001', b: '\u0002' }).split(/[\u0001\u0002]/)[1] || ', ';
    }

    function formatList(items, type, style) {
        if (type === 'unit') return items.join(listSep());
        var f = listFormat(type, style);
        return f ? f.format(items) : items.join(', ');
    }

    var formatters = {};
    function formatter(options, tz) {
        var key = locale + '|' + (tz || '') + '|' + JSON.stringify(options);
        var cached = formatters[key];
        if (!cached) {
            var opts = {};
            Object.keys(options).forEach(function (k) { opts[k] = options[k]; });
            if (!opts.calendar) opts.calendar = 'gregory';
            if (tz) opts.timeZone = tz;
            try {
                cached = new Intl.DateTimeFormat(formatLocale(), opts);
            } catch (e) {
                delete opts.timeZone;
                cached = new Intl.DateTimeFormat(formatLocale(), opts);
            }
            formatters[key] = cached;
        }
        return cached;
    }

    var wallFormatters = {};
    function wall(ms, tz) {
        var f = wallFormatters[tz];
        if (!f) {
            f = wallFormatters[tz] = new Intl.DateTimeFormat('en-US', {
                timeZone: tz, hourCycle: 'h23', year: 'numeric', month: 'numeric', day: 'numeric',
                hour: 'numeric', minute: 'numeric', second: 'numeric'
            });
        }
        var out = {};
        f.formatToParts(new Date(ms)).forEach(function (part) {
            if (part.type !== 'literal') out[part.type] = parseInt(part.value, 10);
        });
        if (out.hour === 24) out.hour = 0;
        return { y: out.year, m: out.month, d: out.day, h: out.hour, min: out.minute, s: out.second };
    }

    function zoneOffset(ms, tz) {
        var w = wall(ms, tz);
        return Math.round((Date.UTC(w.y, w.m - 1, w.d, w.h, w.min, w.s) - Math.floor(ms / 1000) * 1000) / 60000);
    }

    function fromWall(y, m, d, h, min, tz) {
        var guess = Date.UTC(y, m - 1, d, h, min);
        var first = zoneOffset(guess, tz);
        var ms = guess - first * 60000;
        var second = zoneOffset(ms, tz);
        return second === first ? ms : guess - second * 60000;
    }

    function validZone(tz) {
        if (typeof tz !== 'string' || !tz) return false;
        try {
            new Intl.DateTimeFormat('en-US', { timeZone: tz });
            return true;
        } catch (e) {
            return false;
        }
    }

    function browserZone() {
        try {
            return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
        } catch (e) {
            return 'UTC';
        }
    }

    var SUNDAY_REGIONS = ['US', 'CA', 'JP', 'BR', 'IL', 'PH', 'MX', 'KR', 'TW', 'HK', 'IN', 'ZA', 'SA', 'AU'];
    function firstDayOfWeek() {
        try {
            var l = new Intl.Locale(formatLocale());
            var info = l.getWeekInfo ? l.getWeekInfo() : l.weekInfo;
            if (info && info.firstDay) return info.firstDay % 7;
        } catch (e) {
            return 1;
        }
        var region = (formatLocale().split('-')[1] || '').toUpperCase();
        return SUNDAY_REGIONS.indexOf(region) !== -1 ? 0 : 1;
    }

    function prefers12h() {
        try {
            var hc = new Intl.DateTimeFormat(formatLocale(), { hour: 'numeric' }).resolvedOptions().hourCycle;
            return hc === 'h11' || hc === 'h12';
        } catch (e) {
            return false;
        }
    }

    function zoneOffsetText(tz, ms) {
        try {
            var parts = formatter({ timeZoneName: 'shortOffset' }, tz).formatToParts(new Date(ms || Date.now()));
            for (var i = 0; i < parts.length; i++) if (parts[i].type === 'timeZoneName') return parts[i].value;
        } catch (e) {
            return '';
        }
        return '';
    }

    function zoneLabel(tz, ms) {
        var city = tz.split('/').pop().replace(/_/g, ' ');
        var offset = zoneOffsetText(tz, ms);
        return offset ? t('common_zone_label', { city: city, offset: offset }) : city;
    }

    var zoneList = null;
    function zones() {
        if (!zoneList) {
            try {
                zoneList = Intl.supportedValuesOf('timeZone');
            } catch (e) {
                zoneList = [];
            }
            if (zoneList.indexOf('UTC') === -1) zoneList = zoneList.concat(['UTC']);
        }
        return zoneList;
    }

    var ZONE_BUCKET_MS = 900000;
    var zoneOptions = null;
    var zoneOptionsKey = '';

    function zoneTemplate(now) {
        var key = locale + '|' + Math.floor(now / ZONE_BUCKET_MS);
        if (zoneOptions && zoneOptionsKey === key) return zoneOptions;
        var rows = zones().map(function (tz) { return [zoneOffset(now, tz), zoneLabel(tz, now), tz]; });
        rows.sort(function (a, b) { return a[0] - b[0] || (a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0); });
        var frag = document.createDocumentFragment();
        rows.forEach(function (row) {
            var option = document.createElement('option');
            option.value = row[2];
            option.textContent = row[1];
            frag.appendChild(option);
        });
        zoneOptions = frag;
        zoneOptionsKey = key;
        return frag;
    }

    function fillZoneSelect(select, current) {
        var now = Date.now();
        UI.clear(select);
        select.appendChild(zoneTemplate(now).cloneNode(true));
        if (zones().indexOf(current) === -1) {
            var option = document.createElement('option');
            option.value = current;
            option.textContent = zoneLabel(current, now);
            select.insertBefore(option, select.firstChild);
        }
        select.value = current;
    }

    var BEARER_KEY = 'stalwart.bearer';
    var PKCE_KEY = 'stalwart.pkce';
    var SIGNIN_ERROR_KEY = 'stalwart.signin-error';
    var SIGNIN_EMAIL_KEY = 'stalwart.signin-email';
    var SIGNIN_PATH = '/book/_signin';
    var CLIENT_PATH = '/book/oauth-client.json';
    var DEFAULT_TOKEN_SECS = 3600;
    var SIGNIN_ERROR_MAX_MS = 300000;

    function sessionGet(key) {
        try {
            var value = JSON.parse(sessionStorage.getItem(key));
            return value && typeof value === 'object' ? value : null;
        } catch (e) {
            return null;
        }
    }

    function sessionSet(key, value) {
        try {
            if (value) sessionStorage.setItem(key, JSON.stringify(value)); else sessionStorage.removeItem(key);
        } catch (e) { }
    }

    function bearer() {
        var stored = sessionGet(BEARER_KEY);
        return stored && typeof stored.token === 'string' && stored.expires > Date.now() ? stored.token : null;
    }

    var SIGNOUT_EVENT = 'stalwart-signout';

    function signOut() {
        sessionSet(BEARER_KEY, null);
        sessionSet(SIGNIN_EMAIL_KEY, null);
        sessionSet(PKCE_KEY, null);
    }

    function signInEmail() {
        var stored = sessionGet(SIGNIN_EMAIL_KEY);
        return stored && typeof stored.email === 'string' ? stored.email : '';
    }

    function base64Url(bytes) {
        var text = '';
        for (var i = 0; i < bytes.length; i++) text += String.fromCharCode(bytes[i]);
        return btoa(text).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    }

    function randomToken(size) { return base64Url(crypto.getRandomValues(new Uint8Array(size))); }

    function pagesClientId() { return location.origin + CLIENT_PATH; }

    function signInRedirect() { return location.origin + SIGNIN_PATH; }

    function authorizeUrl(value) {
        try {
            var url = new URL(value);
            if (url.protocol !== 'https:' && !(url.protocol === 'http:' && location.protocol === 'http:')) return null;
            url.hash = '';
            return url;
        } catch (e) {
            return null;
        }
    }

    function signIn(base, email, active) {
        if (!window.crypto || !crypto.subtle) return Promise.reject({ code: 'unsupported' });
        sessionSet(SIGNIN_EMAIL_KEY, { email: email });
        return json(base + '/api/signin/discover', { email: email }).then(function (res) {
            var data = res.data && typeof res.data === 'object' ? res.data : {};
            if (!res.ok) throw { code: typeof data.error === 'string' ? data.error : res.status === 429 ? 'rateLimited' : 'serverError' };
            var external = data.provider === 'external';
            var endpoint = external ? authorizeUrl(data.authorizationEndpoint) : data.provider === 'local' ? new URL('/login', location.origin) : null;
            if (!endpoint || typeof data.issuer !== 'string' || !data.issuer) throw { code: 'serverError' };
            var verifier = randomToken(32);
            var state = randomToken(16);
            return crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier)).then(function (hash) {
                if (active && !active()) return;
                sessionSet(PKCE_KEY, { verifier: verifier, state: state, external: external, issuer: data.issuer, email: email, start: location.pathname + location.search + location.hash });
                var params = {
                    response_type: 'code',
                    client_id: pagesClientId(),
                    redirect_uri: signInRedirect(),
                    scope: external && typeof data.scope === 'string' && data.scope ? data.scope : 'openid',
                    code_challenge: base64Url(new Uint8Array(hash)),
                    code_challenge_method: 'S256',
                    state: state,
                    login_hint: email,
                    ui_locales: locale
                };
                if (external && typeof data.resource === 'string' && data.resource) params.resource = data.resource;
                Object.keys(params).forEach(function (key) { endpoint.searchParams.set(key, params[key]); });
                location.assign(endpoint.href);
            });
        });
    }

    function localToken(code, pending) {
        var form = new URLSearchParams({
            grant_type: 'authorization_code',
            code: code,
            redirect_uri: signInRedirect(),
            client_id: pagesClientId(),
            code_verifier: pending.verifier
        });
        return fetch(location.origin + '/auth/token', {
            method: 'POST',
            credentials: 'omit',
            cache: 'no-store',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json' },
            body: form.toString()
        }).then(function (res) { return res.ok ? res.json() : null; }).then(function (data) {
            return data && typeof data.access_token === 'string' ? { token: data.access_token, lifetime: data.expires_in } : null;
        }, function () { return null; });
    }

    function externalToken(code, pending, iss) {
        return json(location.origin + '/api/signin/token', { email: pending.email, code: code, verifier: pending.verifier, iss: iss }).then(function (res) {
            var data = res.data && typeof res.data === 'object' ? res.data : {};
            if (res.ok && typeof data.accessToken === 'string') return { token: data.accessToken, lifetime: data.expiresIn };
            return data.error === 'notAvailable' ? { error: 'notAvailable' } : null;
        });
    }

    function safeStart(value) {
        try {
            var url = new URL(typeof value === 'string' ? value : '/', location.origin);
            return url.origin === location.origin ? url.pathname + url.search + url.hash : '/';
        } catch (e) {
            return '/';
        }
    }

    function completeSignIn() {
        if (location.pathname !== SIGNIN_PATH) {
            var failed = sessionGet(SIGNIN_ERROR_KEY);
            if (failed) sessionSet(SIGNIN_ERROR_KEY, null);
            var recent = failed && typeof failed.at === 'number' && Math.abs(Date.now() - failed.at) < SIGNIN_ERROR_MAX_MS;
            return Promise.resolve(recent ? (failed.code === 'notAvailable' ? 'notAvailable' : 'failed') : null);
        }
        var params = new URLSearchParams(location.search);
        var pending = sessionGet(PKCE_KEY);
        sessionSet(PKCE_KEY, null);
        var code = params.get('code');
        var iss = params.get('iss');
        var issuerOk = pending && typeof pending.issuer === 'string' && (iss === null ? pending.external : iss === pending.issuer);
        var valid = pending && typeof pending.verifier === 'string' && pending.state === params.get('state') && code && issuerOk;
        var exchange = !valid ? Promise.resolve(null)
            : pending.external ? externalToken(code, pending, iss)
                : localToken(code, pending);
        return exchange.then(function (grant) {
            if (grant && grant.token) {
                var lifetime = typeof grant.lifetime === 'number' ? grant.lifetime : DEFAULT_TOKEN_SECS;
                sessionSet(BEARER_KEY, { token: grant.token, expires: Date.now() + Math.max(lifetime - 30, 30) * 1000 });
            } else if (pending && params.get('error') !== 'access_denied') {
                sessionSet(SIGNIN_ERROR_KEY, { at: Date.now(), code: grant && grant.error });
            }
            location.replace(safeStart(pending && pending.start));
            return new Promise(function () { });
        });
    }

    function json(url, body) {
        var init = {
            method: body === undefined ? 'GET' : 'POST',
            credentials: 'same-origin',
            cache: 'no-store',
            headers: { 'Accept': 'application/json' }
        };
        var token = bearer();
        if (token) init.headers['Authorization'] = 'Bearer ' + token;
        if (body !== undefined) {
            init.headers['Content-Type'] = 'application/json';
            init.body = JSON.stringify(body);
        }
        return fetch(url, init).then(function (res) {
            if (token && res.status === 401) {
                signOut();
                window.dispatchEvent(new Event(SIGNOUT_EVENT));
            }
            return res.json().catch(function () { return null; }).then(function (data) {
                return { status: res.status, ok: res.ok, data: data };
            });
        }, function () {
            return { status: 0, ok: false, data: null };
        });
    }

    function fetchBrand(target) {
        return fetch(target, { method: 'GET', credentials: 'omit' })
            .then(function (res) { return res.ok ? res.json() : null; })
            .catch(function () { return null; })
            .then(function (brand) { return brand && typeof brand === 'object' ? brand : null; });
    }


    var exported = {
        json: json,
        bearer: bearer,
        signIn: signIn,
        signOut: signOut,
        SIGNOUT_EVENT: SIGNOUT_EVENT,
        signInEmail: signInEmail,
        completeSignIn: completeSignIn,
        fetchBrand: fetchBrand,
        locale: function () { return locale; },
        initLocale: initLocale,
        onLocale: onLocale,
        pickLocale: pickLocale,
        switchLocale: switchLocale,
        languageNameIn: languageNameIn,
        solveChallenge: solveChallenge,
        t: t,
        tn: tn,
        formatNumber: formatNumber,
        translateTree: translateTree,
        formatter: formatter,
        listFormat: listFormat,
        formatList: formatList,
        listSep: listSep,
        wall: wall,
        fromWall: fromWall,
        validZone: validZone,
        browserZone: browserZone,
        firstDayOfWeek: firstDayOfWeek,
        prefers12h: prefers12h,
        zoneLabel: zoneLabel,
        zoneOffsetText: zoneOffsetText,
        fillZoneSelect: fillZoneSelect
    };
    Object.keys(exported).forEach(function (key) { UI[key] = exported[key]; });
})();
(function () {
    'use strict';

    var UI = window.UI;
    var t = UI.t;
    var tn = UI.tn;

    var SVG_NS = 'http://www.w3.org/2000/svg';

    var ICONS = {
        clock: '<circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/>',
        calendar: '<rect x="3" y="4" width="18" height="18" rx="2"/><line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/>',
        'calendar-plus': '<rect x="3" y="4" width="18" height="18" rx="2"/><line x1="16" y1="2" x2="16" y2="6"/><line x1="8" y1="2" x2="8" y2="6"/><line x1="3" y1="10" x2="21" y2="10"/><line x1="12" y1="14" x2="12" y2="19"/><line x1="9.5" y1="16.5" x2="14.5" y2="16.5"/>',
        pin: '<path d="M21 10c0 7-9 13-9 13s-9-6-9-13a9 9 0 0 1 18 0z"/><circle cx="12" cy="10" r="3"/>',
        video: '<polygon points="23 7 16 12 23 17 23 7"/><rect x="1" y="5" width="15" height="14" rx="2"/>',
        phone: '<path d="M22 16.9v3a2 2 0 0 1-2.2 2 19.8 19.8 0 0 1-8.6-3.1 19.5 19.5 0 0 1-6-6A19.8 19.8 0 0 1 2.1 4.2 2 2 0 0 1 4.1 2h3a2 2 0 0 1 2 1.7c.1.9.4 1.8.7 2.7a2 2 0 0 1-.5 2.1L8 9.8a16 16 0 0 0 6 6l1.3-1.3a2 2 0 0 1 2.1-.4c.9.3 1.8.6 2.7.7a2 2 0 0 1 1.7 2z"/>',
        globe: '<circle cx="12" cy="12" r="10"/><line x1="2" y1="12" x2="22" y2="12"/><path d="M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z"/>',
        user: '<path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/>',
        users: '<path d="M17 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M23 21v-2a4 4 0 0 0-3-3.9"/><path d="M16 3.1a4 4 0 0 1 0 7.8"/>',
        'user-plus': '<path d="M16 21v-2a4 4 0 0 0-4-4H5a4 4 0 0 0-4 4v2"/><circle cx="8.5" cy="7" r="4"/><line x1="20" y1="8" x2="20" y2="14"/><line x1="23" y1="11" x2="17" y2="11"/>',
        left: '<polyline points="15 18 9 12 15 6"/>',
        right: '<polyline points="9 18 15 12 9 6"/>',
        down: '<polyline points="6 9 12 15 18 9"/>',
        check: '<polyline points="20 6 9 17 4 12"/>',
        x: '<line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>',
        info: '<circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/>',
        alert: '<circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/>',
        lock: '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
        link: '<path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7"/><path d="M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"/>',
        mail: '<path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"/><polyline points="22,6 12,13 2,6"/>',
        refresh: '<polyline points="23 4 23 10 17 10"/><polyline points="1 20 1 14 7 14"/><path d="M3.5 9a9 9 0 0 1 14.9-3.4L23 10M1 14l4.6 4.4A9 9 0 0 0 20.5 15"/>',
        ban: '<circle cx="12" cy="12" r="10"/><line x1="4.9" y1="4.9" x2="19.1" y2="19.1"/>',
        timer: '<line x1="10" y1="2" x2="14" y2="2"/><line x1="12" y1="14" x2="15" y2="11"/><circle cx="12" cy="14" r="8"/>',
        shield: '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
        'shield-check': '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><polyline points="9 12 11 14 15 10"/>',
        star: '<polygon points="12 2 15.1 8.3 22 9.3 17 14.1 18.2 21 12 17.8 5.8 21 7 14.1 2 9.3 8.9 8.3 12 2"/>',
        download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/>',
        trash: '<polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>',
        'eye-off': '<path d="M17.9 17.9A10 10 0 0 1 12 20c-7 0-11-8-11-8a18.5 18.5 0 0 1 5.1-5.9M9.9 4.2A9 9 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.2 3.2M14.1 14.1a3 3 0 1 1-4.2-4.2"/><line x1="1" y1="1" x2="23" y2="23"/>',
        columns: '<rect x="3" y="3" width="18" height="18" rx="2"/><line x1="9" y1="3" x2="9" y2="21"/><line x1="15" y1="3" x2="15" y2="21"/>',
        building: '<rect x="4" y="2" width="16" height="20" rx="2"/><line x1="9" y1="22" x2="9" y2="18"/><line x1="15" y1="22" x2="15" y2="18"/><line x1="8" y1="6" x2="8.01" y2="6"/><line x1="12" y1="6" x2="12.01" y2="6"/><line x1="16" y1="6" x2="16.01" y2="6"/><line x1="8" y1="10" x2="8.01" y2="10"/><line x1="12" y1="10" x2="12.01" y2="10"/><line x1="16" y1="10" x2="16.01" y2="10"/><line x1="8" y1="14" x2="8.01" y2="14"/><line x1="12" y1="14" x2="12.01" y2="14"/><line x1="16" y1="14" x2="16.01" y2="14"/>',
        layers: '<polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/>',
        message: '<path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/>',
        external: '<path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/><polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/>',
        home: '<path d="M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/>',
        hourglass: '<path d="M5 22h14M5 2h14M17 22v-4.2a2 2 0 0 0-.6-1.4L12 12l-4.4 4.4a2 2 0 0 0-.6 1.4V22M7 2v4.2a2 2 0 0 0 .6 1.4L12 12l4.4-4.4a2 2 0 0 0 .6-1.4V2"/>',
        bell: '<path d="M18 8A6 6 0 0 0 6 8c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.7 21a2 2 0 0 1-3.4 0"/>',
        sparkle: '<path d="M12 3l1.9 5.8L20 10.7l-5.8 1.9L12 18.5l-1.9-5.9L4 10.7l6.1-1.9z"/>',
        file: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/>',
        filter: '<polygon points="22 3 2 3 10 12.5 10 19 14 21 14 12.5 22 3"/>',
        cookie: '<path d="M12 2a10 10 0 1 0 10 10 4 4 0 0 1-5-5 4 4 0 0 1-5-5z"/><line x1="8.5" y1="8.5" x2="8.51" y2="8.5"/><line x1="16" y1="15.5" x2="16.01" y2="15.5"/><line x1="12" y1="16" x2="12.01" y2="16"/><line x1="11" y1="12" x2="11.01" y2="12"/><line x1="7" y1="14" x2="7.01" y2="14"/>',
        logout: '<path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/>',
        tag: '<path d="M20.6 13.4l-7.2 7.2a2 2 0 0 1-2.8 0L2 12V2h10l8.6 8.6a2 2 0 0 1 0 2.8z"/><line x1="7" y1="7" x2="7.01" y2="7"/>'
    };

    function injectSprite() {
        var defs = Object.keys(ICONS).map(function (name) {
            return '<symbol id="i-' + name + '" viewBox="0 0 24 24">' + ICONS[name] + '</symbol>';
        }).join('');
        var holder = document.createElement('div');
        holder.setAttribute('aria-hidden', 'true');
        holder.style.display = 'none';
        holder.innerHTML = '<svg xmlns="http://www.w3.org/2000/svg">' + defs + '</svg>';
        document.body.insertBefore(holder, document.body.firstChild);
    }

    function icon(name, cls) {
        var svg = document.createElementNS(SVG_NS, 'svg');
        svg.setAttribute('class', S.iconClass + (cls ? ' ' + cls : ''));
        svg.setAttribute('aria-hidden', 'true');
        svg.setAttribute('viewBox', '0 0 24 24');
        svg.setAttribute('fill', 'none');
        svg.setAttribute('stroke', 'currentColor');
        svg.setAttribute('stroke-width', '2');
        svg.setAttribute('stroke-linecap', 'round');
        svg.setAttribute('stroke-linejoin', 'round');
        var use = document.createElementNS(SVG_NS, 'use');
        use.setAttribute('href', '#i-' + name);
        svg.appendChild(use);
        return svg;
    }

    function h(tag, attrs, kids) {
        var e = document.createElement(tag);
        if (attrs) {
            Object.keys(attrs).forEach(function (key) {
                var value = attrs[key];
                if (value == null || value === false) return;
                if (key === 'text') e.textContent = String(value);
                else if (key === 'class') e.className = value;
                else if (key.indexOf('on') === 0) e.addEventListener(key.slice(2), value);
                else if (key === 'hidden' || key === 'disabled' || key === 'checked' || key === 'required' || key === 'open') e[key] = !!value;
                else if (key === 'value') e.value = value;
                else e.setAttribute(key, value === true ? '' : String(value));
            });
        }
        append(e, kids);
        return e;
    }

    function append(parent, kids) {
        if (kids == null || kids === false) return parent;
        if (Array.isArray(kids)) {
            kids.forEach(function (kid) { append(parent, kid); });
        } else if (typeof kids === 'string' || typeof kids === 'number') {
            parent.appendChild(document.createTextNode(String(kids)));
        } else {
            parent.appendChild(kids);
        }
        return parent;
    }

    function rich(key, nodes) {
        return t(key).split(/\{(\w+)\}/).map(function (part, i) {
            return i % 2 ? (Object.prototype.hasOwnProperty.call(nodes, part) ? nodes[part] : '{' + part + '}') : part;
        }).filter(function (part) { return part !== ''; });
    }

    function $(sel, ctx) { return (ctx || document).querySelector(sel); }
    function $$(sel, ctx) { return Array.prototype.slice.call((ctx || document).querySelectorAll(sel)); }

    function str(value) { return typeof value === 'string' ? value : ''; }
    function num(value) { return typeof value === 'number' && isFinite(value) ? value : 0; }
    function arr(value) { return Array.isArray(value) ? value : []; }
    function obj(value) { return value && typeof value === 'object' && !Array.isArray(value) ? value : {}; }

    var SAFE_URL = /^(https?:|mailto:|tel:)/i;
    var CONTROL = /[\u0000-\u001f\u007f]/;
    var SAFE_IMAGE = /^(https:\/\/|\/|data:image\/(png|jpeg|gif|webp|svg\+xml);base64,)/i;

    function safeUrl(url) { return typeof url === 'string' && SAFE_URL.test(url) && !CONTROL.test(url) ? url : null; }
    function safeImage(url) { return typeof url === 'string' && SAFE_IMAGE.test(url) && url.indexOf('//', 0) !== 0 ? url : null; }

    function initials(name) {
        var parts = str(name).trim().split(/\s+/).filter(Boolean);
        if (!parts.length) return '?';
        var first = Array.from(parts[0])[0] || '';
        var last = parts.length > 1 ? Array.from(parts[parts.length - 1])[0] || '' : '';
        return (first + last).toUpperCase();
    }

    function hueClass(seed) {
        var hash = 0;
        var text = str(seed);
        for (var i = 0; i < text.length; i++) hash = (hash * 31 + text.charCodeAt(i)) | 0;
        return 'h' + ((Math.abs(hash) % 5) + 1);
    }

    function avatar(person, size) {
        var p = obj(person);
        var name = str(p.name);
        var image = safeImage(p.avatar);
        var cls = 'avatar' + (size ? ' ' + size : '');
        if (p.kind === 'resource') {
            return h('span', { 'class': cls + ' room', 'aria-hidden': 'true' }, icon('building', size === 'sm' ? 'sm' : ''));
        }
        var el = h('span', { 'class': cls + ' ' + hueClass(name), 'aria-hidden': 'true' }, image ? null : initials(name));
        if (image) {
            var img = h('img', { alt: '', src: image, loading: 'lazy', decoding: 'async' });
            img.addEventListener('error', function () { UI.clear(el); el.textContent = initials(name); });
            el.appendChild(img);
        }
        return el;
    }

    function avatars(people, size) {
        return h('span', { 'class': 'avatars' }, arr(people).slice(0, 4).map(function (p) { return avatar(p, size); }));
    }

    function liveRegion() {
        var live = document.getElementById('v-live');
        if (!live) {
            live = h('div', { id: 'v-live', 'class': 'sr-only', role: 'status' });
            document.body.appendChild(live);
        }
        return live;
    }

    function announce(msg) {
        var live = liveRegion();
        live.textContent = '';
        setTimeout(function () { live.textContent = msg; }, 100);
    }

    var TOAST_GAP = 8;
    var TOAST_PROBE = 32;

    function bottomBar(node) {
        for (; node && node !== document.body; node = node.parentElement) {
            var style = getComputedStyle(node);
            if ((style.position === 'sticky' || style.position === 'fixed') && style.bottom !== 'auto') return node;
        }
        return null;
    }

    function placeToast(el) {
        var header = document.getElementById('brandbar');
        var below = header ? header.getBoundingClientRect().bottom : 0;
        if (below > 0) el.style.setProperty('--toast-top', (below + TOAST_GAP) + 'px');
        var height = window.innerHeight;
        var edge = height;
        for (var y = height - 1; y > height / 2; y = Math.min(y - TOAST_PROBE, edge - 1)) {
            var bar = bottomBar(document.elementFromPoint(window.innerWidth / 2, y));
            var top = bar ? bar.getBoundingClientRect().top : height;
            if (top > height / 2 && top < edge) edge = top;
        }
        if (edge < height) el.style.setProperty('--toast-bottom', (height - edge + TOAST_GAP) + 'px');
    }

    function toast(msg) {
        var old = $('.toast');
        if (old) old.remove();
        var el = h('div', { 'class': 'toast', 'aria-hidden': 'true', text: msg });
        placeToast(el);
        document.body.appendChild(el);
        announce(msg);
        setTimeout(function () { el.remove(); }, 2600);
    }

    function pad(n) { return (n < 10 ? '0' : '') + n; }

    function clock(seconds) { return UI.formatNumber(Math.floor(seconds / 60)) + ':' + UI.formatNumber(seconds % 60, 2); }

    var S = {
        base: '',
        brand: null,
        tz: UI.browserZone(),
        h12: UI.prefers12h(),
        h12Pinned: false,
        firstDay: UI.firstDayOfWeek(),
        signedIn: false,
        identity: null,
        signIn: null,
        skew: 0,
        rerender: null,
        router: null,
        titleKey: '',
        home: null,
        focusHeading: false,
        iconClass: 'i',
        shellClass: 'bk-shell',
        chrome: null,
        keepPlace: false,
        timers: [],
        pendingTimers: []
    };

    UI.onLocale(function () {
        if (!S.h12Pinned) S.h12 = UI.prefers12h();
        S.firstDay = UI.firstDayOfWeek();
    });

    function now() { return Date.now() + S.skew; }

    function syncClock(serverNow) {
        if (num(serverNow)) S.skew = serverNow * 1000 - Date.now();
    }

    function sec(ms) { return Math.round(ms / 1000); }

    function utf8Length(text) {
        var bytes = 0;
        for (var i = 0; i < text.length; i++) {
            var code = text.charCodeAt(i);
            if (code < 0x80) bytes += 1;
            else if (code < 0x800) bytes += 2;
            else if (code >= 0xd800 && code < 0xdc00 && i + 1 < text.length && (text.charCodeAt(i + 1) & 0xfc00) === 0xdc00) { bytes += 4; i++; }
            else bytes += 3;
        }
        return bytes;
    }

    function instant(value) {
        var ms = typeof value === 'number' ? value * 1000 : Date.parse(value);
        return isNaN(ms) ? null : ms;
    }

    function iso(ms) { return new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z'); }

    function fmt(ms, options, tz) { return UI.formatter(options, tz || S.tz).format(new Date(ms)); }

    function fmtTime(ms, tz) {
        return fmt(ms, { hour: 'numeric', minute: '2-digit', hourCycle: S.h12 ? 'h12' : 'h23' }, tz);
    }

    function longDate(ms, tz) { return fmt(ms, { weekday: 'long', day: 'numeric', month: 'long' }, tz); }
    function shortDate(ms, tz) { return fmt(ms, { weekday: 'short', day: 'numeric', month: 'short' }, tz); }
    function fullDate(ms, tz) { return fmt(ms, { day: 'numeric', month: 'long', year: 'numeric' }, tz); }

    function whenLong(ms, tz) { return t('common_date_time', { date: longDate(ms, tz), time: fmtTime(ms, tz) }); }
    function whenShort(ms, tz) { return t('common_date_time', { date: shortDate(ms, tz), time: fmtTime(ms, tz) }); }
    function timeRange(start, end, tz) { return t('common_time_range', { start: fmtTime(start, tz), end: fmtTime(end, tz) }); }

    function durationText(minutes) {
        var m = num(minutes);
        if (m >= 60 && m % 60 === 0) return tn('common_hours', m / 60);
        if (m > 60) return t('common_hours_minutes', { h: Math.floor(m / 60), m: m % 60 });
        return tn('common_minutes', m);
    }

    function zoneName(tz) { return UI.zoneLabel(tz); }

    function localDay(ms, tz) {
        var w = UI.wall(ms, tz || S.tz);
        return { y: w.y, m: w.m, d: w.d };
    }

    function dayKey(day) { return day.y + '-' + pad(day.m) + '-' + pad(day.d); }

    function addDays(day, n) {
        var d = new Date(Date.UTC(day.y, day.m - 1, day.d + n));
        return { y: d.getUTCFullYear(), m: d.getUTCMonth() + 1, d: d.getUTCDate() };
    }

    function weekday(day) { return new Date(Date.UTC(day.y, day.m - 1, day.d)).getUTCDay(); }
    function dayStart(day, tz) { return UI.fromWall(day.y, day.m, day.d, 0, 0, tz || S.tz); }
    function dayNoon(day, tz) { return UI.fromWall(day.y, day.m, day.d, 12, 0, tz || S.tz); }
    function sameDay(a, b) { return a && b && a.y === b.y && a.m === b.m && a.d === b.d; }
    function cmpDay(a, b) { return (a.y - b.y) || (a.m - b.m) || (a.d - b.d); }
    function weekStartOf(day) { return addDays(day, -((weekday(day) - S.firstDay + 7) % 7)); }

    function parseLocalDate(text) {
        var m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(str(text));
        return m ? { y: +m[1], m: +m[2], d: +m[3] } : null;
    }

    function api(prefix) {
        var self = {
            post: function (name, body) {
                return UI.json(S.base + '/api/' + (prefix ? prefix + '/' : '') + name, body || {}).then(function (res) {
                    var data = obj(res.data);
                    syncClock(data.now);
                    if (res.ok && data === res.data) return data;
                    var fields = {};
                    arr(data.fields).forEach(function (f) {
                        var o = obj(f);
                        if (str(o.field)) fields[o.field] = str(o.reason) || 'format';
                    });
                    throw {
                        code: str(data.error) || (res.status === 429 ? 'rateLimited' : res.status === 404 ? 'notAvailable' : res.status ? 'serverError' : 'network'),
                        fields: fields,
                        retryAfter: num(data.retryAfter),
                        retryAt: Date.now() + Math.max(num(data.retryAfter) || 60, 1) * 1000,
                        attemptsLeft: num(data.attemptsLeft),
                        challenge: data.challenge ? obj(data.challenge) : null,
                        reason: str(data.reason),
                        data: data
                    };
                });
            },
            call: function (name, body, write) {
                var payload = body || {};
                var action = typeof write === 'string' ? write : name;
                var attempt = function (tries) {
                    return (write || tries ? takeSolution(action) : Promise.resolve(null)).then(function (solution) {
                        if (solution) payload.pow = solution;
                        return self.post(name, payload);
                    }).catch(function (err) {
                        if (err && err.code === 'captchaRequired' && err.challenge && tries < 2) {
                            solveInBackground(err.challenge, action);
                            return attempt(tries + 1);
                        }
                        throw err;
                    });
                };
                return attempt(0);
            }
        };
        return self;
    }

    var pow = { slots: {}, listeners: [], active: false };
    var POW_PROGRESS_MS = 500;
    var POW_ETA_MIN_MS = 2000;
    var POW_PROGRESS_CAP = 0.95;
    var POW_SLOW_MS = 5000;
    var powSlowSaid = false;

    function powState() {
        var state = 'idle';
        Object.keys(pow.slots).forEach(function (action) {
            var slot = pow.slots[action];
            if (slot.pending) state = 'solving';
            else if (slot.solution && state === 'idle') state = 'done';
        });
        return state;
    }

    function powChanged() { pow.listeners.forEach(function (fn) { fn(powState()); }); }

    function powProgress() {
        var best = null;
        Object.keys(pow.slots).forEach(function (action) {
            var progress = pow.slots[action].pending && pow.slots[action].progress;
            if (progress && (!best || progress.expected - progress.tried > best.expected - best.tried)) best = progress;
        });
        if (!best || best.expected / best.rate < POW_ETA_MIN_MS) return null;
        var fraction = best.tried / best.expected;
        return {
            fraction: Math.min(fraction, POW_PROGRESS_CAP),
            seconds: fraction < POW_PROGRESS_CAP ? Math.max(Math.ceil((best.expected - best.tried) / best.rate / 1000), 1) : 0
        };
    }

    function powEta(progress) {
        var seconds = progress.seconds;
        var minutes = seconds >= 90;
        var value = minutes ? Math.round(seconds / 60) : seconds > 10 ? Math.ceil(seconds / 5) * 5 : seconds;
        var time;
        try {
            time = new Intl.NumberFormat(UI.locale(), { style: 'unit', unit: minutes ? 'minute' : 'second', unitDisplay: 'long' }).format(value);
        } catch (e) {
            time = String(value);
        }
        return t('common_captcha_eta', { time: time });
    }

    function powProgressText(progress) {
        return !progress ? '' : progress.seconds ? powEta(progress) : t('common_captcha_longer');
    }

    function powSlowNotice() {
        if (powSlowSaid) return;
        powSlowSaid = true;
        announce(t('common_captcha_longer'));
    }

    function powTick() {
        var progress = powProgress();
        if (!progress) return;
        var text = powProgressText(progress);
        if (!progress.seconds) powSlowNotice();
        $$('progress.pow-bar').forEach(function (bar) {
            bar.hidden = false;
            bar.value = Math.round(progress.fraction * 100);
            bar.setAttribute('aria-valuetext', text);
        });
        $$('.pow-eta').forEach(function (eta) {
            eta.hidden = false;
            eta.textContent = text;
        });
    }

    function powBar() {
        var bar = h('progress', { 'class': 'pow-bar', max: '100', 'aria-label': t('book_captcha_running'), hidden: true, value: '0' });
        var progress = powProgress();
        if (progress) {
            bar.hidden = false;
            bar.value = Math.round(progress.fraction * 100);
            bar.setAttribute('aria-valuetext', powProgressText(progress));
        }
        return bar;
    }

    function powEtaText(cls) {
        var text = powProgressText(powProgress());
        var eta = h('span', { 'class': 'pow-eta' + (cls ? ' ' + cls : ''), 'aria-live': 'off', hidden: !text, text: text });
        if (!text) {
            setTimeout(function () {
                if (eta.isConnected && !eta.textContent.trim() && powState() === 'solving') {
                    eta.textContent = t('common_captcha_longer');
                    eta.hidden = false;
                    powSlowNotice();
                }
            }, POW_SLOW_MS);
        }
        return eta;
    }

    function powMeter(cls) {
        var bar = powBar();
        var eta = powEtaText(cls);
        bar.hidden = false;
        if (eta.hidden) {
            eta.hidden = false;
            eta.textContent = '\u00a0';
        }
        return h('div', { 'class': 'pow-row' }, [bar, eta]);
    }

    function solveInBackground(challenge, action) {
        if (!challenge || !str(challenge.challenge)) return;
        pow.active = true;
        var slot = pow.slots[action] = { solution: null, pending: null, progress: null };
        var shown = 0;
        powSlowSaid = false;
        slot.pending = UI.solveChallenge(challenge, function (progress) {
            if (pow.slots[action] !== slot) return false;
            slot.progress = progress;
            var at = Date.now();
            if (at - shown < POW_PROGRESS_MS) return true;
            shown = at;
            powTick();
            return true;
        }).then(function (solution) {
            if (pow.slots[action] === slot) { slot.solution = solution; slot.pending = null; powChanged(); }
        }, function () {
            if (pow.slots[action] === slot) { slot.pending = null; powChanged(); }
        });
        powChanged();
    }

    function prefetchChallenge(path, action, link) {
        if (!pow.active || !path || pow.slots[action]) return;
        UI.json(S.base + '/api/pow', { path: path, action: action, link: link || null }).then(function (res) {
            if (res.ok && res.data && !pow.slots[action]) solveInBackground(obj(res.data), action);
        });
    }

    function takeSolution(action) {
        var slot = pow.slots[action];
        if (!slot) return Promise.resolve(null);
        return (slot.pending || Promise.resolve()).then(function () {
            var current = pow.slots[action];
            if (current && current !== slot) return takeSolution(action);
            if (current === slot) delete pow.slots[action];
            return slot.solution || null;
        });
    }

    function q(params) {
        var parts = [];
        Object.keys(params).forEach(function (key) {
            if (params[key] != null && params[key] !== '') parts.push(encodeURIComponent(key) + '=' + encodeURIComponent(params[key]));
        });
        return parts.length ? '?' + parts.join('&') : '';
    }

    function seg(value) { return encodeURIComponent(str(value)); }

    function clearTimers() {
        S.timers.forEach(function (timer) { clearInterval(timer.id); });
        S.timers = [];
    }

    function startTimers() {
        var list = S.pendingTimers;
        S.pendingTimers = [];
        list.forEach(function (timer) {
            if (timer.stopped) return;
            timer.id = setInterval(timer.fn, timer.ms);
            S.timers.push(timer);
        });
    }

    function every(ms, fn, detached) {
        var timer = { id: 0, ms: ms, fn: fn, stopped: false };
        if (detached) {
            timer.id = setInterval(fn, ms);
        } else {
            if (!S.pendingTimers.length) Promise.resolve().then(startTimers);
            S.pendingTimers.push(timer);
        }
        return function () {
            timer.stopped = true;
            clearInterval(timer.id);
        };
    }

    function main() { return $('#view'); }

    var loadingTimer = 0;
    var viewTitle = '';

    function applyTitle() {
        var text = viewTitle || t(S.titleKey);
        var brandName = UI.withBrand('');
        document.title = brandName && text ? t('common_title_brand', { title: text, brand: brandName }) : text || brandName;
    }

    function setView(cls, kids, title) {
        clearTimeout(loadingTimer);
        loadingTimer = 0;
        var keep = S.keepPlace;
        S.keepPlace = false;
        clearTimers();
        if (!keep) {
            $$('dialog[open]').forEach(function (d) { d.close(); });
            $$('dialog.dlg').forEach(function (d) { d.remove(); });
        }
        liveRegion();
        var shell = $('#main');
        shell.className = S.shellClass + (cls ? ' ' + cls : '');
        var view = main();
        view.removeAttribute('aria-busy');
        view.inert = false;
        var x = window.scrollX;
        var y = window.scrollY;
        var scrolled = keep ? $$('[data-keep-scroll][id]', view).map(function (el) { return [el.id, el.scrollLeft, el.scrollTop]; }) : [];
        UI.clear(view);
        append(view, kids);
        viewTitle = title || '';
        applyTitle();
        if (keep) {
            scrolled.forEach(function (saved) {
                var el = document.getElementById(saved[0]);
                if (el) {
                    el.scrollLeft = saved[1];
                    el.scrollTop = saved[2];
                }
            });
            window.scrollTo(x, y);
            return;
        }
        var heading = $('h1', view);
        if (heading && S.focusHeading) {
            heading.setAttribute('tabindex', '-1');
            heading.focus({ preventScroll: true });
        }
        S.focusHeading = true;
        window.scrollTo(0, 0);
    }

    function inPlace(fn) {
        S.keepPlace = true;
        try {
            return fn();
        } finally {
            S.keepPlace = false;
        }
    }

    function link(href, attrs, kids) {
        var a = h('a', attrs, kids);
        a.href = href;
        if (href.charAt(0) === '/' && href.indexOf('//') !== 0) {
            a.addEventListener('click', function (e) {
                if (e.defaultPrevented || e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
                e.preventDefault();
                navigate(href);
            });
        }
        return a;
    }

    function navigate(href, replace) {
        if (replace) history.replaceState(null, '', href); else history.pushState(null, '', href);
        S.router();
    }

    function brandHome() { return S.home ? S.base + S.home : null; }

    function brandLogo(cls) {
        var brand = obj(S.brand);
        var name = str(brand.displayName);
        var home = brandHome();
        var holder = home
            ? link(home, { 'class': cls, id: 'brand-home', 'aria-label': t('common_home', { name: name || 'Stalwart' }) })
            : h('span', { 'class': cls });
        if (brand.logo || brand.logoDark) {
            UI.renderBrandLogo(holder, brand, S.base);
        } else if (name) {
            holder.appendChild(h('span', { text: name }));
        } else {
            holder.innerHTML = UI.LOGO;
        }
        return holder;
    }

    function langSelect(cls) {
        var select = h('select', { 'class': cls, id: 'lang-select', 'aria-label': t('common_language') },
            UI.locales.map(function (tag) {
                return h('option', { value: tag, text: UI.languageName(tag) });
            }));
        select.value = UI.locale();
        select.addEventListener('change', function () {
            var refocus = function () {
                var next = document.getElementById('lang-select');
                if (next && (!document.activeElement || document.activeElement === document.body)) next.focus();
            };
            UI.switchLocale(select.value).then(function (found) {
                if (!found) return;
                renderChrome();
                if (S.rerender) {
                    inPlace(S.rerender);
                } else {
                    viewTitle = '';
                    applyTitle();
                }
                refocus();
                if (brandFetch) refreshBrand().then(refocus);
            });
        });
        return select;
    }

    function legalNav() {
        var brand = obj(S.brand);
        var nav = h('nav', { 'aria-label': t('common_legal') });
        arr(brand.links).forEach(function (item) {
            var href = safeUrl(item && item.url);
            if (href) nav.appendChild(h('a', { href: href, target: '_blank', rel: 'noopener noreferrer', text: str(item.label) || t('brand_link_' + item.kind) }));
        });
        if (str(brand.cookieNotice)) {
            nav.appendChild(h('a', { href: '#', id: 'cookie-open', text: t('common_cookie_settings'), onclick: function (e) {
                e.preventDefault();
                UI.writeStore(function (state) { delete state.cookieNotice; });
                renderCookie();
            } }));
        }
        return nav;
    }

    function poweredLink() {
        var brand = obj(S.brand);
        if (brand.hidePoweredBy) return null;
        var powered = h('a', { 'class': 'powered', href: 'https://stalw.art', target: '_blank', rel: 'noopener noreferrer' });
        UI.renderPoweredBy(powered, t('brand_powered_by'));
        return powered;
    }

    var toggleNode = null;

    function themeToggle() {
        return toggleNode || (toggleNode = document.getElementById('theme-toggle'));
    }

    function brandControls() {
        var lang = h('label', { 'class': 'bb-lang row nowrap small dim-text' }, [
            icon('globe', 'sm'), h('span', { 'class': 'sr-only', text: t('common_language') }), langSelect('select bare lang-select')
        ]);
        return h('div', { 'class': 'bb-controls row nowrap' }, [lang, accountControl(), themeToggle()]);
    }

    function renderBrandbar() {
        var header = $('#brandbar');
        var toggle = themeToggle();
        UI.clear(header);
        header.classList.remove('pending');
        append(header, [brandLogo('tenant-logo logo-wrap'), brandControls()]);
        if (toggle && !toggle.isConnected) header.appendChild(toggle);
    }

    function pendingBrandbar() {
        var header = $('#brandbar');
        if (!header || brandShown) return;
        var toggle = themeToggle();
        UI.clear(header);
        header.classList.add('pending');
        append(header, [h('span', { 'class': 'skel bb-logo-skel', 'aria-hidden': 'true' }), h('div', { 'class': 'bb-controls row nowrap' }, toggle)]);
    }

    function identityOf(who) {
        var o = obj(who);
        return { name: str(o.name), email: str(o.email) };
    }

    function setSignedIn(who) {
        var value = !!who && !!UI.bearer();
        var next = value ? identityOf(who) : null;
        var prev = S.identity;
        var same = S.signedIn === value && (!next || (prev && prev.name === next.name && prev.email === next.email));
        S.identity = next;
        if (same) return;
        S.signedIn = value;
        renderChrome();
    }

    function signOutButton() {
        if (!S.signedIn || !UI.bearer()) return null;
        return h('button', { type: 'button', 'class': 'btn ghost sm auto', id: 'sign-out', onclick: function () { UI.signOut(); location.reload(); } }, [icon('logout'), h('span', { 'class': 'bb-text', text: t('common_sign_out') })]);
    }

    function accountControl() {
        var out = signOutButton();
        if (out) {
            var who = S.identity ? S.identity.name || S.identity.email : '';
            return h('div', { 'class': 'bb-account row nowrap' }, [
                who ? h('span', { 'class': 'bb-who small', id: 'account-name', title: S.identity.email || who }, [icon('user', 'sm'), h('span', { 'class': 'bb-text', text: who })]) : null,
                out
            ]);
        }
        if (!S.signIn) return null;
        return h('button', { type: 'button', 'class': 'btn ghost sm auto', id: 'brand-signin', onclick: function () { S.signIn(); } }, [icon('user'), h('span', { 'class': 'bb-text', text: t('common_sign_in') })]);
    }

    function filledHint() {
        return h('p', { 'class': 'tiny muted-text filled-hint', id: 'filled-hint' }, [icon('user', 'sm'), t('common_filled_from_account')]);
    }

    function renderFooter() {
        var footer = $('#foot');
        UI.clear(footer);
        var brand = obj(S.brand);
        var nav = legalNav();
        if (str(brand.footerText)) footer.appendChild(h('p', { 'class': 'tiny', text: brand.footerText }));
        if (nav.firstChild) footer.appendChild(nav);
        append(footer, poweredLink());
    }

    var cookieDismissed = false;

    function renderCookie() {
        var text = str(obj(S.brand).cookieNotice);
        var old = $('.cookie');
        if (old) old.remove();
        if (!text) return;
        var key = UI.textHash(text);
        var stored = UI.readStore();
        if (stored && stored.state && stored.state.cookieNotice === key) return;
        if (cookieDismissed) {
            UI.writeStore(function (state) { state.cookieNotice = key; });
            return;
        }
        var box = h('div', { 'class': 'cookie', role: 'region', 'aria-label': t('common_cookie_notice') }, [
            h('div', { 'class': 'row nowrap' }, [icon('cookie'), h('b', { text: t('common_cookie_notice') })]),
            h('p', { 'class': 'muted-text', text: text }),
            h('div', { 'class': 'row' }, h('button', { type: 'button', 'class': 'btn sm auto', id: 'cookie-ok', text: t('common_ok'), onclick: function () {
                UI.writeStore(function (state) { state.cookieNotice = key; });
                cookieDismissed = true;
                box.remove();
            } }))
        ]);
        document.body.appendChild(box);
    }

    function renderChrome() {
        if (!brandShown) return;
        if (S.chrome) {
            S.chrome();
        } else {
            renderBrandbar();
            renderFooter();
        }
        renderCookie();
        UI.translateTree(document);
    }

    var brandFetch = null;
    var brandShown = false;
    var brandLang = null;
    var brandSeq = 0;

    function showBrand(brand) {
        brandShown = true;
        S.brand = brand && typeof brand === 'object' ? brand : null;
        UI.applyBrand(S.brand || {}, S.base);
        renderChrome();
        applyTitle();
    }

    function setBrand(brand, fetch) {
        brandSeq++;
        brandFetch = fetch || null;
        brandLang = UI.locale();
        showBrand(brand);
    }

    function refreshBrand() {
        var seq = ++brandSeq;
        brandLang = UI.locale();
        return brandFetch(brandLang).then(function (brand) {
            if (seq === brandSeq) showBrand(brand);
        }, function () { });
    }

    function fetchHostBrand(lang) {
        return UI.fetchBrand(S.base + '/branding' + q({ lang: lang }));
    }

    function hostBrand() {
        if (brandFetch === fetchHostBrand && brandLang === UI.locale()) return Promise.resolve();
        brandFetch = fetchHostBrand;
        return refreshBrand();
    }

    function brandCall(client, name, body) {
        return function (lang) {
            var payload = { lang: lang };
            Object.keys(body).forEach(function (key) { payload[key] = body[key]; });
            return client.post(name, payload).then(function (data) { return data.brand; });
        };
    }

    function loading(cls, kids) {
        clearTimeout(loadingTimer);
        clearTimers();
        if (!S.keepPlace) $$('dialog[open]').forEach(function (d) { d.close(); });
        var view = main();
        view.setAttribute('aria-busy', 'true');
        view.inert = true;
        S.focusHeading = false;
        loadingTimer = setTimeout(function () { showLoading(cls, kids); }, 300);
    }

    function showLoading(cls, kids) {
        pendingBrandbar();
        var bare = kids && kids.nodeType === 1;
        var body = bare ? kids : h('div', { 'class': 'tile col gap-lg' }, kids || [
            h('div', { 'class': 'row nowrap' }, [h('span', { 'class': 'skel', style: 'width:4.5rem;height:4.5rem' }),
                h('div', { 'class': 'col', style: 'flex:1' }, [h('span', { 'class': 'skel', style: 'height:18px;width:40%' }), h('span', { 'class': 'skel', style: 'height:12px;width:60%' })])]),
            h('span', { 'class': 'skel', style: 'height:56px;border-radius:16px' }),
            h('span', { 'class': 'skel', style: 'height:56px;border-radius:16px' })
        ]);
        body.setAttribute('aria-busy', 'true');
        body.setAttribute('aria-label', t('common_loading'));
        setView(cls, body);
        S.focusHeading = false;
    }

    function retryCountdown(at) {
        var retry = h('p', { 'class': 'tiny dim-text tabnum', id: 'retry-in' });
        var until = at || Date.now() + 60000;
        var tick = function () {
            var left = Math.max(0, Math.round((until - Date.now()) / 1000));
            retry.textContent = t('common_retry_in', { time: clock(left) });
        };
        tick();
        every(1000, tick);
        return retry;
    }

    function otpInputs(onComplete) {
        var group = h('div', { 'class': 'otp', role: 'group', id: 'otp', 'aria-label': t('common_code_label') });
        var inputs = [];
        for (var i = 0; i < 6; i++) {
            inputs.push(h('input', { inputmode: 'numeric', autocomplete: i === 0 ? 'one-time-code' : 'off', maxlength: i === 0 ? '6' : '1', 'aria-label': t('common_digit', { n: i + 1 }), 'data-digit': i }));
        }
        function value() { return inputs.map(function (x) { return x.value; }).join(''); }
        function spread(text, from) {
            var digits = text.replace(/\D/g, '');
            for (var j = from; j < 6 && digits; j++) {
                inputs[j].value = digits.charAt(0);
                digits = digits.slice(1);
            }
        }
        inputs.forEach(function (inp, i) {
            inp.addEventListener('input', function () {
                var digits = inp.value.replace(/\D/g, '');
                inp.value = '';
                if (digits.length > 1) {
                    spread(digits, i);
                } else {
                    inp.value = digits;
                }
                var next = inputs.filter(function (x) { return !x.value; })[0];
                if (next && digits) next.focus();
                if (value().length === 6) onComplete(value());
            });
            inp.addEventListener('keydown', function (e) {
                if (e.key === 'Backspace' && !inp.value && inputs[i - 1]) inputs[i - 1].focus();
            });
            inp.addEventListener('paste', function (e) {
                var text = (e.clipboardData && e.clipboardData.getData('text')) || '';
                if (!/\d/.test(text)) return;
                e.preventDefault();
                spread(text, 0);
                if (value().length === 6) onComplete(value());
            });
            group.appendChild(inp);
        });
        function focus() {
            var next = inputs.filter(function (x) { return !x.value; })[0] || inputs[5];
            next.focus();
            next.select();
        }
        return { el: group, value: value, focus: focus, clear: function () { inputs.forEach(function (x) { x.value = ''; }); setTimeout(focus, 0); } };
    }

    function icsText(value) {
        return str(value).replace(/\\/g, '\\\\').replace(/;/g, '\\;').replace(/,/g, '\\,').replace(/\r\n|\r|\n/g, '\\n').replace(/[\u0000-\u001f\u007f]/g, '');
    }

    function icsFold(line) {
        var out = '';
        var bytes = 0;
        for (var i = 0; i < line.length; i++) {
            var code = line.charCodeAt(i);
            var ch = line.charAt(i);
            var size = code < 0x80 ? 1 : code < 0x800 ? 2 : 3;
            if (code >= 0xd800 && code <= 0xdbff && i + 1 < line.length) { ch += line.charAt(++i); size = 4; }
            if (bytes + size > 75) { out += '\r\n '; bytes = 1; }
            out += ch;
            bytes += size;
        }
        return out;
    }

    function icsDate(ms) { return iso(ms).replace(/[-:]/g, ''); }

    function icsDay(day, plus) { return dayKey(addDays(day, plus)).replace(/-/g, ''); }

    function icsUrl(value) {
        if (typeof value !== 'string' || /[\u0000-\u0020\u007f]/.test(value)) return '';
        try {
            var url = new URL(value);
            return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : '';
        } catch (e) {
            return '';
        }
    }

    function icsLink(ev, attrs, kids) {
        var a = h('a', attrs, kids);
        a.download = ev.file;
        a.href = '#';
        a.addEventListener('click', function () {
            if (a.getAttribute('href') !== '#') return;
            var lines = ['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//Stalwart//Scheduling//EN', 'METHOD:PUBLISH', 'BEGIN:VEVENT',
                'UID:' + icsText(ev.uid), 'DTSTAMP:' + icsDate(now()),
                ev.day ? 'DTSTART;VALUE=DATE:' + icsDay(ev.day, 0) : 'DTSTART:' + icsDate(ev.start),
                ev.day ? 'DTEND;VALUE=DATE:' + icsDay(ev.day, 1) : 'DTEND:' + icsDate(ev.end), 'SUMMARY:' + icsText(ev.title)];
            if (ev.where) lines.push('LOCATION:' + icsText(ev.where));
            var url = icsUrl(ev.url);
            if (url) lines.push('URL:' + url, 'DESCRIPTION:' + icsText(url));
            lines.push('END:VEVENT', 'END:VCALENDAR');
            a.href = URL.createObjectURL(new Blob([lines.map(icsFold).join('\r\n') + '\r\n'], { type: 'text/calendar;charset=utf-8' }));
        });
        return a;
    }

    function calendarMenu(ev) {
        var details = ev.url || '';
        var items = [];
        if (ev.start && ev.end) {
            items.push(icsLink(ev, { id: 'ics' }, [icon('download'), t('common_download_ics')]));
            items.push(h('a', { target: '_blank', rel: 'noopener noreferrer', id: 'gcal', href: 'https://calendar.google.com/calendar/render' + q({ action: 'TEMPLATE', text: ev.title, dates: ev.day ? icsDay(ev.day, 0) + '/' + icsDay(ev.day, 1) : icsDate(ev.start) + '/' + icsDate(ev.end), details: details, location: ev.where }) }, [icon('calendar-plus'), 'Google Calendar']));
            items.push(h('a', { target: '_blank', rel: 'noopener noreferrer', id: 'outlook', href: 'https://outlook.live.com/calendar/0/deeplink/compose' + q({ path: '/calendar/action/compose', rru: 'addevent', subject: ev.title, startdt: ev.day ? dayKey(ev.day) : iso(ev.start), enddt: ev.day ? dayKey(addDays(ev.day, 1)) : iso(ev.end), allday: ev.day ? 'true' : null, body: details, location: ev.where }) }, [icon('calendar-plus'), 'Outlook']));
            items.push(icsLink(ev, {}, [icon('calendar-plus'), t('common_apple_others')]));
        }
        return h('details', { 'class': 'pop', id: 'add-calendar' }, [
            h('summary', { 'class': 'btn secondary sm auto', style: 'text-decoration:none;color:var(--foreground)' }, [icon('calendar-plus'), t('common_add_to_calendar')]),
            h('div', { 'class': 'pop-body pop-menu' }, items)
        ]);
    }

    function addIcons(extra) {
        Object.keys(extra).forEach(function (name) { ICONS[name] = extra[name]; });
    }

    var EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

    function signInForm(prefill, onCancel) {
        var input = h('input', { 'class': 'input', id: 'signin-email', type: 'email', autocomplete: 'email', maxlength: '254', required: true, value: prefill || UI.signInEmail(), 'aria-describedby': 'signin-alert' });
        var alert = h('div', { 'class': 'alert', role: 'alert', id: 'signin-alert', hidden: true }, [icon('alert'), h('span', { 'class': 'grow' })]);
        var submit = h('button', { type: 'submit', 'class': 'btn sm auto', id: 'signin-continue', text: t('common_signin_continue') });
        function show(text) {
            alert.lastChild.textContent = text;
            alert.hidden = false;
        }
        var form = h('form', { id: 'signin-form', novalidate: true, style: 'display:flex;flex-direction:column;gap:1rem' }, [
            h('p', { 'class': 'small', text: t('common_signin_text') }),
            h('div', { 'class': 'field' }, [h('label', { 'class': 'label', 'for': 'signin-email', text: t('common_signin_email') }), input]),
            alert,
            h('div', { 'class': 'row', style: 'justify-content:flex-end;gap:.5rem' }, [
                h('button', { type: 'button', 'class': 'btn ghost sm auto', id: 'signin-cancel', text: t('common_cancel'), onclick: onCancel }),
                submit
            ])
        ]);
        form.addEventListener('submit', function (e) {
            e.preventDefault();
            var email = input.value.trim();
            if (!EMAIL.test(email)) {
                input.setAttribute('aria-invalid', 'true');
                show(t('common_signin_invalid'));
                input.focus();
                return;
            }
            input.removeAttribute('aria-invalid');
            submit.disabled = true;
            alert.hidden = true;
            UI.signIn(S.base, email, function () { return form.isConnected; }).catch(function (err) {
                submit.disabled = false;
                var code = err && err.code;
                if (code === 'invalid') input.setAttribute('aria-invalid', 'true');
                show(t(code === 'notAvailable' || code === 'unsupported' ? 'common_signin_unavailable' : code === 'invalid' ? 'common_signin_invalid' : code === 'rateLimited' ? 'common_signin_wait' : 'common_err_server'));
            });
        });
        return { el: form, input: input };
    }

    window.addEventListener(UI.SIGNOUT_EVENT, function () {
        S.signedIn = false;
        renderChrome();
        if (S.rerender) S.rerender();
    });

    document.addEventListener('click', function (e) {
        var target = e.target;
        if (target.closest('a.skip, a.skip-link')) {
            e.preventDefault();
            var heading = $('h1, h2', main());
            if (heading) {
                if (!heading.hasAttribute('tabindex')) heading.setAttribute('tabindex', '-1');
                heading.focus();
            }
            return;
        }
        $$('details.pop[open]').forEach(function (d) { if (!d.contains(target)) d.open = false; });
    });

    document.addEventListener('keydown', function (e) {
        if (e.key !== 'Escape') return;
        var open = $$('details.pop[open]');
        if (!open.length) return;
        e.preventDefault();
        e.stopPropagation();
        var within = open.filter(function (d) { return d.contains(document.activeElement); }).pop();
        open.forEach(function (d) { d.open = false; });
        if (within) $('summary', within).focus();
    }, true);

    window.V = {
        S: S, pow: pow, addIcons: addIcons, injectSprite: injectSprite, icon: icon, h: h, append: append, rich: rich, $: $, $$: $$,
        str: str, num: num, arr: arr, obj: obj, safeUrl: safeUrl, safeImage: safeImage, initials: initials, hueClass: hueClass,
        avatar: avatar, avatars: avatars, toast: toast, announce: announce, pad: pad, clock: clock, now: now, syncClock: syncClock, sec: sec, utf8Length: utf8Length, instant: instant, iso: iso,
        fmt: fmt, fmtTime: fmtTime, longDate: longDate, shortDate: shortDate, fullDate: fullDate, whenLong: whenLong, whenShort: whenShort,
        timeRange: timeRange, durationText: durationText, zoneName: zoneName, localDay: localDay, dayKey: dayKey, addDays: addDays,
        weekday: weekday, dayStart: dayStart, dayNoon: dayNoon, sameDay: sameDay, cmpDay: cmpDay, weekStartOf: weekStartOf,
        parseLocalDate: parseLocalDate, api: api, powState: powState, powBar: powBar, powEtaText: powEtaText, powMeter: powMeter, solveInBackground: solveInBackground,
        prefetchChallenge: prefetchChallenge, takeSolution: takeSolution, q: q, seg: seg, clearTimers: clearTimers, every: every,
        setView: setView, inPlace: inPlace, link: link, brandLogo: brandLogo, langSelect: langSelect, themeToggle: themeToggle, brandControls: brandControls, renderBrandbar: renderBrandbar, accountControl: accountControl, filledHint: filledHint, legalNav: legalNav, poweredLink: poweredLink, navigate: navigate, renderChrome: renderChrome, renderCookie: renderCookie, setBrand: setBrand, hostBrand: hostBrand, brandCall: brandCall,
        loading: loading, retryCountdown: retryCountdown, signInForm: signInForm, signOutButton: signOutButton, setSignedIn: setSignedIn, otpInputs: otpInputs, icsDate: icsDate, icsLink: icsLink, calendarMenu: calendarMenu
    };
})();
