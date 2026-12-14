(function () {
    'use strict';

    var UI = window.UI;
    var V = window.V;
    var S = V.S;
    var h = V.h;
    var icon = V.icon;
    var str = V.str;
    var num = V.num;
    var obj = V.obj;
    var arr = V.arr;
    var t = UI.t;
    var tn = UI.tn;

    var PARTSTATS = ['accepted', 'tentative', 'declined'];
    var CHOICES = { accepted: ['check', 'rsvp_yes'], tentative: ['question', 'rsvp_maybe'], declined: ['x', 'rsvp_no'] };
    var FREQS = ['SECONDLY', 'MINUTELY', 'HOURLY', 'DAILY', 'WEEKLY', 'MONTHLY', 'YEARLY'];
    var RRULE_PARTS = ['FREQ', 'INTERVAL', 'COUNT', 'UNTIL', 'WKST', 'BYDAY', 'BYHOUR', 'BYMINUTE', 'BYSECOND', 'BYMONTHDAY', 'BYMONTH', 'BYYEARDAY', 'BYWEEKNO', 'BYSETPOS'];
    var BYDAY = /^([+-]?)(\d{0,2})(MO|TU|WE|TH|FR|SA|SU)$/;
    var SIGNED = /^[+-]?\d{1,3}$/;
    var WEEKDAYS = ['MO', 'TU', 'WE', 'TH', 'FR', 'SA', 'SU'];
    var ERRORS = { notAvailable: 'alert', expired: 'hourglass', rateLimited: 'timer' };
    var TOKEN = /^[A-Za-z0-9._-]+$/;
    var NOTE_LIMIT = 512;
    var PEOPLE_SHOWN = 5;
    var DAY = 86400000;
    var DATE = { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' };

    V.addIcons({ question: '<circle cx="12" cy="12" r="10"/><path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/>' });

    var API = V.api('');
    var R = { token: '', preset: '', data: null, error: null, selected: '', current: '', note: '', recorded: false, inFlight: false, alert: '', people: false, desc: false };

    function isPartStat(value) { return PARTSTATS.indexOf(value) !== -1; }

    function fmt(ms, options, tz) { return UI.formatter(options, tz).format(new Date(ms)); }

    function whenText(data, tz) {
        var start = num(data.start) * 1000;
        var end = Math.max(num(data.end) * 1000, start);
        if (!start) return '';
        if (data.allDay) {
            var first = fmt(start, DATE, 'UTC');
            var last = fmt(Math.max(start, end - DAY), DATE, 'UTC');
            return first === last ? t('rsvp_all_day', { date: first }) : t('rsvp_all_day_range', { start: first, end: last });
        }
        var time = { hour: 'numeric', minute: '2-digit', hourCycle: S.h12 ? 'h12' : 'h23' };
        var when = fmt(start, DATE, tz) === fmt(end, DATE, tz)
            ? t('rsvp_same_day', { date: fmt(start, DATE, tz), start: fmt(start, time, tz), end: fmt(end, time, tz) })
            : t('rsvp_span', { start: t('common_date_time', { date: fmt(start, DATE, tz), time: fmt(start, time, tz) }), end: t('common_date_time', { date: fmt(end, DATE, tz), time: fmt(end, time, tz) }) });
        return t('rsvp_in_zone', { when: when, zone: UI.zoneLabel(tz, start) });
    }

    function weekdayName(code) {
        var at = WEEKDAYS.indexOf(code);
        return at < 0 ? '' : fmt(Date.UTC(2024, 0, 1 + at, 12), { weekday: 'long' }, 'UTC');
    }

    function untilDate(value, tz) {
        var m = /^(\d{4})(\d{2})(\d{2})(?:T(\d{2})(\d{2})(\d{2})(Z?))?/.exec(value);
        if (!m) return '';
        var utc = m[7] === 'Z';
        var at = utc ? Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]) : Date.UTC(+m[1], +m[2] - 1, +m[3], 12);
        return fmt(at, { day: 'numeric', month: 'long', year: 'numeric' }, utc ? tz : 'UTC');
    }

    var pluralRules = {};

    function plural(key, n, type) {
        var text = t(key);
        if (text.indexOf('=') === -1) return text;
        var id = UI.locale() + '|' + type;
        var rules = pluralRules[id] || (pluralRules[id] = new Intl.PluralRules(UI.locale(), { type: type }));
        var forms = {};
        text.split(';').forEach(function (segment) {
            var at = segment.indexOf('=');
            if (at > 0) forms[segment.slice(0, at)] = segment.slice(at + 1);
        });
        return forms[rules.select(n)] || forms.other || text;
    }

    function withNumber(template, n) {
        return template.split('$n').join(UI.formatNumber(n));
    }

    function slot(template, name, value) {
        return template.split(name).join(value);
    }

    function fromEnd(value, negative) {
        return negative ? slot(t('rrule_from_end'), '$ordinal', value) : value;
    }

    function ordinal(n) {
        return withNumber(plural('rrule_ordinal', n, 'ordinal'), n);
    }

    function signedOrdinal(value) {
        var n = parseInt(value, 10);
        return fromEnd(ordinal(Math.abs(n)), n < 0);
    }

    function counted(value, key) {
        var n = parseInt(value, 10);
        return fromEnd(withNumber(t(key), Math.abs(n)), n < 0);
    }

    function dayText(value) {
        var m = BYDAY.exec(value);
        var name = weekdayName(m[3]);
        var n = parseInt(m[2], 10) || 0;
        if (!n) return name;
        return fromEnd(slot(slot(t('rrule_nth_weekday'), '$ordinal', ordinal(n)), '$weekday', name), m[1] === '-');
    }

    function monthName(value) {
        return fmt(Date.UTC(2024, parseInt(value, 10) - 1, 1, 12), { month: 'long' }, 'UTC');
    }

    function joinList(items) {
        if (items.length < 2) return items.join('');
        var f = UI.listFormat('conjunction');
        if (f) return f.format(items);
        var tpl = t('rrule_and');
        return slot(slot(tpl, '$a', items.slice(0, -1).join(', ')), '$b', items[items.length - 1]);
    }

    function clause(key, items) {
        return slot(t(key), '$list', joinList(items));
    }

    function listOf(value, valid, render) {
        var items = value.split(',');
        return items.every(function (x) { return valid(x); }) ? items.map(render) : null;
    }

    function inRange(lo, hi) {
        return function (x) {
            if (!SIGNED.test(x)) return false;
            var n = Math.abs(parseInt(x, 10));
            return n >= lo && n <= hi && (lo > 0 || x.charAt(0) !== '-');
        };
    }

    function repeatText(rrule, tz) {
        if (!rrule) return '';
        var parts = {};
        var valid = str(rrule).split(';').filter(Boolean).every(function (segment) {
            var at = segment.indexOf('=');
            var key = segment.slice(0, at).toUpperCase();
            if (at <= 0 || RRULE_PARTS.indexOf(key) === -1 || parts[key] != null) return false;
            parts[key] = segment.slice(at + 1).toUpperCase();
            return true;
        });
        if (!valid || FREQS.indexOf(parts.FREQ) === -1) return t('rsvp_repeat_other');
        var interval = Math.max(parseInt(parts.INTERVAL, 10) || 1, 1);
        var out = [withNumber(plural('rrule_' + parts.FREQ.toLowerCase(), interval, 'cardinal'), interval)];
        var times = null;
        if (parts.BYSECOND) return t('rsvp_repeat_other');
        if (parts.BYHOUR || parts.BYMINUTE) {
            var hours = parts.BYHOUR ? listOf(parts.BYHOUR, inRange(0, 23), Number) : [0];
            var minutes = parts.BYMINUTE ? listOf(parts.BYMINUTE, inRange(0, 59), Number) : [0];
            if (!hours || !minutes) return t('rsvp_repeat_other');
            times = [];
            var clockOpts = { hour: 'numeric', minute: '2-digit', hourCycle: S.h12 ? 'h12' : 'h23' };
            hours.forEach(function (hh) { minutes.forEach(function (mm) { times.push(fmt(Date.UTC(2024, 0, 1, hh, mm), clockOpts, 'UTC')); }); });
        }
        var specs = [
            ['BYDAY', 'rrule_on', function (x) { return BYDAY.test(x); }, dayText],
            ['AT'],
            ['BYMONTHDAY', 'rrule_on_the', inRange(1, 31), signedOrdinal],
            ['BYMONTH', 'rrule_in', function (x) { return /^\d{1,2}$/.test(x) && +x >= 1 && +x <= 12; }, monthName],
            ['BYYEARDAY', 'rrule_on', inRange(1, 366), function (x) { return counted(x, 'rrule_year_day'); }],
            ['BYWEEKNO', 'rrule_in', inRange(1, 53), function (x) { return counted(x, 'rrule_week_no'); }],
            ['BYSETPOS', 'rrule_setpos', inRange(1, 366), signedOrdinal]
        ];
        for (var i = 0; i < specs.length; i++) {
            var spec = specs[i];
            if (spec[0] === 'AT') {
                if (times) out.push(clause('rrule_at', times));
                continue;
            }
            if (!parts[spec[0]]) continue;
            var items = listOf(parts[spec[0]], spec[2], spec[3]);
            if (!items) return t('rsvp_repeat_other');
            out.push(clause(spec[1], items));
        }
        var rule = out.reduce(function (a, b) { return t('common_two_sentences', { a: a, b: b }); });
        var count = parseInt(parts.COUNT, 10);
        if (count > 0) return tn('rsvp_repeat_count', count, { rule: rule });
        var until = parts.UNTIL ? untilDate(parts.UNTIL, tz) : '';
        return until ? t('rsvp_repeat_until', { rule: rule, date: until }) : rule;
    }

    function refocus(selector) {
        var el = V.$(selector);
        if (el) el.focus();
    }

    function render() {
        S.rerender = render;
        if (R.error) return errorView(R.error);
        if (!R.data) return V.loading('narrow');
        eventView();
    }

    function update() {
        V.inPlace(render);
    }

    function errorView(err) {
        var code = ERRORS[err.code] ? err.code : '';
        var title = code ? t('rsvp_err_' + code + '_title') : t('rsvp_err_title');
        var body = [h('p', { text: code ? t('rsvp_err_' + code + '_text') : t('rsvp_err_server') })];
        if (code === 'rateLimited') body.push(V.retryCountdown(err.retryAt));
        if (!code || code === 'rateLimited') {
            body.push(h('div', { 'class': 'row', style: 'justify-content:center' }, h('button', { type: 'button', 'class': 'btn secondary sm auto', id: 'status-retry', text: t('common_try_again'), onclick: function (e) { e.currentTarget.disabled = true; load(); } })));
        }
        V.setView('narrow', h('section', { 'class': 'tile state-card', 'data-status': code || 'serverError', 'aria-labelledby': 'error-title' },
            h('div', { 'class': 'outcome' }, [
                h('span', { 'class': 'badge neutral' }, icon(ERRORS[code] || 'alert', 'lg')),
                h('h1', { 'class': 'h2', id: 'error-title', tabindex: '-1', text: title })
            ].concat(body))), title);
        refocus('#error-title');
    }

    function fact(name, kids, id) {
        return h('div', { 'class': 'fact', id: id }, [h('span', { 'class': 'fact-icon' }, icon(name)), h('div', {}, kids)]);
    }

    function facts(data) {
        var list = h('div', { 'class': 'facts grid boxed', id: 'meta' });
        var when = whenText(data, S.tz);
        var eventTz = str(data.timeZone);
        var eventWhen = when && !data.allDay && eventTz !== S.tz && UI.validZone(eventTz) ? whenText(data, eventTz) : '';
        var repeat = repeatText(data.rrule, UI.validZone(eventTz) ? eventTz : S.tz);
        var conference = obj(data.conference);
        var href = V.safeUrl(str(conference.url));
        var label = str(conference.value) || href || '';
        if (when) list.appendChild(fact('calendar', [when, eventWhen ? h('span', { 'class': 'tiny dim-text', id: 'when-event-zone', style: 'display:block', text: eventWhen }) : null], 'row-when'));
        if (repeat) list.appendChild(fact('refresh', repeat, 'row-repeat'));
        if (str(data.location)) list.appendChild(fact('pin', h('span', { dir: 'auto', text: data.location }), 'row-where'));
        if (label) {
            list.appendChild(fact('video', href ? h('a', { id: 'conference', href: href, target: '_blank', rel: 'noreferrer noopener', text: label }) : h('span', { id: 'conference', text: label }), 'row-conference'));
        }
        return list.firstChild ? list : null;
    }

    function description(data) {
        var text = str(data.description);
        if (!text) return null;
        var body = h('div', { 'class': 'rsvp-desc' + (R.desc ? '' : ' clamped'), id: 'desc', dir: 'auto', text: text });
        var toggle = h('button', { type: 'button', 'class': 'linkish', id: 'desc-toggle', 'aria-expanded': String(R.desc), 'aria-controls': 'desc', hidden: true, text: t(R.desc ? 'rsvp_show_less' : 'rsvp_show_more'), onclick: function () {
            R.desc = !R.desc;
            update();
            window.requestAnimationFrame(function () { refocus('#desc-toggle'); });
        } });
        if (!R.desc) {
            window.requestAnimationFrame(function () {
                if (body.scrollHeight - body.clientHeight > 4) toggle.hidden = false;
            });
        } else {
            toggle.hidden = false;
        }
        return h('div', { 'class': 'section', id: 'section-desc' }, [h('h2', { 'class': 'section-title', id: 'desc-title', text: t('rsvp_description') }), body, toggle]);
    }

    function people(data) {
        var list = data.attendees;
        if (!list.length) return null;
        var mine = str(data.attendee.email).toLowerCase();
        var rows = list.slice(0, R.people ? list.length : PEOPLE_SHOWN).map(function (p) {
            var tags = [];
            if (p.isOrganizer) tags.push(t('rsvp_organizer'));
            if (mine && str(p.email).toLowerCase() === mine) tags.push(t('rsvp_you'));
            var partstat = str(p.partstat).toLowerCase();
            var known = isPartStat(partstat);
            var status = t(known ? 'rsvp_' + partstat : 'rsvp_no_reply');
            return h('div', { 'class': 'person' }, [
                p.isOrganizer && !known ? h('span', { 'class': 'dot none', 'aria-hidden': 'true' }) : h('span', { 'class': 'dot ' + partstat, role: 'img', 'aria-label': status, title: status }),
                h('span', { 'class': 'who', dir: 'auto', text: str(p.name) || str(p.email) })
            ].concat(tags.map(function (label) { return h('span', { 'class': 'chip', text: label }); })));
        });
        var toggle = list.length > PEOPLE_SHOWN ? h('button', { type: 'button', 'class': 'linkish', id: 'people-toggle', 'aria-expanded': String(R.people), 'aria-controls': 'people', text: t(R.people ? 'rsvp_show_less' : 'rsvp_show_more'), onclick: function () {
            R.people = !R.people;
            update();
            refocus('#people-toggle');
        } }) : null;
        return h('div', { 'class': 'section', id: 'section-people' }, [h('h2', { 'class': 'section-title', id: 'people-title', text: t('rsvp_attendees') }), h('div', { 'class': 'people', id: 'people' }, rows), toggle]);
    }

    function choiceButtons() {
        var group = h('div', { 'class': 'choices', id: 'choices', role: 'radiogroup', 'aria-labelledby': 'reply-as' });
        PARTSTATS.forEach(function (value) {
            var checked = R.selected === value;
            var focusable = checked || (!R.selected && value === PARTSTATS[0]);
            group.appendChild(h('button', { type: 'button', 'class': 'choice', 'data-value': value, role: 'radio', 'aria-checked': String(checked), tabindex: focusable ? '0' : '-1', disabled: R.inFlight, onclick: function () { pick(value); } },
                [icon(CHOICES[value][0]), h('span', { id: 'label-' + value, text: t(CHOICES[value][1]) })]));
        });
        group.addEventListener('keydown', function (e) {
            var step = e.key === 'ArrowRight' || e.key === 'ArrowDown' ? 1 : e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? -1 : 0;
            if (!step) return;
            e.preventDefault();
            if (document.documentElement.dir === 'rtl' && (e.key === 'ArrowRight' || e.key === 'ArrowLeft')) step = -step;
            var at = PARTSTATS.indexOf(R.selected);
            if (at === -1) at = PARTSTATS.indexOf(e.target.closest('.choice') ? e.target.closest('.choice').getAttribute('data-value') : '');
            if (at === -1) at = 0;
            pick(PARTSTATS[(at + step + PARTSTATS.length) % PARTSTATS.length]);
        });
        return group;
    }

    function pick(value) {
        if (R.inFlight || !isPartStat(value)) return;
        R.selected = value;
        R.alert = '';
        update();
        refocus('.choice[data-value="' + value + '"]');
    }

    function noteBytes() {
        return V.utf8Length(R.note.trim());
    }

    function noteCount() {
        return R.note.length ? t('common_counter', { n: noteBytes(), max: NOTE_LIMIT }) : '';
    }

    function paintNoteCount(note, count) {
        var over = noteBytes() > NOTE_LIMIT;
        count.textContent = noteCount();
        count.classList.toggle('over', over);
        if (over) note.setAttribute('aria-invalid', 'true'); else note.removeAttribute('aria-invalid');
    }

    function respondPanel(data) {
        var me = data.attendee;
        var name = str(me.name);
        var note = h('textarea', { 'class': 'textarea', id: 'note', rows: '3', placeholder: t('rsvp_note_hint'), 'aria-describedby': 'note-count' });
        note.value = R.note;
        var count = h('span', { id: 'note-count' });
        paintNoteCount(note, count);
        note.addEventListener('input', function () {
            R.note = note.value;
            paintNoteCount(note, count);
        });
        var send = h('button', { type: 'button', 'class': 'btn', id: 'send', disabled: !R.selected || R.inFlight, text: t(isPartStat(R.current) ? 'rsvp_update' : 'rsvp_send'), onclick: submit });
        return h('div', { 'class': 'panel', id: 'respond' }, [
            h('div', { 'class': 'reply-as', id: 'reply-as' }, V.rich('rsvp_reply_as', { name: h('bdi', { text: name ? t('common_name_email', { name: name, email: str(me.email) }) : str(me.email) }) })),
            choiceButtons(),
            R.selected ? h('div', { id: 'note-wrap' }, [
                h('div', { 'class': 'note-label' }, [h('label', { 'class': 'label', 'for': 'note', id: 'note-label', text: t('rsvp_note') }), count]),
                note
            ]) : null,
            R.alert ? h('div', { 'class': 'alert', id: 'alert', role: 'alert' }, [icon('alert'), h('span', { id: 'alert-msg', text: R.alert })]) : null,
            send
        ]);
    }

    function recordedPanel() {
        var partstat = isPartStat(R.current) ? R.current : R.selected;
        return h('div', { 'class': 'panel', id: 'recorded' }, h('div', { 'class': 'outcome' }, [
            h('span', { 'class': 'badge' + (partstat === 'accepted' ? '' : ' ' + partstat), id: 'recorded-badge' }, icon(CHOICES[partstat][0], 'lg')),
            h('h2', { id: 'recorded-title', tabindex: '-1', text: t('rsvp_recorded') }),
            h('p', { id: 'recorded-detail', text: t('rsvp_recorded_line', { status: t('rsvp_' + partstat), notified: t('rsvp_notified') }) }),
            h('button', { type: 'button', 'class': 'linkish', id: 'change', text: t('rsvp_change'), onclick: function () {
                R.recorded = false;
                update();
                refocus('.choice[aria-checked="true"]');
            } })
        ]));
    }

    function eventView() {
        var data = R.data;
        var kind = data.kind;
        var title = str(data.summary) || t('rsvp_invitation');
        var organizer = data.attendees.filter(function (p) { return p.isOrganizer; })[0];
        var action;
        if (kind === 'cancel') action = h('div', { 'class': 'alert', id: 'cancelled-note' }, [icon('info'), h('span', { text: t('rsvp_cancelled_note') })]);
        else action = R.recorded ? recordedPanel() : respondPanel(data);
        V.setView('narrow', h('section', { 'class': 'tile stack', id: 'view-event' }, [
            h('div', { 'class': 'event-head' }, [
                h('span', { 'class': 'eyebrow' + (kind === 'cancel' ? ' danger' : ''), id: 'kind', text: t(kind === 'update' ? 'rsvp_updated' : kind === 'cancel' ? 'rsvp_cancelled' : 'rsvp_invitation') }),
                h('h1', { 'class': 'page-title', id: 'summary', dir: 'auto', text: title }),
                organizer ? h('p', { 'class': 'lead', id: 'byline' }, V.rich('rsvp_organizer_line', { name: h('bdi', { text: str(organizer.name) || str(organizer.email) }) })) : null
            ]),
            facts(data),
            description(data),
            people(data),
            action
        ]), title);
    }

    function submit() {
        if (R.inFlight || !isPartStat(R.selected)) return;
        var comment = R.note.trim();
        if (V.utf8Length(comment) > NOTE_LIMIT) {
            R.alert = t('rsvp_err_tooLong');
            update();
            refocus('#note');
            return;
        }
        R.inFlight = true;
        R.alert = '';
        update();
        API.post('rsvp', { token: R.token, partstat: R.selected.toUpperCase(), comment: comment || null }).then(function (res) {
            R.inFlight = false;
            R.current = str(res.recorded).toLowerCase() || R.selected;
            R.recorded = true;
            update();
            refocus('#recorded-title');
        }, function (err) {
            R.inFlight = false;
            if (err.code === 'notAvailable' || err.code === 'expired') {
                R.error = err;
            } else {
                R.alert = err.code === 'invalid' ? t('rsvp_err_tooLong') : err.code === 'rateLimited' ? t('rsvp_err_rateLimited_text') : t('rsvp_err_server');
            }
            update();
            refocus(R.error ? '#error-title' : '#send');
        });
    }

    function read(lang) {
        return API.post('rsvp', { token: R.token, lang: lang }).then(function (res) { return { res: res }; }, function (err) { return { err: err }; });
    }

    function load(first) {
        R.error = null;
        R.data = null;
        render();
        if (!TOKEN.test(R.token)) {
            R.error = { code: 'notAvailable' };
            V.hostBrand();
            render();
            return;
        }
        (first || read(UI.locale())).then(function (out) {
            if (out.err) {
                V.hostBrand();
                R.error = out.err;
                render();
                return;
            }
            var res = out.res;
            V.setBrand(res.brand, V.brandCall(API, 'rsvp', { token: R.token }));
            res.attendees = arr(res.attendees).filter(function (p) { return p && typeof p === 'object'; });
            res.attendee = obj(res.attendee);
            R.data = res;
            R.current = str(res.attendee.partstat).toLowerCase();
            if (!R.selected) R.selected = isPartStat(R.preset) ? R.preset : isPartStat(R.current) ? R.current : '';
            render();
        });
    }

    UI.pages.rsvp = function () {
        var url = new URL(window.location.href);
        var path = url.pathname.replace(/\/+$/, '');
        var at = path.lastIndexOf('/rsvp');
        var fragment = new URLSearchParams(url.hash.slice(1));
        R.token = fragment.get('i') || '';
        R.preset = (fragment.get('m') || '').toLowerCase();
        V.injectSprite();
        S.base = at >= 0 ? path.slice(0, at) : '';
        S.router = function () { load(); };
        S.titleKey = 'rsvp_invitation';
        S.focusHeading = false;
        var first = TOKEN.test(R.token) ? read(UI.pickLocale()) : null;
        UI.initLocale().then(function () { load(first); });
    };
})();
