(function () {
    'use strict';

    var UI = window.UI;
    var V = window.V;
    var t = UI.t;
    var tn = UI.tn;
    var S = V.S;
    var h = V.h;
    var append = V.append;
    var icon = V.icon;
    var $ = V.$;
    var $$ = V.$$;
    var str = V.str;
    var num = V.num;
    var arr = V.arr;
    var obj = V.obj;
    var toast = V.toast;
    var now = V.now;
    var fmt = V.fmt;
    var fmtTime = V.fmtTime;
    var API = V.api('poll');
    var root = document.documentElement;
    var esc = window.CSS && CSS.escape ? CSS.escape : function (value) { return String(value).replace(/[^\w-]/g, '\\$&'); };

    V.addIcons({
        star: '<polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2" fill="currentColor"/>',
        maybe: '<path d="M3 12c2-3 4-3 6 0s4 3 6 0 4-3 6 0"/>',
        question: '<path d="M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3"/><line x1="12" y1="17" x2="12.01" y2="17"/>',
        share: '<circle cx="18" cy="5" r="3"/><circle cx="6" cy="12" r="3"/><circle cx="18" cy="19" r="3"/><line x1="8.59" y1="13.51" x2="15.42" y2="17.49"/><line x1="15.41" y1="6.51" x2="8.59" y2="10.49"/>',
        copy: '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
        more: '<circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/><circle cx="5" cy="12" r="1"/>',
        printer: '<polyline points="6 9 6 2 18 2 18 9"/><path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/><rect x="6" y="14" width="12" height="8"/>',
        table: '<rect x="3" y="3" width="18" height="18" rx="2"/><line x1="3" y1="9" x2="21" y2="9"/><line x1="3" y1="15" x2="21" y2="15"/><line x1="9" y1="3" x2="9" y2="21"/>',
        list: '<line x1="8" y1="6" x2="21" y2="6"/><line x1="8" y1="12" x2="21" y2="12"/><line x1="8" y1="18" x2="21" y2="18"/><line x1="3" y1="6" x2="3.01" y2="6"/><line x1="3" y1="12" x2="3.01" y2="12"/><line x1="3" y1="18" x2="3.01" y2="18"/>',
        week: '<rect x="3" y="4" width="18" height="18" rx="2"/><line x1="3" y1="10" x2="21" y2="10"/><line x1="9" y1="10" x2="9" y2="22"/><line x1="15" y1="10" x2="15" y2="22"/>',
        'bell-off': '<path d="M13.73 21a2 2 0 0 1-3.46 0"/><path d="M18.63 13A17.89 17.89 0 0 1 18 8"/><path d="M6.26 6.26A5.86 5.86 0 0 0 6 8c0 7-3 9-3 9h14"/><path d="M18 8a6 6 0 0 0-9.33-5"/><line x1="1" y1="1" x2="23" y2="23"/>',
        edit: '<path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/>',
        plus: '<line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>',
        send: '<line x1="22" y1="2" x2="11" y2="13"/><polygon points="22 2 15 22 11 13 2 9 22 2"/>',
        archive: '<polyline points="21 8 21 21 3 21 3 8"/><rect x="1" y="3" width="22" height="5"/><line x1="10" y1="12" x2="14" y2="12"/>',
        key: '<path d="M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4"/>',
        sliders: '<line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/><line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/><line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/><line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/>',
        arrow: '<line x1="5" y1="12" x2="19" y2="12"/><polyline points="12 5 19 12 12 19"/>',
        unlock: '<rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 9.9-1"/>',
        move: '<polyline points="5 9 2 12 5 15"/><polyline points="9 5 12 2 15 5"/><polyline points="15 19 12 22 9 19"/><polyline points="19 9 22 12 19 15"/><line x1="2" y1="12" x2="22" y2="12"/><line x1="12" y1="2" x2="12" y2="22"/>'
    });

    var P = {
        r: null,
        data: null,
        token: '',
        remember: true,
        revoked: false,
        view: 'table',
        tab: 'mine',
        showPast: false,
        overlay: true,
        busy: [],
        stage: 'vote',
        draft: {},
        declined: false,
        editRow: null,
        saved: null,
        resultsTab: 'time',
        heat: 'accent',
        highlight: true,
        kbd: false,
        hidden: {},
        paint: 2,
        cell: null,
        touchPaint: null,
        mineCell: null,
        holds: false,
        submitting: false,
        unsent: null
    };

    var ANSWERS = ['yes', 'ifNeedBe', 'no'];
    var GLYPH = { yes: 'yes', ifNeedBe: 'maybe', no: 'no', unknown: 'unknown' };
    var GLYPH_ICON = { yes: 'check', ifNeedBe: 'maybe', no: 'x', unknown: 'question' };
    var TOKEN = /^[A-Za-z0-9_-]+$/;
    var VIEWS = ['table', 'list', 'month', 'week'];
    var MAX_REMEMBERED = 20;
    var REOPEN_RETRIES = 2;
    var HOUR_MS = 3600000;
    var VERIFY_RACE_RETRY_SECS = 1;
    var RESEND_WAIT_SHORT_SECS = 60;
    var REMEMBER_FOR = 90 * 86400000;
    var MAX_GRID_DAYS = 62;
    var EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    var LIMIT_NAME = 128;
    var LIMIT_EMAIL = 254;
    var LIMIT_COMMENT = 2000;
    var LIMIT_MESSAGE = 1000;

    function tooLong(value, max) { return V.utf8Length(value) > max; }
    function validEmail(value) { return EMAIL.test(value) && !tooLong(value, LIMIT_EMAIL); }
    function nameError(value) { return !value ? t('poll_err_required') : tooLong(value, LIMIT_NAME) ? t('poll_err_tooLong') : null; }
    function emailError(value, required) { return !value ? (required ? t('poll_err_required') : null) : tooLong(value, LIMIT_EMAIL) ? t('poll_err_tooLong') : !EMAIL.test(value) ? t('poll_err_email') : null; }

    function poll() { return obj(P.data && P.data.poll); }
    function perms() { return obj(P.data && P.data.permissions); }

    function canDelete() { return !!perms().delete && poll().status !== 'scheduled'; }
    function me() { return P.data && P.data.me ? obj(P.data.me) : null; }
    function pollZone() { return UI.validZone(poll().timeZone) ? poll().timeZone : 'UTC'; }

    function parseRoute() {
        var path = location.pathname;
        var at = path.indexOf('/poll/');
        S.base = at > 0 ? path.slice(0, at) : '';
        var parts = (at >= 0 ? path.slice(at + 6) : '').split('/').filter(Boolean);
        var hash = location.hash.slice(1);
        var r = { path: path.slice(S.base.length), sub: new URLSearchParams(location.search).get('v') || '' };
        if (parts[0] === 'u' && parts.length === 1) {
            r.view = TOKEN.test(hash) ? 'prefs' : 'none';
            r.token = r.view === 'prefs' ? hash : '';
        } else if (parts.length === 1 || parts.length === 2) {
            var tok = new URLSearchParams(hash).get('t') || '';
            r.view = 'poll';
            r.token = TOKEN.test(tok) ? tok : '';
            r.badToken = !!tok && !r.token;
            r.fromLink = !!r.token;
        } else {
            r.view = 'none';
        }
        return r;
    }

    function shareUrl() { return location.origin + S.base + P.r.path; }

    function subHref(sub) {
        return S.base + P.r.path + (sub ? '?v=' + sub : '') + location.hash;
    }

    function go(sub) {
        if (sub === 'settings') P.prefs = null;
        history.pushState(null, '', subHref(sub));
        P.r.sub = sub;
        renderView();
    }

    function remembered(path) {
        var stored = UI.readStore();
        var map = stored && stored.state && obj(stored.state.pollTokens);
        var entry = map ? obj(map[path]) : {};
        var tok = str(entry.t);
        return TOKEN.test(tok) && num(entry.at) > Date.now() - REMEMBER_FOR ? tok : '';
    }

    function remember(path, token) {
        UI.writeStore(function (state) {
            var map = obj(state.pollTokens);
            delete map[path];
            if (token) map[path] = { t: token, at: Date.now() };
            var keys = Object.keys(map);
            while (keys.length > MAX_REMEMBERED) delete map[keys.shift()];
            state.pollTokens = map;
        });
    }

    function normOption(o) {
        var x = obj(o);
        var date = V.parseLocalDate(x.date);
        var start = num(x.start) ? x.start * 1000 : null;
        var tz = pollZone();
        var opt = { key: str(x.key), allDay: !!date, date: date, description: str(x.description), location: str(x.location) };
        if (date) {
            opt.start = V.dayStart(date, tz);
            opt.end = V.dayStart(V.addDays(date, 1), tz);
        } else {
            opt.start = start || 0;
            opt.end = opt.start + Math.max(num(x.duration), 0) * 1000;
        }
        return opt;
    }

    function byTime(a, b) {
        return a.start - b.start || (b.allDay - a.allDay) || a.end - b.end || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0);
    }

    function options() {
        if (!P.options) P.options = arr(poll().options).map(normOption).filter(function (o) { return o.key; }).sort(byTime);
        return P.options;
    }

    function isPast(o) { return o.end <= now(); }
    function visible() { return options().filter(function (o) { return P.showPast || !isPast(o); }); }
    function open() { return options().filter(function (o) { return !isPast(o); }); }

    function dayOf(o) { return o.allDay ? o.date : V.localDay(o.start, S.tz); }

    function allowMaybe() { return poll().allowIfNeedBe !== false; }
    function cycleOrder() { return allowMaybe() ? ANSWERS : ['yes', 'no']; }

    function responses() {
        return arr(P.data && P.data.responses).map(obj).filter(function (r) { return str(r.id); });
    }

    function voted(r) { return r.status === 'responded' || r.status === 'declined'; }

    function others() {
        var m = me();
        return responses().filter(function (r) { return voted(r) && (!m || r.id !== m.responseId); });
    }

    function editable() {
        return !!perms().vote && P.stage === 'vote';
    }

    function draftHas() {
        return Object.keys(P.draft).some(function (k) { return P.draft[k] && P.draft[k] !== 'unknown'; });
    }

    function people() {
        var list = others().map(function (r) { return { id: r.id, name: str(r.name), votes: obj(r.votes), organizer: !!r.isOrganizer, declined: r.status === 'declined', required: r.required !== false }; });
        var m = me();
        if (m && (draftHas() || m.status === 'responded')) list.push({ id: m.responseId, name: meName(m), votes: P.draft, me: true });
        else if (!m && draftHas()) list.push({ id: '', name: t('poll_you'), votes: P.draft, me: true });
        return list;
    }

    function meName(m) { return str(m && m.name) || t('poll_you'); }

    function whoText(x) { return x.me && x.name !== t('poll_you') ? t('poll_name_you', { name: x.name }) : x.name; }

    function counts(o, list) {
        var c = { yes: 0, ifNeedBe: 0, no: 0, none: 0 };
        (list || people()).forEach(function (p) {
            var v = p.votes[o.key];
            if (v === 'yes' || v === 'ifNeedBe' || v === 'no') c[v]++;
            else c.none++;
        });
        return c;
    }

    function fmtNum(n) { return UI.formatNumber(n); }
    function ratio(n, total) { return t('common_ratio', { n: n, total: total }); }
    function plusN(n) { return t('poll_plus_n', { n: n }); }
    function labelValue(label, value) { return t('common_label_value', { label: label, value: value }); }
    function twoParts(a, b) { return V.rich('common_two_sentences', { a: a, b: b }); }

    function listUnit(items) {
        return UI.formatList(items, 'unit', 'short');
    }

    function listAnd(items) {
        return UI.formatList(items, 'conjunction');
    }

    function score(o, list) { var c = counts(o, list); return c.yes * 2 + c.ifNeedBe; }

    function byScore(opts, list) {
        var scores = {};
        opts.forEach(function (o) { scores[o.key] = score(o, list); });
        return { list: opts.slice().sort(function (a, b) { return scores[b.key] - scores[a.key] || a.start - b.start; }), scores: scores };
    }

    function topKey(sorted) {
        var top = sorted.list[0];
        return top && sorted.scores[top.key] > 0 ? top.key : null;
    }

    function ranked(list) {
        return byScore(open(), list || people()).list;
    }

    function bestKey(list) {
        var m = me();
        var all = list || people();
        return topKey(byScore(open(), m && voted(m) ? all : all.filter(function (p) { return !p.me; })));
    }

    function initDraft() {
        P.draft = {};
        P.declined = false;
        var m = me();
        if (!m) return;
        P.declined = m.status === 'declined';
        Object.keys(obj(m.votes)).forEach(function (k) {
            var v = obj(m.votes[k]);
            P.draft[k] = v.stale ? 'unknown' : str(v.answer);
        });
    }

    function staleCount() {
        var m = me();
        if (!m) return 0;
        return open().filter(function (o) { return obj(obj(m.votes)[o.key]).stale; }).length;
    }

    function dayText(day, opts) { return fmt(V.dayNoon(day, 'UTC'), opts, 'UTC'); }
    function shortDay(day) { return dayText(day, { weekday: 'short', day: 'numeric', month: 'short' }); }
    function longDay(day) { return dayText(day, { weekday: 'long', day: 'numeric', month: 'long' }); }

    function range(o) { return t('common_time_range', { start: fmtTime(o.start), end: fmtTime(o.end) }); }

    function optLabel(o) {
        return o.allDay ? t('poll_all_day_on', { date: shortDay(o.date) }) : t('common_date_time', { date: shortDay(dayOf(o)), time: range(o) });
    }

    function durText(o) { return V.durationText(Math.round((o.end - o.start) / 60000)); }

    function answerLabel(v) {
        if (v === 'yes') return t('poll_yes');
        if (v === 'ifNeedBe') return t('poll_maybe');
        if (v === 'no') return t('poll_no');
        if (v === 'unknown') return t('poll_unknown');
        return poll().blankIsNo === false ? t('poll_no_answer') : t('poll_blank');
    }

    function glyph(v, cls) {
        return h('span', { 'class': (cls || 'glyph') + ' ' + (GLYPH[v] || 'unset') }, GLYPH_ICON[v] ? icon(GLYPH_ICON[v]) : null);
    }

    function hue(name) {
        var x = 0;
        for (var i = 0; i < name.length; i++) x = (x * 31 + name.charCodeAt(i)) % 360;
        return 't' + (x % 3);
    }

    function avatar(name, size) {
        return h('span', { 'class': 'avatar ' + hue(str(name)) + (size ? ' ' + size : ''), 'aria-hidden': 'true', text: V.initials(name) });
    }

    function chip(text, cls, iconName) {
        return h('span', { 'class': 'chip' + (cls ? ' ' + cls : '') }, [iconName ? icon(iconName) : null, text]);
    }

    function popup(id, trigger, body, cls) {
        var pop = h('div', { 'class': cls || 'popover', id: id, hidden: true });
        append(pop, body);
        trigger.setAttribute('aria-expanded', 'false');
        trigger.setAttribute('aria-controls', id);
        trigger.addEventListener('click', function (e) {
            e.stopPropagation();
            var show = pop.hidden;
            closePops();
            pop.hidden = !show;
            trigger.setAttribute('aria-expanded', String(show));
            if (show) {
                if (trigger.closest('.matrix-wrap')) placeFixed(pop, trigger); else fitPop(pop);
                var first = pop.querySelector('input, button, a, select');
                if (first) first.focus({ preventScroll: true });
            }
        });
        if (cls === 'menu') {
            pop.setAttribute('role', 'menu');
            trigger.setAttribute('aria-haspopup', 'menu');
            $$('button, a', pop).forEach(function (b) { b.setAttribute('role', 'menuitem'); });
            $$('hr', pop).forEach(function (x) { x.setAttribute('role', 'separator'); });
            pop.addEventListener('keydown', function (e) {
                var items = $$('[role=menuitem]', pop).filter(function (b) { return !b.disabled; });
                var at = items.indexOf(document.activeElement);
                if (e.key === 'Tab') {
                    closePops();
                    return;
                }
                var next = e.key === 'ArrowDown' ? (at + 1) % items.length : e.key === 'ArrowUp' ? (at < 0 ? items.length - 1 : (at - 1 + items.length) % items.length) : e.key === 'Home' ? 0 : e.key === 'End' ? items.length - 1 : -1;
                if (next < 0 || !items.length) return;
                e.preventDefault();
                items[next].focus();
            });
        }
        return h('span', { 'class': 'menu-anchor' }, [trigger, pop]);
    }

    function fitPop(pop) {
        pop.style.translate = '';
        var edge = 8;
        var r = pop.getBoundingClientRect();
        var width = document.documentElement.clientWidth;
        var dx = r.right > width - edge ? width - edge - r.right : r.left < edge ? edge - r.left : 0;
        if (dx) pop.style.translate = Math.round(dx) + 'px 0';
    }

    var fixedPop = null;

    function placeFixed(pop, trigger) {
        pop.setAttribute('style', 'position:fixed;left:0;top:0;visibility:hidden');
        var r = trigger.getBoundingClientRect();
        var w = pop.offsetWidth;
        var ht = pop.offsetHeight;
        var vw = document.documentElement.clientWidth;
        var x = Math.max(8, Math.min(root.dir === 'rtl' ? r.right - w : r.left, vw - w - 8));
        var y = r.bottom + 4;
        if (y + ht > window.innerHeight - 8 && r.top - ht - 4 > 8) y = r.top - ht - 4;
        pop.setAttribute('style', 'position:fixed;left:' + Math.round(x) + 'px;top:' + Math.round(y) + 'px');
        fixedPop = pop;
    }

    function closePops(except) {
        fixedPop = null;
        $$('.popover, .menu').forEach(function (p) {
            if (p === except || p.hidden || p.hasAttribute('data-static')) return;
            p.hidden = true;
            var b = document.querySelector('[aria-controls="' + esc(p.id) + '"]');
            if (b) b.setAttribute('aria-expanded', 'false');
        });
    }

    var modal = null;

    function openModal(el, onClose) {
        closeModal();
        $$('.toast').forEach(function (x) { x.remove(); });
        var opener = document.activeElement;
        var inerted = Array.prototype.filter.call(document.body.children, function (x) { return !x.inert && x.id !== 'v-live' && !x.classList.contains('toast'); });
        inerted.forEach(function (x) { x.inert = true; });
        modal = { el: el, close: onClose, opener: opener, inerted: inerted };
        document.body.appendChild(el);
        var first = el.querySelector('[autofocus], input:not([type=hidden]), textarea, select, button:not(.dialog-close)');
        if (first) first.focus();
    }

    function closeModal() {
        if (!modal || P.submitting) return;
        var m = modal;
        modal = null;
        m.el.remove();
        m.inerted.forEach(function (x) { x.inert = false; });
        if (m.close) m.close();
        var back = m.opener && (m.opener.isConnected ? m.opener : m.opener.id ? document.getElementById(m.opener.id) : null);
        if (back) back.focus();
    }

    function dialog(id, title, kids, cls) {
        var box = h('div', { 'class': 'dialog' + (cls ? ' ' + cls : ''), role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': id + '-title' }, [
            h('button', { type: 'button', 'class': 'icon-btn dialog-close', 'aria-label': t('common_close'), onclick: closeModal }, icon('x')),
            h('h2', { 'class': 'dialog-title', id: id + '-title', text: title })
        ].concat(kids));
        var back = h('div', { 'class': 'dialog-backdrop', id: id }, box);
        back.addEventListener('click', function (e) { if (e.target === back) closeModal(); });
        return back;
    }

    function sheet(id, title, head, body, foot) {
        var box = h('div', { 'class': 'sheet', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': id + '-title' }, [
            h('div', { 'class': 'sheet-head' }, [h('div', { 'class': 'row between' }, [
                h('h2', { 'class': 'dialog-title', id: id + '-title', style: 'padding:0', text: title }),
                h('button', { type: 'button', 'class': 'icon-btn', 'aria-label': t('common_close'), onclick: closeModal }, icon('x'))
            ]), head]),
            h('div', { 'class': 'sheet-body' }, body),
            foot
        ]);
        var back = h('div', { 'class': 'sheet-backdrop', id: id }, box);
        back.addEventListener('click', function (e) { if (e.target === back) closeModal(); });
        return back;
    }

    function tabs(items, current, onPick, cls) {
        var list = h('div', { 'class': cls || 'tabs-line', role: 'tablist' });
        items.forEach(function (it) {
            var b = h('button', { type: 'button', role: 'tab', 'data-tab': it[0], 'aria-selected': String(it[0] === current), id: 'tab-' + it[0], 'aria-controls': it[0] === current ? it[2] || 'panel-' + it[0] : null, tabindex: it[0] === current ? '0' : '-1' }, it[1]);
            b.addEventListener('click', function () { onPick(it[0]); });
            b.addEventListener('keydown', function (e) {
                var step = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
                if (!step) return;
                if (root.dir === 'rtl') step = -step;
                var all = $$('[role=tab]', list);
                var next = all[(all.indexOf(b) + step + all.length) % all.length];
                next.focus();
                next.click();
            });
            list.appendChild(b);
        });
        return list;
    }

    function switchRow(id, label, checked, onChange, sub) {
        var sw = h('button', { type: 'button', 'class': 'switch', role: 'switch', id: id, 'aria-checked': String(!!checked), 'aria-labelledby': id + '-label' });
        sw.addEventListener('click', function () {
            var on = sw.getAttribute('aria-checked') !== 'true';
            sw.setAttribute('aria-checked', String(on));
            onChange(on, sw);
        });
        return h('div', { 'class': 'switch-row small' }, [h('span', { id: id + '-label' }, [label, sub ? h('span', { 'class': 'sub tiny muted-text', style: 'display:block', text: sub }) : null]), sw]);
    }

    function checkRow(id, label, checked, sub) {
        var input = h('input', { type: 'checkbox', id: id, checked: checked });
        return { input: input, el: h('label', { 'class': 'check' }, [input, h('span', { 'class': 'cb' }, icon('check')), h('span', {}, [label, sub ? h('span', { 'class': 'sub', text: sub }) : null])]) };
    }

    function field(id, label, control, hint, optional) {
        var err = h('p', { 'class': 'field-error', id: id + '-err', hidden: true });
        control.setAttribute('aria-describedby', (hint ? id + '-hint ' : '') + id + '-err');
        return h('div', { 'data-field': id }, [
            h('label', { 'class': 'label', 'for': id }, [label, optional ? h('span', { 'class': 'optional', text: t('poll_optional') }) : null]),
            control,
            hint ? h('p', { 'class': 'field-hint', id: id + '-hint', text: hint }) : null,
            err
        ]);
    }

    function fieldError(scope, id, message) {
        var err = $('#' + id + '-err', scope);
        var input = $('#' + id, scope);
        if (!err) return false;
        err.textContent = message || '';
        err.hidden = !message;
        if (input) input.setAttribute('aria-invalid', message ? 'true' : 'false');
        return !!message;
    }

    function fieldMessage(reason, which) {
        return t('poll_err_' + (which === 'email' && reason === 'format' ? 'email' : reason === 'notAllowed' && which === 'email' ? 'domain' : reason));
    }

    function chrome() {
        V.renderBrandbar();
        var foot = $('#foot');
        UI.clear(foot);
        foot.className = 'footer';
        var nav = V.legalNav();
        var brand = obj(S.brand);
        if (str(brand.footerText)) foot.appendChild(h('p', { 'class': 'tiny', text: brand.footerText }));
        if (nav.firstChild) foot.appendChild(nav);
        var prefsBtn = h('button', { type: 'button', 'class': 'chip-btn', style: 'height:2rem' }, [icon('sliders'), h('span', { text: t('poll_preferences') })]);
        var prefs = popup('prefs-pop', prefsBtn, [
            h('div', { 'class': 'popover-title', text: t('poll_display_prefs') }),
            h('div', { 'class': 'form', style: 'gap:0.75rem' }, [
                switchRow('pref-24', t('poll_clock_24'), !S.h12, function (on) { S.h12 = !on; savePrefs(); render(); }),
                h('p', { 'class': 'tiny muted-text', text: t('poll_prefs_note') })
            ])
        ]);
        $('.popover', prefs).setAttribute('style', 'bottom:calc(100% + 0.5rem);top:auto;right:50%;transform:translateX(50%);text-align:start');
        foot.appendChild(h('div', { 'class': 'row' }, prefs));
        append(foot, V.poweredLink());
    }

    function savePrefs() {
        S.h12Pinned = true;
        UI.writeStore(function (state) { state.pollClock = S.h12 ? '12' : '24'; });
    }

    function loadPrefs() {
        var state = obj(obj(UI.readStore()).state);
        var clock = state.pollClock;
        if (clock === '12' || clock === '24') {
            S.h12 = clock === '12';
            S.h12Pinned = true;
        }
        if (VIEWS.indexOf(state.pollView) !== -1) {
            P.view = state.pollView;
            P.viewChosen = true;
        }
        if (state.pollPaint === 'on' || state.pollPaint === 'off') P.touchPaint = state.pollPaint === 'on';
    }

    function setViewMode(k) {
        P.view = k;
        P.viewChosen = true;
        UI.writeStore(function (state) { state.pollView = k; });
        render();
    }

    function setPage(cls, kids, title) {
        if (!P.keepModal) closeModal();
        V.setView(cls, kids, title);
    }

    var STATUS = {
        notAvailable: ['link', '', 'poll_status_notAvailable'],
        deleted: ['trash', '', 'poll_status_deleted'],
        disabled: ['ban', '', 'poll_status_disabled'],
        rateLimited: ['hourglass', 'warn', 'poll_status_rateLimited'],
        serverError: ['alert', 'bad', 'poll_status_serverError'],
        signIn: ['lock', 'info', 'poll_status_signIn'],
        forbidden: ['lock', 'bad', 'poll_status_forbidden']
    };

    function statusView(kind, extra) {
        var e = obj(extra);
        if (kind === 'signInRequired') kind = 'signIn';
        if (kind === 'network') kind = 'serverError';
        if (!STATUS[kind]) kind = 'notAvailable';
        var spec = STATUS[kind];
        var actions = h('div', { 'class': 'actions' });
        var body = [h('p', { text: t(spec[2] + '_text') })];
        if (kind === 'rateLimited') body.push(V.retryCountdown(e.retryAt));
        if (kind === 'rateLimited' || kind === 'serverError') {
            actions.appendChild(h('button', { type: 'button', 'class': 'btn secondary md', id: 'status-retry', onclick: function () { route(true); } }, [icon('refresh'), t('common_try_again')]));
        }
        if (kind === 'signIn') {
            actions.appendChild(h('button', { type: 'button', 'class': 'btn md', id: 'status-signin', onclick: signIn }, [icon('user'), t('common_sign_in')]));
        }
        if (actions.firstChild) body.push(actions);
        var title = t(spec[2] + '_title');
        setPage('narrow', h('main', { 'class': 'tile stack', 'data-status': kind, 'aria-labelledby': 'status-title' },
            h('div', { 'class': 'outcome' }, [h('span', { 'class': 'state-badge' + (spec[1] ? ' ' + spec[1] : '') }, icon(spec[0], 'lg')), h('h1', { 'class': 'page-title', id: 'status-title', text: title })].concat(body))), title);
        S.rerender = function () { statusView(kind, extra); };
    }

    function failure(err) {
        var e = obj(err);
        statusView(str(e.code) || 'serverError', e);
    }

    function signIn() {
        var m = me();
        var form = V.signInForm(m && str(m.email), closeModal);
        openModal(sheet('signin', t('common_sign_in'), null, form.el, null));
        form.input.focus();
    }

    function route(retry) {
        var last = P.r;
        var token = P.token;
        flushSave();
        P.saveAgain = false;
        P.r = parseRoute();
        P.powNoteHeight = 0;
        P.mine = null;
        P.mineFor = '';
        P.stage = 'vote';
        P.saved = null;
        P.verify = null;
        P.editRow = null;
        P.token = retry === true && last && last.path === P.r.path ? token : '';
        P.prefs = null;
        P.revoked = false;
        P.badLink = false;
        P.unsent = null;
        P.invDraft = null;
        S.rerender = null;
        if (P.r.view === 'prefs') return prefsView();
        if (P.r.view !== 'poll') {
            V.hostBrand();
            return statusView('notAvailable');
        }
        P.brandPending = true;
        load(true);
    }

    function skel(style) { return h('span', { 'class': 'skel', style: style }); }

    function loadingView() {
        var rows = [];
        for (var i = 0; i < 5; i++) rows.push(skel('height:2.75rem;border-radius:12px'));
        V.loading('wide', h('div', { 'class': 'layout' }, [
            h('aside', { 'class': 'tile info' }, [
                skel('height:1.375rem;width:7rem'),
                skel('height:1.625rem;width:85%;border-radius:8px'),
                skel('height:1.75rem;width:55%'),
                skel('height:0.875rem;width:65%'),
                skel('height:0.875rem;width:50%'),
                skel('height:2.25rem;width:70%')
            ]),
            h('section', { 'class': 'tile stack' }, [
                skel('height:1.125rem;width:45%;border-radius:6px'),
                skel('height:0.875rem;width:60%'),
                skel('height:2.25rem;width:11rem')
            ].concat(rows))
        ]));
    }

    function dropLinkHash() {
        P.r.token = '';
        P.r.fromLink = false;
        history.replaceState(null, '', S.base + P.r.path + location.search);
    }

    function load(first) {
        if (first) loadingView();
        if (P.r.badToken) {
            P.r.badToken = false;
            P.badLink = true;
            dropLinkHash();
        }
        var token = P.r.token || P.token || remembered(P.r.path);
        var withBrand = P.brandPending;
        return API.call('get', { path: P.r.path, token: token || null, lang: withBrand ? UI.locale() : null }).then(function (data) {
            if (token && !data.me) {
                if (P.r.token) {
                    P.revoked = true;
                    dropLinkHash();
                } else if (!P.token) {
                    remember(P.r.path, '');
                }
                P.token = '';
                token = '';
            }
            accept(data, token);
            if (withBrand) {
                P.brandPending = false;
                V.setBrand(data.brand, V.brandCall(API, 'get', { path: P.r.path, token: null }));
            }
            renderView();
        }, function (err) {
            if (err.code === 'notAvailable' && token) {
                P.revoked = !!P.r.token;
                if (P.r.token) dropLinkHash();
                else if (!P.token) remember(P.r.path, '');
                P.token = '';
                return load(false);
            }
            if (withBrand) {
                P.brandPending = false;
                V.hostBrand();
            }
            failure(err);
        });
    }

    function accept(data, token) {
        P.data = data;
        P.options = null;
        var canonical = str(data.canonicalPath);
        if (canonical && canonical.indexOf('/poll/') === 0 && canonical !== P.r.path) {
            P.r.path = canonical;
            history.replaceState(null, '', S.base + canonical + location.search + location.hash);
        }
        if (data.challenge) V.solveInBackground(obj(data.challenge), 'vote');
        var m = me();
        if (m && TOKEN.test(str(m.token))) {
            P.token = m.token;
            if (P.remember && !P.r.fromLink && !bearerOk()) remember(P.r.path, m.token);
        } else {
            P.token = token && m ? token : '';
        }
        var p = poll();
        if (p.lockTimeZone && UI.validZone(p.timeZone)) S.tz = p.timeZone;
        if (!m) P.stage = 'vote';
        initDraft();
        V.setSignedIn(bearerOk() ? obj(P.data.signedIn) : null);
        if (bearerOk() && P.busyFor !== P.r.path) loadBusy();
    }

    function bearerOk() { return !!UI.bearer() && !!(P.data && P.data.signedIn); }

    function loadBusy() {
        P.busyFor = P.r.path;
        var list = options();
        var g = poll().grid;
        var from = Infinity;
        var to = 0;
        list.forEach(function (o) { if (o.end > now()) { from = Math.min(from, o.start); to = Math.max(to, o.end); } });
        if (g) {
            var gd = gridDef();
            if (gd) { from = gd.days.length ? gd.cellStart(0, 0) : from; to = gd.days.length ? gd.cellStart(gd.days.length - 1, gd.rows) : to; }
        }
        from = Math.max(from, now());
        to = Math.min(to, from + 42 * 86400000);
        if (!(to > from)) return;
        UI.json(S.base + '/api/booking/busy', { from: V.sec(from), to: V.sec(to) }).then(function (res) {
            if (!res.ok) return;
            P.busy = arr(obj(res.data).busy).map(function (b) { var x = obj(b); return { start: num(x.start) * 1000, end: num(x.end) * 1000 }; }).filter(function (b) { return b.end > b.start; });
            if (P.busy.length) render();
        });
    }

    function conflict(o) {
        if (!P.overlay || !P.busy.length) return false;
        return P.busy.some(function (b) { return b.start < o.end && b.end > o.start; });
    }

    function render() {
        V.inPlace(renderView);
    }

    function renderView() {
        if (!P.data) return;
        var p = poll();
        var org = !!perms().organizer;
        S.rerender = render;
        if (P.r.sub === 'recover') return recoverView();
        if (P.r.sub === 'settings' && P.token) return P.prefs && P.prefs.token === P.token ? paintPrefs(P.token, P.prefs.res, true) : prefsView(P.token);
        if (P.verify) return verifyView();
        if (P.r.sub === 'results' && p.kind !== 'grid' && p.status !== 'cancelled') return resultsView();
        if (p.status === 'scheduled') return finalView();
        if (p.status !== 'open' && !(org && p.status === 'closed')) return endView();
        if (org && p.status === 'closed' && p.kind !== 'grid') return resultsView();
        if (!org && !me() && !perms().vote && p.full) return endView('full');
        if (!org && !me() && !perms().vote && p.participation === 'invitedOnly') return invitedGate();
        if (p.kind === 'grid') return gridView();
        voteView();
    }

    function hostLine() {
        var o = obj(poll().organizer);
        return str(o.displayName);
    }

    function infoHead(eyebrow, extra) {
        var p = poll();
        var name = hostLine();
        return [
            h('div', { 'class': 'row' }, [h('span', { 'class': 'eyebrow', text: eyebrow })].concat(extra || [])),
            h('div', { 'class': 'stack', style: 'gap:0.5rem' }, [
                h('h1', { 'class': 'page-title', id: 'poll-title', dir: 'auto', text: str(p.title) }),
                name ? h('div', { 'class': 'byline' }, [h('span', { 'class': 'avatar-stack' }, avatar(name)), h('span', { id: 'organizer', dir: 'auto', text: name })]) : null
            ])
        ];
    }

    function deadlineItem() {
        var p = poll();
        if (!num(p.deadline)) return null;
        var at = p.deadline * 1000;
        var today = V.localDay(now());
        var end = V.localDay(at);
        var days = Math.round((Date.UTC(end.y, end.m - 1, end.d) - Date.UTC(today.y, today.m - 1, today.d)) / 86400000);
        return h('li', { id: 'deadline' }, [icon('hourglass'), h('span', {}, [
            t('poll_closes', { when: fmt(at, { weekday: 'short', day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit', hourCycle: S.h12 ? 'h12' : 'h23' }) }),
            at > now() ? h('small', { text: days > 1 ? tn('poll_days_left', days) : t(days === 1 ? 'poll_closes_tomorrow' : 'poll_closes_today') }) : null
        ])]);
    }

    function lengthItem() {
        var list = options().filter(function (o) { return !o.allDay; });
        if (!list.length) return null;
        var mins = list.map(function (o) { return Math.round((o.end - o.start) / 60000); });
        var lo = Math.min.apply(null, mins);
        var hi = Math.max.apply(null, mins);
        return h('li', {}, [icon('clock'), h('span', {}, lo === hi ? V.durationText(lo) : [t('poll_length_range', { min: V.durationText(lo), max: V.durationText(hi) }), h('small', { text: t('poll_length_varies') })])]);
    }

    function descBlock() {
        var text = str(poll().description);
        if (!text) return null;
        var p = h('p', { 'class': 'desc clamp', id: 'desc', dir: 'auto', text: text });
        var more = h('button', { type: 'button', 'class': 'linkish', id: 'desc-more', 'aria-expanded': 'false', 'aria-controls': 'desc', text: t('poll_more') });
        more.addEventListener('click', function () {
            var clamped = p.classList.toggle('clamp');
            more.textContent = t(clamped ? 'poll_more' : 'poll_less');
            more.setAttribute('aria-expanded', String(!clamped));
        });
        if (window.ResizeObserver) {
            more.hidden = true;
            new ResizeObserver(function () {
                if (p.classList.contains('clamp')) more.hidden = p.scrollHeight <= p.clientHeight + 1;
            }).observe(p);
        }
        return h('div', {}, [p, more]);
    }

    function wideDetails(summary, kids) {
        var d = h('details', { 'class': 'fine' }, [h('summary', { text: summary }), h('div', { 'class': 'stack', style: 'gap:1rem' }, kids)]);
        if (window.matchMedia && window.matchMedia('(min-width: 64em)').matches) { d.open = true; d.classList.add('wide-open'); }
        return d;
    }

    function howItWorks() {
        var p = poll();
        var items = [t(p.blankIsNo === false ? 'poll_how_blank_open' : 'poll_how_blank')];
        if (p.voterEmail !== 'off') items.push(t('poll_how_reminder'));
        items.push(t('poll_how_closed'));
        return h('details', { 'class': 'fine' }, [h('summary', { text: t('poll_how') }), h('ul', {}, items.map(function (x) { return h('li', { text: x }); }))]);
    }

    function moreMenu(items) {
        var btn = h('button', { type: 'button', 'class': 'icon-btn', 'aria-label': t('poll_more_actions'), id: 'more-btn' }, icon('more'));
        var menu = popup('more-menu', btn, items.filter(Boolean), 'menu');
        $('.menu', menu).setAttribute('style', 'inset-inline-start:0;top:calc(100% + 0.375rem)');
        return menu;
    }

    function menuItem(id, iconName, text, onClick, cls) {
        return h('button', { type: 'button', id: id, 'class': cls || null, onclick: function () { closePops(); onClick(); } }, [icon(iconName), text]);
    }

    function infoActions(extra) {
        var p = poll();
        var m = me();
        var items = [
            m && p.voterEmail !== 'off' ? menuItem('menu-follow', 'bell', t(m.followVotes ? 'poll_unfollow' : 'poll_follow'), function () { setFollow(!m.followVotes); }) : null,
            p.kind !== 'grid' && P.r.sub !== 'results' ? menuItem('menu-results', 'table', t('poll_all_results'), function () { go('results'); }) : null,
            P.r.sub === 'results' ? menuItem('menu-vote', 'edit', t('poll_open_vote'), function () { go(''); }) : null,
            menuItem('menu-print', 'printer', t('poll_print'), function () { window.print(); }),
            h('hr'),
            menuItem('menu-recover', 'key', t('poll_lost_link'), function () { go('recover'); }),
            P.token ? menuItem('menu-settings', 'bell-off', t('poll_email_settings'), function () { go('settings'); }) : null
        ];
        if (P.r.sub === 'results' && p.kind !== 'grid') {
            items.unshift(
                menuItem('menu-share', 'share', t('poll_share'), shareDialog),
                p.allowComments
                    ? menuItem('menu-comments', 'message', t('poll_comments_n', { n: arr(P.data.comments).length }), function () { discussion('comments'); })
                    : menuItem('menu-people', 'users', t('poll_people'), function () { discussion('people'); })
            );
            return h('div', { 'class': 'info-actions' }, [h('div', { 'class': 'info-chips' }, extra || []), moreMenu(items)]);
        }
        var kids = [h('button', { type: 'button', 'class': 'chip-btn', id: 'share-btn', onclick: shareDialog }, [icon('share'), h('span', { text: t('poll_share') })])];
        if (p.allowComments) {
            kids.push(h('button', { type: 'button', 'class': 'chip-btn', id: 'comments-btn', onclick: function () { discussion('comments'); } }, [icon('message'), h('span', { text: t('poll_comments_n', { n: arr(P.data.comments).length }) })]));
        } else {
            kids.push(h('button', { type: 'button', 'class': 'chip-btn', id: 'people-btn', onclick: function () { discussion('people'); } }, [icon('users'), h('span', { text: t('poll_people') })]));
        }
        return h('div', { 'class': 'info-actions' }, [h('div', { 'class': 'info-chips' }, kids.concat(extra || [])), moreMenu(items)]);
    }

    function setFollow(on) {
        API.post('prefs', { token: P.token, followVotes: on }).then(function (res) {
            if (P.data.me) P.data.me.followVotes = !!res.followVotes;
            toast(t(on ? 'poll_following' : 'poll_unfollowed'));
            render();
        }, function () { toast(t('common_err_server')); });
    }

    function orgStrip() {
        if (!perms().organizer) return null;
        var p = poll();
        var closed = p.status === 'closed';
        var menuBtn = h('button', { type: 'button', 'class': 'icon-btn', id: 'org-more', 'aria-label': t('poll_org_more') }, icon('more'));
        var menu = popup('org-menu', menuBtn, [
            P.r.sub === 'results' || closed ? menuItem('org-vote', 'edit', t('poll_open_vote'), function () { go(''); }) : menuItem('org-results', 'table', t('poll_all_results'), function () { go('results'); }),
            menuItem('org-print', 'printer', t('poll_print'), function () { window.print(); }),
            h('hr'),
            closed ? null : menuItem('org-close', 'lock', t('poll_close_or_cancel'), function () { closeDialog('close'); }),
            canDelete() ? menuItem('org-delete', 'trash', t('poll_delete'), function () { closeDialog('delete'); }, 'danger') : null
        ], 'menu');
        $('.menu', menu).setAttribute('style', 'inset-inline-start:0;top:calc(100% + 0.375rem)');
        return h('div', { 'class': 'org-strip', id: 'org-strip' }, [
            h('span', { 'class': 'small' }, twoParts(h('b', { text: t('poll_you_organize') }), t('poll_only_organizers'))),
            closed
                ? h('button', { type: 'button', 'class': 'btn md', id: 'org-reopen', onclick: function (e) { organizer(e.currentTarget, { action: 'reopen' }).catch(function () { return null; }); } }, [icon('refresh'), t('poll_reopen')])
                : h('button', { type: 'button', 'class': 'btn md', id: 'org-finalize', onclick: function () { finalizeDialog(null); } }, [icon('calendar-plus'), t('poll_pick_time')]),
            h('div', { 'class': 'row' }, [
                h('button', { type: 'button', 'class': 'chip-btn', id: 'org-manage', style: 'background:var(--card)', onclick: manageSheet }, [icon('sliders'), t('poll_manage')]),
                closed ? h('button', { type: 'button', 'class': 'chip-btn', id: 'org-finalize', style: 'background:var(--card)', onclick: function () { finalizeDialog(null); }, text: t('poll_pick_anyway') }) : null,
                menu
            ])
        ]);
    }

    function orgRefusal(err) {
        if (err.code === 'taken') return 'poll_org_choice_passed';
        var status = obj(err.data).status;
        return status === 'closed' ? 'poll_org_now_closed' : status === 'cancelled' ? 'poll_org_now_cancelled' : status === 'scheduled' ? 'poll_org_now_scheduled' : 'poll_org_changed';
    }

    function organizer(button, body) {
        if (button) button.disabled = true;
        body.path = P.r.path;
        return API.post('organizer', body).then(function (data) {
            if (body.action === 'delete') {
                closeModal();
                statusView('deleted');
                return data;
            }
            var stay = body.action === 'removeResponse' || body.action === 'invite' || body.action === 'remind';
            if (!stay) {
                closeModal();
                if (P.r.sub) history.replaceState(null, '', subHref(''));
                P.r.sub = '';
            }
            accept(data, P.token);
            P.keepModal = stay;
            try {
                render();
            } finally {
                P.keepModal = false;
            }
            return data;
        }, function (err) {
            if (button) button.disabled = false;
            if (body.action === 'delete' && err.code === 'notAvailable') { closeModal(); statusView('deleted'); return; }
            if (body.action === 'delete' && err.code === 'closed' && obj(err.data).status === 'scheduled') { closeModal(); toast(t('poll_delete_cancel_first')); load(false); throw err; }
            if (body.action === 'reopen' && reopenFailed(button, err)) throw err;
            if (body.action === 'reopen' && err.code === 'closed' && err.reason === 'deadline') toast(t('poll_reopen_deadline'));
            else if (err.code === 'closed' || err.code === 'taken') { closeModal(); toast(t(orgRefusal(err))); load(false); }
            else if (err.code === 'rateLimited') toast(t((body.action === 'reopen' || body.action === 'finalize') && quotaHit(err) ? 'poll_err_daily_limit' : 'poll_status_rateLimited_title'));
            else if (err.code === 'invalid' && err.fields.message) {
                var text = fieldMessage(err.fields.message, 'message');
                if (!fieldError(document, 'fin-msg', text) && !fieldError(document, 'close-msg', text)) toast(text);
            }
            else toast(err.code === 'forbidden' ? t('poll_status_forbidden_title') : t('common_err_server'));
            throw err;
        });
    }

    function banners() {
        var p = poll();
        var m = me();
        var list = [];
        var name = hostLine();
        if (P.revoked || P.badLink) list.push(['warn', 'link', linkProblem(), [h('button', { type: 'button', 'class': 'linkish', id: 'banner-new-link', text: t('poll_email_new_link'), onclick: function () { go('recover'); } })]]);
        var anon = m && !str(m.name) ? '_anon' : '';
        if (m && P.r.fromLink && m.invited && m.status !== 'responded') {
            list.push(['accent', 'mail', t('poll_banner_invited' + anon, { name: str(m.name), organizer: name }), [notYou(m)]]);
        } else if (m && P.stage === 'vote' && staleCount() && m.status === 'responded') {
            list.push(['accent', 'refresh', t('poll_banner_returning_new' + anon, { name: str(m.name) }), [notYou(m)]]);
        } else if (m && P.stage === 'vote' && !P.r.fromLink && !bearerOk()) {
            list.push(['accent', 'refresh', t('poll_banner_returning' + anon, { name: str(m.name) }), [notYou(m)]]);
        }
        if (bearerOk() && m && !(P.stage === 'saved' && p.kind !== 'grid' && p.editPolicy !== 'none' && !P.busy.length)) list.push(['accent', 'user', t(P.busy.length ? 'poll_banner_account_busy' : 'poll_banner_account'), []]);
        if (p.lockTimeZone) list.push(['neutral', 'lock', t('poll_banner_locked_tz', { zone: V.zoneName(pollZone()) }), []]);
        if (p.editPolicy === 'none' && perms().vote) list.push(['warn', 'lock', t('poll_banner_final'), []]);
        if (p.editPolicy === 'any' && perms().vote) list.push(['warn', 'users', t('poll_banner_kiosk'), []]);
        if (!allowMaybe()) list.push(['neutral', 'info', t('poll_banner_no_maybe'), []]);
        if (num(p.maxVotesPerVoter)) list.push(['neutral', 'info', tn('poll_banner_max', p.maxVotesPerVoter), []]);
        if (!list.length) return null;
        return h('div', { 'class': 'banners', id: 'banners' }, list.map(function (b) {
            return h('div', { 'class': 'alert ' + b[0] }, [icon(b[1]), h('div', { 'class': 'grow' }, [b[2], b[3].length ? h('div', { 'class': 'alert-actions' }, b[3]) : null])]);
        }));
    }

    function linkProblem() { return t(P.revoked ? 'poll_banner_revoked' : 'poll_banner_bad_link'); }

    function notYou(m) {
        return h('button', { type: 'button', 'class': 'linkish', id: 'not-you', text: str(m.name) ? t('poll_not_you', { name: m.name }) : t('poll_not_you_anon'), onclick: forget });
    }

    function forget() {
        flushSave();
        P.saveAgain = false;
        remember(P.r.path, '');
        P.r.token = '';
        P.r.fromLink = false;
        P.token = '';
        P.stage = 'vote';
        P.saved = null;
        if (location.hash) history.replaceState(null, '', S.base + P.r.path + location.search);
        P.data.me = null;
        P.mine = null;
        P.mineFor = '';
        load(false);
    }

    function legend() {
        var items = ['yes'];
        if (allowMaybe()) items.push('ifNeedBe');
        items.push('no');
        var el = h('div', { 'class': 'legend', id: 'legend', role: 'list', 'aria-label': t('poll_legend') }, items.map(function (k) {
            return h('span', { 'class': 'legend-item', role: 'listitem' }, [glyph(k), answerLabel(k)]);
        }));
        el.appendChild(h('span', { 'class': 'legend-item', role: 'listitem' }, [h('span', { 'class': 'glyph unset' }), answerLabel('')]));
        return el;
    }

    function zoneButton(onPick) {
        var locked = !!poll().lockTimeZone;
        var btn = h('button', { type: 'button', 'class': 'chip-btn', id: 'tz-btn', disabled: locked, 'aria-haspopup': 'dialog' }, [icon(locked ? 'lock' : 'globe'), h('span', { text: V.zoneName(S.tz) }), locked ? null : icon('down')]);
        if (locked) return btn;
        var search = h('input', { 'class': 'input', type: 'search', id: 'tz-search', style: 'height:2.25rem;font-size:0.8125rem', placeholder: t('poll_tz_search'), 'aria-label': t('poll_tz_search') });
        var list = h('div', { 'class': 'tz-list', id: 'tz-list', role: 'listbox', 'aria-label': t('poll_tz_zones') });
        var all = null;
        function fill() {
            if (!all) {
                try { all = Intl.supportedValuesOf('timeZone'); } catch (e) { all = []; }
                [UI.browserZone(), pollZone(), 'UTC'].forEach(function (z) { if (all.indexOf(z) === -1) all.unshift(z); });
            }
            var q = search.value.trim().toLowerCase().replace(/\s+/g, '_');
            var picks = [S.tz, UI.browserZone(), pollZone()];
            var rows = q ? all.filter(function (z) { return z.toLowerCase().indexOf(q) !== -1; }).slice(0, 60) : picks.filter(function (z, i) { return picks.indexOf(z) === i; });
            UI.clear(list);
            var stop = rows.indexOf(S.tz) === -1 ? rows[0] : S.tz;
            rows.forEach(function (z) {
                var b = h('button', { type: 'button', role: 'option', 'data-tz': z, 'aria-selected': String(z === S.tz), tabindex: z === stop ? '0' : '-1' }, [
                    h('span', { 'class': 'tz-name' }, [h('span', { text: z.replace(/_/g, ' ') }), z === pollZone() ? h('small', { text: t('poll_tz_poll') }) : null]),
                    h('small', { text: UI.zoneOffsetText(z) })
                ]);
                b.addEventListener('click', function () { S.tz = z; closePops(); onPick(); });
                list.appendChild(b);
            });
        }
        search.addEventListener('input', fill);
        search.addEventListener('keydown', function (e) {
            if (e.key !== 'ArrowDown') return;
            var first = list.firstChild;
            if (!first) return;
            e.preventDefault();
            first.focus();
        });
        list.addEventListener('keydown', function (e) {
            var items = $$('[role=option]', list);
            var at = items.indexOf(document.activeElement);
            if (at < 0) return;
            var next = e.key === 'ArrowDown' ? Math.min(at + 1, items.length - 1) : e.key === 'ArrowUp' ? at - 1 : e.key === 'Home' ? 0 : e.key === 'End' ? items.length - 1 : null;
            if (next === null) return;
            e.preventDefault();
            if (next < 0) { search.focus(); return; }
            items[at].tabIndex = -1;
            items[next].tabIndex = 0;
            items[next].focus();
        });
        fill();
        var note = h('p', { 'class': 'tiny muted-text', style: 'margin-top:0.75rem', id: 'tz-note', text: t('poll_tz_note', { zone: V.zoneName(pollZone()) }) });
        return popup('tz-pop', btn, [h('div', { 'class': 'popover-title', text: t('poll_tz_show') }), search, list, note]);
    }

    function displayOptions() {
        var btn = h('button', { type: 'button', 'class': 'icon-btn', id: 'opts-btn', 'aria-label': t('poll_display') }, icon('sliders'));
        var pastN = options().filter(isPast).length;
        var kids = [
            h('div', { 'class': 'popover-title', text: t('poll_display') }),
            switchRow('opt-24', t('poll_clock_24'), !S.h12, function (on) { S.h12 = !on; savePrefs(); render(); })
        ];
        if (pastN) kids.push(switchRow('opt-past', tn('poll_show_past', pastN), P.showPast, function (on) { P.showPast = on; render(); }));
        if (bearerOk()) {
            kids.push(h('div', { 'class': 'divider' }), h('div', { 'class': 'popover-title', style: 'margin-bottom:0.25rem', text: t('poll_your_calendar') }));
            kids.push(switchRow('opt-overlay', t('poll_show_conflicts'), P.overlay, function (on) { P.overlay = on; render(); }));
            if (poll().tentativeHolds) kids.push(switchRow('opt-holds', t('poll_hold_tentative'), me() ? !!me().holds : P.holds, function (on) {
                if (me()) { P.data.me.holds = on; P.stage = 'vote'; render(); } else P.holds = on;
            }));
            kids.push(h('p', { 'class': 'tiny muted-text', text: t('poll_calendar_note') }));
        }
        return popup('opts-pop', btn, kids, 'popover opt-pop');
    }

    function viewSeg() {
        var names = { table: ['table', 'poll_view_table'], list: ['list', 'poll_view_list'], month: ['calendar', 'poll_view_month'], week: ['week', 'poll_view_week'] };
        return h('div', { 'class': 'seg icons', role: 'group', 'aria-label': t('poll_view'), id: 'view-seg' }, VIEWS.map(function (k) {
            return h('button', { type: 'button', 'data-view': k, 'aria-pressed': String(k === P.view), title: t(names[k][1]), onclick: function () { setViewMode(k); } }, [icon(names[k][0]), h('span', { 'class': 'sr-only', text: t(names[k][1]) })]);
        }));
    }

    function countEl(o, list) {
        var c = counts(o, list);
        return h('span', { 'class': 'opt-count', title: t('poll_count_title', { yes: fmtNum(c.yes), maybe: fmtNum(c.ifNeedBe) }) }, [icon('users'), fmtNum(c.yes),
            c.ifNeedBe ? h('span', { 'class': 'mdot', 'aria-hidden': 'true' }) : null,
            c.ifNeedBe ? h('span', { 'class': 'sr-only', text: t('poll_plus_maybe', { n: c.ifNeedBe }) }) : null]);
    }

    function flags(o, compact) {
        var out = [];
        if (!o.allDay && !compact) out.push(chip(durText(o)));
        if (isPast(o)) out.push(chip(t('poll_past')));
        var m = me();
        if (m && m.status === 'responded' && P.draft[o.key] === 'unknown') out.push(chip(t('poll_new'), 'brand'));
        if (conflict(o)) out.push(chip(t('poll_busy'), 'info'));
        return out;
    }

    function maxReached(key) {
        var max = num(poll().maxVotesPerVoter);
        if (!max) return false;
        var n = Object.keys(P.draft).filter(function (k) { return k !== key && P.draft[k] === 'yes'; }).length;
        return n >= max;
    }

    function setVote(key, value) {
        if (value === 'yes' && maxReached(key)) {
            toast(tn('poll_max_reached', num(poll().maxVotesPerVoter)));
            return false;
        }
        P.draft[key] = value;
        if (value !== 'no') P.declined = false;
        return true;
    }

    function cycle(key) {
        var order = cycleOrder();
        var next = order[(order.indexOf(P.draft[key]) + 1) % order.length];
        if (next === 'yes' && maxReached(key)) {
            toast(tn('poll_max_reached', num(poll().maxVotesPerVoter)));
            next = order[(order.indexOf('yes') + 1) % order.length];
        }
        setVote(key, next);
    }

    function refocus(sel) {
        var el = document.querySelector(sel);
        if (el) el.focus();
    }

    function cellLabel(o, v, past) {
        return t(past ? 'poll_cell_label_past' : 'poll_cell_label', { option: optLabel(o), answer: answerLabel(v) });
    }

    function editCell(rowId, o, col, value, onSet) {
        var past = isPast(o);
        var b = h('button', { type: 'button', 'class': 'vcell', 'data-row': rowId, 'data-opt': o.key, 'data-col': col, 'data-v': GLYPH[value] || '', disabled: past, 'aria-label': cellLabel(o, value, past) }, GLYPH_ICON[value] ? icon(GLYPH_ICON[value]) : null);
        b.addEventListener('click', function () {
            onSet(null);
            refocus('.vcell[data-row="' + esc(rowId) + '"][data-opt="' + esc(o.key) + '"]');
        });
        b.addEventListener('keydown', function (e) {
            var map = { y: 'yes', m: 'ifNeedBe', n: 'no' };
            var k = e.key.toLowerCase();
            if (map[k] && cycleOrder().indexOf(map[k]) !== -1) {
                e.preventDefault();
                onSet(map[k]);
                refocus('.vcell[data-row="' + esc(rowId) + '"][data-col="' + col + '"]');
            } else if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
                e.preventDefault();
                var step = (e.key === 'ArrowRight' ? 1 : -1) * (root.dir === 'rtl' ? -1 : 1);
                refocus('.vcell[data-row="' + esc(rowId) + '"][data-col="' + (col + step) + '"]');
            }
        });
        return b;
    }

    function updateCell(b, value, o) {
        b.setAttribute('data-v', GLYPH[value] || '');
        b.setAttribute('aria-label', cellLabel(o, value, isPast(o)));
        if (GLYPH_ICON[value]) b.replaceChildren(icon(GLYPH_ICON[value])); else b.replaceChildren();
    }

    function markCell(v) {
        return h('span', { 'class': 'vmark ' + (GLYPH[v] || 'unset'), role: 'img', 'aria-label': answerLabel(v) }, GLYPH_ICON[v] ? icon(GLYPH_ICON[v]) : h('span', { 'aria-hidden': 'true', text: '·' }));
    }

    function nameCell(p) {
        var kids = [avatar(p.name, 'sm'), h('span', { 'class': 'who', dir: 'auto', text: p.name })];
        if (p.me && p.name !== t('poll_you')) kids.push(chip(t('poll_you'), 'brand'));
        if (p.organizer) kids.push(chip(t('poll_organizer')));
        if (p.declined) kids.push(chip(t('poll_declined')));
        return h('div', { 'class': 'pname' }, kids);
    }

    function optHead(o, best, all) {
        var day = dayOf(o);
        return h('th', { scope: 'col', 'class': [o.key === best ? 'best' : '', isPast(o) ? 'past' : '', conflict(o) ? 'conflict' : ''].join(' ').trim() || null, 'data-opt': o.key }, [
            o.key === best ? h('span', { 'class': 'best-star', title: t('poll_most_popular') }, icon('star')) : null,
            h('div', { 'class': 'opt-head' }, [
                h('span', { 'class': 'opt-month', text: dayText(day, { month: 'short' }) }),
                h('span', { 'class': 'opt-day', text: dayText(day, { day: 'numeric' }) }),
                h('span', { 'class': 'opt-wd', text: dayText(day, { weekday: 'short' }) }),
                o.allDay ? h('span', { 'class': 'opt-time', text: t('poll_all_day') }) : h('span', { 'class': 'opt-time' }, [fmtTime(o.start), h('span', { 'class': 'end', text: fmtTime(o.end) })]),
                h('span', { 'class': 'opt-flags' }, flags(o, true)),
                noteText(o) ? h('span', { 'class': 'opt-info', dir: 'auto', title: noteText(o), text: noteText(o) }) : null,
                countEl(o, all)
            ])
        ]);
    }

    function optNote(o) {
        if (!o.description && !o.location) return null;
        return h('div', { 'class': 'optrow-meta opt-note' }, [
            o.location ? h('span', { 'class': 'note-where' }, [icon('pin'), h('span', { dir: 'auto', text: o.location })]) : null,
            o.description ? h('span', { dir: 'auto', text: o.description }) : null
        ]);
    }

    function noteText(o) { return listUnit([str(o.location), str(o.description)].filter(Boolean)); }

    function cellClass(o, best) {
        return [o.key === best ? 'best' : '', isPast(o) ? 'past' : ''].join(' ').trim() || null;
    }

    function headRow(list, best, all) {
        return h('tr', {}, [h('th', { 'class': 'name-col', scope: 'col', text: tn('poll_participants', all.length) })].concat(list.map(function (o) { return optHead(o, best, all); })));
    }

    function totalsCell(o, best, all) {
        var c = counts(o, all);
        return h('td', { 'class': o.key === best ? 'best' : null }, [
            h('span', { 'class': 'total', dir: 'ltr', 'aria-hidden': 'true' }, [h('span', { 'class': 'total-yes', text: fmtNum(c.yes) }), c.ifNeedBe ? ' ' : null, c.ifNeedBe ? h('span', { 'class': 'total-maybe', text: plusN(c.ifNeedBe) }) : null]),
            h('span', { 'class': 'sr-only', text: t('poll_count_title', { yes: fmtNum(c.yes), maybe: fmtNum(c.ifNeedBe) }) })
        ]);
    }

    function totalsRow(list, best, all) {
        return h('tr', {}, [h('th', { scope: 'row', 'class': 'name-col', text: t('poll_total') })].concat(list.map(function (o) { return totalsCell(o, best, all); })));
    }

    function meCell(o, i) {
        if (!editable()) return markCell(P.draft[o.key]);
        return editCell('me', o, i, P.draft[o.key], function (v) {
            if (v) setVote(o.key, v); else cycle(o.key);
            patchTable('me', o.key, []);
        });
    }

    function meRow(list, best) {
        var m = me();
        var mine = { name: meName(m), me: true };
        return h('tr', { 'class': 'me', 'data-response': m ? m.responseId : 'me' }, [h('th', { scope: 'row', 'class': 'name-col' }, nameCell(mine))].concat(list.map(function (o, i) {
            return h('td', { 'class': cellClass(o, best) }, meCell(o, i));
        })));
    }

    function otherCell(r, o, i) {
        var rowEdit = perms().editAll && P.stage === 'vote' && perms().vote;
        var votes = P.editRow && P.editRow.id === r.id ? P.editRow.votes : obj(r.votes);
        if (!rowEdit) return markCell(votes[o.key]);
        return editCell(r.id, o, i, votes[o.key], function (v) {
            var prev = P.editRow ? P.editRow.id : null;
            kioskSet(r, o.key, v);
            patchTable(r.id, o.key, prev && prev !== r.id ? [prev] : []);
        });
    }

    function otherRow(r, list, best) {
        var p = { name: str(r.name), organizer: !!r.isOrganizer, declined: r.status === 'declined' };
        return h('tr', { 'data-response': r.id }, [h('th', { scope: 'row', 'class': 'name-col' }, nameCell(p))].concat(list.map(function (o, i) {
            return h('td', { 'class': cellClass(o, best) }, otherCell(r, o, i));
        })));
    }

    function renderTable(all, best) {
        var list = visible();
        var body = h('tbody');
        if (editable() || draftHas() || me()) body.appendChild(meRow(list, best));
        others().forEach(function (r) { body.appendChild(otherRow(r, list, best)); });
        return h('div', { 'class': 'matrix-wrap', id: 'matrix-wrap', 'data-keep-scroll': '' }, h('table', { 'class': 'matrix', 'aria-describedby': 'legend', id: 'matrix', 'data-best': best || '' }, [h('thead', {}, headRow(list, best, all)), body, h('tfoot', {}, totalsRow(list, best, all))]));
    }

    function patchTable(rowId, key, replaceRows) {
        var table = $('#matrix');
        var foot = $('#vote-foot');
        var nextFoot = voteFoot();
        var list = visible();
        var col = list.findIndex(function (o) { return o.key === key; });
        if (!table || !foot || !nextFoot || col < 0) return render();
        var all = people();
        var best = bestKey(all);
        var oldBest = table.getAttribute('data-best') || null;
        var byId = {};
        others().forEach(function (r) { byId[r.id] = r; });
        var head = table.tHead.rows[0];
        var totals = table.tFoot.rows[0];
        var o = list[col];
        head.cells[0].textContent = tn('poll_participants', all.length);
        Array.prototype.forEach.call(table.tBodies[0].rows, function (tr) {
            var id = tr.classList.contains('me') ? 'me' : tr.getAttribute('data-response');
            if (replaceRows.indexOf(id) !== -1) tr.replaceWith(otherRow(byId[id], list, best));
            else if (id === rowId) updateCell(tr.cells[col + 1].firstChild, id === 'me' ? P.draft[key] : P.editRow.votes[key], o);
        });
        var keys = [key];
        if (best !== oldBest) [oldBest, best].forEach(function (k) { if (k && keys.indexOf(k) === -1) keys.push(k); });
        keys.forEach(function (k) {
            var at = list.findIndex(function (x) { return x.key === k; });
            if (at < 0) return;
            if (best !== oldBest) head.cells[at + 1].replaceWith(optHead(list[at], best, all));
            else $('.opt-count', head.cells[at + 1]).replaceWith(countEl(list[at], all));
            totals.cells[at + 1].replaceChildren.apply(totals.cells[at + 1], Array.prototype.slice.call(totalsCell(list[at], best, all).childNodes));
            totals.cells[at + 1].className = list[at].key === best ? 'best' : '';
        });
        if (best !== oldBest) {
            var cols = [oldBest, best].map(function (k) { return list.findIndex(function (x) { return x.key === k; }) + 1; });
            Array.prototype.forEach.call(table.tBodies[0].rows, function (tr) {
                cols.forEach(function (c, i) { if (c > 0 && tr.cells[c]) tr.cells[c].classList.toggle('best', i === 1); });
            });
            table.setAttribute('data-best', best || '');
        }
        foot.replaceWith(nextFoot);
    }

    function kioskSet(r, key, v) {
        if (!P.editRow || P.editRow.id !== r.id) P.editRow = { id: r.id, name: str(r.name), votes: Object.assign({}, obj(r.votes)) };
        var order = cycleOrder();
        P.editRow.votes[key] = v || order[(order.indexOf(P.editRow.votes[key]) + 1) % order.length];
    }

    function vbtns(o) {
        var val = P.draft[o.key] || '';
        if (!editable()) return chip(answerLabel(val), val === 'yes' ? 'success' : val === 'ifNeedBe' ? 'warn' : '');
        var past = isPast(o);
        var order = cycleOrder();
        var focusable = order.indexOf(val) === -1 ? order[0] : val;
        function pick(k) {
            if (setVote(o.key, k)) patchVote(o.key, '.vbtn[data-opt="' + esc(o.key) + '"][data-v="' + GLYPH[k] + '"]');
        }
        return h('div', { 'class': 'vbtns', role: 'radiogroup', 'aria-label': optLabel(o) }, order.map(function (k, i) {
            var b = h('button', { type: 'button', 'class': 'vbtn', role: 'radio', 'data-opt': o.key, 'data-v': GLYPH[k], 'aria-checked': String(val === k), tabindex: k === focusable ? '0' : '-1', disabled: past, onclick: function () { pick(k); } }, [icon(GLYPH_ICON[k]), h('span', { text: answerLabel(k) })]);
            b.addEventListener('keydown', function (e) {
                var step = e.key === 'ArrowRight' || e.key === 'ArrowDown' ? 1 : e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? -1 : 0;
                if (!step) return;
                e.preventDefault();
                if (root.dir === 'rtl' && (e.key === 'ArrowRight' || e.key === 'ArrowLeft')) step = -step;
                pick(order[(i + step + order.length) % order.length]);
            });
            return b;
        }));
    }

    function optRow(o, best, all) {
        var day = dayOf(o);
        var c = counts(o, all);
        var total = Math.max(all.length, 1);
        return h('div', { 'class': 'optrow' + (o.key === best ? ' best' : '') + (isPast(o) ? ' past' : ''), 'data-opt': o.key }, [
            h('div', { 'class': 'datebox' }, [h('span', { 'class': 'opt-month', text: dayText(day, { month: 'short' }) }), h('span', { 'class': 'opt-day', text: dayText(day, { day: 'numeric' }) }), h('span', { 'class': 'opt-wd', text: dayText(day, { weekday: 'short' }) })]),
            h('div', { 'class': 'optrow-main' }, [
                h('div', { 'class': 'optrow-title' }, [o.allDay ? t('poll_all_day') : range(o), o.key === best ? ' ' : null, o.key === best ? chip(t('poll_most_popular'), 'brand', 'star') : null]),
                h('div', { 'class': 'optrow-meta' }, flags(o, false).concat([countEl(o, all)])),
                optNote(o),
                h('div', { 'class': 'stackbar', style: 'margin-top:0.5rem;max-width:16rem', 'aria-hidden': 'true' }, [h('span', { 'class': 'y', style: 'width:' + (c.yes / total * 100) + '%' }), h('span', { 'class': 'm', style: 'width:' + (c.ifNeedBe / total * 100) + '%' })])
            ]),
            h('div', { 'class': 'optrow-actions' }, vbtns(o))
        ]);
    }

    function renderList(all, best) {
        return h('div', { 'class': 'optlist', id: 'optlist' }, visible().map(function (o) { return optRow(o, best, all); }));
    }

    function renderMonth(all, best) {
        var list = visible();
        if (!list.length) return emptyOptions();
        var byDay = {};
        list.forEach(function (o) { var k = V.dayKey(dayOf(o)); (byDay[k] = byDay[k] || []).push(o); });
        var keys = Object.keys(byDay).sort();
        if (!P.monthSel || !byDay[P.monthSel]) P.monthSel = keys[0];
        var sel = V.parseLocalDate(P.monthSel);
        if (!P.month || P.monthFor !== P.monthSel && !P.monthNav) P.month = { y: sel.y, m: sel.m };
        P.monthNav = false;
        P.monthFor = P.monthSel;
        var first = { y: P.month.y, m: P.month.m, d: 1 };
        var lead = (V.weekday(first) - S.firstDay + 7) % 7;
        var start = V.addDays(first, -lead);
        var title = dayText(first, { month: 'long', year: 'numeric' });
        var grid = h('div', { 'class': 'cal-grid', role: 'group', 'aria-label': title });
        for (var w = 0; w < 7; w++) grid.appendChild(h('div', { 'class': 'cal-wd', 'aria-hidden': 'true', text: dayText(V.addDays(start, w), { weekday: 'short' }) }));
        var today = V.dayKey(V.localDay(now(), S.tz));
        var weeks = Math.ceil((lead + new Date(Date.UTC(first.y, first.m, 0)).getUTCDate()) / 7);
        for (var i = 0; i < weeks * 7; i++) {
            var d = V.addDays(start, i);
            var key = V.dayKey(d);
            var opts = byDay[key];
            var cls = 'mday' + (d.m !== first.m ? ' out' : '') + (opts ? ' has' : '') + (key === today ? ' today' : '');
            if (opts) {
                grid.appendChild(h('button', { type: 'button', 'class': cls, 'data-day': key, 'aria-pressed': String(key === P.monthSel), 'aria-label': listUnit([longDay(d), tn('poll_n_options', opts.length)]), onclick: pickDay(key) }, [fmtNum(d.d), dayDots(opts)]));
            } else {
                grid.appendChild(h('div', { 'class': cls, 'aria-hidden': 'true', text: fmtNum(d.d) }));
            }
        }
        var chosen = byDay[P.monthSel] || [];
        function nav(step) {
            return function () {
                var m = P.month.m + step;
                P.month = { y: P.month.y + Math.floor((m - 1) / 12), m: ((m - 1) % 12 + 12) % 12 + 1 };
                P.monthNav = true;
                repaintPanel(step < 0 ? '#month-prev' : '#month-next');
            };
        }
        return h('div', { 'class': 'cal' }, [
            h('div', { 'class': 'row between', style: 'margin-bottom:0.75rem' }, [
                h('button', { type: 'button', 'class': 'icon-btn sm', id: 'month-prev', 'aria-label': t('poll_prev_month'), onclick: nav(-1) }, icon('left', 'flip')),
                h('b', { 'class': 'tile-title', id: 'month-title', text: title }),
                h('button', { type: 'button', 'class': 'icon-btn sm', id: 'month-next', 'aria-label': t('poll_next_month'), onclick: nav(1) }, icon('right', 'flip'))
            ]),
            grid,
            h('div', { 'class': 'cal-day-list' }, [h('div', { 'class': 'optrow', style: 'display:block;padding-block:0.625rem' }, twoParts(h('b', { 'class': 'small', text: longDay(sel) }), h('span', { 'class': 'tiny muted-text', text: tn('poll_n_options', chosen.length) })))].concat(chosen.map(function (o) { return optRow(o, best, all); })))
        ]);
    }

    function dayDots(opts) {
        return h('span', { 'class': 'dots' }, opts.map(function (o) { return h('i', { 'class': GLYPH[P.draft[o.key]] || '' }); }));
    }

    function pickDay(key) {
        return function () {
            P.monthSel = key;
            repaintPanel('.mday[data-day="' + esc(key) + '"]');
        };
    }

    function panelFor(all, best) {
        return P.view === 'list' ? renderList(all, best) : P.view === 'month' ? renderMonth(all, best) : P.view === 'week' ? renderWeek(all) : renderTable(all, best);
    }

    function repaintPanel(focusSel) {
        var panel = $('#view-' + P.view);
        if (!panel) { render(); refocus(focusSel); return; }
        var all = people();
        var best = bestKey(all);
        panel.replaceChildren(panelFor(all, best));
        panel.setAttribute('data-best', best || '');
        panel.setAttribute('data-people', String(all.length));
        refocus(focusSel);
    }

    function patchVote(key, focusSel) {
        var panel = $('#view-' + P.view);
        var foot = $('#vote-foot');
        var nextFoot = voteFoot();
        if (!panel || !foot || !nextFoot || P.view === 'table') { render(); refocus(focusSel); return; }
        var all = people();
        var best = bestKey(all);
        var oldBest = panel.getAttribute('data-best') || null;
        var o = options().filter(function (x) { return x.key === key; })[0];
        if (!o) { render(); refocus(focusSel); return; }
        if (P.view === 'week') {
            var blockEl = $('.wblock[data-opt="' + esc(key) + '"]', panel);
            if (blockEl) patchBlock(blockEl, o, all);
        } else if (panel.getAttribute('data-people') !== String(all.length)) {
            panel.replaceChildren(panelFor(all, best));
        } else {
            [key, oldBest, best].filter(function (k, i, list) { return k && list.indexOf(k) === i; }).forEach(function (k) {
                var rowEl = $('.optrow[data-opt="' + esc(k) + '"]', panel);
                var opt = options().filter(function (x) { return x.key === k; })[0];
                if (rowEl && opt) rowEl.replaceWith(optRow(opt, best, all));
            });
            if (P.view === 'month') {
                var dayKey = V.dayKey(dayOf(o));
                var dayEl = $('.mday[data-day="' + esc(dayKey) + '"]', panel);
                var dots = dayEl && $('.dots', dayEl);
                if (dots) dots.replaceWith(dayDots(visible().filter(function (x) { return V.dayKey(dayOf(x)) === dayKey; })));
            }
        }
        panel.setAttribute('data-best', best || '');
        panel.setAttribute('data-people', String(all.length));
        foot.replaceWith(nextFoot);
        refocus(focusSel);
    }

    function renderWeek(all) {
        var list = visible();
        if (!list.length) return emptyOptions();
        var days = [];
        list.forEach(function (o) { var k = V.dayKey(dayOf(o)); if (days.indexOf(k) === -1) days.push(k); });
        days.sort();
        var minH = 24;
        var maxH = 0;
        list.forEach(function (o) {
            if (o.allDay) return;
            var a = UI.wall(o.start, S.tz);
            var b = UI.wall(o.end, S.tz);
            minH = Math.min(minH, a.h);
            maxH = Math.max(maxH, V.dayKey(b) !== V.dayKey(a) ? 24 : b.h + (b.min ? 1 : 0));
        });
        minH = Math.max(0, Math.min(minH, 8));
        maxH = Math.min(24, Math.max(maxH, 13));
        var hh = 2.5;
        var grid = h('div', { 'class': 'week', style: '--days:' + days.length + ';--hh:' + hh + 'rem' });
        grid.appendChild(h('div'));
        days.forEach(function (k) {
            var d = V.parseLocalDate(k);
            grid.appendChild(h('div', { 'class': 'week-head' }, [dayText(d, { weekday: 'short' }), h('b', { text: dayText(d, { day: 'numeric' }) })]));
        });
        grid.appendChild(h('div', { 'class': 'week-hour', style: 'height:auto;transform:none;padding-top:0.5rem', text: t('poll_all_day_short') }));
        days.forEach(function (k) {
            grid.appendChild(h('div', { 'class': 'week-allday' }, list.filter(function (o) { return o.allDay && V.dayKey(o.date) === k; }).map(function (o) { return block(o, ''); })));
        });
        var hours = h('div', { 'class': 'week-hours' });
        for (var x = minH; x < maxH; x++) hours.appendChild(h('div', { 'class': 'week-hour', text: x === minH ? '' : fmt(UI.fromWall(2026, 1, 5, x, 0, 'UTC'), { hour: 'numeric', minute: S.h12 ? undefined : '2-digit', hourCycle: S.h12 ? 'h12' : 'h23' }, 'UTC') }));
        grid.appendChild(hours);
        days.forEach(function (k) {
            var col = list.filter(function (o) { return !o.allDay && V.dayKey(dayOf(o)) === k; });
            var cells = col.map(function (o) {
                var a = UI.wall(o.start, S.tz);
                var b = UI.wall(o.end, S.tz);
                var top = (a.h + a.min / 60 - minH) * hh;
                var endH = V.dayKey(b) !== k ? 24 : b.h + b.min / 60;
                var height = Math.max((endH - a.h - a.min / 60) * hh, 1.6);
                var overlap = col.filter(function (q) { return q !== o && q.start < o.end && q.end > o.start; })[0];
                var lane = overlap ? (overlap.start < o.start || (overlap.start === o.start && overlap.key < o.key) ? 'inset-inline-start:calc(50% + 1px);' : 'inset-inline-end:calc(50% + 1px);') : '';
                return block(o, 'top:' + top + 'rem;height:' + height + 'rem;' + lane);
            });
            if (P.overlay) {
                var day = V.parseLocalDate(k);
                var dayStart = V.dayStart(day, S.tz);
                var dayEnd = V.dayStart(V.addDays(day, 1), S.tz);
                P.busy.forEach(function (bz) {
                    if (bz.end <= dayStart || bz.start >= dayEnd) return;
                    var a = UI.wall(Math.max(bz.start, dayStart), S.tz);
                    var endW = UI.wall(Math.min(bz.end, dayEnd - 60000), S.tz);
                    var top = Math.max((a.h + a.min / 60 - minH) * hh, 0);
                    var height = Math.max((endW.h + endW.min / 60 - a.h - a.min / 60) * hh, 0.5);
                    cells.push(h('div', { 'class': 'busy', style: 'top:' + top + 'rem;height:' + height + 'rem;inset-inline-start:auto;width:45%', text: t('poll_busy') }));
                });
            }
            grid.appendChild(h('div', { 'class': 'week-col', style: 'height:' + ((maxH - minH) * hh) + 'rem' }, cells));
        });
        return h('div', {}, [h('div', { 'class': 'week-scroll' }, grid), P.overlay && P.busy.length ? h('p', { 'class': 'tiny muted-text', style: 'padding:0 1.5rem 1rem', text: t('poll_busy_note') }) : null]);

        function block(o, style) {
            var val = P.draft[o.key] || '';
            var c = counts(o, all);
            var can = editable() && !isPast(o);
            return h('button', { type: 'button', 'class': 'wblock' + (o.allDay ? ' allday' : ''), style: style, 'data-opt': o.key, 'data-v': GLYPH[val] || '', disabled: !can, 'aria-label': labelValue(optLabel(o), answerLabel(val)), title: noteText(o) || null, onclick: function () {
                cycle(o.key);
                patchVote(o.key, '.wblock[data-opt="' + esc(o.key) + '"]');
            } }, [h('span', { 'class': 'wb-icon' }, GLYPH_ICON[val] ? icon(GLYPH_ICON[val]) : null), h('span', { text: o.allDay ? t('poll_all_day') : range(o) }), h('span', { style: 'opacity:0.8', text: t('poll_week_counts', { yes: c.yes, maybe: c.ifNeedBe }) })]);
        }
    }

    function patchBlock(el, o, all) {
        var val = P.draft[o.key] || '';
        var c = counts(o, all);
        el.setAttribute('data-v', GLYPH[val] || '');
        el.setAttribute('aria-label', labelValue(optLabel(o), answerLabel(val)));
        el.firstChild.replaceChildren.apply(el.firstChild, GLYPH_ICON[val] ? [icon(GLYPH_ICON[val])] : []);
        el.lastChild.textContent = t('poll_week_counts', { yes: c.yes, maybe: c.ifNeedBe });
    }

    function emptyOptions() {
        return h('div', { 'class': 'empty' }, [icon('calendar', 'lg'), h('span', { text: t('poll_no_open_times') })]);
    }

    function answered() {
        return open().filter(function (o) { var v = P.draft[o.key]; return v && v !== 'unknown'; }).length;
    }

    function voteFoot() {
        if (P.editRow) {
            return h('div', { 'class': 'matrix-foot', id: 'vote-foot' }, [
                h('div', { 'class': 'row small muted-text', text: t('poll_editing_row', { name: P.editRow.name }) }),
                h('div', { 'class': 'row' }, [
                    h('button', { type: 'button', 'class': 'btn secondary auto md', id: 'row-cancel', text: t('common_cancel'), onclick: function () { P.editRow = null; render(); } }),
                    h('button', { type: 'button', 'class': 'btn auto md', id: 'row-save', text: t('poll_save_changes'), onclick: function (e) { saveRow(e.currentTarget); } })
                ])
            ]);
        }
        if (!editable()) return null;
        var m = me();
        var total = open().length;
        var n = answered();
        var known = !!m || bearerOk();
        var max = num(poll().maxVotesPerVoter);
        var primary = known ? t(m && m.status === 'responded' ? 'poll_save_changes' : 'poll_save_vote') : t('poll_continue');
        var cont = h('button', { type: 'button', 'class': 'btn auto md', id: 'continue-btn', disabled: !n && !P.declined }, [primary, icon('arrow', 'flip')]);
        cont.addEventListener('click', function () {
            if (known) submitVote(cont, null).catch(function () { }); else identifyDialog();
        });
        return h('div', { 'class': 'matrix-foot', id: 'vote-foot' }, [
            h('div', { 'class': 'row small muted-text' }, [h('span', { id: 'answered', text: t('poll_answered', { n: n, total: total }) }), max ? h('span', { id: 'yes-count', text: t('poll_yes_count', { n: Object.keys(P.draft).filter(function (k) { return P.draft[k] === 'yes'; }).length, max: max }) }) : null]),
            h('div', { 'class': 'row' }, [
                h('button', { type: 'button', 'class': 'btn ghost-danger auto md', id: 'decline-btn', title: t('poll_decline_title'), text: t('poll_decline'), onclick: function () {
                    open().forEach(function (o) { P.draft[o.key] = 'no'; });
                    P.declined = true;
                    render();
                    refocus('#continue-btn');
                } }),
                cont
            ])
        ]);
    }

    function votesPayload() {
        var out = {};
        var keys = {};
        options().forEach(function (o) { keys[o.key] = true; });
        Object.keys(P.draft).forEach(function (k) {
            var v = P.draft[k];
            if (keys[k] && (v === 'yes' || v === 'ifNeedBe' || v === 'no')) out[k] = v;
        });
        return out;
    }

    function saveRow(button) {
        button.disabled = true;
        API.call('vote', { path: P.r.path, token: P.token || null, responseId: P.editRow.id, votes: P.editRow.votes, locale: UI.locale() }, true).then(function () {
            P.editRow = null;
            V.prefetchChallenge(P.r.path, 'vote');
            toast(t('poll_row_saved'));
            load(false);
        }, function (err) {
            button.disabled = false;
            voteError(err, null);
        });
    }

    function voteError(err, scope) {
        if (err.code === 'invalid') {
            if (!scope && (err.fields.name || err.fields.email) && poll().kind !== 'grid') {
                identifyDialog();
                return;
            }
            var shown = false;
            Object.keys(err.fields).forEach(function (f) {
                if (scope && (f === 'name' || f === 'email')) shown = fieldError(scope, 'voter-' + f, fieldMessage(err.fields[f], f)) || shown;
            });
            if (!shown) toast(err.fields.votes === 'tooMany' || Object.keys(err.fields).some(function (f) { return err.fields[f] === 'tooMany'; }) ? tn('poll_max_reached', num(poll().maxVotesPerVoter)) : t('poll_err_votes'));
            return;
        }
        if (err.code === 'closed' || err.code === 'full' || err.code === 'forbidden') {
            closeModal();
            if (!P.unsent) toast(t('poll_err_' + err.code));
            load(false);
            return;
        }
        if (err.code === 'rateLimited') { toast(t('poll_status_rateLimited_title')); return; }
        if (err.code === 'captchaRequired') { toast(t('poll_err_captcha')); return; }
        if (err.code === 'notAvailable') { closeModal(); failure(err); return; }
        toast(t('common_err_server'));
    }

    function submitVote(button, ident, scope) {
        var m = me();
        var body = {
            path: P.r.path,
            token: P.token || null,
            votes: votesPayload(),
            decline: P.declined,
            locale: UI.locale()
        };
        if (ident) {
            body.name = ident.name;
            body.email = ident.email || null;
            body.followVotes = ident.followVotes;
            body.wantsFinal = ident.wantsFinal;
            body.wantsReminders = true;
        } else if (m) {
            body.followVotes = !!m.followVotes;
            body.wantsReminders = m.wantsReminders !== false;
            body.wantsFinal = m.wantsFinal !== false;
            body.holds = !!m.holds;
        }
        if (!m && bearerOk()) body.holds = !!P.holds;
        if (poll().kind === 'grid') {
            body.availability = gridEncode();
            delete body.votes;
        }
        var box = modal ? modal.el : scope || $('#vote-foot');
        var locked = box ? $$('button, input, textarea', box).filter(function (x) { return x !== button && !x.disabled; }) : [];
        locked.forEach(function (x) { x.disabled = true; });
        button.disabled = true;
        P.submitting = true;
        setBusy(button, true, V.powState() === 'solving' ? 'poll_verifying' : 'poll_saving');
        function release() {
            P.submitting = false;
            setBusy(button, false);
            locked.forEach(function (x) { x.disabled = false; });
        }
        return API.call('vote', body, true).then(function (res) {
            release();
            V.prefetchChallenge(P.r.path, 'vote');
            closeModal();
            if (ident) P.remember = ident.remember;
            if (res.status === 'pending' && res.verify) {
                var pending = pendingVerify(res, ident ? ident.email : '', Object.assign({}, P.draft), str(res.token));
                var p = poll();
                if (pending.held || p.verifyEmail) {
                    P.verify = pending;
                    render();
                    return res;
                }
                return API.call('get', { path: P.r.path, token: P.token || null }).then(function (data) {
                    var fresh = obj(obj(data).poll);
                    if (str(fresh.participation)) p.participation = fresh.participation;
                    if (typeof fresh.verifyEmail === 'boolean') p.verifyEmail = fresh.verifyEmail;
                }, function () {}).then(function () {
                    pending.held = p.participation === 'invitedOnly';
                    P.verify = pending;
                    render();
                    return res;
                });
            }
            if (str(res.token)) {
                P.token = res.token;
                if (P.remember) remember(P.r.path, res.token); else remember(P.r.path, '');
            }
            P.saved = { email: res.verify && m ? str(m.email) : ident ? ident.email : (m && m.email) || '' };
            P.stage = 'saved';
            if (res.verify && str(obj(res.verify).token)) {
                P.verify = pendingVerify(res, ident ? ident.email : '', Object.assign({}, P.draft), str(res.token));
                P.verify.held = false;
                P.verify.change = true;
            }
            return reloadWith(res.token).then(function () { return res; });
        }, function (err) {
            release();
            button.disabled = false;
            if (err.code === 'closed' && poll().kind !== 'grid' && draftHas()) P.unsent = Object.assign({}, P.draft);
            voteError(err, scope);
            throw err;
        });
    }

    function setBusy(button, on, key) {
        if (on) {
            button.busyKids = Array.prototype.slice.call(button.childNodes);
            button.setAttribute('aria-busy', 'true');
            button.replaceChildren(h('span', { 'class': 'spinner', 'aria-hidden': 'true' }), t(key));
        } else if (button.busyKids) {
            button.setAttribute('aria-busy', 'false');
            button.replaceChildren.apply(button, button.busyKids);
            button.busyKids = null;
        }
    }

    function reloadWith(token) {
        return API.call('get', { path: P.r.path, token: token || P.token || null }).then(function (data) {
            accept(data, token || P.token);
            render();
            var saved = $('#saved-title');
            if (saved) saved.focus();
        }, failure);
    }

    function identifyDialog() {
        var p = poll();
        var mode = p.voterEmail === 'off' ? 'off' : p.voterEmail === 'required' || p.verifyEmail ? 'required' : 'optional';
        var name = h('input', { 'class': 'input', id: 'voter-name', autocomplete: 'name', maxlength: String(LIMIT_NAME), required: true });
        var email = h('input', { 'class': 'input', id: 'voter-email', type: 'email', autocomplete: 'email', maxlength: String(LIMIT_EMAIL), required: mode === 'required' });
        var follow = checkRow('opt-updates', t('poll_opt_follow'), false);
        var final = checkRow('opt-final', t('poll_opt_final'), true);
        var keep = checkRow('opt-remember', t('poll_opt_remember'), P.remember);
        var submit = h('button', { type: 'submit', 'class': 'btn', id: 'identify-submit', text: t('poll_save_vote') });
        var form = h('form', { 'class': 'form', id: 'identify-form', novalidate: true }, [
            field('voter-name', t('poll_your_name'), name, t('poll_name_hint')),
            mode === 'off' ? null : field('voter-email', t('poll_email'), email, t(mode === 'required' ? 'poll_email_hint_required' : 'poll_email_hint'), mode === 'optional'),
            h('details', { 'class': 'fine' }, [h('summary', { text: t(mode === 'off' ? 'poll_device_options' : 'poll_email_device_options') }), h('div', { 'class': 'form', style: 'gap:0.625rem' }, [
                mode === 'off' ? null : follow.el, mode === 'off' ? null : final.el, keep.el
            ])]),
            h('p', { 'class': 'tiny muted-text', id: 'identify-privacy', text: t(mode === 'off' ? 'poll_privacy_noemail' : 'poll_privacy') }),
            powNote(),
            h('div', { 'class': 'dialog-foot' }, [h('button', { type: 'button', 'class': 'btn secondary', id: 'back-to-vote', text: t('common_back'), onclick: closeModal }), submit])
        ]);
        form.addEventListener('submit', function (e) {
            e.preventDefault();
            var n = name.value.trim();
            var em = email.value.trim();
            var bad = fieldError(form, 'voter-name', nameError(n));
            if (mode !== 'off') bad = fieldError(form, 'voter-email', emailError(em, mode === 'required')) || bad;
            if (bad) { var f = $('[aria-invalid=true]', form); if (f) f.focus(); return; }
            submitVote(submit, { name: n, email: mode === 'off' ? '' : em, followVotes: follow.input.checked, wantsFinal: final.input.checked, remember: keep.input.checked }, form).catch(function () { return null; });
        });
        openModal(dialog('identify-dialog', t('poll_identify_title'), [form]));
        name.focus();
    }

    function powNote() {
        if (V.powState() === 'idle') return null;
        var label = h('span');
        var meter = null;
        var box = h('div', { 'class': 'pow-note tiny muted-text', id: 'captcha', role: 'status' }, label);
        var paint = function (state) {
            var solving = state === 'solving';
            if (solving) {
                P.powNoteHeight = 0;
                box.style.minHeight = '';
                if (!meter) {
                    meter = V.powMeter();
                    box.appendChild(meter);
                }
            } else if (meter) {
                if (box.offsetHeight) P.powNoteHeight = box.offsetHeight;
                meter.remove();
                meter = null;
            }
            if (!solving && P.powNoteHeight) box.style.minHeight = P.powNoteHeight + 'px';
            label.textContent = t(solving ? 'poll_captcha_solving' : 'poll_captcha_done');
        };
        var listen = function (state) { if (box.isConnected) paint(state); };
        listen.note = box;
        paint(V.powState());
        V.pow.listeners = V.pow.listeners.filter(function (fn) { return !fn.note || fn.note.isConnected; });
        V.pow.listeners.push(listen);
        return box;
    }

    function savedBanner() {
        if (P.stage !== 'saved') return null;
        var p = poll();
        var m = me();
        var email = P.saved && P.saved.email;
        var detail;
        if (p.editPolicy === 'none') detail = email ? t('poll_saved_final_email', { email: email }) : t('poll_saved_final');
        else if (bearerOk()) detail = t('poll_saved_account');
        else if (P.r.fromLink) detail = t('poll_saved_link');
        else if (email) detail = t(P.remember ? 'poll_saved_email' : 'poll_saved_email_only', { email: email });
        else detail = t(P.remember ? 'poll_saved_browser' : 'poll_saved_no_edit');
        return h('div', { 'class': 'alert success', id: 'saved', role: 'status' }, [icon('check'), h('div', { 'class': 'grow' }, [
            twoParts(h('strong', { id: 'saved-title', tabindex: '-1', text: t('poll_saved_title') }), h('span', { id: 'saved-detail', text: detail })),
            h('div', { 'class': 'alert-actions' }, [
                p.editPolicy !== 'none' && m && perms().vote ? h('button', { type: 'button', 'class': 'linkish', id: 'edit-again', text: t('poll_change_vote'), onclick: function () {
                    P.stage = 'vote';
                    render();
                    var tile = $('#vote-tile');
                    if (tile) tile.scrollIntoView({ behavior: 'smooth' });
                    refocus('#vote-tile .vcell[data-row="me"]:not([disabled]), #vote-tile .vbtn[tabindex="0"]:not([disabled]), #vote-tile .wblock:not([disabled]), #vote-tile .mday[aria-pressed="true"]');
                } }) : null,
                h('button', { type: 'button', 'class': 'linkish', id: 'see-results', text: t('poll_see_results'), onclick: function () { go('results'); } })
            ])
        ])]);
    }

    function voteView() {
        var p = poll();
        if (window.matchMedia && window.matchMedia('(max-width: 40em)').matches && !P.viewChosen) { P.view = 'list'; P.viewChosen = true; }
        P.viewChosen = true;
        var all = people();
        var best = bestKey(all);
        var panel = panelFor(all, best);
        var respondedN = others().length + (me() && voted(me()) ? 1 : 0);
        var invitedN = responses().filter(function (r) { return r.status !== 'pending'; }).length;
        var aside = h('aside', { 'class': 'tile info', 'aria-labelledby': 'poll-title' }, infoHead(t('poll_eyebrow'), p.participation === 'invitedOnly' ? [chip(t('poll_invited_only'), '', 'lock')] : null).concat([
            h('ul', { 'class': 'meta-list' }, [
                deadlineItem(),
                str(p.location) ? h('li', {}, [icon('pin'), h('span', { dir: 'auto', text: p.location })]) : null
            ]),
            wideDetails(t('poll_details'), [
                h('ul', { 'class': 'meta-list' }, [
                    lengthItem(),
                    p.hasConference ? h('li', {}, [icon('video'), h('span', { text: t('poll_video_later') })]) : null,
                    h('li', {}, [icon('users'), h('span', { id: 'info-responded', text: p.participation === 'invitedOnly' ? t('poll_invited_responded', { n: respondedN, total: invitedN }) : tn('poll_responses_so_far', respondedN) })])
                ]),
                descBlock()
            ]),
            orgStrip(),
            infoActions(),
            howItWorks()
        ]));
        var tile = h('section', { 'class': 'tile flush', id: 'vote-tile', 'aria-labelledby': 'vote-title' }, [
            h('div', { 'class': 'tile-head' }, [
                h('div', {}, [h('h2', { 'class': 'tile-title', id: 'vote-title', text: t(editable() ? 'poll_pick_title' : 'poll_answers_title') }), h('p', { 'class': 'tile-sub', id: 'vote-sub', text: !editable() ? t('poll_answers_hint') : P.view === 'list' || P.view === 'month' ? t('poll_answer_hint') : t((touchFirst() ? 'poll_tap_hint' : 'poll_cycle_hint') + (allowMaybe() ? '' : '_two')) })]),
                legend()
            ]),
            h('div', { 'class': 'toolbar compact' }, [viewSeg(), h('div', { 'class': 'row nowrap' }, [zoneButton(render), displayOptions()])]),
            h('div', { 'class': 'view-panel', id: 'view-' + P.view, 'data-best': best || '', 'data-people': String(all.length) }, panel),
            voteFoot()
        ]);
        setPage('wide', h('div', { 'class': 'layout' }, [aside, h('main', { 'class': 'col', id: 'poll-main' }, [banners(), savedBanner(), tile])]), t('poll_page_title', { title: str(p.title) }));
    }

    function shareDialog() {
        var url = shareUrl();
        var copy = h('button', { type: 'button', 'class': 'btn sm auto', id: 'copy-link' }, [icon('copy'), h('span', { text: t('poll_copy_link') })]);
        copy.addEventListener('click', function () {
            var label = copy.lastChild;
            (navigator.clipboard ? navigator.clipboard.writeText(url) : Promise.reject()).then(function () {
                label.textContent = t('poll_copied');
                setTimeout(function () { label.textContent = t('poll_copy_link'); }, 1400);
            }, function () { toast(t('poll_copy_failed')); });
        });
        var personal = !!P.r.fromLink || !!location.hash;
        openModal(dialog('share-dialog', t('poll_share_title'), [
            personal ? h('div', { 'class': 'alert warn', id: 'share-personal' }, [icon('alert'), h('span', { text: t('poll_share_personal') })]) : null,
            poll().participation === 'invitedOnly' ? h('p', { 'class': 'small muted-text', text: t('poll_share_invited') }) : null,
            h('div', { 'class': 'copy-field' }, [h('code', { id: 'share-url', text: url }), copy]),
            h('div', { 'class': 'share-grid' }, [h('a', { 'class': 'chip-btn', id: 'share-mail', href: 'mailto:?' + 'subject=' + encodeURIComponent(str(poll().title)) + '&body=' + encodeURIComponent(url) }, [icon('mail'), t('poll_share_email')])])
        ]));
    }

    function discussion(tab) {
        var p = poll();
        var list = people();
        var current = p.allowComments ? tab : 'people';
        var body = h('div');
        var composer = null;
        function paint() {
            UI.clear(body);
            if (current === 'comments') {
                var items = arr(P.data.comments).map(obj);
                body.appendChild(h('div', { 'class': 'comments', id: 'comments', role: 'tabpanel', 'aria-labelledby': 'tab-comments' }, items.length ? items.map(function (c) {
                    var name = str(c.author);
                    return h('div', { 'class': 'comment' }, [avatar(name), h('div', {}, [
                        h('div', { 'class': 'comment-meta' }, [h('b', { dir: 'auto', text: name }), c.isOrganizer ? chip(t('poll_organizer')) : null, h('span', { text: num(c.createdAt) ? fmt(c.createdAt * 1000, { weekday: 'short', day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit', hourCycle: S.h12 ? 'h12' : 'h23' }) : '' })]),
                        h('div', { 'class': 'comment-body', dir: 'auto', text: str(c.text) })
                    ])]);
                }) : h('p', { 'class': 'small muted-text', text: t('poll_no_comments') })));
            } else {
                var invited = p.participation === 'invitedOnly';
                var total = responses().filter(function (r) { return r.status !== 'pending'; }).length;
                body.appendChild(h('div', { role: 'tabpanel', id: 'people-list', 'aria-labelledby': 'tab-people' }, [
                    invited ? h('div', { 'class': 'progress', style: 'margin-bottom:1rem', 'aria-hidden': 'true' }, h('span', { style: 'width:' + Math.round(list.length / Math.max(total, 1) * 100) + '%' })) : null,
                    h('div', { 'class': 'people-list', style: 'max-height:none' }, list.map(function (x) {
                        return h('div', { 'class': 'person-row', style: 'grid-template-columns:auto minmax(0,1fr) auto' }, [avatar(x.name, 'sm'), h('span', { 'class': 'who', dir: 'auto', text: whoText(x) }), x.organizer ? chip(t('poll_organizer')) : x.declined ? chip(t('poll_declined')) : h('span')]);
                    }))
                ]));
            }
        }
        var panelIds = { comments: 'comments', people: 'people-list' };
        var tabsEl = p.allowComments ? tabs([['comments', twoParts(t('poll_comments'), chip(fmtNum(arr(P.data.comments).length))), panelIds.comments], ['people', twoParts(t('poll_people'), chip(fmtNum(list.length))), panelIds.people]], current, function (k) {
            current = k;
            $$('[role=tab]', tabsEl).forEach(function (b) {
                var key = b.getAttribute('data-tab');
                var on = key === k;
                b.setAttribute('aria-selected', String(on));
                b.tabIndex = on ? 0 : -1;
                if (on) b.setAttribute('aria-controls', panelIds[key]); else b.removeAttribute('aria-controls');
            });
            if (composer) composer.hidden = k !== 'comments';
            paint();
        }) : null;
        if (p.allowComments && perms().comment) {
            var text = h('textarea', { 'class': 'textarea', id: 'comment-text', rows: '2', maxlength: String(LIMIT_COMMENT), placeholder: t('poll_comment_placeholder'), 'aria-label': t('poll_add_comment'), 'aria-describedby': 'comment-err' });
            var post = h('button', { type: 'submit', 'class': 'btn auto sm', id: 'comment-post' }, [icon('send'), t('poll_post')]);
            var cerr = h('p', { 'class': 'field-error', id: 'comment-err', hidden: true });
            var flag = function (message) {
                text.setAttribute('aria-invalid', 'true');
                cerr.textContent = message;
                cerr.hidden = false;
                text.focus();
            };
            var unflag = function () {
                if (cerr.hidden) return;
                cerr.hidden = true;
                text.setAttribute('aria-invalid', 'false');
            };
            composer = h('form', { 'class': 'sheet-foot composer', id: 'composer', novalidate: true, hidden: current !== 'comments' }, [text, cerr, h('div', { 'class': 'row', style: 'justify-content:flex-end' }, post)]);
            composer.addEventListener('input', unflag);
            composer.addEventListener('submit', function (e) {
                e.preventDefault();
                var body2 = text.value.trim();
                if (!body2) { flag(t('poll_err_comment_empty')); return; }
                if (tooLong(body2, LIMIT_COMMENT)) { flag(t('poll_err_comment_long')); return; }
                post.disabled = true;
                API.call('comment', { path: P.r.path, token: P.token || null, text: body2 }, true).then(function (res) {
                    post.disabled = false;
                    V.prefetchChallenge(P.r.path, 'comment');
                    P.data.comments = arr(res.comments);
                    text.value = '';
                    current = 'comments';
                    paint();
                    var btn = $('#comments-btn span');
                    if (btn) btn.textContent = t('poll_comments_n', { n: P.data.comments.length });
                }, function (err) {
                    post.disabled = false;
                    if (err.code === 'invalid') { flag(err.fields.text === 'tooLong' ? t('poll_err_comment_long') : t('poll_err_comment_empty')); return; }
                    toast(err.code === 'closed' ? t('poll_err_comments_closed') : err.code === 'forbidden' ? t('poll_comment_vote_first') : err.code === 'rateLimited' ? t('poll_status_rateLimited_title') : t('common_err_server'));
                });
            });
            V.prefetchChallenge(P.r.path, 'comment');
        } else if (p.allowComments && perms().vote) {
            composer = h('div', { 'class': 'sheet-foot composer', id: 'composer', hidden: current !== 'comments' }, h('p', { 'class': 'small muted-text', id: 'comment-vote-first', text: t('poll_comment_vote_first') }));
        }
        paint();
        openModal(sheet('side-sheet', t(p.allowComments ? 'poll_discussion' : 'poll_people'), tabsEl, body, composer));
    }

    function endView(forced) {
        var p = poll();
        var kind = forced || p.status;
        var name = hostLine();
        var deadline = num(p.deadline) ? fmt(p.deadline * 1000, { weekday: 'short', day: 'numeric', month: 'short', hour: 'numeric', minute: '2-digit', hourCycle: S.h12 ? 'h12' : 'h23' }) : '';
        var spec;
        if (kind === 'full') spec = ['users', 'warn', 'poll_end_full'];
        else if (kind === 'cancelled') spec = ['ban', 'bad', 'poll_end_cancelled'];
        else if (kind === 'archived') spec = ['archive', '', 'poll_end_archived'];
        else if (p.closeReason === 'deadline') spec = ['hourglass', 'warn', 'poll_end_deadline'];
        else if (p.closeReason === 'past') spec = ['clock', '', 'poll_end_past'];
        else if (p.closeReason === 'consensus') spec = ['check', 'ok', 'poll_end_consensus'];
        else spec = ['lock', '', 'poll_end_closed'];
        var actions = h('div', { 'class': 'actions' });
        if (kind === 'full') actions.appendChild(h('button', { type: 'button', 'class': 'btn secondary md', id: 'already-voted', onclick: function () { go('recover'); } }, [icon('key'), t('poll_already_voted')]));
        else if (kind !== 'cancelled' && p.kind !== 'grid' && people().length) actions.appendChild(h('button', { type: 'button', 'class': 'btn secondary md', id: 'see-results', onclick: function () { go('results'); } }, [icon('table'), t('poll_see_results')]));
        if ((kind === 'cancelled' || kind === 'archived') && canDelete()) {
            actions.appendChild(h('button', { type: 'button', 'class': 'btn danger md', id: 'org-delete', onclick: function (e) {
                if (window.confirm(t('poll_delete_confirm'))) organizer(e.currentTarget, { action: 'delete' }).catch(function () { return null; });
            } }, [icon('trash'), t('poll_delete')]));
        }
        var message = str(p.statusMessage);
        var title = t(spec[2] + '_title');
        var chosen = kind === 'archived' ? outcomeSlot() : null;
        setPage('narrow', h('main', { 'class': 'tile stack', 'data-status': kind === 'closed' ? 'closed-' + (p.closeReason || 'manual') : kind }, [
            h('div', { 'class': 'head' }, [h('span', { 'class': 'eyebrow neutral', text: t(p.kind === 'grid' ? 'poll_eyebrow_grid' : 'poll_eyebrow') }), h('h1', { 'class': 'page-title', id: 'poll-title', dir: 'auto', text: str(p.title) }), name ? h('p', { 'class': 'lead', text: t('poll_organized_by', { name: name }) }) : null]),
            h('div', { 'class': 'outcome' }, [
                h('span', { 'class': 'state-badge' + (spec[1] ? ' ' + spec[1] : '') }, icon(spec[0])),
                h('h2', { id: 'status-title', text: title }),
                h('p', { text: t(spec[2] + '_text', { name: name || t('poll_the_organizer'), date: deadline }) }),
                chosen ? h('p', { id: 'archived-when', style: 'font-weight:650', text: t(chosen.allDay ? 'poll_archived_when' : 'poll_archived_when_zone', { when: whenText(chosen, pollZone()), zone: V.zoneName(pollZone()) }) }) : null,
                message ? h('div', { 'class': 'desc quote', id: 'status-message', dir: 'auto', style: 'width:100%;padding:0.875rem 1rem;border-radius:calc(var(--radius) + 4px);background:var(--muted);text-align:start', text: t('common_quoted', { text: message }) }) : null,
                actions.firstChild ? actions : null
            ]),
            unsentBlock()
        ]), t('poll_state_title', { title: str(p.title), state: title }));
    }

    function unsentBlock() {
        var draft = P.unsent;
        if (!draft) return null;
        var rows = options().filter(function (o) { var v = draft[o.key]; return v === 'yes' || v === 'ifNeedBe' || v === 'no'; }).map(function (o) {
            var v = draft[o.key];
            return h('div', {}, [h('span', { text: optLabel(o) }), chip(answerLabel(v), v === 'yes' ? 'success' : v === 'ifNeedBe' ? 'warn' : '')]);
        });
        return h('div', { 'class': 'stack', id: 'unsent', style: 'gap:0.75rem;text-align:start' }, [
            h('div', { 'class': 'alert warn', role: 'status' }, [icon('alert'), h('span', { text: t('poll_unsent') })]),
            rows.length ? h('div', { 'class': 'mini-opts' }, rows) : null
        ]);
    }

    function invitedGate() {
        var p = poll();
        var name = hostLine();
        var signed = bearerOk() ? obj(P.data.signedIn) : null;
        var account = signed ? str(signed.email) || str(signed.name) : '';
        var email = h('input', { 'class': 'input', id: 'inv-email', type: 'email', autocomplete: 'email', maxlength: String(LIMIT_EMAIL), placeholder: t('poll_email_placeholder') });
        var send = h('button', { type: 'submit', 'class': 'btn secondary', id: 'inv-send', text: t('poll_email_my_link') });
        var form = h('form', { 'class': 'form', novalidate: true }, [field('inv-email', t('poll_invited_by_email'), email, t('poll_invited_by_email_hint')), send]);
        form.addEventListener('submit', function (e) {
            e.preventDefault();
            recoverSubmit(form, email, send);
        });
        V.prefetchChallenge(P.r.path, 'recover');
        setPage('narrow', h('main', { 'class': 'tile stack', 'data-gate': 'invited-only' }, [
            h('div', { 'class': 'head' }, [h('span', { 'class': 'eyebrow', text: t('poll_eyebrow') }), h('h1', { 'class': 'page-title', id: 'poll-title', dir: 'auto', text: str(p.title) }), name ? h('p', { 'class': 'lead', text: t('poll_organized_by', { name: name }) }) : null]),
            h('div', { 'class': 'stack' }, [
                P.revoked || P.badLink ? h('div', { 'class': 'alert warn', id: 'link-alert', role: 'alert' }, [icon('link'), h('span', { 'class': 'grow', text: linkProblem() })]) : null,
                h('div', { 'class': 'outcome' }, [h('span', { 'class': 'state-badge info' }, icon('users')), h('h2', { id: 'status-title', text: t('poll_gate_invited_title') }), h('p', { id: 'gate-text', text: account ? t('poll_gate_signed_in_text', { account: account }) : t('poll_gate_invited_text') })]),
                bearerOk() ? h('button', { type: 'button', 'class': 'btn secondary', id: 'gate-signout', onclick: function () { UI.signOut(); location.reload(); } }, [icon('user'), t('common_sign_out')])
                    : h('button', { type: 'button', 'class': 'btn', id: 'gate-signin', onclick: signIn }, [icon('user'), t('poll_sign_in_account')]),
                h('div', { 'class': 'divider' }),
                form
            ])
        ]), t('poll_state_title', { title: str(p.title), state: t('poll_gate_invited_title') }));
    }

    function recoverSubmit(form, email, button) {
        var value = email.value.trim();
        if (fieldError(form, email.id, emailError(value, true))) { email.focus(); return; }
        button.disabled = true;
        API.call('recover', { path: P.r.path, email: value }, true).then(function () {
            recoverSent(value);
        }, function (err) {
            button.disabled = false;
            if (err.code === 'invalid') fieldError(form, email.id, t('poll_err_email'));
            else toast(err.code === 'rateLimited' ? t('poll_status_rateLimited_title') : t('common_err_server'));
        });
    }

    function recoverView() {
        var email = h('input', { 'class': 'input', id: 'rec-email', type: 'email', autocomplete: 'email', maxlength: String(LIMIT_EMAIL), placeholder: t('poll_email_placeholder') });
        var send = h('button', { type: 'submit', 'class': 'btn', id: 'rec-send', text: t('poll_send_links') });
        var form = h('form', { 'class': 'form', 'data-landing': 'recover', novalidate: true }, [
            h('div', { 'class': 'outcome' }, [h('span', { 'class': 'state-badge brand' }, icon('key')), h('h1', { 'class': 'page-title', id: 'status-title', text: t('poll_recover_title') }), h('p', { text: t('poll_recover_text') })]),
            field('rec-email', t('poll_email'), email),
            send,
            h('p', { 'class': 'tiny muted-text', style: 'text-align:center', text: t('poll_recover_noemail') }),
            h('button', { type: 'button', 'class': 'linkish', id: 'rec-back', style: 'align-self:center', text: t('poll_back_to_poll'), onclick: function () { go(''); } })
        ]);
        form.addEventListener('submit', function (e) {
            e.preventDefault();
            recoverSubmit(form, email, send);
        });
        V.prefetchChallenge(P.r.path, 'recover');
        setPage('narrow', h('main', { 'class': 'tile stack' }, form), t('poll_recover_title'));
        email.focus();
    }

    function recoverSent(email) {
        setPage('narrow', h('main', { 'class': 'tile stack', 'data-landing': 'recover-sent' }, h('div', { 'class': 'outcome' }, [
            h('span', { 'class': 'state-badge ok' }, icon('mail')),
            h('h1', { 'class': 'page-title', id: 'status-title', text: t('poll_inbox_title') }),
            h('p', { text: t('poll_inbox_text', { email: email }) }),
            h('div', { 'class': 'actions' }, h('button', { type: 'button', 'class': 'btn secondary md', id: 'rec-back', text: t('poll_back_to_poll'), onclick: function () { go(''); } }))
        ])), t('poll_inbox_title'));
    }

    function pendingVerify(res, email, votes, editToken) {
        var v = obj(res.verify);
        return { token: str(v.token), expires: V.instant(v.expires), heldUntil: V.instant(v.heldUntil), email: str(v.email) || email, votes: votes, editToken: editToken, held: poll().participation === 'invitedOnly' };
    }

    function unconfirmedNote(v) {
        var hours = v.heldUntil ? Math.ceil((v.heldUntil - now()) / HOUR_MS) : 0;
        return h('p', { 'class': 'tiny muted-text', id: 'unconfirmed-note', style: 'text-align:center', text: hours > 0 ? tn('poll_unconfirmed_hours', hours) : t('poll_unconfirmed_note') });
    }

    function verifySummary(v) {
        var summary = open().filter(function (o) { return v.votes[o.key] === 'yes' || v.votes[o.key] === 'ifNeedBe'; }).slice(0, 6).map(function (o) {
            return h('div', {}, [h('span', { text: optLabel(o) }), chip(answerLabel(v.votes[o.key]), v.votes[o.key] === 'yes' ? 'success' : 'warn')]);
        });
        return summary.length ? h('div', { 'class': 'mini-opts' }, summary) : null;
    }

    function heldView() {
        var v = P.verify;
        var enter = h('button', { type: 'button', 'class': 'btn', id: 'enter-code', text: t('poll_enter_code'), onclick: function () { v.held = false; render(); } });
        setPage('narrow', h('main', { 'class': 'tile stack', 'data-gate': 'held' }, [
            h('div', { 'class': 'outcome' }, [
                h('span', { 'class': 'state-badge warn' }, icon('hourglass')),
                h('h1', { 'class': 'page-title', id: 'v-title', tabindex: '-1', text: t('poll_held_title') }),
                h('p', {}, v.email ? V.rich('poll_held_text', { email: h('b', { dir: 'ltr', text: v.email }) }) : t('poll_held_text_none'))
            ]),
            verifySummary(v),
            enter,
            unconfirmedNote(v)
        ]), t('poll_held_title'));
        $('#v-title').focus();
    }

    function verifyView() {
        var v = P.verify;
        if (v.held) return heldView();
        var alert = h('div', { 'class': 'alert', role: 'alert', id: 'code-alert', hidden: true }, [icon('alert'), h('span', { 'class': 'grow' })]);
        var confirm = h('button', { type: 'submit', 'class': 'btn', id: 'code-confirm', text: t('poll_verify_continue') });
        var otp = V.otpInputs(function () { submit(); });
        otp.el.classList.add('code-input');
        function showAlert(text, ok) {
            alert.className = ok ? 'alert success' : 'alert';
            alert.setAttribute('role', ok ? 'status' : 'alert');
            alert.firstChild.replaceWith(icon(ok ? 'check' : 'alert'));
            alert.lastChild.textContent = text;
            alert.hidden = false;
        }
        function submit() {
            var code = otp.value();
            if (confirm.disabled) return;
            if (code.length !== 6) {
                otp.focus();
                return;
            }
            confirm.disabled = true;
            resend.disabled = true;
            other.disabled = true;
            alert.hidden = true;
            var current = v;
            verifyCall({ token: v.token, code: code }).then(function (res) {
                if (P.verify !== current) return;
                var token = str(res.token) || v.editToken;
                P.verify = null;
                if (token) { P.token = token; if (P.remember) remember(P.r.path, token); }
                P.saved = { email: v.email };
                P.stage = 'saved';
                reloadWith(token);
            }, function (err) {
                if (P.verify !== current) return;
                confirm.disabled = false;
                resend.disabled = false;
                other.disabled = false;
                if (err.code === 'wrongCode') {
                    showAlert(err.attemptsLeft ? tn('poll_wrong_code', err.attemptsLeft) : t('poll_code_locked'));
                    otp.clear();
                } else if (err.code === 'expired') {
                    showAlert(t('poll_code_expired_resend'));
                } else if (err.code === 'notAvailable') {
                    showAlert(t(v.change ? 'poll_confirm_email_gone' : 'poll_code_expired'));
                } else if (err.code === 'forbidden') {
                    showAlert(t('poll_vote_refused'));
                    otp.el.hidden = true;
                    confirm.hidden = true;
                    resend.hidden = true;
                    var note = $('#unconfirmed-note');
                    if (note) note.hidden = true;
                } else if (err.code === 'closed' || err.code === 'full') {
                    P.verify = null;
                    toast(t('poll_err_' + err.code));
                    reloadWith(P.token);
                } else if (err.code === 'rateLimited') {
                    showAlert(t('poll_status_rateLimited_text'));
                } else if (err.code === 'disabled') {
                    P.verify = null;
                    failure(err);
                } else {
                    toast(t('common_err_server'));
                }
            });
        }
        var resend = h('button', { type: 'button', 'class': 'linkish', id: 'resend-code', text: t('poll_send_new_code') });
        resend.addEventListener('click', function () {
            resend.disabled = true;
            confirm.disabled = true;
            alert.hidden = true;
            var current = v;
            API.call('resend', { token: v.token }, 'vote').then(function (res) {
                if (P.verify !== current) return;
                resend.disabled = false;
                confirm.disabled = false;
                V.prefetchChallenge(P.r.path, 'vote');
                P.verify = pendingVerify(res, v.email, v.votes, v.editToken);
                P.verify.held = false;
                P.verify.change = v.change;
                v = P.verify;
                otp.clear();
                showAlert(t('poll_code_resent'), true);
            }, function (err) {
                if (P.verify !== current) return;
                resend.disabled = false;
                confirm.disabled = false;
                if (document.activeElement === document.body) resend.focus();
                if (err.code === 'rateLimited') showAlert(err.retryAfter > RESEND_WAIT_SHORT_SECS ? tn('poll_resend_wait_minutes', Math.ceil(err.retryAfter / 60)) : t('poll_resend_wait'));
                else if (err.code === 'expired' || err.code === 'notAvailable') showAlert(t(v.change ? 'poll_confirm_email_gone' : 'poll_code_expired'));
                else if (err.code === 'closed') { P.verify = null; toast(t('poll_err_closed')); reloadWith(P.token); }
                else toast(t('common_err_server'));
            });
        });
        var email = h('b', { dir: 'ltr', text: v.email });
        var title = t(v.change ? 'poll_confirm_email_title' : 'poll_check_email');
        var other = v.change
            ? h('button', { type: 'button', 'class': 'linkish', id: 'keep-email', text: t('poll_confirm_email_later'), onclick: function () {
                P.verify = null;
                render();
                var saved = $('#saved-title');
                if (saved) saved.focus();
            } })
            : h('button', { type: 'button', 'class': 'linkish', id: 'other-email', text: t('poll_other_email'), onclick: function () { P.verify = null; P.draft = v.votes; render(); identifyDialog(); } });
        var form = h('form', { 'class': 'form', 'data-gate': v.change ? 'confirm-email' : 'verify', novalidate: true }, [
            h('div', { 'class': 'outcome' }, [
                h('span', { 'class': 'state-badge brand' }, icon('mail')),
                h('h1', { 'class': 'page-title', id: 'v-title', text: title }),
                h('p', {}, v.change ? V.rich('poll_confirm_email_text', { email: email }) : v.email ? V.rich('poll_code_sent', { email: email }) : t('poll_code_sent_none'))
            ]),
            v.change ? null : verifySummary(v),
            alert,
            otp.el,
            confirm,
            h('div', { 'class': 'row', style: 'justify-content:center;gap:1rem' }, [resend, other]),
            v.change ? null : unconfirmedNote(v)
        ]);
        form.addEventListener('submit', function (e) { e.preventDefault(); submit(); });
        setPage('narrow', h('main', { 'class': 'tile stack' }, form), title);
        var first = $('#otp input');
        if (first) first.focus();
    }

    function verifyCall(body) {
        return API.post('verify', body).catch(function (err) {
            if (err.code !== 'rateLimited' || !err.retryAfter || err.retryAfter > VERIFY_RACE_RETRY_SECS) throw err;
            return new Promise(function (resolve) { setTimeout(resolve, err.retryAfter * 1000); }).then(function () {
                return API.post('verify', body);
            });
        });
    }

    function outcomeSlot() {
        var p = poll();
        var out = obj(p.outcome);
        var opt = options().filter(function (o) { return o.key === out.option; })[0];
        if (opt) return { start: opt.start, end: opt.end, allDay: opt.allDay, date: opt.date, key: opt.key };
        var start = num(out.start) * 1000;
        return start ? { start: start, end: start + num(out.duration) * 1000, allDay: !!out.allDay, date: out.allDay ? V.localDay(start, pollZone()) : null } : null;
    }

    function whenText(slot, zone) {
        var opts = { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric' };
        if (!slot) return '';
        if (slot.allDay) return t('poll_all_day_on', { date: dayText(slot.date, opts) });
        return t('common_date_time', { date: fmt(slot.start, opts, zone), time: t('common_time_range', { start: fmtTime(slot.start, zone), end: fmtTime(slot.end, zone) }) });
    }

    function finalView() {
        var p = poll();
        var out = obj(p.outcome);
        var slot = outcomeSlot();
        var name = hostLine();
        var zone = P.finalLocal ? S.tz : pollZone();
        var org = !!perms().organizer;
        var kids = [];
        if (org) {
            kids.push(h('div', { 'class': 'org-strip', id: 'org-strip' }, [
                h('span', { 'class': 'small' }, twoParts(h('b', { text: t('poll_final_org_title') }), t('poll_final_org_cancel_text'))),
                h('div', { 'class': 'row' }, [
                    h('button', { type: 'button', 'class': 'chip-btn', id: 'org-reopen', style: 'background:var(--card)', onclick: reopenDialog }, [icon('refresh'), t('poll_reopen')]),
                    h('button', { type: 'button', 'class': 'chip-btn', id: 'org-cancel', style: 'background:var(--card)', onclick: function () { closeDialog('cancel'); } }, [icon('ban'), t('poll_cancel_meeting')])
                ])
            ]));
        }
        var hero = [];
        if (slot) {
            var day = slot.allDay ? slot.date : V.localDay(slot.start, zone);
            hero.push(h('div', { 'class': 'big-date' }, [h('span', { 'class': 'm', text: dayText(day, { month: 'short' }) }), h('span', { 'class': 'd', text: dayText(day, { day: 'numeric' }) }), h('span', { 'class': 'w', text: dayText(day, { weekday: 'long' }) })]));
        }
        var when = whenText(slot, zone);
        hero.push(h('div', { 'class': 'stack', style: 'gap:0.5rem' }, [
            h('h1', { 'class': 'page-title', id: 'poll-title', dir: 'auto', text: str(p.title) }),
            h('p', { id: 'final-when', style: 'font-size:1.0625rem;font-weight:650', text: when }),
            slot && !slot.allDay ? h('div', { 'class': 'row' }, [chip(t('poll_zone_time', { zone: V.zoneName(zone) }), '', 'globe'), zone !== S.tz || P.finalLocal ? h('button', { type: 'button', 'class': 'linkish', id: 'final-zone', text: t(P.finalLocal ? 'poll_show_poll_zone' : 'poll_show_my_zone'), onclick: function () { P.finalLocal = !P.finalLocal; render(); } }) : null]) : null,
            name ? h('p', { 'class': 'small muted-text', text: t('poll_organized_by', { name: name }) }) : null
        ]));
        var join = V.safeUrl(obj(out.conference).joinUrl);
        var where = str(out.location) || str(p.location);
        var top = h('section', { 'class': 'tile stack', 'aria-labelledby': 'poll-title', 'data-outcome': out.automatic ? 'auto' : 'scheduled' }, [
            h('div', { 'class': 'row' }, [h('span', { 'class': 'eyebrow ok', text: t('poll_time_confirmed') }), out.automatic ? chip(t('poll_scheduled_auto'), '', 'sparkle') : null]),
            h('div', { 'class': 'final-hero' }, hero),
            out.automatic ? h('div', { 'class': 'alert success' }, [icon('sparkle'), h('span', { text: t('poll_auto_text') })]) : null,
            h('ul', { 'class': 'meta-list' }, [
                where ? h('li', {}, [icon('pin'), h('span', { dir: 'auto', text: where })]) : null,
                join ? h('li', {}, [icon('video'), h('span', {}, h('a', { href: join, target: '_blank', rel: 'noopener noreferrer', id: 'join-url', text: join.replace(/^https?:\/\//, '') }))]) : null
            ]),
            str(out.message) ? h('p', { 'class': 'small muted-text', id: 'final-message', dir: 'auto', text: name ? t('common_two_sentences', { a: t('common_quoted', { text: out.message }), b: name }) : t('common_quoted', { text: out.message }) }) : null
        ]);
        kids.push(top, P.unsent ? h('section', { 'class': 'tile' }, unsentBlock()) : null);
        if (slot) {
            var ev = { uid: str(out.eventUid) || 'poll-' + P.r.path.split('/').pop() + '-' + V.sec(slot.start) + '@' + location.hostname, file: 'invitation.ics', start: slot.start, end: slot.end, day: slot.allDay ? slot.date : null, title: str(p.title), where: where, url: join };
            kids.push(h('section', { 'class': 'tile stack' }, [
                h('h2', { 'class': 'tile-title', text: t('poll_add_calendar_title') }),
                h('p', { 'class': 'small muted-text', text: t(org ? 'poll_add_calendar_org_text' : 'poll_add_calendar_text') }),
                h('div', { 'class': 'row' }, V.calendarMenu(ev))
            ]));
        }
        if (slot && slot.key && p.kind !== 'grid') {
            var o = options().filter(function (x) { return x.key === slot.key; })[0];
            var c = counts(o);
            var total = Math.max(c.yes + c.ifNeedBe + c.no + c.none, 1);
            kids.push(h('section', { 'class': 'tile' }, h('details', {}, [
                h('summary', { 'class': 'row between', style: 'cursor:pointer;list-style:none' }, [h('span', { 'class': 'tile-title', text: t('poll_how_voted') }), h('span', { 'class': 'small muted-text', text: t('poll_vote_summary', { yes: c.yes, maybe: c.ifNeedBe, no: c.no }) })]),
                h('div', { 'class': 'stack', style: 'margin-top:1rem' }, [
                    h('div', { 'class': 'stackbar lg', role: 'img', 'aria-label': t('poll_vote_summary', { yes: c.yes, maybe: c.ifNeedBe, no: c.no }) }, [h('span', { 'class': 'y', style: 'width:' + (c.yes / total * 100) + '%' }), h('span', { 'class': 'm', style: 'width:' + (c.ifNeedBe / total * 100) + '%' }), h('span', { 'class': 'n', style: 'width:' + (c.no / total * 100) + '%' })]),
                    h('button', { type: 'button', 'class': 'linkish', id: 'see-results', style: 'align-self:flex-start', text: t('poll_see_results'), onclick: function () { go('results'); } })
                ])
            ])));
        }
        setPage('mid', h('main', { 'class': 'poll-view' }, kids), t('poll_state_title', { title: str(p.title), state: t('poll_time_confirmed') }));
    }

    function bar(c, big) {
        var total = Math.max(c.yes + c.ifNeedBe + c.no + c.none, 1);
        return h('div', { 'class': 'stackbar' + (big ? ' lg' : ''), role: 'img', 'aria-label': t('poll_bar_label', { yes: c.yes, maybe: c.ifNeedBe, no: c.no, none: c.none }) }, [
            h('span', { 'class': 'y', style: 'width:' + (c.yes / total * 100) + '%' }),
            h('span', { 'class': 'm', style: 'width:' + (c.ifNeedBe / total * 100) + '%' }),
            h('span', { 'class': 'n', style: 'width:' + (c.no / total * 100) + '%' })
        ]);
    }

    function firstName(name) { return str(name).split(/\s+/)[0]; }

    function resultsView() {
        var p = poll();
        var org = !!perms().organizer;
        var closed = p.status === 'closed';
        var list = people();
        if (p.kind === 'grid') return gridView();
        var sorted = byScore(options(), list);
        var all = sorted.list;
        var best = topKey(sorted);
        var byTime = h('div', { 'class': 'optlist', id: 'by-time', role: 'tabpanel', 'aria-labelledby': 'tab-time' }, all.map(function (o, i) {
            var c = counts(o, list);
            var yes = list.filter(function (x) { return x.votes[o.key] === 'yes'; }).map(function (x) { return firstName(x.name); });
            var maybe = list.filter(function (x) { return x.votes[o.key] === 'ifNeedBe'; }).map(function (x) { return firstName(x.name); });
            return h('div', { 'class': 'optrow' + (o.key === best ? ' best' : '') + (isPast(o) ? ' past' : ''), 'data-opt': o.key, style: 'grid-template-columns:auto minmax(0,1fr) auto' }, [
                h('span', { 'class': 'rank ' + (i < 3 ? 'r' + (i + 1) : 'rn'), text: fmtNum(i + 1) }),
                h('div', { 'class': 'optrow-main' }, [
                    h('div', { 'class': 'optrow-title' }, [optLabel(o), o.key === best ? ' ' : null, o.key === best ? chip(t('poll_best'), 'brand', 'star') : null]),
                    h('div', { style: 'margin:0.5rem 0 0.375rem;max-width:28rem' }, bar(c, true)),
                    h('div', { 'class': 'optrow-meta' }, [
                        yes.length ? h('span', { 'class': 'legend-item' }, [glyph('yes'), listAnd(yes)]) : null,
                        maybe.length ? h('span', { 'class': 'legend-item' }, [glyph('ifNeedBe'), listAnd(maybe)]) : null
                    ])
                ]),
                h('div', { 'class': 'row nowrap' }, [
                    h('span', { 'class': 'count-pill', style: 'font-size:0.9375rem' }, [h('span', { 'class': 'total-yes', text: fmtNum(c.yes) }), c.ifNeedBe ? h('span', { 'class': 'total-maybe', text: plusN(c.ifNeedBe) }) : null]),
                    org && !isPast(o) ? h('button', { type: 'button', 'class': 'btn sm auto' + (o.key === best ? '' : ' secondary'), 'data-pick': o.key, text: t('poll_pick'), onclick: function () { finalizeDialog(o.key); } }) : null
                ])
            ]);
        }));
        var head = h('tr', {}, [h('th', { 'class': 'name-col', scope: 'col', text: tn('poll_participants', list.length) })].concat(all.map(function (o) { return optHead(o, best); })));
        $$('.opt-flags, .opt-count', head).forEach(function (x) { x.remove(); });
        var body = h('tbody', {}, list.map(function (x) {
            var actions = null;
            if (org && x.id) {
                var btn = h('button', { type: 'button', 'class': 'icon-btn sm', 'aria-label': t('poll_actions_for', { name: x.name }) }, icon('more'));
                actions = popup('rm-' + x.id, btn, [menuItem('rm-del-' + x.id, 'trash', t('poll_delete_response'), function () {
                    if (!window.confirm(t('poll_delete_response_confirm', { name: x.name }))) { btn.focus(); return; }
                    var at = $$('#by-person .row-menu > button').indexOf(btn);
                    organizer(null, { action: 'removeResponse', responseId: x.id }).then(function () {
                        var rest = $$('#by-person .row-menu > button');
                        var next = rest[Math.min(at, rest.length - 1)] || $('#tab-person');
                        if (next) next.focus();
                    }, function () { if (btn.isConnected) btn.focus(); });
                }, 'danger')], 'menu');
                actions.classList.add('row-menu');
                $('.menu', actions).setAttribute('style', 'inset-inline-start:0;top:100%');
            }
            return h('tr', { 'data-response': x.id || 'me' }, [h('th', { scope: 'row', 'class': 'name-col' }, [nameCell(x), actions])].concat(all.map(function (o) {
                return h('td', { 'class': o.key === best ? 'best' : null }, markCell(x.votes[o.key]));
            })));
        }));
        var byPerson = h('div', { id: 'by-person', role: 'tabpanel', 'aria-labelledby': 'tab-person' }, h('div', { 'class': 'matrix-wrap', id: 'person-wrap', 'data-keep-scroll': '' }, h('table', { 'class': 'matrix' }, [h('thead', {}, head), body, h('tfoot', {}, totalsRow(all, best, list))])));
        var panel = P.resultsTab === 'person' ? byPerson : byTime;
        panel.setAttribute('role', 'tabpanel');
        panel.setAttribute('aria-labelledby', 'tab-' + P.resultsTab);
        var legendEl = h('div', { 'class': 'legend', id: 'legend' }, ['yes', 'ifNeedBe', 'no', ''].map(function (k) { return h('span', { 'class': 'legend-item' }, [glyph(k), answerLabel(k)]); }));
        var aside = h('aside', { 'class': 'tile info', 'aria-labelledby': 'poll-title' }, infoHead(t('poll_eyebrow'), [closed ? chip(t('poll_closed'), 'danger', 'lock') : p.status === 'open' ? chip(t('poll_open'), 'success') : null]).concat([
            h('ul', { 'class': 'meta-list' }, [
                closed ? h('li', {}, [icon('hourglass'), h('span', { text: t('poll_closed_no_time') })]) : deadlineItem(),
                h('li', {}, [icon('users'), h('span', { text: listUnit([tn('poll_n_responses', list.length), tn('poll_n_options', options().length)]) })])
            ]),
            org ? orgStrip() : infoActions([me() && perms().vote
                ? h('button', { type: 'button', 'class': 'chip-btn', id: 'change-vote', onclick: function () { go(''); } }, [icon('edit'), t('poll_change_vote')])
                : P.r.sub === 'results' ? h('button', { type: 'button', 'class': 'chip-btn', id: 'back-to-poll', onclick: function () { go(''); } }, [icon('left', 'flip'), t('poll_back_to_poll')]) : null])
        ]));
        var tile = h('section', { 'class': 'tile flush', id: 'results-tile' }, [
            h('div', { 'class': 'tile-head' }, [
                h('div', {}, [h('h2', { 'class': 'tile-title', text: t('poll_results') }), h('p', { 'class': 'tile-sub', text: t('poll_results_ranked') })]),
                tabs([['time', t('poll_by_time'), 'by-time'], ['person', t('poll_by_person'), 'by-person']], P.resultsTab, function (k) { P.resultsTab = k; render(); refocus('#tab-' + k); }, 'seg')
            ]),
            h('div', { 'class': 'toolbar compact', style: 'justify-content:flex-start' }, legendEl),
            panel
        ]);
        var mainKids = [
            closed && org ? h('div', { 'class': 'alert neutral' }, [icon('info'), h('span', { text: t('poll_org_closed_note') })]) : null,
            tile
        ];
        setPage('wide', h('div', { 'class': 'layout' }, [aside, h('main', { 'class': 'col' }, mainKids)]), t('poll_results_title', { title: str(p.title) }));
    }

    function remindSkip(data) {
        var reason = obj(data).reason;
        return reason === 'tooSoon' ? 'poll_remind_too_soon' : reason === 'allAnswered' ? 'poll_remind_all_answered' : 'poll_reminded_none';
    }

    function remindNote(id, after, text) {
        var old = document.getElementById(id);
        if (old) old.remove();
        after.after(h('p', { 'class': 'field-hint', id: id, role: 'status', text: text }));
    }

    function resendButton(r) {
        var b = h('button', { type: 'button', 'class': 'linkish small', 'data-resend': r.id, text: t('poll_resend_link') });
        b.addEventListener('click', function () {
            organizer(b, { action: 'remind', responseIds: [r.id] }).then(function (data) {
                var sent = num(obj(data).reminded);
                var reason = obj(data).reason;
                b.disabled = !!sent;
                var row = b.closest('.person-row');
                remindNote('resend-note-' + r.id, row || b, t(sent ? 'poll_link_resent' : reason === 'tooSoon' ? 'poll_resend_too_soon' : 'poll_resend_skipped'));
            }, function () { return null; });
        });
        return b;
    }

    function manageSheet() {
        var list = responses();
        var noMail = P.noMail || (P.noMail = {});
        var pending = list.filter(function (r) { return (r.status === 'invited' || r.status === 'opened') && !noMail[str(r.email).toLowerCase()]; });
        var respondedN = list.filter(voted).length;
        var totalN = list.filter(function (r) { return r.status !== 'pending'; }).length;
        var inv = P.invDraft || (P.invDraft = []);
        var invite = h('input', { 'class': 'input', id: 'invite-emails', type: 'text', autocomplete: 'off', placeholder: t('poll_invite_placeholder'), 'aria-label': t('poll_invite_label'), 'aria-describedby': 'invite-hint invite-err' });
        var inviteBtn = h('button', { type: 'submit', 'class': 'chip-btn', id: 'invite-send' }, [icon('plus'), t('poll_invite')]);
        var invErr = h('p', { 'class': 'field-error', id: 'invite-err', hidden: true });
        var invChips = h('div', { 'class': 'row', id: 'invite-chips' });
        function paintInv() {
            invChips.replaceChildren.apply(invChips, inv.map(function (x) {
                return h('button', { type: 'button', 'class': 'chip brand', 'data-email': x, 'aria-label': t('poll_remove_named', { name: x }), onclick: function () { inv.splice(inv.indexOf(x), 1); paintInv(); invite.focus(); } }, [h('span', { dir: 'ltr', text: x }), ' ', icon('x')]);
            }));
            invChips.hidden = !inv.length;
        }
        function invError(message) {
            invErr.textContent = message || '';
            invErr.hidden = !message;
            invite.setAttribute('aria-invalid', String(!!message));
        }
        function takeInv() {
            var parts = invite.value.split(/[\s,;]+/).filter(Boolean);
            var bad = parts.filter(function (x) { return !validEmail(x); });
            parts.forEach(function (x) { if (validEmail(x) && inv.indexOf(x) === -1) inv.push(x); });
            invite.value = bad.join(' ');
            paintInv();
            invError(bad.length ? t('poll_err_email') : null);
            return !bad.length;
        }
        invite.addEventListener('keydown', function (e) {
            if (e.key !== 'Enter' && e.key !== ',' && e.key !== ';') return;
            e.preventDefault();
            takeInv();
        });
        invite.addEventListener('input', function () {
            if (/[\s,;]/.test(invite.value)) takeInv(); else if (!invErr.hidden) invError(null);
        });
        var inviteForm = h('form', { 'class': 'stack', style: 'gap:0.5rem', novalidate: true }, [
            h('div', { 'class': 'row nowrap' }, [invite, inviteBtn]),
            h('p', { 'class': 'field-hint', id: 'invite-hint', text: t('poll_invite_hint') }),
            invErr,
            invChips
        ]);
        paintInv();
        inviteForm.addEventListener('submit', function (e) {
            e.preventDefault();
            if (!takeInv()) { invite.focus(); return; }
            if (!inv.length) { invError(t('poll_err_email')); invite.focus(); return; }
            var emails = inv.slice();
            organizer(inviteBtn, { action: 'invite', emails: emails }).then(function (data) {
                P.invDraft = inv.filter(function (x) { return emails.indexOf(x) === -1; });
                var typed = invite.value;
                var tally = { sent: 0, notSent: 0, alreadyInvited: 0 };
                var outcomes = arr(obj(data).invited);
                outcomes.forEach(function (x) {
                    var k = str(obj(x).status);
                    if (k in tally) tally[k]++;
                    if (k === 'notSent') noMail[str(obj(x).email).toLowerCase()] = true;
                });
                manageSheet();
                var next = $('#invite-emails');
                if (next) { next.value = typed; next.focus(); }
                toast(outcomes.length ? listAnd([['sent', 'poll_inv_sent'], ['notSent', 'poll_inv_not_sent'], ['alreadyInvited', 'poll_inv_already']].filter(function (k) { return tally[k[0]]; }).map(function (k) { return tn(k[1], tally[k[0]]); })) || t('poll_reminded_none') : tn('poll_invited_n', emails.length));
            }, function () { inviteBtn.disabled = false; });
        });
        var remind = pending.length ? h('button', { type: 'button', 'class': 'btn secondary', id: 'remind-btn' }, [icon('send'), tn('poll_remind_n', pending.length)]) : null;
        if (remind) remind.addEventListener('click', function () {
            organizer(remind, { action: 'remind', responseIds: null }).then(function (data) {
                var sent = num(obj(data).reminded);
                if (sent) {
                    remind.disabled = true;
                    UI.clear(remind);
                    append(remind, [icon('check'), tn('poll_reminded_n', sent)]);
                    return;
                }
                remind.disabled = false;
                remindNote('remind-note', remind, t(remindSkip(data)));
            }, function () { return null; });
        });
        var STATUS_CHIP = { responded: ['poll_st_responded', 'success'], declined: ['poll_st_declined', ''], invited: ['poll_st_invited', 'warn'], pending: ['poll_st_pending', 'warn'] };
        var rows = list.map(function (r) {
            var st = noMail[str(r.email).toLowerCase()] && r.status !== 'responded' && r.status !== 'declined' ? ['poll_st_no_email', ''] : STATUS_CHIP[r.status] || STATUS_CHIP.invited;
            var who = str(r.name) || str(r.email);
            return h('div', { 'class': 'person-row', 'data-response': r.id }, [avatar(who, 'sm'), h('span'), h('span', { 'class': 'who' + (who ? '' : ' muted-text'), dir: 'auto', text: who || t('poll_no_name') }), h('span', { 'class': 'row nowrap' }, [pending.indexOf(r) !== -1 ? resendButton(r) : null, chip(t(st[0]), st[1])])]);
        });
        var body = h('div', { 'class': 'stack', style: 'gap:1rem', id: 'm-invites' }, [
            h('div', { 'class': 'row between' }, [h('span', { 'class': 'small', text: t('poll_responded_of', { n: respondedN, total: totalN }) })]),
            h('div', { 'class': 'progress' }, h('span', { style: 'width:' + Math.round(respondedN / Math.max(totalN, 1) * 100) + '%' })),
            inviteForm,
            h('div', { 'class': 'people-list', id: 'invites', style: 'max-height:none' }, rows),
            remind
        ]);
        openModal(sheet('manage-sheet', t('poll_manage_title'), null, body, null));
    }

    function finalizeDialog(preset) {
        var p = poll();
        var list = people().filter(function (x) { return x.id; });
        var grid = p.kind === 'grid';
        var candidates = (grid ? gridBest(5).map(function (w) { return { key: 'w' + w.day + '-' + w.row, start: w.start, end: w.end, label: w.label, n: w.n, total: w.total }; }) : ranked(list)).filter(function (o) { return o.start > now(); });
        if (!candidates.length) { toast(t('poll_no_open_times')); return; }
        var state = { step: 1, pick: preset && candidates.some(function (o) { return o.key === preset; }) ? preset : candidates[0].key, quick: { yes: true, ifNeedBe: true, no: false, none: false }, chosen: null, extra: [], preset: true, notify: true };
        var body = h('div');
        var back = h('button', { type: 'button', 'class': 'btn secondary', id: 'fin-back' });
        var next = h('button', { type: 'button', 'class': 'btn', id: 'fin-next' });
        var steps = h('div', { 'class': 'steps', 'aria-label': t('poll_steps') });
        var titleEl = null;
        var msg = h('textarea', { 'class': 'textarea', id: 'fin-msg', rows: '2', maxlength: String(LIMIT_MESSAGE), placeholder: t('poll_fin_msg_placeholder') });
        function cand() { return candidates.filter(function (o) { return o.key === state.pick; })[0]; }
        function autoChosen() {
            var c = cand();
            var sel = {};
            list.forEach(function (x) {
                var v = grid ? '' : x.votes[c.key] || 'none';
                if (grid ? true : state.quick[v === 'none' ? 'none' : v]) sel[x.id] = true;
            });
            return sel;
        }
        function paint() {
            UI.clear(steps);
            [t('poll_step_time'), t('poll_step_who'), t('poll_step_review')].forEach(function (label, i) {
                if (i) steps.appendChild(h('i'));
                steps.appendChild(h('span', { 'data-n': i + 1, 'class': i + 1 === state.step ? 'on' : i + 1 < state.step ? 'done' : null, 'aria-current': i + 1 === state.step ? 'step' : null, text: label }));
            });
            UI.clear(body);
            var c = cand();
            if (!state.chosen) state.chosen = autoChosen();
            var n = Object.keys(state.chosen).filter(function (k) { return state.chosen[k]; }).length + state.extra.length;
            if (state.step === 1) {
                body.appendChild(h('div', { 'class': 'pick-list', id: 'fin-options', role: 'radiogroup', 'aria-label': t('poll_step_time') }, candidates.map(function (o, i) {
                    var input = h('input', { type: 'radio', name: 'fin', value: o.key, checked: o.key === state.pick });
                    input.addEventListener('change', function () { state.pick = o.key; state.chosen = null; });
                    var cc = grid ? null : counts(o, list);
                    return h('label', { 'class': 'pick', 'data-opt': o.key }, [input, h('span', { 'class': 'radio' }), h('span', { 'class': 'pick-main' }, [
                        h('span', { 'class': 'pick-title' }, [i < 3 ? h('span', { 'class': 'rank r' + (i + 1), text: fmtNum(i + 1) }) : null, grid ? o.label : optLabel(o)]),
                        grid ? null : bar(cc)
                    ]), h('span', { 'class': 'count-pill' }, grid ? [icon('users'), ratio(o.n, o.total)] : [icon('users'), fmtNum(cc.yes), cc.ifNeedBe ? h('span', { 'class': 'total-maybe', text: plusN(cc.ifNeedBe) }) : null])]);
                })));
            } else if (state.step === 2) {
                var quick = grid ? null : h('div', { 'class': 'quick', role: 'group', 'aria-label': t('poll_quick_select') }, [['yes', 'poll_q_yes'], ['ifNeedBe', 'poll_maybe'], ['no', 'poll_q_no'], ['none', 'poll_q_none']].map(function (q) {
                    return h('button', { type: 'button', 'class': 'chip-btn', 'data-q': q[0], 'aria-pressed': String(state.quick[q[0]]), onclick: function () { state.quick[q[0]] = !state.quick[q[0]]; state.chosen = null; paint(); } }, [glyph(q[0] === 'none' ? '' : q[0]), t(q[1])]);
                }));
                var peopleEl = h('div', { 'class': 'people-list', id: 'fin-people' }, list.map(function (x) {
                    var v = grid ? '' : x.votes[c.key] || '';
                    var input = h('input', { type: 'checkbox', checked: !!state.chosen[x.id], 'data-response': x.id });
                    input.addEventListener('change', function () { state.chosen[x.id] = input.checked; });
                    return h('label', { 'class': 'person-row check', style: 'cursor:pointer' }, [input, h('span', { 'class': 'cb' }, icon('check')), glyph(v), h('span', { 'class': 'who', dir: 'auto', text: whoText(x) }), h('span', { 'class': 'tiny muted-text', text: grid ? '' : answerLabel(v) })]);
                }));
                var add = h('input', { 'class': 'input', id: 'add-invitee', type: 'email', autocomplete: 'email', placeholder: t('poll_email_placeholder') });
                var chips = h('div', { 'class': 'row', id: 'added-chips' }, state.extra.map(function (e) {
                    return h('button', { type: 'button', 'class': 'chip brand', 'aria-label': t('poll_remove_named', { name: e }), onclick: function () { state.extra = state.extra.filter(function (x) { return x !== e; }); paint(); } }, [e, ' ', icon('x')]);
                }));
                add.addEventListener('keydown', function (e) {
                    if (e.key !== 'Enter') return;
                    e.preventDefault();
                    var v = add.value.trim();
                    if (!validEmail(v)) { toast(t('poll_err_email')); return; }
                    if (state.extra.indexOf(v) === -1) state.extra.push(v);
                    paint();
                    refocus('#add-invitee');
                });
                body.appendChild(h('div', { 'class': 'form', style: 'gap:0.75rem' }, [
                    quick, peopleEl,
                    h('div', {}, [h('label', { 'class': 'label', 'for': 'add-invitee', text: t('poll_add_people') }), add, h('p', { 'class': 'field-hint', text: t('poll_add_people_hint') })]),
                    chips,
                    grid ? null : switchRow('fin-rsvp', t('poll_preset_rsvp'), state.preset, function (on) { state.preset = on; }, t('poll_preset_rsvp_sub'))
                ]));
            } else {
                var day = c.allDay ? c.date : V.localDay(c.start, pollZone());
                var notify = checkRow('fin-notify', t('poll_notify_others'), state.notify, t('poll_notify_others_sub'));
                notify.input.addEventListener('change', function () { state.notify = notify.input.checked; });
                body.appendChild(h('div', { 'class': 'form', style: 'gap:0.875rem' }, [
                    h('div', { 'class': 'final-hero', style: 'gap:1rem' }, [
                        h('div', { 'class': 'big-date', style: 'width:5.5rem;height:6rem' }, [h('span', { 'class': 'm', text: dayText(day, { month: 'short' }) }), h('span', { 'class': 'd', style: 'font-size:2.25rem', text: dayText(day, { day: 'numeric' }) }), h('span', { 'class': 'w', text: dayText(day, { weekday: 'short' }) })]),
                        h('div', {}, [
                            h('div', { 'class': 'tile-title', id: 'fin-summary', text: grid ? c.label : c.allDay ? optLabel(c) : listUnit([t('common_date_time', { date: fmt(c.start, { weekday: 'short', day: 'numeric', month: 'short' }, pollZone()), time: t('common_time_range', { start: fmtTime(c.start, pollZone()), end: fmtTime(c.end, pollZone()) }) }), V.zoneName(pollZone())]) }),
                            str(p.location) ? h('div', { 'class': 'small muted-text', dir: 'auto', text: p.location }) : null,
                            h('div', { 'class': 'small muted-text', id: 'fin-count', text: tn('poll_invitations_to', n) })
                        ])
                    ]),
                    field('fin-msg', t('poll_fin_msg'), msg, null, true),
                    notify.el,
                    h('p', { 'class': 'tiny muted-text', text: t('poll_fin_imip') })
                ]));
            }
            if (titleEl) titleEl.textContent = t(state.step === 1 ? 'poll_pick_time' : state.step === 2 ? 'poll_who_invite' : 'poll_review_send');
            back.textContent = t(state.step === 1 ? 'common_cancel' : 'common_back');
            next.textContent = state.step === 3 ? tn('poll_finalize_n', n) : t('poll_continue');
        }
        back.addEventListener('click', function () { if (state.step === 1) closeModal(); else { state.step--; paint(); } });
        next.addEventListener('click', function () {
            if (state.step < 3) { state.step++; paint(); var f = body.querySelector('input, button'); if (f) f.focus(); return; }
            var message = msg.value.trim();
            if (fieldError(body, 'fin-msg', tooLong(message, LIMIT_MESSAGE) ? t('poll_err_tooLong') : null)) { msg.focus(); return; }
            var c = cand();
            var payload = { action: 'finalize', invitees: Object.keys(state.chosen).filter(function (k) { return state.chosen[k]; }), optionalInvitees: [], extraInvitees: state.extra, presetRsvp: !grid && state.preset, notifyOthers: state.notify, message: message || null, calendarId: null };
            if (grid) { payload.start = V.sec(c.start); payload.duration = num(obj(poll().grid).meetingDuration) || V.sec(c.end - c.start); } else payload.option = c.key;
            organizer(next, payload).catch(function () { return null; });
        });
        var dlg = dialog('finalize-dialog', t('poll_pick_time'), [steps, body, h('div', { 'class': 'dialog-foot' }, [back, next])], 'wide');
        titleEl = $('.dialog-title', dlg);
        paint();
        openModal(dlg);
    }

    function closeDialog(initial) {
        var scheduled = poll().status === 'scheduled';
        var choice = initial === 'delete' ? 'delete' : initial === 'cancel' || scheduled ? 'cancel' : 'close';
        var msg = h('textarea', { 'class': 'textarea', id: 'close-msg', rows: '2', maxlength: String(LIMIT_MESSAGE), placeholder: t('poll_close_msg_placeholder') });
        var submit = h('button', { type: 'button', 'class': 'btn', id: 'close-confirm' });
        var msgField = field('close-msg', t('poll_fin_msg'), msg, null, true);
        function paint() {
            submit.textContent = t(choice === 'close' ? 'poll_close_voting' : choice === 'cancel' ? cancelKey : 'poll_delete_now');
            submit.className = 'btn' + (choice === 'delete' ? ' danger' : '');
            msgField.hidden = choice === 'delete';
        }
        var cancelKey = scheduled ? 'poll_cancel_meeting' : 'poll_cancel_poll';
        var opts = [['close', 'poll_close_later', 'poll_close_later_sub', ''], ['cancel', cancelKey, cancelKey + '_sub', ''], ['delete', 'poll_delete_all', 'poll_delete_all_sub', 'danger-text']].filter(function (o) { return (o[0] !== 'delete' || canDelete()) && (o[0] !== 'close' || !scheduled); });
        var group = h('div', { 'class': 'pick-list', role: 'radiogroup', 'aria-label': t(scheduled ? 'poll_cancel_scheduled_title' : 'poll_close_or_cancel') }, opts.map(function (o) {
            var input = h('input', { type: 'radio', name: 'close', value: o[0], checked: o[0] === choice });
            input.addEventListener('change', function () { choice = o[0]; paint(); });
            return h('label', { 'class': 'pick', 'data-choice': o[0] }, [input, h('span', { 'class': 'radio' }), h('span', { 'class': 'pick-main' }, [h('span', { 'class': 'pick-title' + (o[3] ? ' ' + o[3] : ''), text: t(o[1]) }), h('span', { 'class': 'tiny muted-text', text: t(o[2]) })]), h('span')]);
        }));
        submit.addEventListener('click', function () {
            var message = msg.value.trim();
            if (choice !== 'delete' && fieldError(msgField, 'close-msg', tooLong(message, LIMIT_MESSAGE) ? t('poll_err_tooLong') : null)) { msg.focus(); return; }
            if (choice === 'delete' && !window.confirm(t('poll_delete_confirm'))) return;
            organizer(submit, choice === 'delete' ? { action: 'delete' } : { action: choice, message: message || null }).catch(function () { return null; });
        });
        paint();
        var deleteHint = scheduled && perms().delete ? h('p', { 'class': 'tiny muted-text', id: 'close-delete-hint', text: t('poll_delete_cancel_first') }) : null;
        openModal(dialog('close-dialog', t(scheduled ? 'poll_cancel_scheduled_title' : 'poll_close_title'), [group, deleteHint, msgField, h('div', { 'class': 'dialog-foot' }, [h('button', { type: 'button', 'class': 'btn secondary', id: 'close-keep', text: t(scheduled ? 'poll_keep_meeting' : 'poll_keep_open'), onclick: closeModal }), submit])]));
    }

    function reopenDialog() {
        var p = poll();
        var late = !!num(p.deadline) && p.deadline * 1000 <= now();
        var msg = h('textarea', { 'class': 'textarea', id: 'reopen-msg', rows: '2', maxlength: String(LIMIT_MESSAGE), placeholder: t('poll_reopen_msg_placeholder') });
        var msgField = field('reopen-msg', t('poll_fin_msg'), msg, null, true);
        var note = h('div', { 'class': 'alert warn', id: 'reopen-alert', role: 'alert', hidden: !late }, [icon('alert'), h('span', { 'class': 'grow', text: late ? t('poll_reopen_deadline') : '' })]);
        var submit = h('button', { type: 'button', 'class': 'btn', id: 'reopen-confirm', disabled: late, text: t('poll_reopen') });
        var tries = 0;
        function attempt(body) {
            P.reopenAuto = tries < REOPEN_RETRIES;
            organizer(submit, body).catch(function (err) {
                if (!err || err.code !== 'rateLimited' || quotaHit(err) || !P.reopenAuto || !submit.isConnected) { setBusy(submit, false); return null; }
                tries++;
                setTimeout(function () { if (submit.isConnected) attempt(body); }, Math.min(Math.max(num(err.retryAfter), 1), 3) * 1000);
                return null;
            });
        }
        submit.addEventListener('click', function () {
            var message = msg.value.trim();
            if (fieldError(msgField, 'reopen-msg', tooLong(message, LIMIT_MESSAGE) ? t('poll_err_tooLong') : null)) { msg.focus(); return; }
            note.hidden = true;
            tries = 0;
            setBusy(submit, true, 'poll_saving');
            attempt({ action: 'reopen', message: message || null });
        });
        openModal(dialog('reopen-dialog', t('poll_reopen_scheduled_title'), [
            h('p', { 'class': 'small muted-text', id: 'reopen-text', text: t('poll_reopen_scheduled_text') }),
            note,
            msgField,
            h('div', { 'class': 'dialog-foot' }, [h('button', { type: 'button', 'class': 'btn secondary', id: 'reopen-keep', text: t('poll_keep_meeting'), onclick: closeModal }), submit])
        ]));
    }

    function quotaHit(err) { return err.code === 'rateLimited' && num(err.retryAfter) > VERIFY_RACE_RETRY_SECS; }

    function reopenFailed(button, err) {
        var note = $('#reopen-alert');
        if (!note) return false;
        var late = err.code === 'closed' && err.reason === 'deadline';
        if (!late && err.code !== 'rateLimited') return false;
        var quota = quotaHit(err);
        if (!late && !quota && P.reopenAuto) {
            if (button) button.disabled = true;
            return true;
        }
        note.lastChild.textContent = t(late ? 'poll_reopen_deadline' : quota ? 'poll_err_daily_limit' : 'poll_reopen_finalizing');
        note.hidden = false;
        if (button) button.disabled = late;
        return true;
    }

    function prefsView(editToken) {
        var token = editToken || P.r.token;
        var inline = !!editToken;
        V.loading('narrow');
        API.post('prefs', { token: token, lang: inline ? null : UI.locale() }).then(function (res) {
            if (inline) P.prefs = { token: token, res: res };
            else V.setBrand(res.brand, V.brandCall(API, 'prefs', { token: token }));
            paintPrefs(token, res, inline);
        }, function (err) {
            if (!inline) V.hostBrand();
            failure(err);
        });
    }

    function paintPrefs(token, res, inline) {
        var named = P.data ? str(poll().title) : str(res.title);
        function set(field, on) {
            var body = { token: token };
            body[field] = on;
            $$('[data-landing] button').forEach(function (b) { b.disabled = true; });
            return API.post('prefs', body).then(function (out) {
                res = out;
                if (inline) P.prefs = { token: token, res: res };
                paintPrefs(token, res, inline);
                var focus = $('#' + (field === 'unsubscribeAll' ? 'pref-undo' : 'pref-' + field));
                if (focus) focus.focus();
            }, function (err) {
                toast(field === 'unsubscribeAll' && err.code === 'forbidden' ? t('poll_unsubscribe_forbidden') : t('common_err_server'));
                paintPrefs(token, res, inline);
            });
        }
        var kids;
        var title;
        if (res.unsubscribed && !inline) {
            title = t('poll_unsubscribed_title');
            kids = h('div', { 'class': 'outcome', 'data-landing': 'unsubscribed' }, [
                h('span', { 'class': 'state-badge' }, icon('mail')),
                h('h1', { 'class': 'page-title', id: 'status-title', text: title }),
                h('p', { text: t('poll_unsubscribed_text', { host: location.hostname }) }),
                h('div', { 'class': 'actions' }, h('button', { type: 'button', 'class': 'btn secondary md', id: 'pref-undo', text: t('poll_undo'), onclick: function () { set('unsubscribeAll', false); } }))
            ]);
        } else {
            title = t('poll_email_settings');
            var muted = !res.followVotes && !res.wantsReminders;
            kids = h('div', { 'class': 'stack', 'data-landing': 'settings' }, [
                h('div', { 'class': 'outcome' }, [
                    h('span', { 'class': 'state-badge' }, icon(muted ? 'bell-off' : 'bell')),
                    h('h1', { 'class': 'page-title', id: 'status-title', text: title }),
                    named ? h('p', { dir: 'auto', text: t('poll_settings_for', { title: named }) }) : h('p', { text: t('poll_settings_text') })
                ]),
                h('div', { 'class': 'form', style: 'gap:0.75rem' }, [
                    switchRow('pref-followVotes', t('poll_pref_follow'), !!res.followVotes, function (on) { set('followVotes', on); }),
                    switchRow('pref-wantsReminders', t('poll_pref_reminders'), !!res.wantsReminders, function (on) { set('wantsReminders', on); }),
                    switchRow('pref-wantsFinal', t('poll_pref_final'), !!res.wantsFinal, function (on) { set('wantsFinal', on); })
                ]),
                muted ? h('div', { 'class': 'alert success', role: 'status' }, [icon('check'), h('span', { text: t('poll_muted_note') })]) : h('button', { type: 'button', 'class': 'btn secondary', id: 'pref-mute', onclick: function () { set('mute', true); } }, [icon('bell-off'), t('poll_mute')]),
                inline ? null : h('button', { type: 'button', 'class': 'linkish', id: 'pref-unsubscribe', style: 'align-self:center', text: t('poll_stop_all'), onclick: function () { set('unsubscribeAll', true); } }),
                inline ? h('button', { type: 'button', 'class': 'linkish', id: 'rec-back', style: 'align-self:center', text: t('poll_back_to_poll'), onclick: function () { go(''); } }) : null
            ]);
        }
        setPage('narrow', h('main', { 'class': 'tile stack' }, kids), named ? t('poll_state_title', { title: named, state: title }) : title);
        S.rerender = function () { paintPrefs(token, res, inline); };
    }

    function gridDef() {
        var g = obj(poll().grid);
        var d0 = V.parseLocalDate(g.startDate);
        var d1 = V.parseLocalDate(g.endDate);
        var a = /^(\d{1,2}):(\d{2})$/.exec(str(g.dayStart));
        var b = /^(\d{1,2}):(\d{2})$/.exec(str(g.dayEnd));
        var cell = num(g.cellDuration);
        if (!d0 || !d1 || !a || !b || cell < 300) return null;
        var startMin = +a[1] * 60 + +a[2];
        var endMin = +b[1] * 60 + +b[2];
        var rows = Math.floor((endMin - startMin) * 60 / cell);
        var days = [];
        for (var d = d0; V.cmpDay(d, d1) <= 0 && days.length < MAX_GRID_DAYS; d = V.addDays(d, 1)) days.push(d);
        if (rows <= 0 || !days.length) return null;
        var tz = pollZone();
        var starts = new Float64Array((days.length + 1) * (rows + 1)).fill(NaN);
        function at(day, row) {
            var m = startMin + row * cell / 60;
            var dd = days[day] || V.addDays(days[days.length - 1], 1);
            return UI.fromWall(dd.y, dd.m, dd.d, Math.floor(m / 60), m % 60, tz);
        }
        var voids = null;
        var midnight = V.dayStart(days[0], tz);
        for (var di = 0; di < days.length; di++) {
            var next = V.dayStart(V.addDays(days[di], 1), tz);
            if (next - midnight !== 86400000) {
                for (var r = 0; r < rows; r++) {
                    var want = startMin + r * cell / 60;
                    var w = UI.wall(at(di, r), tz);
                    if (w.d !== days[di].d || w.h * 60 + w.min !== want) {
                        if (!voids) voids = new Uint8Array(days.length * rows);
                        voids[di * rows + r] = 1;
                    }
                }
            }
            midnight = next;
        }
        return {
            voids: voids,
            startMin: startMin,
            days: days,
            rows: rows,
            cell: cell,
            window: Math.max(1, Math.ceil(num(g.meetingDuration) / cell) || 1),
            total: days.length * rows,
            texts: [],
            cellStart: function (day, row) {
                if (day < 0 || row < 0 || day > days.length || row > rows) return at(day, row);
                var k = day * (rows + 1) + row;
                var v = starts[k];
                if (v !== v) v = starts[k] = at(day, row);
                return v;
            }
        };
    }

    function decode(text, total) {
        var out = new Uint8Array(total);
        var raw;
        try { raw = atob(str(text)); } catch (e) { return out; }
        for (var i = 0; i < total && (i >> 2) < raw.length; i++) out[i] = (raw.charCodeAt(i >> 2) >> ((i & 3) * 2)) & 3;
        return out;
    }

    function gridEncode() {
        var cells = P.mine;
        var bytes = new Uint8Array(Math.ceil(cells.length / 4));
        for (var i = 0; i < cells.length; i++) bytes[i >> 2] |= (cells[i] & 3) << ((i & 3) * 2);
        var s = '';
        for (var j = 0; j < bytes.length; j++) s += String.fromCharCode(bytes[j]);
        return btoa(s);
    }

    function gridPeople(gd) {
        var m = me();
        return others().filter(function (r) { return r.availability; }).map(function (r) { return { id: r.id, name: str(r.name), cells: decode(r.availability, gd.total), organizer: !!r.isOrganizer }; }).concat(P.mine && m ? [{ id: m.responseId, name: meName(m), cells: P.mine, me: true }] : []);
    }

    function gridTally(gd, list) {
        var tl = { shown: list.filter(function (p) { return !P.hidden[p.id]; }), n: new Uint16Array(gd.total), wn: new Uint16Array(gd.total), wyes: new Uint16Array(gd.total) };
        for (var i = 0; i < gd.total; i++) tallyCell(gd, tl, i);
        for (var j = 0; j < gd.total; j++) tallyWindow(gd, tl, j);
        return tl;
    }

    function tallyCell(gd, tl, i) {
        var n = 0;
        if (!gd.voids || !gd.voids[i]) for (var k = 0; k < tl.shown.length; k++) if (tl.shown[k].cells[i]) n++;
        tl.n[i] = n;
    }

    function windowOk(gd, first) {
        if (first % gd.rows + gd.window > gd.rows) return false;
        if (gd.voids) for (var w = 0; w < gd.window; w++) if (gd.voids[first + w]) return false;
        return true;
    }

    function tallyWindow(gd, tl, first) {
        var n = 0;
        var yes = 0;
        if (windowOk(gd, first)) {
            for (var k = 0; k < tl.shown.length; k++) {
                var cells = tl.shown[k].cells;
                var low = 2;
                for (var w = 0; w < gd.window && low; w++) low = Math.min(low, cells[first + w]);
                if (low) { n++; if (low === 2) yes++; }
            }
        }
        tl.wn[first] = n;
        tl.wyes[first] = yes;
    }

    function tallyUpdate(gd, tl, dirty) {
        var seen = new Uint8Array(gd.total);
        dirty.forEach(function (i) {
            tallyCell(gd, tl, i);
            var row = i % gd.rows;
            for (var f = i - Math.min(row, gd.window - 1); f <= i; f++) {
                if (!seen[f]) { seen[f] = 1; tallyWindow(gd, tl, f); }
            }
        });
    }

    function gridBest(limit, gd, tl) {
        gd = gd || gridDef();
        if (!gd) return [];
        tl = tl || gridTally(gd, gridPeople(gd));
        var total = tl.shown.length;
        var cand = [];
        for (var f = 0; f < gd.total; f++) if (tl.wn[f]) cand.push(f);
        cand.sort(function (a, b) { return tl.wn[b] - tl.wn[a] || tl.wyes[b] - tl.wyes[a] || a - b; });
        var picked = [];
        var t0 = now();
        for (var c = 0; c < cand.length && picked.length < limit; c++) {
            var x = { day: Math.floor(cand[c] / gd.rows), row: cand[c] % gd.rows, n: tl.wn[cand[c]] };
            if (picked.some(function (p) { return p.day === x.day && Math.abs(p.row - x.row) < gd.window; })) continue;
            if (gd.cellStart(x.day, x.row) + gd.window * gd.cell * 1000 <= t0) continue;
            picked.push(x);
        }
        return picked.map(function (x) {
            var start = gd.cellStart(x.day, x.row);
            var end = start + gd.window * gd.cell * 1000;
            return { day: x.day, row: x.row, n: x.n, total: total, start: start, end: end, label: t('common_date_time', { date: shortDay(gd.days[x.day]), time: t('common_time_range', { start: fmtTime(start, pollZone()), end: fmtTime(end, pollZone()) }) }) };
        });
    }

    function topCount(tl) {
        var max = 0;
        for (var i = 0; i < tl.n.length; i++) if (tl.n[i] > max) max = tl.n[i];
        return max;
    }

    var HEAT = {
        accent: [10, 22, 36, 52, 68].map(function (p) { return 'color-mix(in srgb, var(--primary) ' + p + '%, var(--muted))'; }),
        cb: ['#f4f2ef', '#f6d8b1', '#e9ae7a', '#a99ccd', '#6c5ca3'],
        mono: [10, 28, 48, 70, 92].map(function (p) { return 'color-mix(in srgb, var(--foreground) ' + p + '%, var(--muted))'; })
    };

    function heatColor(n, total) {
        var pal = HEAT[P.heat];
        if (!n) return 'var(--heat-0)';
        var idx = Math.min(pal.length - 1, Math.max(1, Math.round(n / Math.max(total, 1) * (pal.length - 1))));
        return pal[idx];
    }

    function cellBusy(gd, i) {
        if (!P.busy.length) return false;
        var day = Math.floor(i / gd.rows);
        var row = i % gd.rows;
        var a = gd.cellStart(day, row);
        var b = a + gd.cell * 1000;
        return P.busy.some(function (x) { return x.start < b && x.end > a; });
    }

    function rowLabel(gd, row) { return fmtTime(Date.UTC(2026, 0, 5, 0, gd.startMin + row * gd.cell / 60), 'UTC'); }

    function cellText(gd, i) {
        if (gd.texts[i] != null) return gd.texts[i];
        var day = Math.floor(i / gd.rows);
        var row = i % gd.rows;
        if (gd.voids && gd.voids[i]) return (gd.texts[i] = t('common_date_time', { date: shortDay(gd.days[day]), time: rowLabel(gd, row) }));
        var a = gd.cellStart(day, row);
        return (gd.texts[i] = t('common_date_time', { date: shortDay(gd.days[day]), time: t('common_time_range', { start: fmtTime(a, pollZone()), end: fmtTime(a + gd.cell * 1000, pollZone()) }) }));
    }

    function bestTimes(gd, tl) {
        var best = gridBest(3, gd, tl);
        return h('ol', { 'class': 'best-times', id: 'best-times' }, best.length ? best.map(function (x, i) {
            return h('li', {}, [h('span', { 'class': 'rank r' + (i + 1), text: fmtNum(i + 1) }), h('span', {}, x.label), chip(t('poll_free_of', { n: x.n, total: x.total }), x.n === x.total ? 'success' : '')]);
        }) : h('li', { 'class': 'muted-text', text: t('poll_no_best_yet') }));
    }

    function gridView() {
        var p = poll();
        var gd = gridDef();
        if (!gd) return statusView('serverError');
        var m = me();
        var closed = p.status !== 'open';
        if (!P.mine || P.mineFor !== P.r.path || P.mine.length !== gd.total) {
            P.mine = m && obj(P.data.responses.filter(function (r) { return r.id === m.responseId; })[0]).availability
                ? decode(obj(P.data.responses.filter(function (r) { return r.id === m.responseId; })[0]).availability, gd.total) : (m ? new Uint8Array(gd.total) : null);
            P.mineFor = P.r.path;
        }
        var groupOnly = closed || !perms().vote;
        if (groupOnly) P.tab = 'group';
        var list = gridPeople(gd);
        var tl = gridTally(gd, list);
        var bestList = bestTimes(gd, tl);
        var aside = h('aside', { 'class': 'tile info', 'aria-labelledby': 'poll-title' }, infoHead(t('poll_eyebrow_grid'), closed ? [chip(t('poll_closed'), 'danger', 'lock')] : null).concat([
            h('ul', { 'class': 'meta-list' }, [
                h('li', {}, [icon('clock'), h('span', { text: t('poll_grid_span', { length: V.durationText(Math.round(gd.window * gd.cell / 60)), from: shortDay(gd.days[0]), to: shortDay(gd.days[gd.days.length - 1]) }) })]),
                h('li', {}, [icon('users'), h('span', { text: tn('poll_grid_people', list.length) })]),
                deadlineItem()
            ]),
            descBlock() ? wideDetails(t('poll_details'), [descBlock()]) : null,
            h('div', { 'class': 'stack', style: 'gap:0.5rem' }, [h('span', { 'class': 'section-title', text: t('poll_best_so_far') }), bestList]),
            orgStrip(),
            infoActions()
        ]));
        var paneMine = groupOnly ? null : gridMine(gd);
        var paneGroup = gridGroup(gd, tl);
        var savedChip = h('button', { type: 'button', 'class': 'chip ' + (P.saveFailed ? 'danger' : 'success'), id: 'save-state', hidden: !P.savedAt && !P.saveFailed && !P.saving, disabled: !P.saveFailed, onclick: scheduleSave }, [icon('check'), h('span', { text: t(P.saving ? 'poll_saving' : P.saveFailed ? 'poll_not_saved' : 'poll_saved') })]);
        var peopleBtn = h('button', { type: 'button', 'class': 'icon-btn', 'aria-label': t('poll_filter_people') }, icon('users'));
        var peoplePop = popup('people-pop', peopleBtn, [
            h('div', { 'class': 'row between', style: 'margin-bottom:0.75rem' }, [h('span', { 'class': 'popover-title', style: 'margin:0', text: t('poll_show_people') }), h('button', { type: 'button', 'class': 'linkish', id: 'all-people', text: t('poll_select_all'), onclick: function () { P.hidden = {}; render(); } })]),
            h('div', { 'class': 'person-chips', id: 'people' }, list.map(function (x) {
                return h('button', { type: 'button', 'data-person': x.id, 'aria-pressed': String(!P.hidden[x.id]), disabled: !!x.me, onclick: function () { P.hidden[x.id] = !P.hidden[x.id]; render(); } }, [avatar(x.name, 'sm'), x.me ? t('poll_you') : firstName(x.name)]);
            }))
        ]);
        var opts = popup('opts-pop', h('button', { type: 'button', 'class': 'icon-btn', 'aria-label': t('poll_display') }, icon('sliders')), [
            h('div', { 'class': 'popover-title', text: t('poll_display') }),
            switchRow('opt-24', t('poll_clock_24'), !S.h12, function (on) { S.h12 = !on; savePrefs(); render(); }),
            switchRow('hl-switch', t('poll_highlight_best'), P.highlight, function (on) { P.highlight = on; render(); }),
            switchRow('opt-list', t('poll_list_instead'), P.kbd, function (on) { P.kbd = on; render(); }),
            h('div', { 'class': 'switch-row small' }, [h('label', { 'for': 'colormap', text: t('poll_heat_colours') }), (function () {
                var sel = h('select', { 'class': 'select', id: 'colormap' }, [['accent', 'poll_heat_accent'], ['cb', 'poll_heat_cb'], ['mono', 'poll_heat_mono']].map(function (o) { return h('option', { value: o[0], text: t(o[1]) }); }));
                sel.value = P.heat;
                sel.addEventListener('change', function () { P.heat = sel.value; render(); });
                return sel;
            })()])
        ], 'popover opt-pop');
        var tile = h('main', { 'class': 'tile flush', id: 'main-tile' }, [
            h('div', { 'class': 'tile-head' }, [
                groupOnly ? h('h2', { 'class': 'tile-title', text: t('poll_everyone') }) : tabs([['mine', t('poll_your_availability')], ['group', t('poll_everyone')]], P.tab, function (k) { P.tab = k; render(); refocus('#tab-' + k); }, 'seg pane-tabs'),
                h('div', { 'class': 'row nowrap' }, [savedChip, chip(V.zoneName(pollZone()), '', 'globe'), peoplePop, opts])
            ]),
            h('div', { 'class': 'panes', style: 'padding:0 1.25rem 1.5rem' }, [
                paneMine ? h('section', { 'class': 'pane', id: 'panel-mine', role: 'tabpanel', 'aria-labelledby': 'tab-mine', hidden: P.tab !== 'mine' }, paneMine) : null,
                h('section', { 'class': 'pane', id: 'panel-group', role: groupOnly ? null : 'tabpanel', 'aria-labelledby': groupOnly ? null : 'tab-group', hidden: P.tab !== 'group' }, paneGroup)
            ])
        ]);
        setPage('wide', h('div', { 'class': 'layout' }, [aside, h('div', { 'class': 'col' }, [banners(), tile])]), t('poll_page_title', { title: str(p.title) }));
    }

    function gridMine(gd) {
        var p = poll();
        var m = me();
        var final = p.editPolicy === 'none';
        if (!m) {
            if (final && !P.mine) P.mine = new Uint8Array(gd.total);
            var mode = p.voterEmail === 'off' ? 'off' : p.voterEmail === 'required' || p.verifyEmail ? 'required' : 'optional';
            var signed = bearerOk() ? obj(P.data.signedIn) : null;
            var name = h('input', { 'class': 'input', id: 'voter-name', autocomplete: 'name', maxlength: String(LIMIT_NAME), value: signed ? str(signed.name) : '' });
            var email = h('input', { 'class': 'input', id: 'voter-email', type: 'email', autocomplete: 'email', maxlength: String(LIMIT_EMAIL), value: signed ? str(signed.email) : '' });
            var keep = checkRow('opt-remember', t('poll_opt_remember'), P.remember);
            var submit = h('button', { type: 'submit', 'class': 'btn', id: 'signin-btn', text: t('poll_add_availability') });
            var form = h('form', { 'class': 'form grid-identify', id: 'grid-identify', novalidate: true }, [
                h('p', { 'class': 'small muted-text', text: t(final ? 'poll_grid_intro_final' : 'poll_grid_intro') }),
                field('voter-name', t('poll_your_name'), name),
                mode === 'off' ? null : field('voter-email', t('poll_email'), email, t('poll_grid_email_hint'), mode === 'optional'),
                signed && (name.value || email.value) ? V.filledHint() : null,
                signed ? null : h('details', { 'class': 'fine' }, [h('summary', { text: t('poll_device_options') }), h('div', { 'class': 'form', style: 'gap:0.625rem' }, keep.el)]),
                powNote(),
                submit,
                h('button', { type: 'button', 'class': 'linkish', id: 'grid-lost', style: 'align-self:flex-start', text: t('poll_lost_link'), onclick: function () { go('recover'); } })
            ]);
            form.addEventListener('submit', function (e) {
                e.preventDefault();
                var n = name.value.trim();
                var em = email.value.trim();
                var bad = fieldError(form, 'voter-name', nameError(n));
                if (mode !== 'off') bad = fieldError(form, 'voter-email', emailError(em, mode === 'required')) || bad;
                if (bad) return;
                if (!final) P.mine = new Uint8Array(gd.total);
                submitVote(submit, { name: n, email: mode === 'off' ? '' : em, followVotes: false, wantsFinal: true, remember: signed ? P.remember : keep.input.checked }, form).catch(function () {
                    if (!final) P.mine = null;
                });
            });
            if (final) return paintArea(gd, null).concat(form);
            return [h('h2', { 'class': 'tile-title pane-title', text: t('poll_your_availability') }), form];
        }
        return paintArea(gd, m);
    }

    var coarse = null;

    function touchFirst() {
        if (coarse === null) coarse = !!(window.matchMedia && window.matchMedia('(pointer: coarse)').matches);
        return coarse;
    }

    function cellState(gd, i) {
        if (gd.voids && gd.voids[i]) return t('poll_cell_skipped');
        return P.mine[i] === 2 ? t('poll_available') : P.mine[i] === 1 ? t('poll_maybe') : t('poll_unavailable');
    }

    function paintHint(gd, on) {
        if (P.kbd) return t('poll_grid_kbd_hint');
        if (touchFirst()) return t(on ? 'poll_grid_touch_hint_paint' : 'poll_grid_touch_hint_scroll');
        return t('poll_grid_paint_hint', { duration: V.durationText(Math.round(gd.cell / 60)) });
    }

    function paintArea(gd, m) {
        var seg = h('div', { 'class': 'seg', role: 'group', 'aria-label': t('poll_paint_mode'), id: 'paint-seg' }, [[2, 'yes', 'poll_available'], [1, 'ifNeedBe', 'poll_maybe'], [0, '', 'poll_erase']].filter(function (x) { return x[0] !== 1 || allowMaybe(); }).map(function (x) {
            return h('button', { type: 'button', 'data-mode': x[0], 'aria-pressed': String(P.paint === x[0]), onclick: function () { P.paint = x[0]; $$('#paint-seg [data-mode]').forEach(function (b) { b.setAttribute('aria-pressed', String(+b.getAttribute('data-mode') === P.paint)); }); } }, [x[1] ? glyph(x[1]) : null, t(x[2])]);
        }));
        var voids = gd.voids;
        var fill = bearerOk() && P.busy.length ? h('button', { type: 'button', 'class': 'chip-btn', id: 'fill-cal', onclick: function () {
            for (var i = 0; i < gd.total; i++) P.mine[i] = voids && voids[i] ? 0 : cellBusy(gd, i) ? 0 : 2;
            render();
            scheduleSave();
        } }, [icon('sparkle'), t('poll_fill_calendar')]) : null;
        var touch = touchFirst();
        var paintOn = !touch || P.touchPaint !== false;
        var gridEl = h('div', { 'class': 'avail mine' + (paintOn ? '' : ' scroll-mode'), id: 'mine-grid', role: 'grid', 'aria-label': t('poll_your_availability'), 'aria-describedby': 'mine-sub', style: '--cols:' + gd.days.length });
        gridEl.appendChild(h('div', { role: 'row', style: 'display:contents' }, [h('div', { role: 'columnheader' })].concat(gd.days.map(function (d) { return h('div', { 'class': 'ah', role: 'columnheader' }, [dayText(d, { weekday: 'short' }), h('b', { text: dayText(d, { day: 'numeric' }) }), dayText(d, { month: 'short' })]); }))));
        var perHour = Math.max(1, Math.round(3600 / gd.cell));
        var cells = new Array(gd.total);
        var focusable = P.mineCell != null && P.mineCell < gd.total ? P.mineCell : 0;
        for (var r = 0; r < gd.rows; r++) {
            var row = h('div', { role: 'row', style: 'display:contents' }, h('div', { 'class': 'tl', role: 'rowheader', text: r % perHour === 0 ? rowLabel(gd, r) : '' }));
            for (var c = 0; c < gd.days.length; c++) {
                var i = c * gd.rows + r;
                var skip = voids && voids[i];
                cells[i] = h('div', { 'class': 'gcell' + (r % perHour === 0 ? ' hr' : r % Math.max(1, perHour / 2) === 0 ? ' half' : '') + (skip ? ' void' : P.overlay && cellBusy(gd, i) ? ' busyc' : ''), role: 'gridcell', tabindex: i === focusable ? '0' : '-1', 'aria-disabled': skip ? 'true' : null, 'data-i': i, 'data-on': P.mine[i] === 2 ? 1 : P.mine[i] === 1 ? 2 : 0, 'aria-label': i === focusable ? labelValue(cellText(gd, i), cellState(gd, i)) : null });
                row.appendChild(cells[i]);
            }
            gridEl.appendChild(row);
        }
        gridEl.appendChild(h('div', { 'class': 'tl', 'aria-hidden': 'true', text: rowLabel(gd, gd.rows) }));
        var hint = h('p', { 'class': 'tiny muted-text', style: 'margin-bottom:0.75rem', id: 'mine-sub', text: paintHint(gd, paintOn) });
        var toggle = touch && !P.kbd ? h('button', { type: 'button', 'class': 'chip-btn', id: 'paint-toggle', 'aria-pressed': String(paintOn) }, [icon('edit'), t('poll_paint')]) : null;
        function setPaint(on, store) {
            paintOn = on;
            P.touchPaint = on;
            if (store) UI.writeStore(function (state) { state.pollPaint = on ? 'on' : 'off'; });
            gridEl.classList.toggle('scroll-mode', !on);
            if (toggle) toggle.setAttribute('aria-pressed', String(on));
            hint.textContent = paintHint(gd, on);
        }
        if (toggle) toggle.addEventListener('click', function () { setPaint(!paintOn, true); });
        var scroller = P.kbd ? null : h('div', { 'class': 'avail-scroll', id: 'mine-scroll', 'data-keep-scroll': '' }, gridEl);
        wirePaint(gd, gridEl, cells, function () { return paintOn; });
        if (scroller && touch && P.touchPaint === null) {
            var touchAt = 0;
            scroller.addEventListener('touchstart', function () { touchAt = Date.now(); }, { passive: true });
            scroller.addEventListener('scroll', function () {
                if (P.touchPaint === null && Date.now() - touchAt < 1500 && !gridEl.painting) setPaint(false, true);
            }, { passive: true });
        }
        return [
            h('h2', { 'class': 'tile-title pane-title', text: t('poll_your_availability') }),
            h('div', { id: 'paint-area' }, [
                h('div', { 'class': 'row between', style: 'margin-bottom:0.75rem' }, [seg, h('div', { 'class': 'row' }, [toggle, fill])]),
                hint,
                P.kbd ? gridKbd(gd) : scroller,
                h('div', { 'class': 'row between', style: 'margin-top:1rem;margin-bottom:1rem' }, [
                    m ? h('span', { 'class': 'tiny muted-text', id: 'who-am-i' }, bearerOk() ? V.rich('poll_painting_as_name', { name: h('b', { dir: 'auto', text: meName(m) }) }) : twoParts(h('span', {}, V.rich('poll_painting_as_name', { name: h('b', { dir: 'auto', text: meName(m) }) })), notYou(m))) : h('span'),
                    h('button', { type: 'button', 'class': 'linkish', id: 'clear-mine', text: t('poll_clear_all'), onclick: function () { P.mine.fill(0); render(); scheduleSave(); } })
                ])
            ])
        ];
    }

    function gridKbd(gd) {
        var wrap = h('div', { 'class': 'kbd-list', id: 'kbd-list' }, h('p', { 'class': 'small muted-text', text: t('poll_kbd_intro') }));
        gd.days.forEach(function (d, di) {
            var group = h('div', { 'class': 'slots', role: 'group', 'aria-label': longDay(d) });
            for (var r = 0; r < gd.rows; r++) {
                var i = di * gd.rows + r;
                if (gd.voids && gd.voids[i]) continue;
                (function (idx) {
                    group.appendChild(h('button', { type: 'button', 'class': 'slot-tg', 'data-i': idx, 'aria-pressed': String(P.mine[idx] > 0), text: fmtTime(gd.cellStart(di, idx % gd.rows), pollZone()), onclick: function (e) {
                        P.mine[idx] = P.mine[idx] ? 0 : (P.paint || 2);
                        e.currentTarget.setAttribute('aria-pressed', String(P.mine[idx] > 0));
                        var heat = $('#heat-grid');
                        if (heat && heat.recolor) heat.recolor([idx]);
                        scheduleSave();
                    } }));
                })(i);
            }
            wrap.appendChild(h('div', { 'class': 'kbd-day' }, [h('b', { text: longDay(d) }), group]));
        });
        return wrap;
    }

    function wirePaint(gd, gridEl, cells, paintOn) {
        var voids = gd.voids;
        var value = 2;
        var dirty = [];
        var lastType = '';
        var focused = P.mineCell != null && P.mineCell < gd.total ? P.mineCell : 0;
        function nextValue(i) { return P.mine[i] === P.paint && P.paint !== 0 ? 0 : P.paint; }
        function setCell(i, v) {
            if (voids && voids[i]) return;
            if (P.mine[i] === v) return;
            P.mine[i] = v;
            dirty.push(i);
            cells[i].setAttribute('data-on', v === 2 ? 1 : v === 1 ? 2 : 0);
            if (i === focused) cells[i].setAttribute('aria-label', labelValue(cellText(gd, i), cellState(gd, i)));
        }
        function flush() {
            if (!dirty.length) return;
            var list = dirty;
            dirty = [];
            scheduleSave();
            var heat = $('#heat-grid');
            if (heat && heat.recolor) heat.recolor(list);
        }
        function focusCell(j) {
            var prev = cells[focused];
            if (prev && prev !== cells[j]) prev.tabIndex = -1;
            focused = P.mineCell = j;
            cells[j].tabIndex = 0;
            cells[j].setAttribute('aria-label', labelValue(cellText(gd, j), cellState(gd, j)));
            cells[j].focus();
        }
        gridEl.painting = false;
        gridEl.addEventListener('pointerdown', function (e) {
            var cell = e.target.closest('.gcell');
            lastType = e.pointerType;
            if (!cell || cell.classList.contains('void')) return;
            if (e.pointerType === 'touch' && !paintOn()) return;
            e.preventDefault();
            gridEl.painting = true;
            dirty = [];
            var start = +cell.getAttribute('data-i');
            value = nextValue(start);
            setCell(start, value);
            var move = function (ev) {
                if (!gridEl.painting) return;
                var el = document.elementFromPoint(ev.clientX, ev.clientY);
                var c = el && el.closest && el.closest('#mine-grid .gcell');
                if (c) setCell(+c.getAttribute('data-i'), value);
            };
            var up = function () {
                gridEl.painting = false;
                document.removeEventListener('pointermove', move);
                document.removeEventListener('pointerup', up);
                document.removeEventListener('pointercancel', up);
                flush();
            };
            document.addEventListener('pointermove', move);
            document.addEventListener('pointerup', up);
            document.addEventListener('pointercancel', up);
        });
        gridEl.addEventListener('click', function (e) {
            if (lastType !== 'touch' || paintOn()) return;
            var cell = e.target.closest('.gcell');
            if (!cell || cell.classList.contains('void')) return;
            var i = +cell.getAttribute('data-i');
            setCell(i, nextValue(i));
            flush();
        });
        gridEl.addEventListener('keydown', function (e) {
            var cell = e.target.closest && e.target.closest('.gcell');
            if (!cell) return;
            var i = +cell.getAttribute('data-i');
            if (e.key === ' ' || e.key === 'Enter') {
                e.preventDefault();
                setCell(i, nextValue(i));
                flush();
                return;
            }
            var d = { ArrowUp: [0, -1], ArrowDown: [0, 1], ArrowLeft: [-1, 0], ArrowRight: [1, 0], Home: [-gd.days.length, 0], End: [gd.days.length, 0] }[e.key];
            if (!d) return;
            e.preventDefault();
            var dc = e.key === 'Home' || e.key === 'End' || root.dir !== 'rtl' ? d[0] : -d[0];
            var col = Math.max(0, Math.min(gd.days.length - 1, Math.floor(i / gd.rows) + dc));
            var j = !d[1] && (e.ctrlKey || e.metaKey) && (e.key === 'Home' || e.key === 'End') ? (e.key === 'Home' ? 0 : gd.total - 1) : col * gd.rows + Math.max(0, Math.min(gd.rows - 1, i % gd.rows + d[1]));
            if (j === i) return;
            if (e.shiftKey) {
                setCell(j, P.mine[i]);
                flush();
            }
            focusCell(j);
        });
    }

    function scheduleSave() {
        clearTimeout(P.saveTimer);
        if (!me()) return;
        P.saving = true;
        P.saveFailed = false;
        paintSaveChip();
        P.saveTimer = setTimeout(sendSave, 800);
    }

    function flushSave() {
        if (!P.saveTimer) return;
        clearTimeout(P.saveTimer);
        P.saveTimer = null;
        if (P.saveBusy) P.saveAgain = true; else sendSave();
    }

    function sendSave() {
        P.saveTimer = null;
        var m = me();
        if (!m || !P.mine) return;
        if (P.saveBusy) { P.saveAgain = true; return; }
        var sent = gridEncode();
        P.saveBusy = true;
        API.call('vote', { path: P.r.path, token: P.token || null, availability: sent, locale: UI.locale() }, true).then(function () {
            P.saveBusy = false;
            V.prefetchChallenge(P.r.path, 'vote');
            var r = responses().filter(function (x) { return x.id === m.responseId; })[0];
            if (r) r.availability = sent;
            if (P.saveAgain) { P.saveAgain = false; sendSave(); return; }
            if (P.saveTimer) return;
            P.saving = false;
            P.savedAt = now();
            paintSaveChip();
        }, function (err) {
            P.saveBusy = false;
            P.saveAgain = false;
            if (P.saveTimer) return;
            P.saving = false;
            P.saveFailed = true;
            paintSaveChip();
            voteError(err, null);
        });
    }

    function paintSaveChip() {
        var chipEl = $('#save-state');
        if (!chipEl) return;
        chipEl.hidden = false;
        chipEl.disabled = !P.saveFailed;
        chipEl.className = 'chip ' + (P.saveFailed ? 'danger' : 'success');
        chipEl.lastChild.textContent = t(P.saving ? 'poll_saving' : P.saveFailed ? 'poll_not_saved' : 'poll_saved');
    }

    function gridGroup(gd, tl) {
        var shown = tl.shown;
        var total = shown.length;
        var max = topCount(tl);
        var painted = tl.n.slice();
        var top = new Uint8Array(gd.total);
        var cellEls = new Array(gd.total);
        var free = [];
        var voids = gd.voids;
        function freeText(n) { return free[n] || (free[n] = t('poll_free_of', { n: n, total: total })); }
        function label(i) { return listUnit([cellText(gd, i), voids && voids[i] ? t('poll_cell_skipped') : freeText(tl.n[i])]); }
        var heat = h('div', { 'class': 'avail heat', id: 'heat-grid', role: 'grid', 'aria-label': t('poll_heatmap'), style: '--cols:' + gd.days.length });
        heat.appendChild(h('div', { role: 'row' }, [h('div', { role: 'columnheader' })].concat(gd.days.map(function (d) { return h('div', { 'class': 'ah', role: 'columnheader' }, [dayText(d, { weekday: 'short' }), h('b', { text: dayText(d, { day: 'numeric' }) }), dayText(d, { month: 'short' })]); }))));
        heat.firstChild.style.display = 'contents';
        var perHour = Math.max(1, Math.round(3600 / gd.cell));
        var roster = h('div', { 'class': 'roster', id: 'roster', style: 'margin-top:1rem' });
        var sel = P.cell;
        var focusable = sel != null && sel < gd.total ? sel : 0;
        for (var r = 0; r < gd.rows; r++) {
            var row = h('div', { role: 'row', style: 'display:contents' }, h('div', { 'class': 'tl', role: 'rowheader', text: r % perHour === 0 ? rowLabel(gd, r) : '' }));
            for (var c = 0; c < gd.days.length; c++) {
                var idx = c * gd.rows + r;
                var cnt = tl.n[idx];
                top[idx] = P.highlight && cnt === max && max > 0 ? 1 : 0;
                var skip = voids && voids[idx];
                cellEls[idx] = h('div', { 'class': 'gcell' + (r % perHour === 0 ? ' hr' : '') + (skip ? ' void' : '') + (top[idx] ? ' top' : '') + (sel === idx ? ' sel' : ''), role: 'gridcell', tabindex: idx === focusable ? '0' : '-1', 'data-i': idx, style: skip ? null : 'background:' + heatColor(cnt, max), title: skip ? t('poll_cell_skipped') : freeText(cnt), 'aria-label': idx === focusable ? label(idx) : null });
                row.appendChild(cellEls[idx]);
            }
            heat.appendChild(row);
        }
        function setTop(j) {
            var on = P.highlight && max > 0 && tl.n[j] === max ? 1 : 0;
            if (on !== top[j]) { top[j] = on; cellEls[j].classList.toggle('top', !!on); }
        }
        heat.recolor = function (dirty) {
            if (!dirty || !dirty.length) return;
            tallyUpdate(gd, tl, dirty);
            var next = topCount(tl);
            var rescale = next !== max;
            max = next;
            function paintHeat(j) {
                if (voids && voids[j]) return;
                if (!rescale && tl.n[j] === painted[j]) return;
                var changed = tl.n[j] !== painted[j];
                painted[j] = tl.n[j];
                var el = cellEls[j];
                el.style.background = heatColor(tl.n[j], max);
                if (!changed) return;
                el.title = freeText(tl.n[j]);
                if (el.hasAttribute('aria-label')) el.setAttribute('aria-label', label(j));
            }
            if (rescale) {
                for (var j = 0; j < gd.total; j++) { paintHeat(j); setTop(j); }
                var keyMax = $('#key-max');
                if (keyMax) keyMax.textContent = t('poll_n_available', { n: max, total: total });
            } else {
                dirty.forEach(function (k) { paintHeat(k); setTop(k); });
            }
            if (P.cell != null && dirty.indexOf(P.cell) !== -1) paintRoster(P.cell);
            var list2 = $('#best-times');
            if (list2) list2.replaceWith(bestTimes(gd, tl));
        };
        heat.appendChild(h('div', { 'class': 'tl', text: rowLabel(gd, gd.rows) }));
        function select(i, focus) {
            var cell = cellEls[i];
            if (!cell) return;
            if (!cell.hasAttribute('aria-label')) cell.setAttribute('aria-label', label(i));
            if (focus) cell.focus();
            if (i === P.cell) return;
            var prev = cellEls[focusable];
            if (prev) { prev.classList.remove('sel'); prev.tabIndex = -1; }
            P.cell = focusable = i;
            cell.classList.add('sel');
            cell.tabIndex = 0;
            paintRoster(i);
        }
        function paintRoster(i) {
            UI.clear(roster);
            if (i == null) {
                roster.appendChild(h('div', { style: 'grid-column:1/-1;align-self:center;text-align:center', 'class': 'muted-text', text: t('poll_roster_hint') }));
                return;
            }
            if (voids && voids[i]) {
                roster.appendChild(h('div', { style: 'grid-column:1/-1', 'class': 'row between' }, [h('b', { text: cellText(gd, i) }), h('span', { 'class': 'muted-text', text: t('poll_cell_skipped') })]));
                return;
            }
            var yes = [];
            var no = [];
            shown.forEach(function (p) { (p.cells[i] ? yes : no).push(p); });
            function li(arr2) {
                return arr2.length ? arr2.map(function (p) { return h('li', {}, [avatar(p.name, 'sm'), p.cells[i] === 1 ? h('span', {}, V.rich('poll_name_maybe', { name: h('span', { dir: 'auto', text: whoText(p) }) })) : h('span', { dir: 'auto', text: whoText(p) })]); }) : [h('li', { 'class': 'muted-text', text: t('poll_nobody') })];
            }
            append(roster, [
                h('div', { style: 'grid-column:1/-1', 'class': 'row between' }, [h('b', { text: cellText(gd, i) }), chip(ratio(yes.length, shown.length), 'success')]),
                h('div', {}, [h('h4', { text: t('poll_available') }), h('ul', {}, li(yes))]),
                h('div', {}, [h('h4', { text: t('poll_unavailable') }), h('ul', {}, li(no))])
            ]);
        }
        var hover = -1;
        var hoverFrame = 0;
        heat.addEventListener('pointerover', function (e) {
            var cell = e.target.closest('.gcell');
            if (!cell) return;
            hover = +cell.getAttribute('data-i');
            if (!hoverFrame) hoverFrame = requestAnimationFrame(function () { hoverFrame = 0; if (heat.isConnected) select(hover, false); });
        });
        heat.addEventListener('click', function (e) {
            var cell = e.target.closest('.gcell');
            if (cell) select(+cell.getAttribute('data-i'), true);
        });
        heat.addEventListener('keydown', function (e) {
            var d = { ArrowUp: [0, -1], ArrowDown: [0, 1], ArrowLeft: [-1, 0], ArrowRight: [1, 0] }[e.key];
            if (!d) return;
            e.preventDefault();
            var cur = P.cell == null ? 0 : P.cell;
            var dc = d[0] * (root.dir === 'rtl' ? -1 : 1);
            var col = Math.max(0, Math.min(gd.days.length - 1, Math.floor(cur / gd.rows) + dc));
            var rr = Math.max(0, Math.min(gd.rows - 1, cur % gd.rows + d[1]));
            select(col * gd.rows + rr, true);
        });
        paintRoster(sel);
        return [
            h('h2', { 'class': 'tile-title pane-title', text: t('poll_everyone') }),
            h('div', { 'class': 'heat-key', style: 'margin-bottom:0.75rem' }, [h('span', { id: 'key-min', text: ratio(0, total) }), h('span', { 'class': 'scale', id: 'scale' }, HEAT[P.heat].map(function (col) { return h('span', { style: 'background:' + col }); })), h('span', { id: 'key-max', text: t('poll_n_available', { n: max, total: total }) })]),
            h('div', { 'class': 'avail-scroll', id: 'heat-scroll', 'data-keep-scroll': '' }, heat),
            roster
        ];
    }

    window.addEventListener(UI.SIGNOUT_EVENT, function () {
        var stale = P.busy.length;
        P.busy = [];
        P.busyFor = '';
        if (stale && P.r && P.data) render();
    });

    document.addEventListener('visibilitychange', function () {
        if (document.visibilityState === 'hidden') flushSave();
    });

    window.addEventListener('beforeunload', function (e) {
        if (!P.saveTimer && !P.saveBusy) return;
        flushSave();
        e.preventDefault();
        e.returnValue = '';
    });

    window.addEventListener('popstate', function () {
        var r = parseRoute();
        if (P.r && P.data && r.view === 'poll' && r.path === P.r.path && (!r.token || r.token === P.token)) {
            P.r.sub = r.sub;
            render();
        } else {
            route();
        }
    });

    document.addEventListener('click', function (e) {
        if (!e.target.closest('.popover, .menu')) closePops();
    });

    function dropFixed(e) {
        if (!fixedPop || fixedPop.hidden || (e.target && e.target.nodeType === 1 && fixedPop.contains(e.target))) return;
        var trigger = document.querySelector('[aria-controls="' + esc(fixedPop.id) + '"]');
        var wrap = trigger && trigger.closest('.matrix-wrap');
        if (!wrap) { closePops(); return; }
        var r = trigger.getBoundingClientRect();
        var w = wrap.getBoundingClientRect();
        if (r.bottom <= w.top || r.top >= w.bottom || r.right <= w.left || r.left >= w.right) closePops();
        else placeFixed(fixedPop, trigger);
    }

    document.addEventListener('scroll', dropFixed, true);
    window.addEventListener('resize', dropFixed);

    document.addEventListener('keydown', function (e) {
        if (e.key === 'Tab' && modal) {
            var focusables = $$('a[href], button, input, select, textarea, [tabindex="0"]', modal.el).filter(function (x) { return !x.disabled && x.tabIndex >= 0 && x.getClientRects().length; });
            var first = focusables[0];
            var last = focusables[focusables.length - 1];
            if (first && e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
            else if (last && !e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
            return;
        }
        if (e.key !== 'Escape') return;
        var openPop = $$('.popover, .menu').filter(function (p) { return !p.hidden && !p.hasAttribute('data-static'); });
        if (openPop.length) {
            var b = document.querySelector('[aria-controls="' + esc(openPop[0].id) + '"]');
            closePops();
            if (b) b.focus();
            return;
        }
        if (modal) closeModal();
    });

    document.addEventListener('focusin', function (e) {
        if (!modal || modal.el.contains(e.target)) return;
        var first = modal.el.querySelector('input, textarea, select, button');
        if (first) first.focus();
    });

    UI.pages.poll = function () {
        V.injectSprite();
        S.iconClass = 'icon';
        S.shellClass = 'shell';
        S.titleKey = 'poll_title';
        S.chrome = chrome;
        S.router = route;
        S.signIn = signIn;
        S.focusHeading = false;
        loadPrefs();
        P.r = parseRoute();
        Promise.all([UI.initLocale(), UI.completeSignIn()]).then(function (done) {
            V.renderChrome();
            route();
            if (done[1]) toast(t(done[1] === 'notAvailable' ? 'common_signin_unavailable' : 'common_signin_failed'));
        });
    };
})();
