(function () {
    'use strict';

    var UI = window.UI;
    var t = UI.t;
    var tn = UI.tn;
    var root = document.documentElement;
    var V = window.V;
    var S = V.S;
    var pow = V.pow;
    var icon = V.icon;
    var h = V.h;
    var append = V.append;
    var $ = V.$;
    var $$ = V.$$;
    var str = V.str;
    var num = V.num;
    var arr = V.arr;
    var obj = V.obj;
    var safeUrl = V.safeUrl;
    var avatar = V.avatar;
    var avatars = V.avatars;
    var toast = V.toast;
    var now = V.now;
    var sec = V.sec;
    var instant = V.instant;
    var iso = V.iso;
    var fmt = V.fmt;
    var fmtTime = V.fmtTime;
    var longDate = V.longDate;
    var fullDate = V.fullDate;
    var whenLong = V.whenLong;
    var whenShort = V.whenShort;
    var timeRange = V.timeRange;
    var durationText = V.durationText;
    var zoneName = V.zoneName;
    var localDay = V.localDay;
    var dayKey = V.dayKey;
    var addDays = V.addDays;
    var weekday = V.weekday;
    var dayStart = V.dayStart;
    var dayNoon = V.dayNoon;
    var sameDay = V.sameDay;
    var cmpDay = V.cmpDay;
    var weekStartOf = V.weekStartOf;
    var parseLocalDate = V.parseLocalDate;
    var powState = V.powState;
    var solveInBackground = V.solveInBackground;
    var prefetchChallenge = V.prefetchChallenge;
    var every = V.every;
    var setView = V.setView;
    var link = V.link;
    var renderChrome = V.renderChrome;
    var hostBrand = V.hostBrand;
    var loading = V.loading;
    var otpInputs = V.otpInputs;
    var icsLink = V.icsLink;
    var calendarMenu = V.calendarMenu;
    var API = V.api('booking');

    function person(p) {
        var o = obj(p);
        return { name: str(o.displayName), avatar: str(o.avatar), email: str(o.email), role: str(o.role), kind: o.kind };
    }

    function minutes(seconds) { return Math.round(num(seconds) / 60); }

    var STATUS = {
        notAvailable: ['alert', 'neutral'],
        expired: ['clock', 'neutral'],
        paused: ['calendar', 'neutral'],
        rateLimited: ['hourglass', 'declined'],
        signIn: ['lock', 'neutral'],
        unconfirmed: ['mail', 'tentative'],
        disabled: ['ban', 'neutral'],
        serverError: ['alert', 'declined'],
        deleted: ['trash', 'neutral'],
        videoUnavailable: ['video', 'neutral']
    };

    var STATUS_ALIAS = { signInRequired: 'signIn', network: 'serverError', captchaRequired: 'serverError' };

    function statusView(kind, ctx) {
        var c = obj(ctx);
        kind = STATUS_ALIAS[kind] || kind;
        if (!STATUS[kind]) kind = 'notAvailable';
        var host = str(c.hostName);
        var vars = { name: host, page: str(c.pageName) };
        var actions = h('div', { 'class': 'row', style: 'justify-content:center' });
        var body = [];
        var detail = t('book_status_' + kind + '_text' + (host || kind === 'serverError' ? '' : '_anon'), vars);
        if (kind === 'paused' && c.message) detail = c.message;
        body.push(h('p', { text: detail }));
        if (kind === 'rateLimited') body.push(V.retryCountdown(c.retryAt));
        if (c.pageHref && (kind === 'unconfirmed' || kind === 'rateLimited' || kind === 'serverError')) {
            actions.appendChild(link(c.pageHref, { 'class': 'btn sm auto', id: 'status-retry', text: t(kind === 'unconfirmed' ? 'book_start_again' : 'common_try_again') }));
        } else if (kind === 'serverError' || kind === 'rateLimited') {
            actions.appendChild(h('button', { type: 'button', 'class': 'btn secondary sm auto', id: 'status-retry', text: t('common_try_again'), onclick: function (e) { e.currentTarget.disabled = true; route(); } }));
        }
        if (kind === 'signIn') {
            actions.appendChild(h('button', { type: 'button', 'class': 'btn sm auto', id: 'status-signin', text: t('common_sign_in'), onclick: signInDialog }));
        }
        if (c.profileHref && kind !== 'disabled') {
            actions.appendChild(link(c.profileHref, { 'class': 'btn ' + (actions.firstChild ? 'ghost ' : '') + 'sm auto', id: 'status-profile', text: t(kind === 'notAvailable' && host ? 'book_go_to' : 'book_other_types', { name: host }) }));
        }
        var mail = safeUrl(c.contactEmail ? 'mailto:' + c.contactEmail : null);
        if (mail && (kind === 'expired' || kind === 'paused')) {
            actions.appendChild(h('a', { 'class': 'btn ' + (actions.firstChild ? 'ghost ' : 'secondary ') + 'sm auto', href: mail }, [icon('mail'), t('book_email_host', { name: host })]));
        }
        if (actions.firstChild) body.push(actions);
        var title = t('book_status_' + kind + '_title' + (host ? '' : '_anon'), vars);
        setView('narrow', h('section', { 'class': 'tile state-card', 'data-status': kind, 'aria-labelledby': 'status-title' },
            h('div', { 'class': 'outcome' }, [
                h('span', { 'class': 'badge ' + STATUS[kind][1] }, icon(STATUS[kind][0], 'lg')),
                h('h1', { 'class': 'h2', id: 'status-title', text: title })
            ].concat(body))), title);
        S.rerender = function () { statusView(kind, ctx); };
    }

    function signInDialog() {
        var dlg = h('dialog', { 'class': 'dlg', id: 'signin-dlg', 'aria-labelledby': 'signin-title' });
        var form = V.signInForm('', function () { dlg.close(); });
        append(dlg, h('div', { 'class': 'dlg-body' }, [
            h('div', { 'class': 'dlg-head' }, [h('h2', { 'class': 'h2', id: 'signin-title', text: t('common_sign_in') }), h('button', { type: 'button', 'class': 'icon-btn', 'aria-label': t('common_close'), onclick: function () { dlg.close(); } }, icon('x'))]),
            form.el
        ]));
        dlg.addEventListener('close', function () { dlg.remove(); });
        dlg.addEventListener('click', function (e) { if (e.target === dlg) dlg.close(); });
        $('#main').appendChild(dlg);
        dlg.showModal();
        form.input.focus();
    }

    function failure(err, ctx) {
        var e = obj(err);
        var c = obj(ctx);
        if (e.retryAt) c.retryAt = e.retryAt;
        statusView(str(e.code) || 'serverError', c);
    }

    function parseRoute() {
        var path = location.pathname;
        var at = path.indexOf('/book/');
        var video = at < 0 ? path.indexOf('/video/') : -1;
        if (video >= 0) {
            S.base = path.slice(0, video);
            return { view: 'video' };
        }
        S.base = at > 0 ? path.slice(0, at) : '';
        var parts = (at >= 0 ? path.slice(at + 6) : '').split('/').filter(Boolean);
        var hash = location.hash.slice(1);
        var r = { params: new URLSearchParams(location.search), fragment: new URLSearchParams(hash) };
        if (parts[0] === 'm' || parts[0] === 'v') {
            r.token = /^[A-Za-z0-9_-]+$/.test(hash) ? hash : '';
            r.apiPath = '/book/' + parts[0];
            r.view = !r.token ? 'none' : parts[0] === 'v' ? 'verifyLink' : parts[1] === 'reschedule' || parts[1] === 'cancel' || parts[1] === 'prefs' ? parts[1] : 'manage';
        } else if (parts.length) {
            r.apiPath = '/book/' + parts.join('/');
            r.view = 'resolve';
        } else {
            r.view = 'none';
        }
        return r;
    }

    function href(path) { return S.base + str(path); }
    function manageHref(token, sub) { return S.base + '/book/m' + (sub ? '/' + sub : '') + '#' + token; }
    function pageCtx(ctx, extra) {
        var c = { profileHref: ctx.profile.path ? href(ctx.profile.path) : null, hostName: ctx.profile.name, contactEmail: ctx.profile.contactEmail, pageHref: href(ctx.path) + location.search + location.hash };
        Object.keys(obj(extra)).forEach(function (k) { c[k] = extra[k]; });
        return c;
    }

    var VIEWS = {};
    var routeSeq = 0;
    var userTz = null;

    function route() {
        routeSeq++;
        if (userTz) S.tz = userTz; else userTz = S.tz;
        S.route = parseRoute();
        S.rerender = null;
        var signIn = S.route.token && UI.bearer() ? null : signInDialog;
        if (S.signIn !== signIn) { S.signIn = signIn; renderChrome(); }
        var view = VIEWS[S.route.view];
        if (!view) {
            hostBrand();
            statusView('notAvailable');
            return;
        }
        view(S.route);
    }

    var LOCATION_ICONS = { inPerson: 'building', attendeeAddress: 'home', phoneHostCalls: 'phone', phoneBookerCalls: 'phone', video: 'video', custom: 'pin' };

    function listOr(items) {
        return UI.formatList(items, 'disjunction');
    }

    function listAnd(items) {
        return UI.formatList(items, 'conjunction');
    }

    function locationLabel(loc) {
        var l = obj(loc);
        return str(l.label) || t('book_location_' + (LOCATION_ICONS[l.kind] ? l.kind : 'custom'));
    }

    function locationFull(loc, value) {
        var v = str(value) || str(obj(loc).value);
        return v ? t('book_location_with_value', { label: locationLabel(loc), value: v }) : locationLabel(loc);
    }

    function listUnit(items) {
        return UI.formatList(items, 'unit', 'short');
    }

    function listUnitNodes(items) {
        var sep = UI.listSep();
        return items.reduce(function (all, x, i) { return i ? all.concat(sep, x) : [x]; }, []);
    }

    function durationsText(page) {
        var list = arr(page.durations).filter(function (d) { return num(d) > 0; });
        if (!list.length) return '';
        var min = Math.min.apply(null, list);
        var max = Math.max.apply(null, list);
        return min === max ? durationText(min) : t('book_duration_range', { min: durationText(min), max: durationText(max) });
    }

    function pageSummary(page, extra) {
        var parts = [];
        if (page.kind === 'group' && num(page.maxSeats)) parts.push(tn('book_group_of', num(page.maxSeats)));
        var d = durationsText(page);
        if (d) parts.push(d);
        var locs = arr(page.locations).map(locationLabel);
        if (locs.length) parts.push(listOr(locs));
        if (extra) parts.push(extra);
        return listUnit(parts);
    }

    function pageIcon(page) {
        if (page.audience && page.audience !== 'anyone' && page.access !== 'allowed') return 'lock';
        if (page.kind === 'group') return 'users';
        if (page.kind === 'resource') return 'building';
        var first = obj(arr(page.locations)[0]);
        return LOCATION_ICONS[first.kind] || 'calendar';
    }

    function pageRow(page, lead) {
        return link(href(page.path), { 'class': 'calm-row', 'data-page': page.path.split('/').pop() }, [
            lead || h('span', { 'class': 'icon-dot' }, icon(pageIcon(page))),
            h('span', { 'class': 'grow' }, [h('span', { 'class': 't', text: page.name }), h('span', { 'class': 's', text: pageSummary(page, page.audience && page.audience !== 'anyone' ? t('book_audience_' + page.audience) : '') })]),
            icon('right', 'sm flip end')
        ]);
    }

    function normalizeListed(p) {
        var o = obj(p);
        return {
            path: str(o.path), name: str(o.name), description: str(o.description), category: str(o.category), kind: str(o.kind),
            durations: arr(o.durations).map(minutes).filter(function (d) { return d > 0; }),
            locations: arr(o.locations).map(obj), audience: str(o.audience) || 'anyone', access: str(o.access)
        };
    }

    function categoryList(pages, row) {
        var groups = {};
        var order = [];
        pages.forEach(function (p) {
            var cat = str(p.category);
            if (!groups[cat]) { groups[cat] = []; if (cat) order.push(cat); else order.unshift(cat); }
            groups[cat].push(p);
        });
        if (order.length === 1 && !order[0]) return h('div', { 'class': 'calm-list', id: 'types' }, pages.map(row));
        return h('div', { 'class': 'col gap-lg', id: 'types' }, order.map(function (cat) {
            return h('div', { 'class': 'col', 'data-category': cat }, [cat ? h('h3', { 'class': 'section-title', text: cat }) : null, h('div', { 'class': 'calm-list' }, groups[cat].map(row))]);
        }));
    }

    function pageSkeleton() {
        var bar = function (w, ht) { return h('span', { 'class': 'skel', style: 'height:' + (ht || '14px') + ';width:' + w }); };
        var cols = [];
        for (var i = 0; i < 7; i++) cols.push(h('span', { 'class': 'skel', style: 'height:220px;border-radius:16px' }));
        return h('div', { 'class': 'gbook skel-page' }, [
            h('div', { 'class': 'tile col gap-lg side' }, [h('span', { 'class': 'skel', style: 'width:3.5rem;height:3.5rem' }), bar('70%', '24px'), bar('50%'), bar('85%'), bar('60%')]),
            h('div', { 'class': 'tile col gap-lg' }, [h('div', { 'class': 'row between' }, [bar('30%', '20px'), bar('8rem', '28px')]), bar('40%'), h('div', { 'class': 'wk' }, cols)])
        ]);
    }

    function copyLink() {
        var url = location.origin + location.pathname;
        var done = function () { toast(t('book_link_copied')); };
        if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(url).then(done, function () { });
    }

    VIEWS.video = function () {
        hostBrand();
        statusView('videoUnavailable');
    };

    VIEWS.resolve = function (r) {
        if (r.apiPath.split('/').length > 4) loading('', pageSkeleton()); else loading('narrow');
        var linkToken = r.fragment.get('l') || '';
        var seq = routeSeq;
        API.call('page', { path: r.apiPath, link: linkToken || null, lang: UI.locale() }).then(function (data) {
            if (seq !== routeSeq) return;
            if (str(data.canonicalPath) && data.canonicalPath !== r.apiPath) {
                history.replaceState(null, '', href(data.canonicalPath) + location.search + location.hash);
                r.apiPath = data.canonicalPath;
            }
            if (data.challenge) solveInBackground(obj(data.challenge), 'hold');
            var ctx = data.type === 'profile' ? null : normalizePage(data, r, linkToken);
            S.home = ctx ? ctx.profile.path || null : r.apiPath;
            V.setBrand(data.brand, V.brandCall(API, 'page', { path: r.apiPath, link: linkToken || null }));
            if (!ctx) {
                V.setSignedIn(data.signedIn ? obj(data.signedIn) : null);
                S.rerender = function () { renderProfile(r, data); };
            } else {
                S.page = ctx;
                if (!ctx.page.enabled || ctx.page.paused) {
                    S.rerender = function () { statusView('paused', { hostName: ctx.profile.name, pageName: ctx.page.name, message: str(ctx.page.pauseMessage), profileHref: ctx.profile.path ? href(ctx.profile.path) : null, contactEmail: ctx.profile.contactEmail }); };
                } else if (ctx.link && ctx.link.offeredTimes.length) {
                    S.rerender = function () { renderOffered(ctx); };
                } else if (ctx.page.kind === 'group') {
                    S.rerender = function () { renderGroup(ctx); };
                } else {
                    S.rerender = function () { renderBook(ctx); };
                }
                ctx.renderPicker = S.rerender;
            }
            S.rerender();
        }, function (err) {
            if (seq !== routeSeq) return;
            hostBrand();
            var parts = r.apiPath.split('/');
            failure(err, obj(err).code === 'notAvailable' && parts.length > 4 ? { profileHref: href(parts.slice(0, -1).join('/')) } : {});
        });
    };

    function renderProfile(r, data) {
        var profile = obj(data.profile);
        var pages = arr(data.pages).map(normalizeListed).filter(function (p) { return p.path && p.name; });
        if (profile.kind === 'group') {
            renderTeam(r, profile, pages);
            return;
        }
        var name = str(profile.displayName);
        var mail = profile.contactEmail ? 'mailto:' + profile.contactEmail : null;
        var kids = [h('section', { 'class': 'tile flush', 'aria-labelledby': 'host-name' },
            h('div', { 'class': 'col gap-lg', style: 'padding:1.5rem' }, [
                h('div', { 'class': 'row between', style: 'align-items:flex-end' }, [
                    avatar(person(profile), 'xl'),
                    h('div', { 'class': 'row', style: 'gap:.5rem' }, [
                        mail && !profile.paused ? h('a', { 'class': 'btn ghost sm auto', id: 'contact-link', href: mail }, [icon('mail'), t('book_contact')]) : null,
                        h('button', { type: 'button', 'class': 'btn ghost sm auto', id: 'copy-link', onclick: copyLink }, [icon('link'), t('book_copy_link')])
                    ])
                ]),
                h('h1', { 'class': 'page-title', id: 'host-name', text: name })
            ]))];
        if (profile.paused) {
            kids.push(pausedTile(profile, name, mail));
        } else {
            kids.push(h('section', { 'class': 'tile col', 'aria-labelledby': 'types-title' }, [
                h('div', { 'class': 'row between' }, [
                    h('h2', { 'class': 'h2', id: 'types-title', text: t('book_choose_type') }),
                    pages.length ? h('span', { 'class': 'tiny dim-text' }, [icon('clock', 'sm'), ' ', t('book_times_local')]) : null
                ]),
                pages.length ? categoryList(pages, function (p) { return pageRow(p); }) : h('div', { 'class': 'empty' }, [h('span', { 'class': 'empty-icon' }, icon('calendar', 'lg')), h('p', { text: t('book_no_types') })])
            ]));
        }
        setView('narrow', kids, name);
    }

    function pausedTile(profile, name, mail) {
        var until = instant(profile.pausedUntil);
        return h('div', { 'class': 'tile', id: 'paused' }, h('div', { 'class': 'empty' }, [
            h('span', { 'class': 'empty-icon' }, icon('calendar', 'lg')),
            h('h3', { text: t('book_paused_title') }),
            h('p', { text: str(profile.pauseMessage) || (until ? t('book_paused_until', { date: fullDate(until) }) : t('book_paused_text')) }),
            mail ? h('a', { 'class': 'btn secondary sm auto', href: mail }, [icon('mail'), t('book_email_host', { name: name })]) : null
        ]));
    }

    function renderTeam(r, profile, pages) {
        var members = arr(profile.members).map(person);
        var name = str(profile.displayName);
        var memberNames = members.map(function (m) { return str(m.name).split(/\s+/)[0]; });
        var head = h('section', { 'class': 'tile col gap-lg', 'aria-labelledby': 'team-title' }, [
            h('div', { 'class': 'col' }, [h('span', { 'class': 'eyebrow', text: t('book_team') }), h('h1', { 'class': 'page-title', id: 'team-title', text: name })]),
            members.length ? h('div', { 'class': 'row', style: 'gap:.75rem' }, [
                avatars(members),
                h('details', { 'class': 'pop' }, [h('summary', { text: listAnd(memberNames) }), h('div', { 'class': 'pop-body pop-menu' }, members.map(function (m) {
                    return h('span', { 'class': 'row nowrap' }, [avatar(m, 'sm'), m.name]);
                }))])
            ]) : null
        ]);
        if (profile.paused) {
            setView('mid', [head, pausedTile(profile, name, profile.contactEmail ? 'mailto:' + profile.contactEmail : null)], name);
            return;
        }
        var meetings = pages.filter(function (p) { return p.kind === 'collective' || p.kind === 'roundRobin'; });
        var rooms = pages.filter(function (p) { return p.kind === 'resource'; });
        var tabs = [];
        if (meetings.length) tabs.push(['meetings', t('book_tab_meetings'), h('div', { 'class': 'calm-list' }, meetings.map(function (p) {
            return pageRow(p, members.length ? avatars(members, 'sm') : null);
        }))]);
        if (rooms.length) tabs.push(['rooms', t('book_tab_rooms'), h('div', { 'class': 'calm-list' }, rooms.map(function (p) {
            return pageRow(p, h('span', { 'class': 'avatar sm room' }, icon('building', 'sm')));
        }))]);
        tabs.push(['services', t('book_tab_services'), categoryList(pages, function (p) {
            var row = pageRow(p);
            var dot = $('.icon-dot', row);
            if (dot) dot.remove();
            return row;
        })]);
        var body = pages.length ? tabsView(tabs.length > 1 ? tabs : tabs.slice(-1)) : h('div', { 'class': 'empty' }, [h('span', { 'class': 'empty-icon' }, icon('calendar', 'lg')), h('p', { text: t('book_no_types') })]);
        setView('mid', [head, h('section', { 'class': 'tile col gap-lg' }, body)], name);
    }

    function tabsView(tabs) {
        if (tabs.length === 1) return tabs[0][2];
        var list = h('div', { 'class': 'tabs', role: 'tablist' });
        var panels = [];
        var buttons = tabs.map(function (tab, i) {
            var id = 'tab-' + tab[0];
            var panel = h('div', { id: id, role: 'tabpanel', 'aria-labelledby': id + '-btn', hidden: i !== 0 }, tab[2]);
            panels.push(panel);
            var b = h('button', { type: 'button', role: 'tab', id: id + '-btn', 'data-tab': tab[0], 'aria-controls': id, 'aria-selected': i === 0 ? 'true' : 'false', tabindex: i === 0 ? '0' : '-1', text: tab[1] });
            list.appendChild(b);
            return b;
        });
        function select(index, focus) {
            buttons.forEach(function (b, i) {
                b.setAttribute('aria-selected', i === index ? 'true' : 'false');
                b.tabIndex = i === index ? 0 : -1;
                panels[i].hidden = i !== index;
            });
            if (focus) buttons[index].focus();
        }
        list.addEventListener('click', function (e) {
            var b = e.target.closest('[role=tab]');
            if (b) select(buttons.indexOf(b));
        });
        list.addEventListener('keydown', function (e) {
            var step = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0;
            if (!step) return;
            if (root.dir === 'rtl') step = -step;
            var at = buttons.indexOf(document.activeElement);
            if (at < 0) return;
            e.preventDefault();
            select((at + step + buttons.length) % buttons.length, true);
        });
        return [list].concat(panels);
    }

    function popover(id, summary, body, cls) {
        return h('details', { 'class': 'pop' + (cls ? ' ' + cls : ''), id: id }, [
            typeof summary === 'string' ? h('summary', { text: summary }) : summary,
            body
        ]);
    }

    function seg2(label, options, current, onPick, id) {
        var group = h('div', { 'class': 'seg sm', role: 'group', 'aria-label': label, id: id });
        options.forEach(function (opt) {
            var b = h('button', { type: 'button', 'data-value': opt[0], 'aria-pressed': opt[0] === current ? 'true' : 'false' }, opt[1]);
            b.addEventListener('click', function () {
                $$('button', group).forEach(function (x) { x.setAttribute('aria-pressed', x === b ? 'true' : 'false'); });
                onPick(opt[0]);
            });
            group.appendChild(b);
        });
        return group;
    }

    function zoneSelect(current, onChange) {
        var select = h('select', { 'class': 'select bare', id: 'tz-select', 'aria-label': t('book_time_zone') });
        UI.fillZoneSelect(select, current);
        select.addEventListener('change', function () { userTz = select.value; onChange(select.value); });
        return h('label', { 'class': 'row nowrap' }, [icon('globe', 'sm'), h('span', { 'class': 'sr-only', text: t('book_time_zone') }), select]);
    }

    function nbsp(text) { return text.replace(/ /g, ' '); }

    function relabel(el, text) {
        if (el.textContent !== text) el.textContent = text;
    }

    var DAY_MS = 86400000;
    var SLOT_WINDOW = 42 * DAY_MS;
    var NEXT_SEARCH_WINDOWS = 6;

    function skelBlock(height) {
        return h('span', { 'class': 'skel', style: 'height:' + height + ';border-radius:16px' });
    }

    function lateSkeleton(target, height) {
        setTimeout(function () {
            if (!target.firstChild) target.appendChild(skelBlock(height));
        }, 300);
    }

    function storedLayout() {
        var value = obj(obj(UI.readStore()).state).bookingLayout;
        return value === 'week' || value === 'month' ? value : null;
    }

    function booker(opts) {
        var page = opts.page;
        var lockedTz = UI.validZone(page.lockTimeZone) ? page.lockTimeZone : null;
        if (lockedTz) S.tz = lockedTz;
        var today = localDay(now());
        var state = {
            view: storedLayout() || 'month',
            wkStart: weekStartOf(today),
            month: { y: today.y, m: today.m, d: 1 },
            selected: null,
            picked: null,
            overlay: false
        };
        var windows = [];
        var entries = {};
        var busy = [];
        var busySeen = {};
        var limit = page.horizonEnd || null;
        var firstJump = true;

        var box = h('section', { 'class': 'tile main-area booker', 'aria-labelledby': 'pick-title' });
        var wkLabel = h('span', { 'class': 'h3', id: 'wk-label', 'aria-live': 'polite' });
        var prevWk = h('button', { type: 'button', 'class': 'icon-btn', id: 'wk-prev', 'aria-label': t('book_prev_week') }, icon('left', 'flip'));
        var nextWk = h('button', { type: 'button', 'class': 'icon-btn', id: 'wk-next', 'aria-label': t('book_next_week') }, icon('right', 'flip'));
        var wkGroup = h('div', { 'class': 'group' }, [prevWk, nextWk, wkLabel]);
        var monthGroup = h('div', { 'class': 'group', hidden: true });
        var wkEl = h('div', { 'class': 'wk', id: 'week' });
        var calTitle = h('span', { 'class': 'cal-title', id: 'month-title', 'aria-live': 'polite' });
        var prevM = h('button', { type: 'button', 'class': 'icon-btn', id: 'month-prev', 'aria-label': t('book_prev_month') }, icon('left', 'flip'));
        var nextM = h('button', { type: 'button', 'class': 'icon-btn', id: 'month-next', 'aria-label': t('book_next_month') }, icon('right', 'flip'));
        var calEl = h('div', { 'class': 'cal', role: 'grid', id: 'month', 'aria-label': t('book_days') });
        var dayLabel = h('p', { 'class': 'h3', id: 'day-label', 'aria-live': 'polite' });
        var listEl = h('div', { 'class': 'slot-list', id: 'slots' });
        var weekPanel = h('div', {}, wkEl);
        var monthPanel = h('div', { hidden: true }, h('div', { 'class': 'mpanel' }, [
            h('div', { 'class': 'picker' }, [h('div', { 'class': 'cal-head' }, [prevM, calTitle, nextM]), calEl]),
            h('div', { 'class': 'times' }, [dayLabel, listEl])
        ]));

        var tzControl = lockedTz
            ? h('span', { 'class': 'row nowrap small muted-text', id: 'tz-locked' }, [icon('lock', 'sm'), zoneName(lockedTz)])
            : zoneSelect(S.tz, rezone);
        var options = [h('span', { 'class': 'label', style: 'margin:0;padding:0', text: t('book_clock') }),
            seg2(t('book_clock_format'), [['24', t('book_24h')], ['12', t('book_12h')]], S.h12 ? '12' : '24', function (v) { S.h12 = v === '12'; S.h12Pinned = true; render(); }, 'clock-format')];
        if (opts.viewer) {
            var ov = h('input', { type: 'checkbox', id: 'overlay' });
            ov.addEventListener('change', function () {
                state.overlay = ov.checked;
                windows.forEach(function (w) { w.busy = null; });
                render();
            });
            options.push(h('label', { 'class': 'switch', style: 'margin-top:.5rem' }, [ov, h('span', { 'class': 'track', 'aria-hidden': 'true' }),
                h('span', { 'class': 'col', style: 'gap:0' }, [h('span', { 'class': 'small strong', style: 'color:var(--foreground)', text: t('book_show_my_calendar') }), h('span', { 'class': 'tiny', text: t('book_only_you', { email: opts.viewer }) })])]));
        }
        var display = popover('display-options', h('summary', { 'aria-label': t('book_display_options') }, icon('filter', 'sm')),
            h('div', { 'class': 'pop-body col', style: 'inset-inline-start:auto;inset-inline-end:0' }, options));

        var horizonNote = h('p', { 'class': 'tiny dim-text', id: 'horizon-note', hidden: true });
        function horizonEdge(on) {
            on = on && !!limit;
            horizonNote.hidden = !on;
            if (on) horizonNote.textContent = t('book_horizon_note', { date: fullDate(limit) });
        }
        var pickWhen = h('span', { 'class': 'small strong', id: 'pick-when' });
        var pickNext = h('button', { type: 'button', 'class': 'btn auto', text: t('common_next'), onclick: function () { if (state.picked != null) opts.onPick(state.picked); } });
        var pickBar = h('div', { 'class': 'pick-bar', hidden: true }, [h('div', { 'class': 'grow pick-info' }, pickWhen), pickNext]);

        append(box, [
            h('div', { 'class': 'toolbar' }, [
                h('h2', { 'class': 'h2', id: 'pick-title', text: opts.title || t('book_select_time') }),
                seg2(t('book_layout'), [['week', [icon('columns', 'sm'), t('book_week')]], ['month', [icon('calendar', 'sm'), t('book_month')]]], state.view, function (v) { state.view = v; state.picked = null; UI.writeStore(function (s) { s.bookingLayout = v; }); render(); }, 'layout')
            ]),
            h('div', { 'class': 'toolbar' }, [wkGroup, monthGroup, h('div', { 'class': 'group' }, [tzControl, display])]),
            horizonNote,
            weekPanel, monthPanel,
            page.showPreferredTimes ? h('p', { 'class': 'tiny dim-text', id: 'preferred-note' }, [icon('star', 'sm'), ' ', t('book_preferred_note', { name: opts.hostName })]) : null,
            pickBar
        ]);

        prevWk.addEventListener('click', function () { moveWeek(-1); });
        nextWk.addEventListener('click', function () { moveWeek(1); });
        prevM.addEventListener('click', function () { moveMonth(-1); });
        nextM.addEventListener('click', function () { moveMonth(1); });

        function moveWeek(n) {
            var next = addDays(state.wkStart, 7 * n);
            if (n < 0 && cmpDay(addDays(next, 6), today) < 0) return;
            if (n > 0 && limit && dayStart(next) > limit) return;
            state.wkStart = next;
            state.picked = null;
            render();
        }

        function rezone(tz) {
            var openingWeek = sameDay(state.wkStart, weekStartOf(today));
            var openingMonth = state.month.y === today.y && state.month.m === today.m;
            S.tz = tz;
            today = localDay(now());
            if (openingWeek || cmpDay(addDays(state.wkStart, 6), today) < 0) state.wkStart = weekStartOf(today);
            if (openingMonth || state.month.y < today.y || (state.month.y === today.y && state.month.m < today.m)) state.month = { y: today.y, m: today.m, d: 1 };
            render();
        }

        function moveMonth(n) {
            var d = new Date(Date.UTC(state.month.y, state.month.m - 1 + n, 1));
            var next = { y: d.getUTCFullYear(), m: d.getUTCMonth() + 1, d: 1 };
            if (n < 0 && (next.y < today.y || (next.y === today.y && next.m < today.m))) return;
            if (n > 0 && limit && dayStart(next) > limit) return;
            state.month = next;
            state.picked = null;
            render();
        }

        function fetchRange(from, to, hops) {
            var key = opts.duration() + '|' + (opts.resource ? opts.resource() : '');
            if (key !== state.key) { windows = []; state.key = key; }
            var hit = windows.filter(function (w) { return w.from <= from && w.to > from; })[0];
            if (!hit) {
                var end = Math.max(to, from + SLOT_WINDOW);
                if (limit) end = Math.max(to, Math.min(end, limit + 1000));
                hit = { from: from, to: end, end: end, busy: null };
                hit.promise = opts.fetch(from, end).then(function (data) {
                    var reached = instant(data.to);
                    if (reached && reached > hit.from && reached < hit.to) hit.to = reached;
                    return {
                        slots: arr(data.slots).map(obj).map(function (o) {
                            return { start: instant(o.start), seats: o.seats == null ? null : num(o.seats), preferred: !!o.preferred };
                        }).filter(function (x) { return x.start != null; }).sort(function (x, y) { return x.start - y.start; }),
                        full: arr(data.fullDays).map(str)
                    };
                }, function (err) {
                    windows = windows.filter(function (w) { return w !== hit; });
                    throw err;
                });
                windows.push(hit);
            }
            if (state.overlay && opts.viewer && !hops && !hit.busy) {
                var request = API.call('busy', { from: sec(hit.from), to: sec(hit.end) }).then(addBusy, function (err) {
                    if (hit.busy === request) hit.busy = null;
                    busyFailed(obj(err).code);
                });
                hit.busy = request;
            }
            return Promise.all([hit.promise, hit.busy]).then(function (loaded) {
                var res = loaded[0];
                var sameZone = !UI.validZone(page.timeZone) || page.timeZone === S.tz;
                if (hit.to < to) {
                    var head = { slots: res.slots.filter(function (x) { return x.start >= from && x.start < hit.to; }), full: sameZone ? res.full : [] };
                    return fetchRange(hit.to, to, hops).then(function (rest) {
                        return { slots: head.slots.concat(rest.slots), full: head.full.concat(rest.full), next: rest.next };
                    });
                }
                var next = null;
                for (var i = 0; i < res.slots.length; i++) {
                    if (res.slots[i].start >= to) { next = res.slots[i].start; break; }
                }
                var out = { slots: res.slots.filter(function (x) { return x.start >= from && x.start < to; }), full: sameZone ? res.full : [], next: next };
                var depth = hops || 0;
                if (out.slots.length || next != null || depth >= NEXT_SEARCH_WINDOWS || (limit && hit.to >= limit)) return out;
                return fetchRange(hit.to, hit.to, depth + 1).then(function (more) {
                    out.next = more.next;
                    return out;
                }, function () { return out; });
            });
        }

        function busyFailed(code) {
            if (code === 'signInRequired') {
                state.overlay = false;
                if (ov) ov.checked = false;
                return;
            }
            toast(t(code === 'rateLimited' ? 'book_status_rateLimited_title' : 'common_err_server'));
        }

        function addBusy(data) {
            arr(data.busy).map(obj).forEach(function (x) {
                var item = { start: instant(x.start), end: instant(x.end) };
                var id = item.start + '|' + item.end;
                if (item.start == null || busySeen[id]) return;
                busySeen[id] = true;
                busy.push(item);
            });
        }

        function byDay(slots) {
            var map = {};
            var blocked = opts.blocked || {};
            var at = now();
            slots.forEach(function (s) {
                if (blocked[s.start] > at) return;
                var k = dayKey(localDay(s.start));
                (map[k] || (map[k] = [])).push(s);
            });
            return map;
        }

        function clash(s) {
            if (!state.overlay) return null;
            var end = s.start + opts.duration() * 60000;
            for (var i = 0; i < busy.length; i++) {
                if (busy[i].start < end && busy[i].end > s.start) return t('book_busy');
            }
            return null;
        }

        function slotLabel(s, mine) {
            var parts = [whenLong(s.start)];
            if (s.preferred) parts.push(t('book_recommended'));
            if (s.seats != null) parts.push(tn('book_seats_left', s.seats));
            if (mine) parts.push(t('book_overlaps', { title: mine }));
            return listUnit(parts);
        }

        function showSkeleton(target, count, height) {
            clearTimeout(target.skelTimer);
            target.setAttribute('aria-busy', 'true');
            target.inert = true;
            var draw = function () {
                UI.clear(target);
                for (var i = 0; i < count; i++) target.appendChild(skelBlock(height));
            };
            if (target.querySelector('.skel')) draw(); else target.skelTimer = setTimeout(draw, 300);
        }

        function doneLoading(target) {
            clearTimeout(target.skelTimer);
            target.removeAttribute('aria-busy');
            target.inert = false;
        }

        function emptyState(kids) {
            return h('div', { 'class': 'empty', style: 'grid-column:1/-1' }, [h('span', { 'class': 'empty-icon' }, icon('calendar', 'lg'))].concat(kids));
        }

        function noTimes(next) {
            var kids = [];
            if (next) {
                kids.push(h('h3', { text: t('book_no_times_week') }));
                kids.push(h('button', { type: 'button', 'class': 'btn secondary sm auto', id: 'jump-next', text: t('book_jump_next', { date: longDate(next) }), onclick: function () { jumpTo(next); } }));
            } else {
                kids.push(h('h3', { text: t('book_no_times_title') }));
                kids.push(h('p', { text: opts.contactEmail ? t('book_no_times_text', { name: opts.hostName }) : t('book_no_times_text_anon') }));
                if (opts.contactEmail) kids.push(h('a', { 'class': 'btn secondary sm auto', href: 'mailto:' + opts.contactEmail }, [icon('mail'), t('book_email_host', { name: opts.hostName })]));
            }
            return emptyState(kids);
        }

        function jumpTo(ms) {
            var day = localDay(ms);
            state.wkStart = weekStartOf(day);
            state.month = { y: day.y, m: day.m, d: 1 };
            state.selected = day;
            render();
        }

        function render() {
            var week = state.view === 'week';
            pickBar.hidden = true;
            pickNext.removeAttribute('id');
            if (week) UI.clear(listEl);
            weekPanel.hidden = wkGroup.hidden = !week;
            monthPanel.hidden = monthGroup.hidden = week;
            $$('#layout button', box).forEach(function (b) { b.setAttribute('aria-pressed', b.getAttribute('data-value') === state.view ? 'true' : 'false'); });
            doneLoading(week ? calEl : wkEl);
            if (week) renderWeek(); else renderMonth();
        }

        function renderWeek() {
            var start = state.wkStart;
            var end = addDays(start, 6);
            relabel(wkLabel, t('book_date_range', { start: fmt(dayNoon(start), { day: 'numeric', month: 'short' }), end: fmt(dayNoon(end), { day: 'numeric', month: 'short', year: 'numeric' }) }));
            prevWk.disabled = cmpDay(addDays(start, -1), today) < 0;
            nextWk.disabled = !!(limit && dayStart(addDays(start, 7)) > limit);
            horizonEdge(nextWk.disabled);
            showSkeleton(wkEl, 7, '220px');
            var from = dayStart(start);
            var to = dayStart(addDays(start, 7));
            var token = {};
            state.token = token;
            fetchRange(from, to).then(function (res) {
                if (state.token !== token) return;
                doneLoading(wkEl);
                var days = byDay(res.slots);
                if (!res.slots.length && res.next && firstJump) {
                    firstJump = false;
                    jumpTo(res.next);
                    return;
                }
                firstJump = false;
                UI.clear(wkEl);
                entries = {};
                for (var i = 0; i < 7; i++) {
                    var day = addDays(start, i);
                    var slots = days[dayKey(day)] || [];
                    var noon = dayNoon(day);
                    var col = h('div', { 'class': 'wk-day' + (slots.length ? '' : ' empty-day'), role: 'group', 'aria-label': longDate(noon), 'data-day': dayKey(day) }, [
                        h('div', { 'class': 'wk-head' + (sameDay(day, today) ? ' today' : '') }, [h('span', { text: fmt(noon, { weekday: 'short' }) }), h('b', { text: fmt(noon, { day: 'numeric' }) })])
                    ]);
                    if (!slots.length) col.appendChild(h('div', { 'class': 'wk-none', text: res.full.indexOf(dayKey(day)) !== -1 ? t('book_fully_booked') : t('book_no_times_short') }));
                    slots.forEach(function (s) {
                        var mine = clash(s);
                        append(col, entry(s.start, function (on) {
                            return [h('button', {
                                type: 'button', 'class': 'wk-chip' + (mine ? ' clash' : ''), 'aria-pressed': on ? 'true' : 'false',
                                'data-start': iso(s.start), 'aria-label': slotLabel(s, mine), title: mine ? t('book_overlaps', { title: mine }) : null,
                                onclick: function () { pick(s.start); }
                            }, [
                                fmtTime(s.start),
                                s.seats != null ? h('span', { 'class': 'sub' + (s.seats <= 2 ? ' warn' : ''), text: tn('book_seats_left', s.seats) }) : null,
                                mine ? h('span', { 'class': 'sub', text: mine }) : null,
                                s.preferred && !on ? h('span', { 'class': 'star', title: t('book_suits_host') }, icon('star')) : null
                            ])];
                        }));
                    });
                    wkEl.appendChild(col);
                }
                if (!res.slots.length) {
                    UI.clear(wkEl);
                    wkEl.appendChild(noTimes(res.next));
                }
                syncBar();
            }, function (err) {
                if (state.token !== token) return;
                opts.onError(err);
            });
        }

        function entry(start, build) {
            var nodes = build(state.picked === start).filter(Boolean);
            entries[start] = function () {
                var fresh = build(state.picked === start).filter(Boolean);
                fresh.forEach(function (n) { nodes[0].parentNode.insertBefore(n, nodes[0]); });
                nodes.forEach(function (n) { n.remove(); });
                nodes = fresh;
            };
            return nodes;
        }

        function syncBar() {
            var on = state.view === 'week' && state.picked != null && !!entries[state.picked];
            pickBar.hidden = !on;
            if (on) {
                pickNext.id = 'slot-next';
                relabel(pickWhen, whenLong(state.picked));
            } else {
                pickNext.removeAttribute('id');
            }
        }

        function pick(start) {
            var old = state.picked !== start && entries[state.picked];
            state.picked = start;
            if (opts.onSelect) opts.onSelect(start);
            if (old) old();
            if (entries[start]) entries[start]();
            syncBar();
            var n = $('#slot-next', box);
            if (n) n.focus();
        }

        function renderMonth() {
            var m = state.month;
            var first = { y: m.y, m: m.m, d: 1 };
            var daysIn = new Date(Date.UTC(m.y, m.m, 0)).getUTCDate();
            relabel(calTitle, fmt(dayNoon(first), { month: 'long', year: 'numeric' }));
            prevM.disabled = m.y < today.y || (m.y === today.y && m.m <= today.m);
            var nextFirst = addDays(first, daysIn);
            nextM.disabled = !!(limit && dayStart(nextFirst) > limit);
            horizonEdge(nextM.disabled);
            showSkeleton(calEl, 1, '260px');
            var token = {};
            state.token = token;
            fetchRange(dayStart(first), dayStart(nextFirst)).then(function (res) {
                if (state.token !== token) return;
                doneLoading(calEl);
                var days = byDay(res.slots);
                if (!res.slots.length && res.next && firstJump) {
                    firstJump = false;
                    jumpTo(res.next);
                    return;
                }
                firstJump = false;
                if (!state.selected || state.selected.m !== m.m || state.selected.y !== m.y || !days[dayKey(state.selected)]) {
                    state.selected = null;
                    for (var k = 1; k <= daysIn; k++) {
                        if (days[dayKey({ y: m.y, m: m.m, d: k })]) { state.selected = { y: m.y, m: m.m, d: k }; break; }
                    }
                }
                UI.clear(calEl);
                var head = h('div', { role: 'row', 'aria-hidden': 'true', style: 'display:contents' });
                for (var i = 0; i < 7; i++) {
                    head.appendChild(h('div', { 'class': 'dow', text: fmt(dayNoon(addDays(weekStartOf(today), i)), { weekday: 'short' }) }));
                }
                calEl.appendChild(head);
                var row = null;
                var cell = function (el) {
                    if (!row || row.childNodes.length === 7) row = calEl.appendChild(h('div', { role: 'row', style: 'display:contents' }));
                    row.appendChild(el);
                };
                var busyDays = {};
                if (state.overlay) busy.forEach(function (x) { busyDays[dayKey(localDay(x.start))] = true; });
                var lead = (weekday(first) - S.firstDay + 7) % 7;
                for (var p = 0; p < lead; p++) cell(h('span', { 'class': 'day outside', role: 'gridcell', 'aria-hidden': 'true' }));
                for (var d = 1; d <= daysIn; d++) {
                    var day = { y: m.y, m: m.m, d: d };
                    var key = dayKey(day);
                    var open = !!days[key];
                    var full = !open && res.full.indexOf(key) !== -1;
                    var sel = sameDay(day, state.selected);
                    var label = longDate(dayNoon(day));
                    var b = h('button', {
                        type: 'button', role: 'gridcell', 'class': 'day' + (sameDay(day, today) ? ' today' : ''), 'data-d': d, 'data-day': key,
                        'data-open': open ? '' : null, 'data-full': full ? '' : null, 'aria-disabled': open ? null : 'true',
                        'aria-label': listUnit([label, open ? t('book_times_available') : full ? t('book_fully_booked') : t('book_no_times_short')]),
                        'aria-selected': sel ? 'true' : 'false', tabindex: sel || (!state.selected && open && d === 1) ? '0' : '-1', text: UI.formatNumber(d)
                    });
                    if (open && busyDays[key]) {
                        b.appendChild(h('span', { 'class': 'ov', title: t('book_you_have_events') }));
                    }
                    cell(b);
                }
                renderSlots(days);
                if (state.focusDay) {
                    state.focusDay = false;
                    var focus = $('.day[aria-selected=true]', calEl);
                    if (focus) focus.focus({ preventScroll: true });
                }
                if (state.reveal) {
                    state.reveal = false;
                    if (dayLabel.getBoundingClientRect().top > window.innerHeight * 0.6) dayLabel.scrollIntoView({ behavior: 'smooth', block: 'start' });
                }
            }, function (err) {
                if (state.token !== token) return;
                opts.onError(err);
            });
        }

        calEl.addEventListener('click', function (e) {
            var b = e.target.closest('.day[data-open]');
            if (!b) return;
            state.selected = { y: state.month.y, m: state.month.m, d: parseInt(b.getAttribute('data-d'), 10) };
            state.picked = null;
            state.focusDay = true;
            state.reveal = true;
            renderMonth();
        });
        calEl.addEventListener('keydown', function (e) {
            var keys = { ArrowLeft: -1, ArrowRight: 1, ArrowUp: -7, ArrowDown: 7 };
            if (!(e.key in keys)) return;
            var cur = document.activeElement && document.activeElement.closest('.day');
            if (!cur) return;
            e.preventDefault();
            var dir = root.dir === 'rtl' && Math.abs(keys[e.key]) === 1 ? -keys[e.key] : keys[e.key];
            var target = $('.day[data-d="' + (parseInt(cur.getAttribute('data-d'), 10) + dir) + '"]', calEl);
            if (target) { cur.tabIndex = -1; target.tabIndex = 0; target.focus(); }
        });

        function renderSlots(days) {
            UI.clear(listEl);
            entries = {};
            if (!state.selected) {
                relabel(dayLabel, '');
                listEl.appendChild(noTimes(null));
                return;
            }
            var noon = dayNoon(state.selected);
            relabel(dayLabel, longDate(noon));
            var slots = days[dayKey(state.selected)] || [];
            if (!slots.length) {
                listEl.appendChild(h('div', { 'class': 'empty' }, [h('span', { 'class': 'empty-icon' }, icon('calendar')), h('p', { text: t('book_no_times_day') })]));
                return;
            }
            slots.forEach(function (s) {
                var mine = clash(s);
                append(listEl, entry(s.start, function (on) {
                    return [h('div', { 'class': 'slot-row' }, [
                        h('button', { type: 'button', 'class': 'slot' + (mine ? ' clash' : ''), 'data-start': iso(s.start), 'aria-pressed': on ? 'true' : 'false', 'aria-label': slotLabel(s, mine), title: mine ? t('book_overlaps', { title: mine }) : null, onclick: function () { pick(s.start); } }, [
                            fmtTime(s.start),
                            s.preferred && !on ? h('span', { 'class': 'best' }, [icon('star', 'sm'), t('book_best')]) : null,
                            s.seats != null && !on ? h('span', { 'class': 'seats', text: tn('book_seats_left', s.seats) }) : null
                        ]),
                        on ? h('button', { type: 'button', 'class': 'btn slot-next', id: 'slot-next', text: t('common_next'), onclick: function () { opts.onPick(s.start); } }) : null
                    ])];
                }));
            });
        }

        return {
            el: box,
            render: render,
            reset: function () { windows = []; state.picked = null; render(); },
            jumpTo: jumpTo
        };
    }

    function hostBlock(page, profile) {
        var hosts = arr(page.hosts).map(obj);
        if (page.kind === 'resource') {
            return h('div', { 'class': 'host' }, [avatar({ kind: 'resource' }, 'lg'), h('div', { 'class': 'who' }, h('div', { 'class': 'name', text: str(profile.name) }))]);
        }
        if (page.kind === 'collective' && hosts.length > 1) {
            return h('div', { 'class': 'host' }, [avatars(hosts, 'lg'), h('div', { 'class': 'who' }, [h('div', { 'class': 'name', text: listAnd(hosts.map(function (x) { return str(x.name).split(/\s+/)[0]; })) }), h('div', { 'class': 'role', text: t('book_all_attend') })])]);
        }
        if (page.kind === 'roundRobin') {
            var names = hosts.length ? listOr(hosts.map(function (x) { return str(x.name).split(/\s+/)[0]; })) : str(profile.name);
            return h('div', { 'class': 'host' }, [avatars(hosts), h('div', { 'class': 'who' }, [h('div', { 'class': 'name', text: names }), h('div', { 'class': 'role', text: t('book_next_available') })])]);
        }
        var host = hosts[0] || profile;
        return h('div', { 'class': 'host' }, [avatar(host, 'lg'), h('div', { 'class': 'who' }, [h('div', { 'class': 'name', text: str(host.name) }), hosts[0] && profile.name && profile.name !== host.name ? h('div', { 'class': 'role', text: profile.name }) : null])]);
    }

    function fact(name, text) {
        return h('div', { 'class': 'fact' }, [h('span', { 'class': 'fact-icon' }, icon(name)), h('div', { text: text })]);
    }

    function sideNote(name, text, id) {
        return h('p', { 'class': 'side-note', id: id }, [icon(name, 'sm'), h('span', { text: text })]);
    }

    function hostFirstName(page, profile) {
        var hosts = arr(page.hosts).map(obj);
        var name = hosts.length === 1 ? str(hosts[0].name) : str(profile.name);
        return page.kind === 'oneOnOne' || page.kind === 'group' ? name.split(/\s+/)[0] || name : name;
    }

    function pageSide(ctx, extra) {
        var page = ctx.page;
        var profile = ctx.profile;
        var link = ctx.link;
        var host = hostFirstName(page, profile);
        var kids = [];
        if (!link && profile.path) kids.push(linkBack(href(profile.path), t('book_all_types')));
        kids.push(hostBlock(page, profile));
        kids.push(h('div', { 'class': 'col' }, [
            page.requireApproval ? h('span', { 'class': 'eyebrow warn', text: t('book_needs_confirmation') }) : page.kind === 'group' ? h('span', { 'class': 'eyebrow', text: t('book_group_session') }) : null,
            h('h1', { 'class': 'page-title', id: 'event-title', text: str(page.name) })
        ]));
        if (link && link.message) kids.push(h('div', { 'class': 'policy', id: 'link-message', dir: 'auto' }, [t('common_quoted', { text: link.message }), h('br'), h('b', { text: host })]));
        if (extra) kids.push(extra);
        var facts = h('div', { 'class': 'facts' });
        var durations = arr(page.durations);
        if (durations.length === 1 || (ctx.link && ctx.link.duration)) facts.appendChild(fact('clock', durationText((ctx.link && ctx.link.duration) || durations[0])));
        if (page.kind === 'group' && num(page.maxSeats)) facts.appendChild(fact('users', tn('book_up_to', num(page.maxSeats))));
        var locs = arr(page.locations).map(obj);
        if (locs.length) {
            var shown = locs.length === 1 ? locationFull(locs[0]) : listOr(locs.map(locationLabel));
            facts.appendChild(fact(locs.length === 1 ? LOCATION_ICONS[locs[0].kind] || 'pin' : 'pin', shown));
        }
        if (facts.firstChild) kids.push(facts);
        if (page.requireApproval) kids.push(sideNote('hourglass', page.approvalWindow ? t('book_approval_note', { name: host, time: durationText(num(page.approvalWindow)) }) : t('book_approval_note_anon', { name: host }), 'note-approval'));
        if (UI.validZone(page.lockTimeZone)) kids.push(sideNote('lock', t('book_locked_note', { zone: zoneName(page.lockTimeZone) }), 'note-locked'));
        if (link && link.usesLeft === 1) kids.push(sideNote('link', link.recipientName ? t('book_single_use_for', { name: link.recipientName }) : t('book_single_use'), 'note-single'));
        var start = parseLocalDate(page.startDate);
        var end = parseLocalDate(page.endDate);
        if (start || end) {
            var fmtDay = function (d) { return fmt(Date.UTC(d.y, d.m - 1, d.d, 12), { day: 'numeric', month: 'long' }, 'UTC'); };
            kids.push(sideNote('calendar', start && end ? t('book_range_note', { start: fmtDay(start), end: fmtDay(end) }) : end ? t('book_until_note', { end: fmtDay(end) }) : t('book_from_note', { start: fmtDay(start) }), 'note-range'));
        }
        if (str(page.description)) kids.push(clampedText(page.description));
        var pops = [];
        var policy = str(obj(page.form).cancellationPolicy);
        if (policy) pops.push(popover('policy', t('book_cancellation_policy'), h('div', { 'class': 'pop-body', text: policy })));
        var langs = arr(profile.languages).map(str).filter(Boolean);
        if (langs.length) {
            pops.push(popover('languages', t('book_languages'), h('div', { 'class': 'pop-body', text: t('book_speaks', { name: host, languages: listAnd(langs.map(function (l) { return UI.languageNameIn(l); })) }) })));
        }
        if (pops.length) kids.push(h('div', { 'class': 'row', style: 'gap:1rem' }, pops));
        return h('aside', { 'class': 'tile side', 'aria-labelledby': 'event-title' }, kids);
    }

    function clampedText(text) {
        var body = h('p', { 'class': 'desc clamp', id: 'page-desc', dir: 'auto', text: text });
        var toggle = h('button', { type: 'button', 'class': 'linkish', id: 'desc-toggle', 'aria-expanded': 'false', 'aria-controls': 'page-desc', hidden: true, style: 'align-self:flex-start', text: t('book_show_more') });
        toggle.addEventListener('click', function () {
            var open = body.classList.toggle('clamp') === false;
            toggle.setAttribute('aria-expanded', String(open));
            toggle.textContent = t(open ? 'book_show_less' : 'book_show_more');
        });
        window.requestAnimationFrame(function () {
            if (body.scrollHeight - body.clientHeight > 4) toggle.hidden = false;
        });
        return h('div', { 'class': 'col', style: 'gap:.25rem' }, [body, toggle]);
    }

    function linkBack(href, text) {
        return link(href, { 'class': 'linkish row nowrap', id: 'back-link', style: 'gap:.25rem' }, [icon('left', 'sm flip'), text]);
    }

    function normalizePage(data, r, linkToken) {
        var page = obj(data.page);
        var group = obj(page.group);
        var limits = obj(page.limits);
        var profile = obj(data.profile);
        var lk = data.privateLink ? obj(data.privateLink) : null;
        var signedIn = data.signedIn ? obj(data.signedIn) : null;
        V.setSignedIn(signedIn);
        var ctx = {
            path: r.apiPath,
            linkToken: linkToken || null,
            profile: { name: str(profile.displayName), avatar: str(profile.avatar), contactEmail: str(profile.contactEmail), path: str(profile.path), languages: arr(profile.languages) },
            page: {
                name: str(page.name), description: str(page.description), kind: str(page.kind) || 'oneOnOne',
                enabled: page.enabled !== false, paused: !!page.paused, pauseMessage: str(page.pauseMessage),
                hosts: arr(page.hosts).map(person),
                resources: arr(page.resources).map(obj).filter(function (x) { return typeof x.id === 'number'; }).map(function (x) {
                    return { id: x.id, displayName: str(x.displayName), kind: x.kind === 'equipment' ? 'equipment' : 'room' };
                }),
                allowResourceChoice: !!page.allowResourceChoice,
                maxSeats: num(group.maxSeats), showRemainingSeats: group.showRemainingSeats !== false,
                lastSeatsThreshold: num(group.lastSeatsThreshold), showAttendees: !!group.showAttendees,
                durations: arr(page.durations).map(minutes).filter(function (d) { return d > 0; }),
                timeZone: str(page.timeZone), lockTimeZone: str(page.lockTimeZone) || null,
                startDate: str(page.startDate), endDate: str(page.endDate),
                horizonEnd: instant(page.horizonEnd),
                showPreferredTimes: !!page.showPreferredTimes,
                locations: arr(page.locations).map(obj).filter(function (l) { return str(l.key); }),
                form: obj(page.form),
                requireApproval: !!page.requireApproval,
                approvalWindow: minutes(page.approvalWindow),
                changes: obj(page.changes),
                links: arr(page.links).map(obj),
                reminders: arr(page.reminders).map(minutes).filter(function (d) { return d > 0; }).sort(function (a, b) { return b - a; }),
                limits: {
                    name: num(limits.name) || 128, email: num(limits.email) || 254, phone: num(limits.phone) || 32,
                    note: num(limits.note) || 4000, answer: num(limits.answer) || 4000, cancelMessage: num(limits.cancelMessage) || 1000,
                    location: num(limits.location) || 500
                }
            },
            link: lk ? {
                recipientName: str(lk.recipientName), recipientEmail: str(lk.recipientEmail), message: str(lk.message),
                duration: minutes(lk.duration), usesLeft: lk.usesLeft == null ? null : num(lk.usesLeft),
                offeredTimes: arr(lk.offeredTimes).map(instant).filter(Boolean), prefill: arr(lk.prefill)
            } : null,
            signedIn: signedIn ? { name: str(signedIn.name), email: str(signedIn.email) } : null,
            viewer: signedIn ? str(signedIn.email) : '',
            resource: null
        };
        ctx.page.form.questions = arr(ctx.page.form.questions).map(obj).filter(function (x) { return str(x.key); });
        ctx.prefill = prefillFrom(r.params, ctx);
        return ctx;
    }

    function prefillFrom(params, ctx) {
        var out = { answers: {} };
        var lk = ctx.link;
        if (lk) {
            lk.prefill.forEach(function (a) {
                var o = obj(a);
                if (str(o.key)) out.answers[o.key] = arr(o.values).map(str);
            });
            if (lk.recipientName) out.name = lk.recipientName;
            if (lk.recipientEmail) out.email = lk.recipientEmail;
        }
        if (ctx.signedIn) {
            out.name = out.name || ctx.signedIn.name;
            out.email = out.email || ctx.signedIn.email;
        }
        var limits = ctx.page.limits;
        var used = false;
        if (ctx.page.form.allowPrefill) {
            if (params.get('name')) { out.name = params.get('name').slice(0, limits.name); used = true; }
            if (params.get('email')) { out.email = params.get('email').slice(0, limits.email); used = true; }
            ctx.page.form.questions.forEach(function (question) {
                var values = params.getAll('a.' + question.key);
                if (values.length) {
                    var max = num(question.maxLength) || limits.answer;
                    out.answers[question.key] = values.map(function (v) { return v.slice(0, max); });
                    used = true;
                }
            });
        }
        out.used = used || !!lk;
        return out;
    }

    function fetchSlots(ctx) {
        return function (from, to) {
            return API.call('slots', { path: ctx.path, link: ctx.linkToken, from: sec(from), to: sec(to), duration: ctx.duration * 60, resource: ctx.resource });
        };
    }

    function resourceLabel(list) {
        var kinds = {};
        list.forEach(function (x) { kinds[x.kind] = true; });
        return t(kinds.equipment ? (kinds.room ? 'book_resource_mixed' : 'book_equipment') : 'book_resource');
    }

    function labeled(label, id, kids) {
        return h('div', { 'class': 'col', style: 'gap:.375rem' }, [h('span', { 'class': 'section-title', id: id, text: label })].concat(kids));
    }

    function resourcePills(ctx, onPick) {
        var page = ctx.page;
        if (page.kind !== 'resource' || !page.allowResourceChoice || page.resources.length < 2) return null;
        var options = [{ id: null, displayName: t('book_any_resource') }].concat(page.resources);
        var group = h('div', { 'class': 'pills', role: 'group', 'aria-labelledby': 'resources-label', id: 'resources' }, options.map(function (x) {
            return h('button', { type: 'button', 'class': 'pill', 'data-resource': x.id == null ? '' : String(x.id), 'aria-pressed': x.id === ctx.resource ? 'true' : 'false', text: x.displayName, onclick: function (e) {
                ctx.resource = x.id;
                $$('#resources .pill').forEach(function (b) { b.setAttribute('aria-pressed', b === e.currentTarget ? 'true' : 'false'); });
                onPick();
            } });
        }));
        return labeled(resourceLabel(page.resources), 'resources-label', [group]);
    }

    function renderBook(ctx) {
        var page = ctx.page;
        var seq = routeSeq;
        var durations = page.durations;
        if (!ctx.duration) ctx.duration = durations[0] || 30;
        var b;
        var pills = durations.length > 1 ? h('div', { 'class': 'pills', role: 'group', 'aria-labelledby': 'durations-label', id: 'durations' }, durations.slice().sort(function (a, b) { return a - b; }).map(function (d) {
            return h('button', { type: 'button', 'class': 'pill', 'data-duration': d, 'aria-pressed': d === ctx.duration ? 'true' : 'false', text: durationText(d), onclick: function (e) {
                ctx.duration = d;
                $$('#durations .pill').forEach(function (x) { x.setAttribute('aria-pressed', x === e.currentTarget ? 'true' : 'false'); });
                b.reset();
            } });
        })) : null;
        b = booker({
            page: page,
            viewer: UI.bearer() ? ctx.viewer : '',
            hostName: hostFirstName(page, ctx.profile),
            contactEmail: ctx.profile.contactEmail,
            duration: function () { return ctx.duration; },
            resource: function () { return ctx.resource == null ? '' : ctx.resource; },
            fetch: fetchSlots(ctx),
            onPick: function (start) { startHold(ctx, start); },
            onSelect: function (start) { retargetHold(ctx, start); },
            onError: function (err) { if (seq === routeSeq) failure(err, pageCtx(ctx)); },
            blocked: ctx.blocked || (ctx.blocked = {})
        });
        var resources = resourcePills(ctx, function () { b.reset(); });
        if (pills) pills = labeled(t('book_duration'), 'durations-label', [pills]);
        setView('', h('div', { 'class': 'gbook' }, [pageSide(ctx, pills || resources ? h('div', { 'class': 'col gap-lg' }, [pills, resources]) : null), b.el]), page.name);
        var focus = ctx.focusStart;
        ctx.focusStart = null;
        if (typeof focus === 'number') b.jumpTo(focus); else b.render();
    }

    var EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    var utf8Length = V.utf8Length;

    function tooLong(value, max) { return utf8Length(str(value).trim()) > max; }

    function field(id, label, control, opts) {
        var o = opts || {};
        var err = h('span', { 'class': 'err', id: id + '-err', hidden: true }, [icon('alert', 'sm'), h('span')]);
        control.setAttribute('aria-describedby', id + '-err' + (o.hint ? ' ' + id + '-hint' : ''));
        if (o.required) control.setAttribute('aria-required', 'true');
        return h('div', { 'class': 'field' + (o.cls ? ' ' + o.cls : ''), 'data-field': o.key || id }, [
            o.counter ? h('div', { 'class': 'row between nowrap' }, [h('label', { 'class': 'label', 'for': id }, [label, o.required ? reqMark() : null]), o.counter]) : h('label', { 'class': 'label', 'for': id }, [label, o.required ? reqMark() : null]),
            control, err,
            o.hint ? h('span', { 'class': 'hint', id: id + '-hint', text: o.hint }) : null
        ]);
    }

    function reqMark() { return h('span', { 'class': 'req', 'aria-hidden': 'true', text: '*' }); }

    function reqLegend() { return h('p', { 'class': 'tiny dim-text', id: 'req-legend', text: t('book_required_legend') }); }

    function fromAccount(ctx, flow) {
        var a = ctx.signedIn;
        return !!a && ((!!a.name && flow.name === a.name) || (!!a.email && flow.email === a.email));
    }

    function groupField(id, label, control, key, required) {
        var err = h('span', { 'class': 'err', id: id + '-err', hidden: true }, [icon('alert', 'sm'), h('span')]);
        control.setAttribute('aria-labelledby', id);
        control.setAttribute('aria-describedby', id + '-err');
        return h('div', { 'class': 'field', 'data-field': key || id }, [h('span', { 'class': 'label', id: id }, [label, required ? reqMark() : null]), control, err]);
    }

    function fieldFor(scope, key) {
        var k = key;
        for (;;) {
            var f = $('[data-field="' + CSS.escape(k) + '"]', scope);
            if (f || k.lastIndexOf('.') < 0) return f;
            k = k.slice(0, k.lastIndexOf('.'));
        }
    }

    function setError(scope, key, message) {
        var f = fieldFor(scope, key);
        if (!f) return false;
        var err = $('.err', f);
        if (!err) return false;
        err.hidden = !message;
        err.lastChild.textContent = message || '';
        $$('input, select, textarea', f).forEach(function (c) {
            if (message) c.setAttribute('aria-invalid', 'true'); else c.removeAttribute('aria-invalid');
        });
        return true;
    }

    function clearErrors(scope) {
        $$('.err', scope).forEach(function (e) { e.hidden = true; });
        $$('[aria-invalid]', scope).forEach(function (c) { c.removeAttribute('aria-invalid'); });
    }

    function clearOnEdit(scope) {
        var clear = function (e) {
            var f = e.target.closest('[data-field]');
            if (!f || !scope.contains(f)) return;
            $$('.err', f).forEach(function (x) { x.hidden = true; });
            $$('[aria-invalid]', f).forEach(function (c) { c.removeAttribute('aria-invalid'); });
        };
        scope.addEventListener('input', clear);
        scope.addEventListener('change', clear);
    }

    function counter(control, max) {
        var c = h('span', { 'class': 'tiny dim-text tabnum' });
        var update = function () { c.textContent = t('common_counter', { n: utf8Length(control.value), max: max }); };
        control.addEventListener('input', update);
        update();
        return c;
    }

    function guestsBlock(ctx, values, idBase) {
        var max = Math.max(0, num(ctx.page.form.maxGuests));
        var chips = h('div', { 'class': 'guest-chips', id: idBase + '-chips' });
        var input = h('input', { 'class': 'input', type: 'email', id: idBase + '-input', autocomplete: 'off', maxlength: String(ctx.page.limits.email), placeholder: t('book_guest_placeholder'), 'aria-label': t('book_guest_email') });
        var add = h('button', { type: 'button', 'class': 'btn secondary auto', id: idBase + '-add' }, [icon('user-plus'), t('book_add')]);
        var count = h('span', { 'data-guest-count': '' });
        var err = h('span', { 'class': 'err', hidden: true }, [icon('alert', 'sm'), h('span', { text: t('book_err_email') })]);
        function update() {
            UI.clear(chips);
            values.forEach(function (v, i) {
                chips.appendChild(h('span', { 'class': 'guest-chip' }, [h('span', { text: v }), h('button', { type: 'button', 'aria-label': t('book_remove_guest', { email: v }), onclick: function () {
                    values.splice(i, 1);
                    update();
                    input.focus();
                } }, icon('x', 'sm'))]));
            });
            count.textContent = max ? t('book_n_of_max', { n: values.length, max: max }) : '';
            input.disabled = add.disabled = values.length >= max;
        }
        function addGuest() {
            var v = input.value.trim().toLowerCase();
            if (!v) return;
            if (!EMAIL.test(v) || v.length > ctx.page.limits.email) { err.hidden = false; input.setAttribute('aria-invalid', 'true'); return; }
            err.hidden = true;
            input.removeAttribute('aria-invalid');
            if (values.indexOf(v) === -1 && values.length < max) values.push(v);
            input.value = '';
            update();
        }
        add.addEventListener('click', addGuest);
        input.addEventListener('keydown', function (e) { if (e.key === 'Enter' || e.key === ',') { e.preventDefault(); addGuest(); } });
        update();
        return h('details', { 'class': 'more', id: idBase, open: values.length > 0 }, [
            h('summary', { text: t('book_add_guests') }),
            h('div', { 'class': 'more-body', 'data-field': 'guests' }, [chips, h('div', { 'class': 'inline-input' }, [input, add]), err,
                h('span', { 'class': 'hint', style: 'margin:0' }, V.rich('common_two_sentences', { a: tn('book_guests_hint', max), b: count }))])
        ]);
    }

    function locationChooser(ctx, flow, compact) {
        var locs = ctx.page.locations;
        var wrap = h('div', { 'class': 'col', style: 'gap:1.25rem' });
        if (!locs.length) {
            wrap.hidden = true;
            return wrap;
        }
        if (!flow.location || !locs.some(function (l) { return l.key === flow.location; })) flow.location = locs[0].key;
        var extra = h('div', { 'class': 'col', style: 'gap:1.25rem' });
        function renderExtra() {
            UI.clear(extra);
            var loc = locs.filter(function (l) { return l.key === flow.location; })[0] || {};
            if (str(loc.value) && (compact || locs.length === 1)) extra.appendChild(sideNote(LOCATION_ICONS[loc.kind] || 'pin', locationFull(loc), 'loc-value'));
            if (loc.kind === 'phoneHostCalls') {
                var phone = h('input', { 'class': 'input', id: 'f-phone', type: 'tel', autocomplete: 'tel', maxlength: String(ctx.page.limits.phone), value: flow.locationValue || '' });
                phone.addEventListener('input', function () { flow.locationValue = phone.value; });
                extra.appendChild(field('f-phone', t('book_phone_call', { name: hostFirstName(ctx.page, ctx.profile) }), phone, { key: 'location.value', required: true }));
            } else if (loc.kind === 'attendeeAddress') {
                var addr = h('textarea', { 'class': 'textarea', id: 'f-address', rows: '2', maxlength: String(ctx.page.limits.location), autocomplete: 'street-address' });
                addr.value = flow.locationValue || '';
                addr.addEventListener('input', function () { flow.locationValue = addr.value; });
                extra.appendChild(field('f-address', t('book_your_address'), addr, { key: 'location.value', required: true, hint: loc.area ? t('book_area_served', { area: loc.area }) : null }));
            }
            extra.hidden = !extra.firstChild;
            wrap.hidden = locs.length < 2 && extra.hidden;
        }
        if (locs.length > 1) {
            var name = 'loc-' + Math.random().toString(36).slice(2);
            var group = h('div', { 'class': compact ? 'pills' : 'opts', role: 'radiogroup', id: 'locations' }, locs.map(function (l) {
                var input = h('input', { type: 'radio', name: name, value: l.key, checked: l.key === flow.location });
                input.addEventListener('change', function () { flow.location = l.key; flow.locationValue = ''; renderExtra(); });
                if (compact) return h('label', { 'class': 'pill', 'data-location': l.key }, [input, locationLabel(l)]);
                return h('label', { 'class': 'opt', 'data-location': l.key }, [input, h('span', { 'class': 'opt-icon' }, icon(LOCATION_ICONS[l.kind] || 'pin')),
                    h('span', { 'class': 'col', style: 'gap:0' }, [h('span', { 'class': 'opt-title', text: locationLabel(l) }), str(l.value) || str(l.area) ? h('span', { 'class': 'opt-sub', text: str(l.value) || str(l.area) }) : null])]);
            }));
            wrap.appendChild(groupField('loc-label', compact ? t('book_where') : t('book_where_meet'), group, 'location'));
        }
        wrap.appendChild(extra);
        renderExtra();
        return wrap;
    }

    var HOLD_WARN_SECS = 120;

    function holdTimer(flow, compact, detached) {
        var clock = h('span', { 'class': 'clock tabnum' });
        var el = compact
            ? h('span', { 'class': 'hold', role: 'timer', id: 'hold-timer', style: 'padding:.25rem .625rem;gap:.375rem' }, [icon('timer', 'sm'), clock])
            : h('div', { 'class': 'hold', role: 'timer', id: 'hold-timer' }, [icon('timer'), h('span', { style: 'flex:1', text: t('book_held_for_you') }), clock]);
        el.setAttribute('aria-label', t('book_hold_label'));
        function tick() {
            var left = Math.max(0, Math.round((flow.holdExpires - now()) / 1000));
            clock.textContent = V.clock(left);
            el.classList.toggle('low', left <= HOLD_WARN_SECS);
            if (left > 0 && left <= HOLD_WARN_SECS && !flow.warned) {
                flow.warned = true;
                V.announce(t('common_label_value', { label: t('book_hold_label'), value: clock.textContent }));
            }
            if (left <= 0 && !flow.expired) {
                flow.expired = true;
                if (flow.onExpire) flow.onExpire();
            }
        }
        tick();
        el.stopTimer = every(1000, tick, detached);
        return el;
    }

    function needsDetails(ctx) {
        var form = ctx.page.form;
        return arr(form.questions).length > 0 || !!str(form.consentText) || !!form.requireTerms;
    }

    function captchaBlock() {
        var box = h('div', { 'class': 'captcha', id: 'captcha', role: 'status' });
        function paint(state) {
            box.hidden = state === 'idle';
            if (box.hidden) return;
            var height = box.offsetHeight;
            UI.clear(box);
            box.classList.toggle('done', state === 'done');
            if (state === 'solving') {
                append(box, [h('span', { 'class': 'captcha-head' }, [h('span', { 'class': 'spinner', 'aria-hidden': 'true' }), h('span', { text: t('book_captcha_prompt') })]),
                    V.powMeter('small muted-text')]);
            } else {
                if (height) box.style.minHeight = height + 'px';
                append(box, [h('span', { 'class': 'row nowrap' }, [icon('shield-check'), h('b', { text: t('book_captcha_done') })]), h('span', { 'class': 'brandline', text: t('book_captcha_note') })]);
            }
        }
        var listener = function (state) { if (box.isConnected && state !== 'idle') paint(state); };
        listener.note = box;
        paint(powState());
        pow.listeners = pow.listeners.filter(function (fn) { return !fn.note || fn.note.isConnected; });
        pow.listeners.push(listener);
        return box;
    }

    function newFlow(ctx, start, duration) {
        return {
            start: start,
            requested: start,
            resource: ctx.resource,
            duration: duration,
            end: start + duration * 60000,
            name: ctx.prefill.name || '',
            email: ctx.prefill.email || '',
            guests: [],
            note: '',
            answers: JSON.parse(JSON.stringify(ctx.prefill.answers)),
            consent: false,
            terms: false
        };
    }

    function liveHold(ctx) {
        var f = ctx.flow;
        return f && f.hold && !f.done && !f.expired && f.holdExpires > now() ? f.hold : null;
    }

    function holdRequest(ctx, flow, previous) {
        flow.request = {
            path: ctx.manage ? null : ctx.path,
            link: ctx.manage ? null : ctx.linkToken,
            manage: ctx.manage || null,
            start: sec(flow.start),
            duration: flow.duration * 60,
            resource: ctx.resource,
            previous: previous === undefined ? liveHold(ctx) : previous,
            replaces: flow.replaces || null
        };
        return API.call('hold', flow.request, true).then(function (res) {
            flow.request = null;
            flow.hold = str(res.hold);
            flow.holdExpires = instant(res.expires) || now() + 600000;
            flow.start = instant(res.start) || flow.start;
            flow.end = instant(res.end) || flow.start + flow.duration * 60000;
            flow.expired = false;
            flow.warned = false;
            flow.host = res.host ? person(res.host) : null;
            if (!ctx.manage) prefetchChallenge(ctx.path, 'book', ctx.linkToken);
            return flow;
        });
    }

    function retargetHold(ctx, start) {
        var flow = ctx.holding && ctx.pendingHold;
        if (!flow) return;
        flow.latest = start;
        if (flow.request && pow.slots.hold && pow.slots.hold.pending) {
            flow.start = flow.requested = start;
            flow.end = start + flow.duration * 60000;
            flow.request.start = sec(start);
        }
    }

    function startHold(ctx, start) {
        if (ctx.holding) return;
        $$('#hold-error, #slot-note').forEach(function (x) { x.remove(); });
        var duration = ctx.duration || ctx.page.durations[0] || 30;
        var button = $('#slot-next') || $('#reserve');
        var prev = ctx.flow;
        if (prev && prev.hold && !prev.done && !prev.expired && prev.requested === start && prev.duration === duration && prev.resource === ctx.resource && prev.holdExpires > now()) {
            prev.advanced = false;
            prev.trigger = button;
            pickDialog(ctx, prev);
            return;
        }
        var flow = newFlow(ctx, start, duration);
        var label = button ? button.textContent : '';
        var slowNote = null;
        var paint = function (state) {
            if (!button.isConnected) return;
            UI.clear(button);
            var solving = state === 'solving';
            button.classList.toggle('pow', solving);
            append(button, solving ? [label, V.powBar()] : [h('span', { 'class': 'spinner', 'aria-hidden': 'true' }), label]);
            if (solving && !slowNote) {
                slowNote = V.powEtaText('hold-note tiny muted-text');
                var bar = button.closest('.pick-bar');
                var host = (bar && $('.pick-info', bar)) || button.closest('.slot-row');
                if (host) host.appendChild(slowNote);
                else button.after(slowNote);
            } else if (!solving && slowNote) {
                slowNote.remove();
                slowNote = null;
            }
        };
        var idle = function () {
            ctx.holding = false;
            ctx.pendingHold = null;
            if (slowNote) slowNote.remove();
            if (!button) return;
            pow.listeners = pow.listeners.filter(function (fn) { return fn !== paint; });
            button.classList.remove('pow');
            button.disabled = false;
            button.removeAttribute('aria-busy');
            button.textContent = label;
        };
        var seq = routeSeq;
        var previous = liveHold(ctx);
        ctx.holding = true;
        ctx.pendingHold = flow;
        flow.trigger = button;
        if (button) {
            button.disabled = true;
            button.setAttribute('aria-busy', 'true');
            paint(powState());
            pow.listeners.push(paint);
        }
        var follow = function () {
            var latest = flow.latest;
            flow.latest = null;
            if (latest == null || latest === flow.start) return flow;
            flow.start = flow.requested = latest;
            flow.end = latest + flow.duration * 60000;
            return holdRequest(ctx, flow, flow.hold).then(follow);
        };
        holdRequest(ctx, flow, previous).then(follow).then(function () {
            idle();
            ctx.flow = flow;
            if (seq === routeSeq) pickDialog(ctx, flow);
        }, function (err) {
            idle();
            if (seq !== routeSeq) return;
            if (err.code === 'rateLimited' || err.code === 'captchaRequired') {
                toast(t(err.code === 'rateLimited' ? 'book_rate_limited_toast' : 'book_err_captcha'));
                if (button && button.isConnected) button.focus();
                return;
            }
            if (previous && ctx.flow && ctx.flow.hold === previous) ctx.flow.hold = '';
            if (err.code === 'taken' || err.code === 'invalid' || err.code === 'full') {
                takenBack(ctx, flow.start, err);
                return;
            }
            if ((err.code === 'network' || err.code === 'serverError') && button && button.isConnected) {
                var bar = button.closest('.pick-bar, .slot-row') || button;
                var retry = h('button', { type: 'button', 'class': 'linkish', id: 'hold-retry', text: t('common_try_again'), onclick: function () { note.remove(); startHold(ctx, flow.start); } });
                var note = h('div', { 'class': 'alert', role: 'alert', id: 'hold-error' }, [icon('alert'), h('span', { 'class': 'grow', text: t('book_hold_failed') }), retry]);
                bar.after(note);
                retry.focus();
                return;
            }
            failure(err, pageCtx(ctx));
        });
    }

    function pickDialog(ctx, flow) {
        var page = ctx.page;
        var details = needsDetails(ctx);
        var dlg = h('dialog', { 'class': 'dlg', id: 'pick-dlg', 'aria-labelledby': 'dlg-title' });
        var dlgTimer = holdTimer(flow, false, true);
        var name = h('input', { 'class': 'input', id: 'd-name', autocomplete: 'name', maxlength: String(page.limits.name), value: flow.name, required: true });
        var email = h('input', { 'class': 'input', id: 'd-email', type: 'email', autocomplete: 'email', maxlength: String(page.limits.email), value: flow.email, required: true });
        name.addEventListener('input', function () { flow.name = name.value; });
        email.addEventListener('input', function () { flow.email = email.value; });
        var alertText = h('div', { 'class': 'grow col' });
        var holdAgain = h('button', { type: 'button', 'class': 'btn sm auto', id: 'dlg-hold-again', hidden: true, text: t('book_hold_again') });
        var alert = h('div', { 'class': 'alert', role: 'alert', id: 'dlg-alert', hidden: true }, [icon('alert'), alertText, holdAgain]);
        var note = null;
        if (page.form.allowNote && !details) {
            var area = h('textarea', { 'class': 'textarea', id: 'd-note', rows: '3', maxlength: String(page.limits.note), 'aria-label': t('book_note') });
            area.addEventListener('input', function () { flow.note = area.value; });
            note = h('details', { 'class': 'more' }, [h('summary', { text: t('book_add_note') }), h('div', { 'class': 'more-body' }, area)]);
        }
        var submit = details
            ? h('button', { type: 'submit', 'class': 'btn auto', id: 'dlg-continue', text: t('book_continue') })
            : h('button', { type: 'submit', 'class': 'btn auto', id: 'dlg-book', text: page.requireApproval ? t('book_send_request') : t('book_book_meeting') });
        var form = h('form', { 'class': 'dlg-body', novalidate: true }, [
            h('div', { 'class': 'dlg-head' }, [
                h('div', { 'class': 'col', style: 'gap:.125rem' }, [
                    h('span', { 'class': 'small muted-text', id: 'dlg-title', text: page.kind === 'oneOnOne' || flow.host ? t('book_with', { page: page.name, name: str((flow.host || page.hosts[0] || ctx.profile).name) }) : page.name }),
                    h('span', { 'class': 'dlg-when', id: 'dlg-when', text: t('book_when_range', { date: longDate(flow.start), range: t('common_time_range', { start: nbsp(fmtTime(flow.start)), end: nbsp(fmtTime(flow.end)) }) }) }),
                    h('span', { 'class': 'tiny dim-text', text: zoneName(S.tz) })
                ]),
                h('button', { type: 'button', 'class': 'icon-btn', id: 'dlg-close', 'data-lock': '', 'aria-label': t('common_close'), onclick: function () { dlg.close(); } }, icon('x'))
            ]),
            dlgTimer,
            alert,
            field('d-name', t('book_name'), name, { key: 'name', required: true }),
            field('d-email', t('book_email'), email, { key: 'email', required: true }),
            fromAccount(ctx, flow) ? V.filledHint() : null,
            locationChooser(ctx, flow, true),
            page.form.allowGuests && num(page.form.maxGuests) ? guestsBlock(ctx, flow.guests, 'd-guests') : null,
            note,
            page.showAttendees ? h('p', { 'class': 'tiny dim-text', id: 'attendees-note', text: t('book_attendees_visible') }) : null,
            reqLegend(),
            details ? h('p', { 'class': 'tiny dim-text', text: page.form.questions.length ? t('book_next_questions') : t('book_next_confirm') }) : captchaBlock(),
            h('div', { 'class': 'dlg-foot' }, [h('button', { type: 'button', 'class': 'btn ghost auto', id: 'dlg-cancel', 'data-lock': '', text: t('common_cancel'), onclick: function () { dlg.close(); } }), submit])
        ]);
        dlg.appendChild(form);
        dlg.addEventListener('click', function (e) { if (e.target === dlg && !flow.sending) dlg.close(); });
        dlg.addEventListener('cancel', function (e) { if (flow.sending) e.preventDefault(); });
        dlg.addEventListener('close', function () {
            dlgTimer.stopTimer();
            dlg.remove();
            if (!flow.advanced && flow.trigger && flow.trigger.isConnected) flow.trigger.focus();
        });
        flow.onExpire = function () {
            if (!dlg.open) return;
            alertMessage(alertText, t(flow.unsure ? 'book_err_unsure' : 'book_hold_ended'), flow.unsure ? unsureBack(ctx, flow) : null);
            holdAgain.hidden = !!flow.unsure;
            alert.hidden = false;
            submit.disabled = true;
        };
        holdAgain.addEventListener('click', function () {
            holdAgain.disabled = true;
            holdRequest(ctx, flow).then(function () {
                holdAgain.disabled = false;
                holdAgain.hidden = true;
                alert.hidden = true;
                submit.disabled = false;
                submit.focus();
            }, function (err) {
                holdAgain.disabled = false;
                var retry = holdRetryText(err);
                if (retry) {
                    alertText.textContent = retry;
                    return;
                }
                dlg.close();
                if (err.code === 'taken' || err.code === 'invalid' || err.code === 'full') {
                    takenBack(ctx, flow.requested, err);
                } else {
                    failure(err, pageCtx(ctx));
                }
            });
        });
        clearOnEdit(form);
        form.addEventListener('submit', function (e) {
            e.preventDefault();
            alert.hidden = true;
            if (!validateYou(form, flow, ctx)) return;
            if (details) {
                flow.advanced = true;
                dlg.close();
                renderDetails(ctx, flow, arr(page.form.questions).length ? 1 : 2);
            } else {
                submitBooking(ctx, flow, submit, function (message, extra) {
                    alertMessage(alertText, message, extra);
                    alert.hidden = false;
                }, form);
            }
        });
        $('#main').appendChild(dlg);
        if (dlg.showModal) dlg.showModal(); else dlg.setAttribute('open', '');
        (flow.name && flow.email ? submit : flow.name ? email : name).focus({ preventScroll: true });
        dlg.scrollTop = 0;
    }

    function validateYou(scope, flow, ctx) {
        clearErrors(scope);
        var ok = true;
        var first = null;
        function bad(key, message) {
            if (setError(scope, key, message) && !first) first = $('input, textarea', fieldFor(scope, key));
            ok = false;
        }
        var limits = ctx.page.limits;
        if (!flow.name.trim()) bad('name', t('book_err_name'));
        else if (tooLong(flow.name, limits.name)) bad('name', t('book_err_tooLong'));
        if (!EMAIL.test(flow.email.trim())) bad('email', t('book_err_email'));
        else if (tooLong(flow.email, limits.email)) bad('email', t('book_err_tooLong'));
        var loc = ctx.page.locations.filter(function (l) { return l.key === flow.location; })[0];
        if (loc && loc.kind === 'phoneHostCalls' && str(flow.locationValue).replace(/[^\d]/g, '').length < 5) bad('location.value', t('book_err_phone'));
        else if (loc && loc.kind === 'phoneHostCalls' && tooLong(flow.locationValue, limits.phone)) bad('location.value', t('book_err_tooLong'));
        if (loc && loc.kind === 'attendeeAddress' && !str(flow.locationValue).trim()) bad('location.value', t('book_err_address'));
        else if (loc && loc.kind === 'attendeeAddress' && tooLong(flow.locationValue, limits.location)) bad('location.value', t('book_err_tooLong'));
        if (first) first.focus();
        return ok;
    }

    var QUESTION_INPUT = { shortText: 'text', number: 'number', date: 'date', phone: 'tel', email: 'email', url: 'url' };

    function questionField(question, flow, index, limits) {
        var qn = obj(question);
        var max = num(qn.maxLength) || limits.answer;
        var key = str(qn.key);
        var id = 'q-' + index;
        var values = flow.answers[key] || (flow.answers[key] = []);
        var label = str(qn.label);
        var options = arr(qn.options).map(str);
        var hint = str(qn.help) || null;
        var kind = qn.kind;
        var set = function (list) { flow.answers[key] = list; };
        if (kind === 'singleChoice' || kind === 'multipleChoice') {
            var multi = kind === 'multipleChoice';
            var group = h('div', { 'class': 'pills', role: multi ? 'group' : 'radiogroup' }, options.map(function (opt) {
                var input = h('input', { type: multi ? 'checkbox' : 'radio', name: id, value: opt, checked: values.indexOf(opt) !== -1 });
                input.addEventListener('change', function () {
                    set($$('input', group).filter(function (x) { return x.checked; }).map(function (x) { return x.value; }));
                });
                return h('label', { 'class': 'pill' }, [input, opt]);
            }));
            if (qn.required && !multi) group.setAttribute('aria-required', 'true');
            var gf = groupField(id + '-l', label, group, 'answers.' + key, !!qn.required);
            if (hint) gf.appendChild(h('span', { 'class': 'hint', text: hint }));
            return gf;
        }
        if (kind === 'checkbox') {
            var box = h('input', { type: 'checkbox', id: id, checked: values[0] === 'true', 'aria-describedby': id + '-err', 'aria-required': qn.required ? 'true' : null });
            box.addEventListener('change', function () { set(box.checked ? ['true'] : []); });
            return h('div', { 'class': 'field', 'data-field': 'answers.' + key }, [
                h('label', { 'class': 'switch' }, [box, h('span', { 'class': 'track', 'aria-hidden': 'true' }), h('span', { 'class': 'small' }, [label, qn.required ? reqMark() : null])]),
                h('span', { 'class': 'err', id: id + '-err', hidden: true }, [icon('alert', 'sm'), h('span')]),
                hint ? h('span', { 'class': 'hint', text: hint }) : null
            ]);
        }
        var control;
        if (kind === 'dropdown') {
            control = h('select', { 'class': 'select', id: id }, [h('option', { value: '', text: t('book_choose') })].concat(options.map(function (opt) {
                return h('option', { value: opt, text: opt });
            })));
            control.value = values[0] || '';
            control.addEventListener('change', function () { set(control.value ? [control.value] : []); });
            return field(id, label, control, { key: 'answers.' + key, hint: hint, required: !!qn.required });
        }
        if (kind === 'longText' || kind === 'address') {
            control = h('textarea', { 'class': 'textarea', id: id, rows: kind === 'address' ? '2' : '3', maxlength: String(max), placeholder: str(qn.placeholder) || null, autocomplete: kind === 'address' ? 'street-address' : null });
            control.value = values[0] || '';
            control.addEventListener('input', function () { set(control.value ? [control.value] : []); });
            return field(id, label, control, { key: 'answers.' + key, hint: hint, counter: kind === 'longText' ? counter(control, max) : null, required: !!qn.required });
        }
        control = h('input', { 'class': 'input', id: id, type: QUESTION_INPUT[kind] || 'text', maxlength: kind === 'number' || kind === 'date' ? null : String(max), placeholder: str(qn.placeholder) || null, inputmode: kind === 'number' ? 'decimal' : null, autocomplete: kind === 'phone' ? 'tel' : kind === 'email' ? 'email' : null });
        control.value = values[0] || '';
        control.addEventListener('input', function () { set(control.value ? [control.value] : []); });
        return field(id, label, control, { key: 'answers.' + key, hint: hint, required: !!qn.required });
    }

    function validateAnswers(scope, ctx, flow) {
        var ok = true;
        var first = null;
        arr(ctx.page.form.questions).forEach(function (question) {
            var qn = obj(question);
            var key = str(qn.key);
            var values = (flow.answers[key] || []).filter(function (v) { return str(v).trim(); });
            var message = null;
            if (qn.required && !values.length) {
                message = qn.kind === 'singleChoice' || qn.kind === 'dropdown' || qn.kind === 'multipleChoice' ? t('book_err_choose') : t('book_err_required');
            } else if (values.length && qn.kind === 'email' && !EMAIL.test(values[0])) {
                message = t('book_err_email');
            } else if (values.length && qn.kind === 'url' && !/^https?:\/\/\S+$/i.test(values[0])) {
                message = t('book_err_url');
            } else if (values.some(function (v) { return tooLong(v, num(qn.maxLength) || ctx.page.limits.answer); })) {
                message = t('book_err_tooLong');
            }
            if (message) {
                ok = false;
                if (setError(scope, 'answers.' + key, message) && !first) {
                    first = $('input, select, textarea', fieldFor(scope, 'answers.' + key));
                    var more = first && first.closest('details');
                    if (more) more.open = true;
                }
            }
        });
        if (ctx.page.form.allowNote && tooLong(flow.note, ctx.page.limits.note)) {
            ok = false;
            if (setError(scope, 'note', t('book_err_tooLong')) && !first) first = $('textarea', fieldFor(scope, 'note'));
        }
        if (first) first.focus();
        return ok;
    }

    function renderDetails(ctx, flow, startStep) {
        var page = ctx.page;
        var form = page.form;
        var questions = form.questions;
        var hasQuestions = questions.length > 0;
        var labels = [t('book_step_you')].concat(hasQuestions ? [t('book_step_details')] : []).concat([t('book_step_confirm')]);
        var stepIndex = Math.min(startStep - (hasQuestions ? 0 : 1), labels.length - 1);
        if (!hasQuestions && startStep >= 2) stepIndex = 1;
        var host = hostFirstName(page, ctx.profile);
        var steps = h('ol', { 'class': 'steps', 'aria-label': t('book_progress') }, [h('li', { 'class': 'done' }, [h('span', { 'class': 'n' }, icon('check', 'sm')), h('span', { 'class': 'sl', text: t('book_step_time') })])].concat(labels.map(function (label, i) {
            return h('li', { 'data-wstep': i }, [h('span', { 'class': 'n', text: UI.formatNumber(i + 1) }), h('span', { 'class': 'sl', text: label })]);
        })));
        var hostTz = UI.validZone(page.timeZone) ? page.timeZone : null;
        var sumBody = [h('span', {}, [icon('clock', 'sm'), ' ', hostTz && hostTz !== S.tz
            ? t('book_time_both', { range: timeRange(flow.start, flow.end), zone: zoneName(S.tz), host: host, hostTime: fmtTime(flow.start, hostTz), hostZone: zoneName(hostTz) })
            : t('book_time_in_zone', { range: timeRange(flow.start, flow.end), zone: zoneName(S.tz) })])];
        sumBody.push(h('span', { id: 'hold-note' }, [icon('timer', 'sm'), ' ', t('book_hold_note')]));
        sumBody.push(h('button', { type: 'button', 'class': 'linkish', id: 'change-time', text: t('book_change_time'), onclick: function () {
            ctx.focusStart = flow.start;
            backToPicker(ctx);
        } }));
        var summary = h('details', { 'class': 'row-sum', id: 'summary' }, [
            h('summary', {}, [avatar(arr(page.hosts)[0] || ctx.profile, 'sm'), h('span', { 'class': 'grow' }, listUnitNodes([h('b', { text: page.name }), whenShort(flow.start)])), holdTimer(flow, true), icon('down', 'chev')]),
            h('div', { 'class': 'row-body small muted-text' }, sumBody)
        ]);
        var banner = h('div', { id: 'details-banner' });
        if (ctx.prefill.used) banner.appendChild(h('div', { 'class': 'alert info', id: 'prefilled' }, [icon('sparkle'), h('span', { 'class': 'grow', text: t('book_prefilled') })]));
        flow.onExpire = function () {
            UI.clear(banner);
            if (flow.unsure) {
                banner.appendChild(h('div', { 'class': 'alert', role: 'alert', id: 'hold-expired' }, [icon('alert'), h('div', { 'class': 'grow col' }, [h('span', { text: t('book_err_unsure') }), h('div', { 'class': 'row' }, unsureBack(ctx, flow))])]));
                submit.disabled = true;
                return;
            }
            banner.appendChild(h('div', { 'class': 'alert warn', role: 'alert', id: 'hold-expired' }, [icon('timer'), h('div', { 'class': 'grow col' }, [
                h('span', {}, V.rich('common_two_sentences', { a: h('b', { text: t('book_hold_ended_title') }), b: t('book_hold_ended_text', { time: fmtTime(flow.start) }) })),
                h('div', { 'class': 'row' }, [
                    h('button', { type: 'button', 'class': 'btn sm auto', id: 'hold-again', text: t('book_hold_again'), onclick: function () { rehold(ctx, flow, banner); } }),
                    h('button', { type: 'button', 'class': 'btn secondary sm auto', id: 'other-times', text: t('book_other_times'), onclick: function () { backToPicker(ctx); } })
                ])
            ])]));
            var hn = $('#hold-note');
            if (hn) hn.hidden = true;
        };

        var sections = [];
        var name = h('input', { 'class': 'input', id: 'f-name', autocomplete: 'name', maxlength: String(page.limits.name), value: flow.name });
        var email = h('input', { 'class': 'input', id: 'f-email', type: 'email', autocomplete: 'email', maxlength: String(page.limits.email), value: flow.email });
        name.addEventListener('input', function () { flow.name = name.value; });
        email.addEventListener('input', function () { flow.email = email.value; });
        sections.push(h('section', { 'class': 'wizard-step col gap-lg', 'aria-labelledby': 's1', 'data-step': 'you' }, [
            h('div', { 'class': 'col' }, [h('h1', { 'class': 'page-title', id: 's1', text: t('book_your_details') }), reqLegend()]),
            field('f-name', t('book_full_name'), name, { key: 'name', required: true }),
            field('f-email', t('book_email'), email, { key: 'email', required: true, hint: t('book_email_hint') }),
            fromAccount(ctx, flow) ? V.filledHint() : null,
            locationChooser(ctx, flow, false),
            form.allowGuests && num(form.maxGuests) ? guestsBlock(ctx, flow.guests, 'f-guests') : null,
            h('div', { 'class': 'row', style: 'justify-content:flex-end' }, h('button', { type: 'button', 'class': 'btn auto', id: 'step-next-1', 'data-wiz': 'next', text: t('common_next') }))
        ]));
        if (hasQuestions) {
            var required = [];
            var optional = [];
            questions.forEach(function (qn, i) { (qn.required ? required : optional).push(questionField(qn, flow, i, page.limits)); });
            if (form.allowNote) {
                var noteArea = h('textarea', { 'class': 'textarea', id: 'f-note', maxlength: String(page.limits.note), rows: '3' });
                noteArea.value = flow.note;
                noteArea.addEventListener('input', function () { flow.note = noteArea.value; });
                required.push(field('f-note', t('book_anything_else', { name: host }), noteArea, { key: 'note', counter: counter(noteArea, page.limits.note) }));
            }
            sections.push(h('section', { 'class': 'wizard-step col gap-lg', 'aria-labelledby': 's2', 'data-step': 'questions' }, [
                h('div', { 'class': 'col' }, [h('h1', { 'class': 'page-title', id: 's2', text: t('book_about_meeting') }), h('p', { 'class': 'small muted-text', text: t('book_helps_prepare', { name: host }) }), questions.some(function (qn) { return qn.required; }) ? reqLegend() : null]),
                required,
                optional.length ? (required.length ? h('details', { 'class': 'more' }, [h('summary', { text: t('book_more_details') }), h('div', { 'class': 'more-body' }, optional)]) : optional) : null,
                h('div', { 'class': 'row', style: 'justify-content:space-between' }, [
                    h('button', { type: 'button', 'class': 'btn ghost auto', 'data-wiz': 'prev', id: 'step-prev-2', text: t('common_back') }),
                    h('button', { type: 'button', 'class': 'btn auto', 'data-wiz': 'next', id: 'step-next-2', text: t('common_next') })
                ])
            ]));
        }
        var recap = h('div', { 'class': 'recap', id: 'recap' });
        var confirmKids = [h('h1', { 'class': 'page-title', id: 's3', text: t('book_step_confirm') }), recap];
        function recapGroup(id, title, rows, step, action) {
            return h('div', { 'class': 'recap-group', 'data-recap': id }, [
                h('div', { 'class': 'row between nowrap' }, [
                    h('span', { 'class': 'section-title', id: 'recap-' + id, text: title }),
                    h('button', { type: 'button', 'class': 'linkish', 'data-edit': id, 'aria-describedby': 'recap-' + id, text: step < 0 ? t('book_change_time') : t('book_edit'), onclick: function () { if (step < 0) action(); else go(step, true); } })
                ]),
                h('dl', {}, rows.map(function (r) { return h('div', {}, [h('dt', { text: r[0] }), h('dd', { dir: 'auto' }, r[1])]); }))
            ]);
        }
        function fillRecap() {
            UI.clear(recap);
            var loc = page.locations.filter(function (l) { return l.key === flow.location; })[0];
            var you = [[t('book_full_name'), flow.name.trim()], [t('book_email'), flow.email.trim()]];
            if (loc) you.push([t('book_where'), locationFull(loc, str(flow.locationValue).trim())]);
            flow.guests.forEach(function (g) { you.push([t('book_guest'), g]); });
            var answers = [];
            questions.forEach(function (qn) {
                var values = (flow.answers[str(qn.key)] || []).map(str).filter(function (v) { return v.trim(); });
                if (!values.length) return;
                answers.push([str(qn.label), qn.kind === 'checkbox' ? icon('check', 'sm') : listAnd(values)]);
            });
            if (str(flow.note).trim()) answers.push([t('book_note'), flow.note.trim()]);
            append(recap, [
                recapGroup('time', t('book_step_time'), [[zoneName(S.tz), t('book_when_range', { date: longDate(flow.start), range: timeRange(flow.start, flow.end) })]], -1, function () { backToPicker(ctx); }),
                recapGroup('you', t('book_step_you'), you, 0),
                hasQuestions && answers.length ? recapGroup('details', t('book_step_details'), answers, 1) : null
            ]);
        }
        if (str(form.consentText)) {
            var consent = h('input', { type: 'checkbox', id: 'f-consent', checked: flow.consent, 'aria-required': 'true', 'aria-describedby': 'f-consent-err' });
            consent.addEventListener('change', function () { flow.consent = consent.checked; });
            confirmKids.push(h('div', { 'class': 'field', 'data-field': 'consent' }, [h('label', { 'class': 'check' }, [consent, h('span', { text: form.consentText })]), h('span', { 'class': 'err', id: 'f-consent-err', hidden: true }, [icon('alert', 'sm'), h('span')])]));
        }
        if (form.requireTerms) {
            var terms = h('input', { type: 'checkbox', id: 'f-terms', checked: flow.terms, 'aria-required': 'true', 'aria-describedby': 'f-terms-err' });
            terms.addEventListener('change', function () { flow.terms = terms.checked; });
            var termsText = str(form.cancellationPolicy) ? V.rich('book_accept_terms_policy', { policy: h('details', { 'class': 'pop up', style: 'display:inline-block' }, [h('summary', { text: t('book_cancellation_policy_lower') }), h('div', { 'class': 'pop-body', text: form.cancellationPolicy })]) }) : t('book_accept_terms');
            confirmKids.push(h('div', { 'class': 'field', 'data-field': 'terms' }, [h('label', { 'class': 'check' }, [terms, h('span', {}, termsText)]), h('span', { 'class': 'err', id: 'f-terms-err', hidden: true }, [icon('alert', 'sm'), h('span')])]));
        } else if (str(form.cancellationPolicy)) {
            confirmKids.push(h('details', { 'class': 'pop up' }, [h('summary', { text: t('book_cancellation_policy') }), h('div', { 'class': 'pop-body', text: form.cancellationPolicy })]));
        }
        if (page.reminders.length) {
            confirmKids.push(h('details', { 'class': 'more', id: 'reminders' }, [h('summary', { text: t('book_reminders') }),
                h('div', { 'class': 'more-body' }, h('p', { 'class': 'small muted-text', text: t('book_reminders_note', { times: listAnd(page.reminders.map(function (m) { return m % 1440 ? durationText(m) : tn('book_reminder_days', m / 1440); })) }) }))]));
        }
        confirmKids.push(captchaBlock());
        if (form.verifyEmail === 'code' || form.verifyEmail === 'link') {
            confirmKids.push(h('p', { 'class': 'tiny dim-text', text: page.requireApproval ? t('common_two_sentences', { a: t(form.verifyEmail === 'code' ? 'book_verify_code_note' : 'book_verify_link_note'), b: t('book_verify_before_request', { name: host }) }) : t(form.verifyEmail === 'code' ? 'book_verify_code_note' : 'book_verify_link_note') }));
        }
        var alert = h('div', { 'class': 'alert', role: 'alert', id: 'form-alert', hidden: true }, [icon('alert'), h('div', { 'class': 'grow col' })]);
        var submit = h('button', { type: 'button', 'class': 'btn auto', id: 'book-submit', text: page.requireApproval ? t('book_send_request') : t('book_schedule') });
        confirmKids.push(alert);
        confirmKids.push(h('div', { 'class': 'row', style: 'justify-content:space-between' }, [h('button', { type: 'button', 'class': 'btn ghost auto', 'data-wiz': 'prev', 'data-lock': '', id: 'step-prev-3', text: t('common_back') }), submit]));
        sections.push(h('section', { 'class': 'wizard-step col gap-lg', 'aria-labelledby': 's3', 'data-step': 'confirm' }, confirmKids));

        var wizard = h('form', { 'class': 'tile col gap-lg', id: 'details-form', novalidate: true }, sections);
        function go(i, focus) {
            stepIndex = Math.max(0, Math.min(sections.length - 1, i));
            sections.forEach(function (s, j) { s.hidden = j !== stepIndex; });
            if (sections[stepIndex].getAttribute('data-step') === 'confirm') fillRecap();
            $$('[data-wstep]', steps).forEach(function (m) {
                var j = parseInt(m.getAttribute('data-wstep'), 10);
                var n = $('.n', m);
                m.classList.toggle('done', j < stepIndex);
                if (j < stepIndex) {
                    UI.clear(n);
                    n.appendChild(icon('check', 'sm'));
                } else {
                    n.textContent = UI.formatNumber(j + 1);
                }
                if (j === stepIndex) m.setAttribute('aria-current', 'step'); else m.removeAttribute('aria-current');
            });
            if (focus) {
                var hd = $('h1', sections[stepIndex]);
                hd.setAttribute('tabindex', '-1');
                hd.focus();
            }
        }
        wizard.addEventListener('click', function (e) {
            var b = e.target.closest('[data-wiz]');
            if (!b) return;
            e.preventDefault();
            var forward = b.getAttribute('data-wiz') === 'next';
            if (forward) {
                var step = sections[stepIndex].getAttribute('data-step');
                if (step === 'you' && !validateYou(sections[stepIndex], flow, ctx)) return;
                if (step === 'questions') {
                    clearErrors(sections[stepIndex]);
                    if (!validateAnswers(sections[stepIndex], ctx, flow)) return;
                }
            }
            go(stepIndex + (forward ? 1 : -1), true);
        });
        wizard.addEventListener('submit', function (e) { e.preventDefault(); });
        clearOnEdit(wizard);
        submit.addEventListener('click', function () {
            var scope = sections[sections.length - 1];
            clearErrors(scope);
            alert.hidden = true;
            var ok = true;
            if (str(form.consentText) && !flow.consent) { setError(scope, 'consent', t('book_err_accept')); ok = false; }
            if (form.requireTerms && !flow.terms) { setError(scope, 'terms', t('book_err_accept')); ok = false; }
            if (!ok) return;
            submitBooking(ctx, flow, submit, function (message, extra) {
                alertMessage(alert.lastChild, message, extra);
                alert.hidden = false;
            }, wizard, go, sections);
        });
        setView('narrow', [steps, summary, banner, wizard], page.name);
        if (flow.expired) flow.onExpire();
        go(stepIndex, false);
        S.rerender = function () {
            var saved = stepIndex;
            renderDetails(ctx, flow, hasQuestions ? saved : saved + 1);
        };
    }

    function rehold(ctx, flow, banner) {
        if (flow.reholding) return;
        flow.reholding = true;
        holdRequest(ctx, flow).then(function () {
            flow.reholding = false;
            UI.clear(banner);
            var hn = $('#hold-note');
            if (hn) hn.hidden = false;
        }, function (err) {
            flow.reholding = false;
            var retry = holdRetryText(err);
            if (retry) toast(retry);
            else if (err.code === 'taken' || err.code === 'invalid' || err.code === 'full') takenBanner(ctx, flow, banner, err);
            else failure(err, pageCtx(ctx));
        });
    }

    function holdRetryText(err) {
        var code = err.code;
        return code === 'rateLimited' ? t('book_status_rateLimited_text')
            : code === 'captchaRequired' ? t('book_err_captcha')
            : code === 'network' || code === 'serverError' ? t('book_hold_failed') : '';
    }

    function backToPicker(ctx) {
        S.rerender = ctx.renderPicker;
        ctx.renderPicker();
    }

    var BLOCK_MS = 300000;

    function slotTaken(ctx, start, err) {
        (ctx.blocked || (ctx.blocked = {}))[start] = now() + BLOCK_MS;
        return t(err && err.code === 'full' ? 'book_session_full' : err && err.reason === 'booked' ? 'book_slot_booked' : 'book_slot_taken');
    }

    function takenBack(ctx, start, err) {
        var message = slotTaken(ctx, start, err);
        ctx.focusStart = start;
        backToPicker(ctx);
        var area = $('#main .main-area');
        if (!area) { toast(message); return; }
        var note = h('div', { 'class': 'alert warn', id: 'slot-note' }, [icon('alert'), h('span', { 'class': 'grow', text: message })]);
        var head = $('.toolbar', area);
        if (head) head.after(note); else area.prepend(note);
        V.announce(message);
    }

    function takenBanner(ctx, flow, banner, err) {
        slotTaken(ctx, flow.requested, err);
        UI.clear(banner);
        banner.appendChild(h('div', { 'class': 'alert', role: 'alert', id: 'slot-taken' }, [icon('alert'), h('div', { 'class': 'grow col' }, [
            h('span', {}, V.rich('common_two_sentences', { a: h('b', { text: t('book_taken_title', { time: fmtTime(flow.start) }) }), b: t('book_taken_text') })),
            h('div', { 'class': 'row' }, h('button', { type: 'button', 'class': 'btn sm auto', id: 'more-times', text: t('book_more_times'), onclick: function () { backToPicker(ctx); } }))
        ])]));
        banner.scrollIntoView({ block: 'nearest' });
    }

    function bookingPayload(ctx, flow) {
        var answers = [];
        Object.keys(flow.answers).forEach(function (key) {
            var values = flow.answers[key].map(str).filter(function (v) { return v.trim(); });
            if (values.length) answers.push({ key: key, values: values });
        });
        var form = ctx.page.form;
        var loc = ctx.page.locations.filter(function (l) { return l.key === flow.location; })[0];
        var needsValue = loc && (loc.kind === 'attendeeAddress' || loc.kind === 'phoneHostCalls');
        return {
            hold: flow.hold,
            replaces: flow.replaces || null,
            name: flow.name.trim(),
            email: flow.email.trim(),
            guests: flow.guests,
            answers: answers,
            note: flow.note.trim() || null,
            location: loc ? { key: loc.key, value: needsValue ? str(flow.locationValue).trim() : null } : null,
            timeZone: S.tz,
            locale: UI.locale(),
            consent: (!str(form.consentText) || flow.consent) && (!form.requireTerms || flow.terms),
            emailReminders: true
        };
    }

    function submitBooking(ctx, flow, button, showError, scope, go, sections) {
        if (flow.sending) return;
        flow.sending = true;
        var label = button.textContent;
        var locks = scope ? $$('[data-lock]', scope) : [];
        var busy = function (on) {
            button.disabled = on;
            locks.forEach(function (b) { b.disabled = on; });
            if (on) {
                button.setAttribute('aria-busy', 'true');
                UI.clear(button);
                append(button, [h('span', { 'class': 'spinner', 'aria-hidden': 'true' }), label]);
            } else {
                button.removeAttribute('aria-busy');
                button.textContent = label;
            }
        };
        busy(true);
        var retried = flow.unsure;
        API.call('book', bookingPayload(ctx, flow), true).catch(function (err) {
            throw retried && (err.code === 'notAvailable' || err.code === 'expired') ? { code: 'unsure' } : err;
        }).then(function (res) {
            flow.done = true;
            flow.sending = false;
            var dlg = $('#pick-dlg');
            if (dlg) { flow.advanced = true; dlg.close(); }
            afterBooking(ctx, flow, res);
        }, function (err) {
            flow.sending = false;
            busy(false);
            if (err.code === 'invalid') {
                var shown = false;
                Object.keys(err.fields).forEach(function (key) {
                    var reason = err.fields[key];
                    var message = key === 'email' && reason === 'notAllowed' ? t('book_err_notAllowed') : t('book_err_' + reason);
                    if (message.indexOf('book_err_') === 0) message = t('book_err_invalid');
                    var keys = key === 'consent' ? ['consent', 'terms'] : [key];
                    keys.forEach(function (k) {
                        if (scope && setError(scope, k, message)) {
                            shown = true;
                            if (go && sections) {
                                var section = fieldFor(scope, k).closest('.wizard-step');
                                if (section) go(sections.indexOf(section), false);
                            }
                        }
                    });
                });
                showError(shown ? t('book_err_fix') : t('book_err_invalid'));
                var bad = scope && $('[aria-invalid=true]', scope);
                if (bad) {
                    var more = bad.closest('details');
                    if (more) more.open = true;
                    bad.focus();
                }
            } else if (err.code === 'taken') {
                flow.hold = '';
                var banner = $('#details-banner');
                if (banner) takenBanner(ctx, flow, banner, err);
                else { flow.advanced = false; var d = $('#pick-dlg'); if (d) d.close(); takenBack(ctx, flow.requested, err); }
            } else if (err.code === 'expired') {
                if (flow.onExpire) { flow.expired = true; flow.onExpire(); }
                showError(t('book_hold_ended'));
            } else if (err.code === 'captchaRequired') {
                showError(t('book_err_captcha'));
            } else if (err.code === 'rateLimited') {
                showError(t('book_status_rateLimited_text'), V.retryCountdown(err.retryAt));
            } else if (err.code === 'signInRequired' || err.code === 'forbidden') {
                showError(t('book_status_signIn_text'), h('button', { type: 'button', 'class': 'linkish', id: 'form-signin', text: t('common_sign_in'), onclick: signInDialog }));
            } else if (err.code === 'unsure') {
                button.disabled = true;
                showError(t('book_err_unsure'), unsureBack(ctx, flow));
            } else if (err.code === 'notAvailable' || err.code === 'disabled') {
                failure(err, pageCtx(ctx));
            } else {
                if (err.code === 'serverError' || err.code === 'network') flow.unsure = true;
                showError(t('common_err_server'));
            }
        });
    }

    function alertMessage(box, message, extra) {
        UI.clear(box);
        box.appendChild(h('span', { text: message }));
        if (extra) box.appendChild(h('div', { 'class': 'row' }, extra));
    }

    function unsureBack(ctx, flow) {
        return h('button', { type: 'button', 'class': 'linkish', id: 'unsure-back', text: t('book_other_times'), onclick: function () {
            var d = $('#pick-dlg');
            if (d) { flow.advanced = true; d.close(); }
            backToPicker(ctx);
        } });
    }

    function normalizeBooking(raw) {
        var b = obj(raw);
        var profile = obj(b.profile);
        var conference = obj(b.conference);
        return {
            status: str(b.status),
            start: instant(b.start),
            end: instant(b.end),
            previousStart: instant(b.previousStart),
            page: { name: str(b.pageName), path: str(b.pagePath) },
            profile: { name: str(profile.displayName), avatar: str(profile.avatar), contactEmail: str(profile.contactEmail), contactPhone: str(profile.contactPhone), path: str(profile.path) },
            hosts: arr(b.hosts).map(person),
            location: b.location ? obj(b.location) : null,
            conferenceUrl: safeUrl(conference.joinUrl) ? conference.joinUrl : null,
            bookerName: str(b.bookerName),
            bookerEmail: str(b.bookerEmail),
            guests: arr(b.guests).map(str),
            hostMessage: str(b.hostMessage),
            suggestedTimes: arr(b.suggestedTimes).map(instant).filter(Boolean),
            cancellation: b.cancellation ? obj(b.cancellation) : null,
            emailReminders: b.emailReminders !== false,
            links: arr(b.links).map(obj),
            uid: str(b.uid),
            seats: b.seats ? obj(b.seats) : null,
            attendees: arr(obj(b.seats).attendees).map(str).filter(Boolean),
            purgeAt: instant(b.purgeAt)
        };
    }

    function afterBooking(ctx, flow, res) {
        var status = str(res.status);
        if (status === 'awaitingVerification') {
            renderVerify(ctx, flow, res);
            return;
        }
        renderConfirmed(res, status === 'awaitingApproval' ? 'pending' : ctx && ctx.page.kind === 'group' ? 'group' : 'booked', ctx);
    }

    function renderVerify(ctx, flow, res) {
        var verify = obj(res.verify);
        var mode = verify.mode === 'link' ? 'link' : 'code';
        var email = flow.email;
        var token = str(verify.token);
        flow.replaces = token || null;
        var approval = ctx.page.requireApproval;
        var kids = [];
        var outcome = [h('span', { 'class': 'badge neutral' }, icon('mail', 'lg'))];
        if (mode === 'link') {
            outcome.push(h('h1', { 'class': 'h2', id: 'v-title', text: t('book_check_inbox') }));
            outcome.push(h('p', {}, V.rich('common_two_sentences', { a: V.rich('book_link_sent', { email: h('b', { dir: 'ltr', text: email }) }), b: t('book_link_sent_text') })));
            kids.push(h('div', { 'class': 'outcome' }, outcome));
            kids.push(h('div', { 'class': 'row', style: 'justify-content:center;gap:1.25rem' }, [
                token ? h('button', { type: 'button', 'class': 'linkish', id: 'resend', text: t('book_resend_link'), onclick: function () { resend('book_link_resent'); } }) : null,
                h('button', { type: 'button', 'class': 'linkish', id: 'wrong-address', text: t('book_wrong_address'), onclick: function () { reholdDetails(ctx, flow); } })
            ]));
            if (token) {
                var checking = false;
                every(LINK_CHECK_MS, function () {
                    if (checking || document.hidden) return;
                    checking = true;
                    API.call('resend', { token: token, check: true }).then(function (out) {
                        checking = false;
                        var st = str(out.status);
                        if (st && st !== 'awaitingVerification') confirmedElsewhere(st);
                    }, function (err) {
                        checking = false;
                        if (err.code === 'notAvailable' || err.code === 'expired') statusView('unconfirmed', pageCtx(ctx));
                    });
                });
            }
        } else {
            var left = h('b', { 'class': 'tabnum' });
            outcome.push(h('h1', { 'class': 'h2', id: 'v-title', text: t('book_enter_code') }));
            var sentNote = h('p', {}, V.rich('common_two_sentences', { a: V.rich('book_code_sent', { email: h('b', { dir: 'ltr', text: email }) }), b: V.rich('book_still_held', { time: left }) }));
            outcome.push(sentNote);
            kids.push(h('div', { 'class': 'outcome' }, outcome));
            var alert = h('div', { 'class': 'alert', role: 'alert', id: 'code-alert', hidden: true }, [icon('alert'), h('span', { 'class': 'grow' })]);
            var confirm = h('button', { type: 'button', 'class': 'btn', id: 'code-confirm', text: approval ? t('book_confirm_request') : t('book_confirm_book') });
            var otp = otpInputs(function () { submit(); });
            var submit = function () {
                var code = otp.value();
                if (confirm.disabled) return;
                if (code.length !== 6) {
                    otp.focus();
                    return;
                }
                confirm.disabled = true;
                alert.hidden = true;
                verifyCall({ token: token, code: code }).then(function (out) {
                    flow.done = true;
                    afterBooking(ctx, flow, out);
                }, function (err) {
                    confirm.disabled = false;
                    if (err.code === 'wrongCode' && !err.attemptsLeft) {
                        locked();
                    } else if (err.code === 'wrongCode') {
                        alert.lastChild.textContent = tn('book_wrong_code', err.attemptsLeft);
                        alert.hidden = false;
                        otp.clear();
                    } else if (err.code === 'expired' || err.code === 'taken') {
                        statusView('unconfirmed', pageCtx(ctx));
                    } else {
                        failure(err, pageCtx(ctx));
                    }
                });
            };
            confirm.addEventListener('click', submit);
            var codeBox = h('div', { 'class': 'col gap-lg' }, [otp.el, alert, confirm, h('div', { 'class': 'row between small' }, [
                h('button', { type: 'button', 'class': 'linkish', id: 'resend', text: t('book_resend_code'), onclick: function () { resend('book_code_resent'); } }),
                h('button', { type: 'button', 'class': 'linkish', id: 'wrong-address', text: t('book_other_email'), onclick: function () { reholdDetails(ctx, flow); } })
            ])]);
            var locked = function () {
                var again = h('button', { type: 'button', 'class': 'btn', id: 'start-again', text: t('book_start_again'), onclick: function () {
                    ctx.prefill.name = flow.name;
                    ctx.prefill.email = flow.email;
                    slotTaken(ctx, flow.requested);
                    backToPicker(ctx);
                } });
                sentNote.remove();
                codeBox.replaceChildren(h('div', { 'class': 'alert', role: 'alert', id: 'code-alert' }, [icon('alert'), h('span', { 'class': 'grow', text: t('book_wrong_code_none') })]), again);
                again.focus();
            };
            kids.push(codeBox);
            var expires = instant(verify.expires) || flow.holdExpires;
            var tick = function () {
                var s = Math.max(0, Math.round((expires - now()) / 1000));
                left.textContent = V.clock(s);
            };
            tick();
            every(1000, tick);
        }
        var resending = false;
        function resend(done) {
            var button = $('#resend');
            if (resending || !button) return;
            resending = true;
            button.disabled = true;
            var cool = function (secs) {
                var label = button.textContent;
                var until = now() + secs * 1000;
                var stop = every(1000, function () {
                    var left = Math.ceil((until - now()) / 1000);
                    if (left > 0) { button.textContent = t('common_retry_in', { time: V.clock(left) }); return; }
                    stop();
                    button.textContent = label;
                    button.disabled = false;
                });
            };
            API.call('resend', { token: token }, true).then(function () {
                resending = false;
                var stale = $('#code-alert');
                if (stale) { stale.hidden = true; stale.lastChild.textContent = ''; }
                toast(t(done));
                cool(RESEND_GAP_SECS);
            }, function (err) {
                resending = false;
                if (err.code === 'expired' || err.code === 'notAvailable') { statusView('unconfirmed', pageCtx(ctx)); return; }
                if (err.code === 'rateLimited' && num(err.retryAfter) > 1) {
                    toast(t('book_resend_wait'));
                    cool(num(err.retryAfter));
                    return;
                }
                button.disabled = false;
                toast(err.code === 'rateLimited' ? t('book_status_rateLimited_title') : t('common_err_server'));
            });
        }
        function confirmedElsewhere(st) {
            var pend = st === 'awaitingApproval';
            var head = t(pend ? 'book_confirmed_pending' : 'book_confirmed_verified');
            setView('narrow', h('section', { 'class': 'tile col gap-lg state-card', 'aria-labelledby': 'c-title', 'data-outcome': 'elsewhere' }, h('div', { 'class': 'outcome' }, [
                h('span', { 'class': 'badge' + (pend ? ' tentative' : '') }, icon(pend ? 'hourglass' : 'check', 'lg')),
                h('h1', { 'class': 'page-title', id: 'c-title', text: head }),
                h('p', { text: t('book_confirmed_elsewhere') })
            ])), head);
            S.rerender = function () { confirmedElsewhere(st); };
        }
        setView('narrow', h('section', { 'class': 'tile col gap-lg state-card', 'aria-labelledby': 'v-title' }, kids), t(mode === 'link' ? 'book_check_inbox' : 'book_enter_code'));
        var first = $('#otp input');
        if (first) first.focus();
        S.rerender = function () { renderVerify(ctx, flow, res); };
    }

    function reholdDetails(ctx, flow) {
        flow.done = false;
        holdRequest(ctx, flow).then(function () {
            ctx.flow = flow;
            if (needsDetails(ctx)) {
                flow.advanced = true;
                renderDetails(ctx, flow, 0);
                return;
            }
            flow.advanced = false;
            flow.trigger = null;
            backToPicker(ctx);
            pickDialog(ctx, flow);
            var email = $('#d-email');
            if (email) { email.focus(); email.select(); }
        }, function (err) {
            var retry = holdRetryText(err);
            if (retry) { flow.done = true; toast(retry); return; }
            if (err.code !== 'taken' && err.code !== 'full' && err.code !== 'invalid') { failure(err, pageCtx(ctx)); return; }
            ctx.prefill.name = flow.name;
            ctx.prefill.email = flow.email;
            takenBack(ctx, flow.requested, err);
        });
    }

    VIEWS.verifyLink = function (r) {
        if (!r.peeked) {
            r.peeked = true;
            var seq = routeSeq;
            API.post('verify', { token: r.token, peek: true, lang: UI.locale() }).then(function (res) {
                if (seq === routeSeq && !r.confirmed) V.setBrand(res.brand, V.brandCall(API, 'verify', { token: r.token, peek: true }));
            }, function () {
                if (seq === routeSeq && !r.confirmed) hostBrand();
            });
        }
        var button = h('button', { type: 'button', 'class': 'btn auto', id: 'verify-confirm', text: t('book_verify_confirm') });
        button.addEventListener('click', function () {
            button.disabled = true;
            verifyCall({ token: r.token, lang: UI.locale() }).then(function (res) {
                r.confirmed = true;
                V.setBrand(res.brand, str(res.manage) ? V.brandCall(API, 'manage', { token: str(res.manage) }) : null);
                renderConfirmed(res, str(res.status) === 'awaitingApproval' ? 'pending' : 'verified', null);
            }, function (err) {
                failure(err.code === 'expired' || err.code === 'taken' ? { code: 'unconfirmed' } : err, {});
            });
        });
        setView('narrow', h('section', { 'class': 'tile col gap-lg state-card', 'aria-labelledby': 'v-title' }, h('div', { 'class': 'outcome' }, [
            h('span', { 'class': 'badge neutral' }, icon('mail', 'lg')),
            h('h1', { 'class': 'h2', id: 'v-title', text: t('book_verify_title') }),
            h('p', { text: t('book_verify_text') }),
            h('div', { 'class': 'row', style: 'justify-content:center' }, button)
        ])), t('book_verify_title'));
        S.rerender = function () { VIEWS.verifyLink(r); };
    };

    var VERIFY_RACE_RETRY_SECS = 1;
    var LINK_CHECK_MS = 12000;
    var RESEND_GAP_SECS = 60;

    function verifyCall(body) {
        return API.call('verify', body).catch(function (err) {
            if (err.code !== 'rateLimited' || !err.retryAfter || err.retryAfter > VERIFY_RACE_RETRY_SECS) throw err;
            return new Promise(function (resolve) { setTimeout(resolve, err.retryAfter * 1000); }).then(function () {
                return API.call('verify', body);
            });
        });
    }

    function bookingTitle(b) {
        return b.hosts.length ? t('book_with', { page: b.page.name, name: listAnd(b.hosts.map(function (x) { return x.name; })) }) : b.page.name;
    }

    function bookingWhere(b) {
        return b.location ? locationFull(b.location) : '';
    }

    function bookingEvent(b) {
        return { uid: b.uid || V.icsDate(b.start) + '-booking', file: 'booking.ics', start: b.start, end: b.end, title: bookingTitle(b), where: bookingWhere(b), url: b.conferenceUrl };
    }

    function locationRow(b) {
        if (b.conferenceUrl) {
            return h('div', { 'class': 'calm-row' }, [h('span', { 'class': 'icon-dot' }, icon('video')), h('span', { 'class': 'grow' }, [h('span', { 'class': 't', text: b.location ? locationLabel(b.location) : t('book_location_video') }), h('a', { 'class': 's tap', href: b.conferenceUrl, target: '_blank', rel: 'noopener noreferrer', text: b.conferenceUrl.replace(/^https?:\/\//, '') })])]);
        }
        if (!b.location) return null;
        return h('div', { 'class': 'calm-row' }, [h('span', { 'class': 'icon-dot' }, icon(LOCATION_ICONS[b.location.kind] || 'pin')), h('span', { 'class': 'grow' }, [h('span', { 'class': 't', text: locationLabel(b.location) }), str(b.location.value) ? h('span', { 'class': 's', text: b.location.value }) : null])]);
    }

    function firstName(people) { return people.length ? people[0].name.split(/\s+/)[0] : ''; }

    function renderConfirmed(res, kind, ctx) {
        var b = normalizeBooking(res.booking);
        var token = str(res.manage);
        var host = firstName(b.hosts);
        var changes = ctx ? ctx.page.changes : {};
        var approvalWindow = ctx ? ctx.page.approvalWindow : 0;
        var seatsLeft = b.seats && num(b.seats.max) ? Math.max(0, num(b.seats.max) - num(b.seats.taken)) : null;
        var badge = kind === 'pending' ? h('span', { 'class': 'badge tentative' }, icon('hourglass', 'lg')) : h('span', { 'class': 'badge' }, icon('check', 'lg'));
        var title = t('book_confirmed_' + kind);
        var lead = kind === 'pending'
            ? (approvalWindow ? t('book_pending_text', { name: host, time: durationText(approvalWindow) }) : t('book_pending_text_anon', { name: host }))
            : kind === 'group' && seatsLeft != null ? tn('book_group_text', seatsLeft) : t('book_invitation_sent', { email: b.bookerEmail });
        var rows = [
            h('div', { 'class': 'calm-row' }, [h('span', { 'class': 'icon-dot' }, icon('calendar')), h('span', { 'class': 'grow' }, [h('span', { 'class': 't', text: b.start ? whenLong(b.start) : '' }), h('span', { 'class': 's', text: b.start && b.end ? listUnit([durationText(Math.round((b.end - b.start) / 60000)), zoneName(S.tz)]) : zoneName(S.tz) })])]),
            h('div', { 'class': 'calm-row' }, [h('span', { 'class': 'icon-dot' }, icon('user')), h('span', { 'class': 'grow' }, [h('span', { 'class': 't', text: b.page.name }), b.hosts.length ? h('span', { 'class': 's', text: t('book_with_hosts', { names: listAnd(b.hosts.map(function (x) { return x.name; })) }) }) : null])]),
            locationRow(b),
            b.attendees.length ? h('div', { 'class': 'calm-row', id: 'attendees' }, [h('span', { 'class': 'icon-dot' }, icon('users')), h('span', { 'class': 'grow t', text: t('book_attendees', { names: listAnd(b.attendees) }) })]) : null
        ];
        var actions = h('div', { 'class': 'row', style: 'justify-content:center' });
        if (kind !== 'pending') actions.appendChild(calendarMenu(bookingEvent(b)));
        if (token && changes.allowReschedule !== false) actions.appendChild(link(manageHref(token, 'reschedule'), { 'class': 'btn ghost sm auto', id: 'reschedule', text: kind === 'pending' ? t('book_change_request') : t('book_reschedule') }));
        if (token && changes.allowCancel !== false) actions.appendChild(link(manageHref(token, 'cancel'), { 'class': 'btn ghost sm auto', id: 'cancel', text: kind === 'pending' ? t('book_withdraw') : kind === 'group' ? t('book_give_up_seat') : t('common_cancel') }));
        var more = [];
        b.guests.forEach(function (g) { more.push(h('div', { 'class': 'calm-row' }, [h('span', { 'class': 'icon-dot' }, icon('users')), h('span', { 'class': 'grow' }, [h('span', { 'class': 't', text: t('book_guest') }), h('span', { 'class': 's', text: g })])])); });
        b.links.forEach(function (l) {
            var url = safeUrl(l.url);
            if (url) more.push(h('a', { 'class': 'calm-row', href: url, target: '_blank', rel: 'noopener noreferrer' }, [h('span', { 'class': 'icon-dot' }, icon('external')), h('span', { 'class': 'grow' }, [h('span', { 'class': 't', text: str(l.label) || url }), h('span', { 'class': 's', text: url.replace(/^https?:\/\//, '') })]), icon('external', 'sm end')]));
        });
        var footnote = b.profile.path ? V.rich('common_two_sentences', { a: t('book_same_links'), b: link(href(b.profile.path), { 'class': 'tap', id: 'book-another', text: t('book_book_another') }) }) : [t('book_same_links')];
        setView('narrow', h('section', { 'class': 'tile col gap-lg', 'aria-labelledby': 'c-title', style: 'max-width:34rem;margin-inline:auto;width:100%', 'data-outcome': kind }, [
            h('div', { 'class': 'outcome' }, [badge, h('h1', { 'class': 'page-title', id: 'c-title', text: title }), h('p', { text: lead })]),
            h('div', { 'class': 'calm-list' }, rows),
            actions.firstChild ? actions : null,
            more.length && kind !== 'pending' ? h('details', { 'class': 'more', id: 'more-details' }, [h('summary', { text: t('book_more_details_short') }), h('div', { 'class': 'more-body' }, h('div', { 'class': 'calm-list' }, more))]) : null,
            h('p', { 'class': 'tiny dim-text', style: 'text-align:center' }, footnote)
        ]), title);
        S.rerender = function () { renderConfirmed(res, kind, ctx); };
    }

    function loadManage(r, render) {
        loading('narrow');
        var seq = routeSeq;
        API.call('manage', { token: r.token, lang: UI.locale() }).then(function (res) {
            if (seq !== routeSeq) return;
            var m = manageModel(res);
            S.home = m.b.profile.path || null;
            V.setBrand(res.brand, V.brandCall(API, 'manage', { token: r.token }));
            S.rerender = function () { render(r, m); };
            S.rerender();
        }, function (err) {
            if (seq !== routeSeq) return;
            hostBrand();
            failure(err, {});
        });
    }

    function manageModel(res) {
        var b = normalizeBooking(res.booking);
        var a = obj(res.actions);
        return {
            b: b,
            actions: {
                reschedule: !!a.reschedule,
                cancel: !!a.cancel,
                lockedReason: str(a.lockedReason),
                cutoffAt: instant(a.cutoffAt),
                cancelReason: str(a.cancelReason) || 'optional',
                cancellationPolicy: str(a.cancellationPolicy),
                durations: arr(a.durations).map(minutes).filter(function (d) { return d > 0; }),
                optOut: a.optOut === true
            },
            past: !!(b.end && b.end < now()),
            ended: b.status === 'cancelled' || b.status === 'declined' || b.status === 'expired'
        };
    }

    function manageHead(b, eyebrow, strike) {
        var hosts = b.hosts.map(function (x) { return x.name; });
        var when = h('span', { text: b.start ? whenLong(b.start) : '', style: strike ? 'text-decoration:line-through' : null });
        return h('div', { 'class': 'col' }, [
            eyebrow,
            h('h1', { 'class': 'page-title', id: 'm-title', text: b.page.name }),
            h('p', { 'class': 'lead' }, hosts.length ? V.rich('common_two_sentences', { a: when, b: t('book_with_hosts', { names: listAnd(hosts) }) }) : [when])
        ]);
    }

    function manageCard(kids, title) {
        setView('narrow', h('section', { 'class': 'tile col gap-lg', 'aria-labelledby': 'm-title', style: 'max-width:34rem;margin-inline:auto;width:100%' }, kids), title);
    }

    function calmLink(target, id, iconName, title, sub) {
        return link(target, { 'class': 'calm-row', id: id }, [h('span', { 'class': 'icon-dot' }, icon(iconName)), h('span', { 'class': 'grow' }, [h('span', { 'class': 't', text: title }), sub ? h('span', { 'class': 's', text: sub }) : null]), icon('right', 'sm flip end')]);
    }

    VIEWS.manage = function (r) { loadManage(r, renderManage); };
    VIEWS.prefs = function (r) { loadManage(r, renderPrefs); };

    function renderManage(r, m) {
        var b = m.b;
        var status = b.status;
        var token = r.token;
        var kids = [];
        var host = firstName(b.hosts);
        var eyebrow;
        if (m.ended) eyebrow = h('span', { 'class': 'eyebrow danger', text: t('book_state_' + status) });
        else if (status === 'rescheduleRequested') eyebrow = h('span', { 'class': 'eyebrow warn', text: t('book_needs_new_time') });
        else if (status === 'awaitingApproval') eyebrow = h('span', { 'class': 'eyebrow warn', text: t('book_needs_confirmation') });
        else if (m.past) eyebrow = h('span', { 'class': 'eyebrow info', text: t('book_past_meeting') });
        else eyebrow = h('span', { 'class': 'eyebrow ok', text: t('book_state_confirmed') });
        kids.push(manageHead(b, eyebrow, m.ended));
        var locked = m.actions.lockedReason === 'cutoff' && !m.ended && !m.past;
        if (locked) {
            var phone = b.profile.contactPhone;
            kids.push(h('div', { 'class': 'alert warn', role: 'status', id: 'locked' }, [icon('lock'), h('div', { 'class': 'grow' }, phone
                ? V.rich('book_locked_call', { phone: h('a', { href: 'tel:' + phone.replace(/[^\d+]/g, ''), dir: 'ltr', text: phone }) })
                : [t('book_locked_text')])]));
        }
        if (status === 'rescheduleRequested') {
            kids.push(h('div', { 'class': 'alert warn', role: 'status', id: 'host-moved' }, [icon('message'), h('div', { 'class': 'grow col' }, [
                h('span', {}, b.hostMessage ? V.rich('common_two_sentences', { a: h('b', { text: t('book_host_cannot', { name: host }) }), b: t('common_quoted', { text: b.hostMessage }) }) : h('b', { text: t('book_host_cannot', { name: host }) })),
                h('span', { 'class': 'small', text: t('book_pick_soon') }),
                m.actions.reschedule ? link(manageHref(token, 'reschedule'), { 'class': 'btn sm auto', id: 'pick-new', text: t('book_pick_new_time') }) : null
            ])]));
        }
        if (m.ended) {
            var c = obj(b.cancellation);
            var at = instant(c.at);
            var line = status === 'cancelled'
                ? (c.by === 'host' ? t('book_host_cancelled', { name: host, date: at ? fullDate(at) : '' }) : t('book_you_cancelled', { date: at ? fullDate(at) : '' }))
                : t('book_state_' + status + '_text');
            var said = str(c.message) || (status === 'declined' ? b.hostMessage : '');
            if (said) line = t('common_two_sentences', { a: line, b: t('common_quoted', { text: said }) });
            kids.push(h('div', { 'class': 'col gap-lg' }, [h('p', { 'class': 'small muted-text', text: line }),
                b.page.path ? link(href(b.page.path), { 'class': 'btn sm auto', id: 'book-new', text: t('book_book_new_time') }) : null]));
        }
        var prefs = calmLink(manageHref(token, 'prefs'), 'action-prefs', 'bell', t('book_reminders_data'));
        if (!m.ended && !m.past) {
            var rows = [];
            if (m.actions.reschedule) rows.push(calmLink(manageHref(token, 'reschedule'), 'action-reschedule', 'refresh', t('book_reschedule'), t('book_answers_kept')));
            if (m.actions.cancel) rows.push(calmLink(manageHref(token, 'cancel'), 'action-cancel', 'ban', status === 'awaitingApproval' ? t('book_withdraw') : t('common_cancel'), m.actions.cutoffAt ? t('book_free_until', { date: whenShort(m.actions.cutoffAt) }) : null));
            if (status === 'confirmed' && b.start && b.end) rows.push(icsLink(bookingEvent(b), { 'class': 'calm-row', id: 'action-ics' }, [h('span', { 'class': 'icon-dot' }, icon('calendar-plus')), h('span', { 'class': 'grow' }, h('span', { 'class': 't', text: t('common_add_to_calendar') })), icon('right', 'sm flip end')]));
            rows.push(prefs);
            if (status !== 'rescheduleRequested') kids.push(h('div', { 'class': 'calm-list' }, rows));
        } else if (m.past) {
            kids.push(h('div', { 'class': 'calm-list' }, prefs));
        }
        if (!m.ended) {
            var info = [];
            if (b.location) info.push(h('span', {}, [icon(LOCATION_ICONS[b.location.kind] || 'pin', 'sm'), ' ', bookingWhere(b)]));
            if (b.conferenceUrl) info.push(h('span', {}, [icon('video', 'sm'), ' ', h('a', { 'class': 'tap', href: b.conferenceUrl, target: '_blank', rel: 'noopener noreferrer', text: b.conferenceUrl.replace(/^https?:\/\//, '') })]));
            info.push(h('span', {}, [icon('user', 'sm'), ' ', t('book_booked_by', { name: b.bookerName, email: b.bookerEmail })]));
            if (b.attendees.length) info.push(h('span', { id: 'attendees' }, [icon('users', 'sm'), ' ', t('book_attendees', { names: listAnd(b.attendees) })]));
            b.guests.forEach(function (g) { info.push(h('span', {}, [icon('users', 'sm'), ' ', t('book_guest_line', { email: g })])); });
            kids.push(h('details', { 'class': 'more', id: 'booking-details' }, [h('summary', { text: t('book_booking_details') }), h('div', { 'class': 'more-body small muted-text' }, info)]));
        }
        manageCard(kids, b.page.name);
    }

    function renderPrefs(r, m, erased) {
        var b = m.b;
        var token = r.token;
        var reminders = h('input', { type: 'checkbox', id: 'pref-reminders', checked: b.emailReminders });
        var save = function (body, message) {
            body.token = token;
            return API.call('prefs', body).then(function (res) {
                m.b = normalizeBooking(res.booking);
                toast(message);
            }, function () { toast(t('common_err_server')); });
        };
        var messages = h('div', { 'class': 'col gap-lg' }, [
            h('label', { 'class': 'switch' }, [reminders, h('span', { 'class': 'track', 'aria-hidden': 'true' }), h('span', { 'class': 'small', text: t('book_email_reminders') })]),
            h('p', { 'class': 'tiny dim-text', text: t('book_always_sent') }),
            h('div', { 'class': 'row' }, [
                h('button', { type: 'button', 'class': 'btn sm auto', id: 'pref-save', text: t('book_save'), onclick: function () { save({ emailReminders: reminders.checked, optOut: false }, t('book_saved')); } }),
                m.actions.optOut ? h('button', { type: 'button', 'class': 'btn ghost sm auto', id: 'pref-unsubscribe', text: t('book_unsubscribe_all'), onclick: function () { reminders.checked = false; save({ emailReminders: false, optOut: true }, t('book_unsubscribed')); } }) : null
            ])
        ]);
        var data = h('div', { 'class': 'col gap-lg' }, [
            erased || b.purgeAt ? h('p', { 'class': 'small muted-text', id: 'data-kept', text: erased ? (b.purgeAt ? t('book_erased_kept', { date: fmt(b.purgeAt, { day: 'numeric', month: 'long', year: 'numeric' }) }) : t('book_data_removed')) : t('book_kept_until', { date: fmt(b.purgeAt, { day: 'numeric', month: 'long', year: 'numeric' }) }) }) : null,
            h('div', { 'class': 'row' }, [
                h('button', { type: 'button', 'class': 'btn outline sm auto', id: 'data-download', onclick: function (e) { downloadData(token, e.currentTarget); } }, [icon('download'), t('book_download_data')]),
                erased ? null : h('button', { type: 'button', 'class': 'btn ghost sm auto', id: 'data-delete', text: t('book_delete_now'), onclick: function () { eraseDialog(r, m); } })
            ])
        ]);
        manageCard([linkBack(manageHref(token), t('book_back_to_booking')), manageHead(b, h('span', { 'class': 'section-title', text: t('book_reminders_data') }), false),
            tabsView([['messages', t('book_tab_messages'), messages], ['data', t('book_tab_data'), data]])], t('book_reminders_data'));
    }

    function downloadData(token, button) {
        button.disabled = true;
        API.call('export', { token: token }).then(function (res) {
            button.disabled = false;
            var a = h('a', { download: 'booking-data.json', href: URL.createObjectURL(new Blob([JSON.stringify(res, null, 2)], { type: 'application/json' })) });
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
        }, function (err) {
            button.disabled = false;
            if (err.code === 'notAvailable') failure(err, {}); else toast(t('common_err_server'));
        });
    }

    function eraseDialog(r, m) {
        var dlg = h('dialog', { 'class': 'dlg', id: 'erase-dlg', 'aria-labelledby': 'er-title' });
        var confirm = h('button', { type: 'button', 'class': 'btn danger auto', id: 'erase-confirm', text: t('book_delete_confirm') });
        var cancel = h('button', { type: 'button', 'class': 'btn ghost auto', id: 'erase-cancel', text: t('common_cancel'), onclick: function () { dlg.close(); } });
        append(dlg, h('div', { 'class': 'dlg-body' }, [
            h('div', { 'class': 'dlg-head' }, [h('h2', { 'class': 'h2', id: 'er-title', text: t('book_delete_title') }), h('button', { type: 'button', 'class': 'icon-btn', 'aria-label': t('common_close'), onclick: function () { dlg.close(); } }, icon('x'))]),
            h('p', { 'class': 'small', id: 'erase-text', text: t(m.ended || m.past ? 'book_delete_past' : 'book_delete_upcoming') }),
            h('div', { 'class': 'dlg-foot' }, [cancel, confirm])
        ]));
        confirm.addEventListener('click', function () {
            confirm.disabled = true;
            API.call('erase', { token: r.token }, true).then(function (res) {
                dlg.close();
                if (res.deleted) {
                    statusView('deleted', {});
                    return;
                }
                toast(t('book_data_removed'));
                loadManage(r, function (r2, m2) {
                    renderPrefs(r2, m2, true);
                    var tab = $('#tab-data-btn');
                    if (tab) tab.click();
                });
            }, function (err) {
                dlg.close();
                if (err.code === 'notAvailable') failure(err, {}); else toast(t('common_err_server'));
            });
        });
        dlg.addEventListener('close', function () { dlg.remove(); });
        dlg.addEventListener('click', function (e) { if (e.target === dlg) dlg.close(); });
        $('#main').appendChild(dlg);
        dlg.showModal();
        cancel.focus();
    }

    VIEWS.cancel = function (r) { loadManage(r, renderCancel); };

    var CANCEL_REASONS = ['scheduleConflict', 'notNeeded', 'wentElsewhere', 'other'];

    function renderCancel(r, m) {
        var b = m.b;
        var token = r.token;
        if (!m.actions.cancel) { renderManage(r, m); return; }
        var group = !!b.seats;
        var pending = b.status === 'awaitingApproval';
        var mode = m.actions.cancelReason;
        var host = firstName(b.hosts);
        var chosen = null;
        var pills = h('div', { 'class': 'pills', role: 'group', id: 'cancel-reasons' }, mode === 'hidden' ? [] : CANCEL_REASONS.map(function (key) {
            return h('button', { type: 'button', 'class': 'pill', 'data-reason': key, 'aria-pressed': 'false', text: t('book_reason_' + key), onclick: function (e) {
                chosen = key;
                $$('.pill', pills).forEach(function (p) { p.setAttribute('aria-pressed', p === e.currentTarget ? 'true' : 'false'); });
            } });
        }));
        var limit = 1000;
        var note = h('textarea', { 'class': 'textarea', id: 'x-note', maxlength: String(limit), rows: '3', 'aria-label': t('book_add_note_for', { name: host }) });
        var kids = [linkBack(manageHref(token), t('book_back_to_booking')),
            h('div', { 'class': 'col' }, [h('h1', { 'class': 'page-title', id: 'x-title', text: group ? t('book_give_up_title') : pending ? t('book_withdraw_title') : t('book_cancel_title') }),
                h('p', { 'class': 'lead', text: b.start ? listUnit([b.page.name, whenShort(b.start)]) : b.page.name })])];
        if (mode !== 'hidden') {
            var reasonLabel = h('span', { 'class': 'label', id: 'x-reason-l' }, [t('book_reason'), mode === 'required' ? reqMark() : null]);
            pills.setAttribute('aria-labelledby', 'x-reason-l');
            kids.push(h('div', { 'class': 'field', 'data-field': 'reason' }, [reasonLabel, pills, h('span', { 'class': 'err', hidden: true }, [icon('alert', 'sm'), h('span')])]));
            kids.push(h('details', { 'class': 'more' }, [h('summary', { text: t('book_add_note_for', { name: host }) }), h('div', { 'class': 'more-body', 'data-field': 'message' }, [note, counter(note, limit), h('span', { 'class': 'err', hidden: true }, [icon('alert', 'sm'), h('span')])])]));
        }
        var cutoff = m.actions.cutoffAt;
        var policy = m.actions.cancellationPolicy;
        var policyBody = [];
        if (policy) policyBody.push(h('p', { text: policy }));
        if (cutoff) policyBody.push(h('p', {}, V.rich('book_cancel_until', { when: h('b', { text: whenShort(cutoff) }) })));
        var submit = h('button', { type: 'button', 'class': 'btn danger auto', id: 'cancel-confirm', text: group ? t('book_give_up_seat') : pending ? t('book_withdraw') : t('book_cancel_meeting') });
        kids.push(h('div', { 'class': 'row', style: 'justify-content:space-between' }, [
            policyBody.length ? h('details', { 'class': 'pop up', id: 'policy' }, [h('summary', { text: t('book_cancellation_policy') }), h('div', { 'class': 'pop-body' }, policyBody)]) : h('span'),
            h('span', { 'class': 'row nowrap' }, [link(manageHref(token), { 'class': 'btn ghost auto', id: 'cancel-keep', text: t('book_keep_it') }), submit])
        ]));
        if (m.actions.reschedule && !pending) kids.push(h('p', { 'class': 'tiny dim-text' }, V.rich('book_prefer_other_link', { link: link(manageHref(token, 'reschedule'), { 'class': 'tap', id: 'reschedule-instead', text: t('book_reschedule_instead') }) })));
        var card = h('section', { 'class': 'tile col gap-lg state-card', style: 'max-width:32rem', 'aria-labelledby': 'x-title' }, kids);
        submit.addEventListener('click', function () {
            clearErrors(card);
            var message = note.value.trim();
            if (mode === 'required' && !chosen) { setError(card, 'reason', t('book_err_choose')); return; }
            if (tooLong(message, limit)) {
                var more = note.closest('details');
                if (more) more.open = true;
                setError(card, 'message', t('book_err_tooLong'));
                return;
            }
            submit.disabled = true;
            API.call('cancel', { token: token, reason: chosen, message: message || null }).then(function (res) {
                renderCancelled(manageModel(res).b);
            }, function (err) {
                submit.disabled = false;
                if (err.code === 'invalid') {
                    Object.keys(err.fields).forEach(function (key) { setError(card, key, t('book_err_' + err.fields[key])); });
                } else if (err.code === 'closed' || err.code === 'notAvailable') {
                    S.rerender = null;
                    VIEWS.manage(r);
                } else {
                    toast(t('common_err_server'));
                }
            });
        });
        setView('narrow', card, t('book_cancel_title'));
    }

    function renderCancelled(b) {
        var host = firstName(b.hosts);
        var actions = h('div', { 'class': 'row', style: 'justify-content:center' });
        if (b.page.path) actions.appendChild(link(href(b.page.path), { 'class': 'btn sm auto', id: 'book-new', text: t('book_book_new_time') }));
        if (b.profile.path) actions.appendChild(link(href(b.profile.path), { 'class': 'btn ghost sm auto', id: 'other-types', text: t('book_other_meetings') }));
        var days = b.purgeAt ? Math.ceil((b.purgeAt - now()) / DAY_MS) : 0;
        setView('narrow', h('section', { 'class': 'tile col gap-lg state-card', style: 'max-width:32rem', 'aria-labelledby': 'xd-title', 'data-outcome': 'cancelled' }, [
            h('div', { 'class': 'outcome' }, [h('span', { 'class': 'badge declined' }, icon('ban', 'lg')), h('h1', { 'class': 'page-title', id: 'xd-title', text: t('book_cancelled_title') }), h('p', { text: host ? t('book_cancelled_text', { name: host }) : t('book_cancelled_text_anon') })]),
            actions.firstChild ? actions : null,
            days > 0 ? h('p', { 'class': 'tiny dim-text', id: 'rebook-note', style: 'text-align:center', text: tn('book_rebook_days', days) }) : null
        ]), t('book_cancelled_title'));
        S.rerender = function () { renderCancelled(b); };
    }

    VIEWS.reschedule = function (r) { loadManage(r, renderReschedule); };

    function renderReschedule(r, m) {
        var b = m.b;
        var token = r.token;
        if (!m.actions.reschedule) { renderManage(r, m); return; }
        var current = b.start && b.end ? Math.round((b.end - b.start) / 60000) : 30;
        var duration = m.actions.durations.indexOf(current) !== -1 || !m.actions.durations.length ? current : m.actions.durations[0];
        var ctx = { manage: token, resource: null, page: { durations: [duration] } };
        var hostRequested = b.status === 'rescheduleRequested';
        var host = firstName(b.hosts);
        var side = [linkBack(manageHref(token), t('book_back_to_booking')),
            h('span', { 'class': 'eyebrow', text: t('book_rescheduling') }),
            h('h1', { 'class': 'page-title', id: 'r-title', text: b.page.name })];
        if (b.hosts.length) {
            side.push(h('div', { 'class': 'host' }, [avatar(b.hosts[0]), h('div', { 'class': 'who' }, [h('div', { 'class': 'name', text: b.hosts[0].name }), h('div', { 'class': 'role', text: listUnit([durationText(duration)].concat(b.location ? [locationLabel(b.location)] : [])) })])]));
        }
        side.push(h('div', { 'class': 'calm-list' }, h('div', { 'class': 'calm-row' }, [h('span', { 'class': 'icon-dot' }, icon('calendar')), h('span', { 'class': 'grow' }, [h('span', { 'class': 's', text: t('book_currently') }), h('span', { 'class': 't', style: 'text-decoration:line-through', text: b.start ? whenShort(b.start) : '' })])])));
        side.push(sideNote('info', t('book_current_stays'), 'note-current'));
        if (hostRequested && b.suggestedTimes.length) {
            side.push(h('div', { 'class': 'col', id: 'suggested' }, [
                h('span', { 'class': 'section-title', text: t('book_host_suggested', { name: host }) }),
                h('div', { 'class': 'pills' }, b.suggestedTimes.map(function (ms) {
                    return h('button', { type: 'button', 'class': 'pill', 'data-start': iso(ms), text: whenShort(ms), onclick: function () { moveDialog(r, ctx, b, ms, duration); } });
                })),
                h('p', { 'class': 'tiny dim-text', text: t('book_or_any') })
            ]));
        }
        var bk = booker({
            page: { durations: [duration] },
            title: t('book_pick_new_time'),
            hostName: host,
            duration: function () { return duration; },
            fetch: function (from, to) { return API.call('slots', { manage: token, from: sec(from), to: sec(to), duration: duration * 60 }); },
            onPick: function (start) { moveDialog(r, ctx, b, start, duration); },
            onError: function (err) { failure(err, {}); }
        });
        setView('', h('div', { 'class': 'gbook' }, [h('aside', { 'class': 'tile side', 'aria-labelledby': 'r-title' }, side), bk.el]), t('book_rescheduling'));
        bk.render();
    }

    function moveDialog(r, ctx, b, start, duration) {
        var dlg = h('dialog', { 'class': 'dlg', id: 'move-dlg', 'aria-labelledby': 'mv-title' });
        var reasonLimit = 1000;
        var reason = h('textarea', { 'class': 'textarea', id: 'r-reason', maxlength: String(reasonLimit), rows: '3', 'aria-label': t('book_reason') });
        var host = firstName(b.hosts);
        var confirm = h('button', { type: 'button', 'class': 'btn auto', id: 'move-confirm', text: t('book_confirm_new_time') });
        var alert = h('div', { 'class': 'alert', role: 'alert', hidden: true }, [icon('alert'), h('span', { 'class': 'grow' })]);
        append(dlg, h('div', { 'class': 'dlg-body' }, [
            h('div', { 'class': 'dlg-head' }, [h('h2', { 'class': 'h2', id: 'mv-title', text: t('book_move_title') }), h('button', { type: 'button', 'class': 'icon-btn', 'aria-label': t('common_close'), onclick: function () { dlg.close(); } }, icon('x'))]),
            compare(b.start, start, t('book_new')),
            h('details', { 'class': 'more' }, [h('summary', { id: 'r-reason-toggle', text: t('book_add_reason') }), h('div', { 'class': 'more-body' }, [reason, h('span', { 'class': 'hint', style: 'margin:0' }, V.rich('common_two_sentences', { a: t('book_reason_shared', { name: host }), b: counter(reason, reasonLimit) }))])]),
            alert,
            h('div', { 'class': 'dlg-foot' }, [h('button', { type: 'button', 'class': 'btn ghost auto', id: 'move-back', text: t('common_back'), onclick: function () { dlg.close(); } }), confirm])
        ]));
        var showAlert = function (message) {
            alert.lastChild.textContent = message;
            alert.hidden = false;
        };
        confirm.addEventListener('click', function () {
            alert.hidden = true;
            var text = reason.value.trim();
            if (tooLong(text, reasonLimit)) {
                reason.closest('details').open = true;
                showAlert(t('book_err_tooLong'));
                return;
            }
            confirm.disabled = true;
            var flow = { start: start, duration: duration };
            var previous = liveHold(ctx);
            ctx.flow = flow;
            holdRequest(ctx, flow, previous).then(function () {
                return API.call('reschedule', { token: r.token, hold: flow.hold, reason: text || null });
            }).then(function (res) {
                dlg.close();
                renderMoved(r, b, manageModel(res).b);
            }, function (err) {
                if (err.code === 'notAvailable' || err.code === 'rateLimited') {
                    dlg.close();
                    failure(err, {});
                    return;
                }
                confirm.disabled = false;
                showAlert(err.code === 'invalid' && err.fields.reason ? t('book_err_' + err.fields.reason) : err.code === 'taken' || err.code === 'invalid' ? t('book_slot_taken') : err.code === 'closed' ? t('book_locked_short') : err.code === 'expired' ? t('book_hold_ended') : t('common_err_server'));
            });
        });
        dlg.addEventListener('close', function () { dlg.remove(); });
        dlg.addEventListener('click', function (e) { if (e.target === dlg) dlg.close(); });
        $('#main').appendChild(dlg);
        dlg.showModal();
        confirm.focus();
    }

    function compare(before, after, label) {
        return h('div', { 'class': 'compare' }, [
            h('div', { 'class': 'was' }, [h('span', { 'class': 'lbl', text: t('book_before') }), h('span', { 'class': 't', text: before ? whenShort(before) : '' })]),
            icon('right', 'flip'),
            h('div', { 'class': 'now' }, [h('span', { 'class': 'lbl', text: label }), h('span', { 'class': 't', text: whenShort(after) })])
        ]);
    }

    function renderMoved(r, before, after) {
        var pending = after.status === 'awaitingApproval';
        setView('narrow', h('section', { 'class': 'tile col gap-lg state-card', 'aria-labelledby': 'd-title', style: 'max-width:34rem', 'data-outcome': 'moved' }, [
            h('div', { 'class': 'outcome' }, [h('span', { 'class': 'badge' + (pending ? ' tentative' : '') }, icon(pending ? 'hourglass' : 'refresh', 'lg')), h('h1', { 'class': 'page-title', id: 'd-title', text: pending ? t('book_move_requested') : t('book_moved_title') }), h('p', { text: pending ? t('book_move_requested_text') : t('book_moved_text') })]),
            compare(before.start, after.start, t('book_now')),
            h('div', { 'class': 'row', style: 'justify-content:center' }, [
                pending || !after.start ? null : icsLink(bookingEvent(after), { 'class': 'btn secondary sm auto', id: 'ics' }, [icon('download'), t('book_updated_ics')]),
                link(manageHref(r.token), { 'class': 'btn ghost sm auto', id: 'view-booking', text: t('book_view_booking') })
            ])
        ]), t('book_moved_title'));
        S.rerender = function () { renderMoved(r, before, after); };
    }

    function renderGroup(ctx) {
        var page = ctx.page;
        var seq = routeSeq;
        ctx.duration = page.durations[0] || 60;
        var max = page.maxSeats;
        var list = h('div', { 'class': 'col', role: 'radiogroup', 'aria-labelledby': 's-title', id: 'sessions' });
        var reserve = h('button', { type: 'button', 'class': 'btn auto', id: 'reserve', 'aria-describedby': 'reserve-when', text: t('book_reserve_seat') });
        var reserveWhen = h('span', { 'class': 'small strong', id: 'reserve-when' });
        var bar = h('div', { 'class': 'pick-bar', hidden: true }, [h('div', { 'class': 'grow pick-info' }, reserveWhen), reserve]);
        var selected = null;
        var days = {};
        var dayCount = 0;
        var blocked = ctx.blocked || (ctx.blocked = {});
        var tzRow = UI.validZone(page.lockTimeZone)
            ? h('span', { 'class': 'row nowrap small muted-text' }, [icon('lock', 'sm'), zoneName(page.lockTimeZone)])
            : zoneSelect(S.tz, function (tz) { S.tz = tz; renderGroup(ctx); });
        if (UI.validZone(page.lockTimeZone)) S.tz = page.lockTimeZone;
        var more = h('button', { type: 'button', 'class': 'btn secondary sm auto', id: 'more-sessions', style: 'margin-inline-end:auto', text: t('book_more_times'), hidden: true });
        var main = h('section', { 'class': 'tile main-area', 'aria-labelledby': 's-title' }, [
            h('div', { 'class': 'toolbar' }, [h('h2', { 'class': 'h2', id: 's-title', text: t('book_choose_session') }), tzRow]),
            list,
            more,
            bar
        ]);
        lateSkeleton(list, '180px');
        reserve.addEventListener('click', function () { if (selected) startHold(ctx, selected); });
        setView('mid', h('div', { 'class': 'gbook' }, [pageSide(ctx), main]), page.name);
        var horizon = page.horizonEnd ? page.horizonEnd + 1000 : 0;
        var threshold = page.lastSeatsThreshold || 3;
        var count = 0;
        var next = now();
        var load = function (hops) {
            var from = next;
            var to = horizon ? Math.min(horizon, from + SLOT_WINDOW) : from + SLOT_WINDOW;
            more.disabled = true;
            fetchSlots(ctx)(from, to).then(function (data) {
                if (seq !== routeSeq) return;
                var reached = instant(data.to);
                next = reached && reached > from && reached < to ? reached : to;
                var at = now();
                var sessions = arr(data.slots).map(obj).map(function (o) {
                    return { start: instant(o.start), seats: o.seats == null ? null : num(o.seats) };
                }).filter(function (x) { return x.start && !(blocked[x.start] > at); }).concat(arr(data.fullSessions).map(function (o) {
                    return { start: instant(o), full: true };
                }).filter(function (x) { return x.start; })).sort(function (x, y) { return x.start - y.start; });
                if (!count) UI.clear(list);
                count += sessions.length;
                sessions.forEach(addSession);
                var open = !horizon || next < horizon;
                if (!sessions.length && open && hops < NEXT_SEARCH_WINDOWS) {
                    load(hops + 1);
                    return;
                }
                if (!count) list.appendChild(h('div', { 'class': 'empty' }, [h('span', { 'class': 'empty-icon' }, icon('calendar', 'lg')), h('h3', { text: t('book_no_sessions') })]));
                more.hidden = !count || !open;
                more.disabled = false;
            }, function (err) {
                if (seq !== routeSeq) return;
                if (count) { more.disabled = false; toast(t('common_err_server')); } else failure(err, pageCtx(ctx));
            });
        };
        more.addEventListener('click', function () { load(0); });
        load(0);
        function dayGroup(start) {
            var day = localDay(start);
            var key = dayKey(day);
            var g = days[key];
            if (g) {
                g.count++;
                relabel(g.countEl, tn('book_sessions_count', g.count));
                return g.body;
            }
            var countEl = h('span', { 'class': 'tiny dim-text', text: tn('book_sessions_count', 1) });
            var body = h('div', { 'class': 'col day-body' });
            var details = h('details', { 'class': 'day-group', 'data-day': key, open: dayCount < 2 }, [
                h('summary', {}, [h('span', { 'class': 'grow strong', text: longDate(dayNoon(day)) }), countEl, icon('down', 'sm chev')]),
                body
            ]);
            dayCount++;
            days[key] = { count: 1, countEl: countEl, body: body };
            list.appendChild(details);
            return body;
        }
        function addSession(x) {
            var range = timeRange(x.start, x.start + ctx.duration * 60000);
            if (x.full) {
                dayGroup(x.start).appendChild(h('div', { 'class': 'opt full', 'data-start': iso(x.start), 'aria-disabled': 'true' }, h('span', { 'class': 'row between', style: 'flex:1' }, [
                    h('span', { 'class': 'opt-title' }, [h('span', { 'class': 'sr-only', text: t('common_date_time', { date: longDate(x.start), time: range }) }), h('span', { 'aria-hidden': 'true', text: range })]),
                    h('span', { 'class': 'chip', text: t('book_session_full_label') })
                ])));
                return;
            }
            var input = h('input', { type: 'radio', name: 'sess', value: iso(x.start) });
            input.addEventListener('change', function () {
                selected = x.start;
                retargetHold(ctx, x.start);
                bar.hidden = false;
                relabel(reserveWhen, whenLong(x.start));
            });
            var known = x.seats != null && max;
            var taken = known ? Math.min(100, Math.round((max - x.seats) / max * 100)) : 0;
            dayGroup(x.start).appendChild(h('label', { 'class': 'opt', 'data-start': iso(x.start) }, [input, h('span', { 'class': 'col', style: 'flex:1;gap:.5rem' }, [
                h('span', { 'class': 'row between' }, [h('span', { 'class': 'opt-title' }, [h('span', { 'class': 'sr-only', text: t('common_date_time', { date: longDate(x.start), time: range }) }), h('span', { 'aria-hidden': 'true', text: range })]),
                    x.seats != null ? h('span', { 'class': 'chip' + (x.seats <= threshold ? ' warn' : ''), text: tn('book_seats_left', x.seats) }) : null]),
                known ? h('span', { 'class': 'seatbar' + (x.seats <= threshold ? ' low' : ''), 'aria-hidden': 'true' }, h('i', { style: 'width:' + taken + '%' })) : null
            ])]));
        }
    }

    function offeredFoot(once, reply) {
        if (!once && !reply) return null;
        var body = once && reply ? V.rich('common_two_sentences', { a: once, b: reply }) : once ? [once] : reply;
        return h('p', { 'class': 'tiny dim-text' }, once ? [icon('link', 'sm'), ' '].concat(body) : body);
    }

    function renderOffered(ctx) {
        var page = ctx.page;
        var seq = routeSeq;
        var lk = ctx.link;
        var host = hostFirstName(page, ctx.profile);
        ctx.duration = lk.duration || page.durations[0] || 30;
        var offered = lk.offeredTimes.slice().sort(function (a, b) { return a - b; });
        var selected = null;
        var group = h('div', { 'class': 'col', role: 'radiogroup', 'aria-labelledby': 'offered-title', id: 'offered' });
        lateSkeleton(group, '120px');
        var tzControl = zoneSelect(S.tz, function (tz) { S.tz = tz; renderOffered(ctx); });
        tzControl.className = 'row nowrap tiny dim-text';
        var note = h('textarea', { 'class': 'textarea', id: 'o-note', rows: '2', maxlength: String(page.limits.note) });
        var who = ctx.prefill.name || ctx.prefill.email;
        var confirm = h('button', { type: 'button', 'class': 'btn', id: 'offered-confirm', text: t('book_confirm_time'), disabled: true });
        setView('narrow', h('section', { 'class': 'tile col gap-lg', 'aria-labelledby': 'o-title' }, [
            hostBlock(page, ctx.profile),
            h('div', { 'class': 'col' }, [lk.recipientName ? h('span', { 'class': 'eyebrow', text: t('book_for', { name: lk.recipientName }) }) : null, h('h1', { 'class': 'page-title', id: 'o-title', text: page.name }),
                h('p', { 'class': 'lead', text: listUnit([durationText(ctx.duration)].concat(page.locations.length ? [listOr(page.locations.map(locationLabel))] : [])) })]),
            lk.message ? h('div', { 'class': 'policy', id: 'offered-message' }, [t('common_quoted', { text: lk.message }), h('br'), h('b', { text: host })]) : null,
            h('fieldset', { 'class': 'fieldset' }, [h('legend', { 'class': 'row between', style: 'width:100%' }, [h('span', { 'class': 'section-title', id: 'offered-title', text: t('book_pick_one') }), tzControl]), group]),
            who ? h('div', { 'class': 'facts boxed' }, h('div', { 'class': 'fact' }, [h('span', { 'class': 'fact-icon' }, icon('user')), h('div', {}, ctx.prefill.name && ctx.prefill.email ? V.rich('common_name_email', { name: h('b', { text: ctx.prefill.name }), email: ctx.prefill.email }) : [h('b', { text: ctx.prefill.name || '' }), ctx.prefill.email || ''])])) : null,
            page.form.allowNote ? field('o-note', t('book_note_for', { name: host }), note) : null,
            confirm,
            offeredFoot(lk.usesLeft === 1 ? t('book_offered_once') : '', ctx.profile.contactEmail ? V.rich('book_none_work_link', { link: h('a', { href: 'mailto:' + ctx.profile.contactEmail, text: t('book_reply_to', { name: host }) }) }) : null)
        ]), page.name);
        var to = offered[offered.length - 1] + 1000;
        var slots = fetchSlots(ctx);
        var open = {};
        var blocked = ctx.blocked || {};
        var loadOffered = function (from) {
            return slots(from, to).then(function (data) {
                var at = now();
                arr(data.slots).forEach(function (o) { var ms = instant(obj(o).start); if (ms && !(blocked[ms] > at)) open[ms] = true; });
                var reached = instant(data.to);
                var next = reached > from && reached < to ? offered.filter(function (x) { return x >= reached; })[0] : null;
                return next == null ? null : loadOffered(next);
            });
        };
        loadOffered(offered[0]).then(function () {
            if (seq !== routeSeq) return;
            UI.clear(group);
            offered.forEach(function (start) {
                var end = start + ctx.duration * 60000;
                if (!open[start]) {
                    group.appendChild(h('div', { 'class': 'opt', style: 'opacity:.6;cursor:default', 'data-start': iso(start) }, [h('span', { 'class': 'opt-icon' }, icon('x')), h('span', { 'class': 'col', style: 'gap:0;flex:1' }, [h('span', { 'class': 'opt-title', style: 'text-decoration:line-through', text: longDate(start) }), h('span', { 'class': 'opt-sub', text: t('book_no_longer_available') })])]));
                    return;
                }
                if (selected == null) selected = start;
                var input = h('input', { type: 'radio', name: 'offered', value: iso(start), checked: selected === start });
                input.addEventListener('change', function () { selected = start; });
                group.appendChild(h('label', { 'class': 'opt', 'data-start': iso(start) }, [input, h('span', { 'class': 'opt-icon' }, icon('calendar')), h('span', { 'class': 'col', style: 'gap:0;flex:1' }, [h('span', { 'class': 'opt-title', text: longDate(start) }), h('span', { 'class': 'opt-sub', text: timeRange(start, end) })])]));
            });
            confirm.disabled = selected == null;
        }, function (err) { if (seq === routeSeq) failure(err, pageCtx(ctx)); });
        confirm.addEventListener('click', function () {
            if (selected == null) return;
            confirm.disabled = true;
            var unsure = ctx.flow;
            if (unsure && unsure.unsure && unsure.requested === selected) {
                submitBooking(ctx, unsure, confirm, function (message) { confirm.disabled = false; toast(message); });
                return;
            }
            var flow = newFlow(ctx, selected, ctx.duration);
            flow.note = note.value;
            var previous = liveHold(ctx);
            ctx.flow = flow;
            holdRequest(ctx, flow, previous).then(function () {
                var loc = page.locations[0];
                var simple = page.locations.length <= 1 && !(loc && (loc.kind === 'attendeeAddress' || loc.kind === 'phoneHostCalls'));
                if (needsDetails(ctx) || !flow.name || !flow.email || !simple) {
                    flow.advanced = true;
                    renderDetails(ctx, flow, flow.name && flow.email ? 1 : 0);
                } else {
                    flow.location = loc && loc.key;
                    submitBooking(ctx, flow, confirm, function (message) { confirm.disabled = false; toast(message); });
                }
            }, function (err) {
                confirm.disabled = false;
                if (err.code === 'taken') { takenBack(ctx, selected, err); } else failure(err, pageCtx(ctx));
            });
        });
    }

    window.addEventListener('popstate', route);

    UI.pages.booking = function () {
        V.injectSprite();
        S.router = route;
        S.signIn = signInDialog;
        S.titleKey = 'book_title';
        S.focusHeading = false;
        parseRoute();
        Promise.all([UI.initLocale(), UI.completeSignIn()]).then(function (done) {
            renderChrome();
            route();
            if (done[1]) toast(t(done[1] === 'notAvailable' ? 'common_signin_unavailable' : 'common_signin_failed'));
        });
    };
})();
