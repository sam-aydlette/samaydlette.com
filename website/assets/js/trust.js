// Trust Center: how CR26 works (Part 1, the workshop figure in cr26-flow.js),
// then this system's evidence from the seat of an Authorizing Official, an
// assessor or the provider (Part 2). Every number, status and reason comes from
// the signed artifacts under /.well-known/: trust-center.json (built on every
// deploy by scripts/trust/build-trust-center.py, with the hand-written framing from
// data/trust-center-framing.json) and the reports it sits beside. Dates, ages
// and the streams that change between deploys are judged when the page is read.
// All data reaches the DOM through textContent, never as markup.

const ROOT = typeof document === 'undefined' ? null : document.querySelector('[data-trust-center]');

const ARTIFACTS = [
    ['trust-center.json', 'This page\u2019s data: checks, decision queue, policy catalog, decision record, framing'],
    ['trust-center-history.json', 'The status history behind the trends: one point per deploy'],
    ['boundary-map.json', 'The authorization boundary map'],
    ['reconcile-report.json', 'The reconciliation gate\u2019s report for this deploy'],
    ['ksi-signal.json', 'The canonical inventory and KSI results'],
    ['security-decision-record.json', 'Security Decision Record: how each rule and KSI is met'],
    ['certification-package-overview.json', 'Certification Package Overview'],
    ['ongoing-certification-report.json', 'Ongoing Certification Report'],
    ['vdr-report.json', 'Vulnerability Detection and Response report'],
    ['vdr-trend.json', 'The vulnerability trend'],
    ['vdr-detail-report.json', 'Vulnerability Detail Report (VER-RPT-VDT): findings not accepted'],
    ['vdr-accepted-vulnerabilities.json', 'Accepted Vulnerability Info (VER-RPT-AVI): accepted findings and why'],
    ['vdr-history.json', 'Historical vulnerability activity (VER-TFR-MRH)'],
    ['vdr-monthly.json', 'Monthly vulnerability activity report (VER-TFR-MHR); vdr-monthly.md is the readable copy'],
    ['ksi-signal-runtime.json', 'The daily runtime re-validation (KMS-signed; key in runtime-signing-pubkey.pem)'],
];

// ---------------------------------------------------------------------------
// Live re-checks. Three evidence streams change between deploys: the daily
// runtime signal, the nightly vulnerability refresh and the operator-run
// corroboration. The page re-reads them and judges them now, against the
// windows the deploy published. The runtime verdict is the signed one the
// emitter recorded (divergence.status); the page never recomputes it from
// validation results, which cannot tell a regression from a read error.

const HOUR = 3600 * 1000;

function ageHours(iso, now) {
    const t = Date.parse(iso);
    return Number.isNaN(t) ? null : Math.round(((now - t) / HOUR) * 10) / 10;
}

// How many KSIs the runtime emitter checked live, or null when the signal does
// not say. An older signal put its whole KSI count in ksis_compared, so that
// number alone is never used. Same test as live_checks in build-trust-center.py.
function liveChecks(div) {
    const { ksis_compared: checked, ksis_total: total, ksis_without_live_check: without } = div;
    if (!Number.isInteger(checked) || !Number.isInteger(total) || !Array.isArray(without)
        || checked + without.length !== total) return null;
    return { checked, total, without };
}

export function evaluateRuntime(signal, now, windowHours) {
    const div = signal?.divergence || {};
    const age = ageHours(signal?.emitted_at, now);
    const stale = age === null || age > windowHours;
    const known = liveChecks(div);
    const coverage = known ? `${known.checked} of ${known.total} KSIs checked live by a policy rule`
        : 'how many KSIs were checked live is unknown (this signal does not say)';
    const gap = known?.without.length ? ` No live check for ${known.without.length}: ${known.without.join(', ')}.` : '';
    const counts = `${coverage}, ${(div.regressions || []).length} regressed, ${(div.unassessed || []).length} not assessed (evaluator error)`;
    const ageText = age === null ? 'age unknown' : `${age} h old (window ${windowHours} h)`;
    return {
        status: div.status === 'converged' && !stale ? 'ok' : 'attention',
        detail: `${div.status || 'unknown'}: ${counts}; ${ageText}${stale ? ', past its freshness window' : ''}.${gap}`,
        as_of: signal?.emitted_at || null,
    };
}

export function evaluateCorroboration(report, now, windowHours) {
    const s = report?.summary || {};
    const age = ageHours(report?.checked_at, now);
    const days = age === null ? null : Math.round((age / 24) * 10) / 10;
    const parts = [`${s.agree ?? 0} of ${s.in_scope ?? 0} components agree`];
    if (s.tap_only) parts.push(`${s.tap_only} resource(s) only TAP sees`);
    if (s.map_only) parts.push(`${s.map_only} on the map that TAP did not observe`);
    if (s.tag_differences) parts.push(`${s.tag_differences} tag difference(s)`);
    if (s.relationships_tap_only) parts.push(`${s.relationships_tap_only} relationship(s) the map does not draw`);
    const windowDays = Math.round(windowHours / 24);
    const stale = days === null || days > windowDays;
    const differs = ['tap_only', 'map_only', 'tag_differences', 'relationships_tap_only'].some((k) => s[k]);
    return {
        status: stale || differs ? 'attention' : 'ok',
        detail: `${parts.join('; ')}${days === null ? '.' : `; checked ${days < 1 ? 'today' : `${days} days ago`} (window ${windowDays} days)${stale ? ', past its window' : ''}.`}`,
        as_of: report?.checked_at || null,
    };
}

export function evaluateNightly(beacon, now, windowHours) {
    const age = ageHours(beacon?.finished_at, now);
    const stale = age === null || age > windowHours;
    const result = beacon?.result || 'unknown';
    return {
        status: result === 'success' && !stale ? 'ok' : 'attention',
        detail: `Last nightly run: ${result}${age === null ? '' : `, ${age} h ago (window ${windowHours} h)`}${stale ? ', past its freshness window' : ''}.`,
        as_of: beacon?.finished_at || null,
    };
}

function el(tag, attrs = {}, ...children) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
        if (v === undefined || v === null || v === false) continue;
        if (k === 'class') e.className = v;
        else if (k === 'text') e.textContent = v;
        else e.setAttribute(k, v === true ? '' : v);
    }
    for (const c of children) {
        if (c === null || c === undefined || c === false) continue;
        e.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return e;
}

function slot(name) {
    return ROOT.querySelector(`[data-tc="${name}"]`);
}

function link(href, text) {
    // Only same-site paths and https URLs are ever rendered as links.
    if (typeof href !== 'string' || !(href.startsWith('/') || href.startsWith('https://'))) return document.createTextNode(text);
    return el('a', { href }, text);
}

// ---------------------------------------------------------------------------
// The live queue. The deploy builds the queue, but part of it is driven by
// dates and by evidence that changes between deploys. The page rebuilds that
// part now, from data the deploy published with it, so an empty queue is true
// on the day it is read.

const DATE_KINDS = ['decision_review_due', 'exception_expiring', 'decision_overdue'];
const RUNTIME_KINDS = ['runtime_diverged', 'runtime_unassessed', 'runtime_stale'];
const DAY = 24 * HOUR;

export function liveQueue(doc, now, live = {}) {
    const lq = doc.live_queue;
    const deployed = doc.decisions_pending || [];
    if (!lq || !lq.why_yours) return deployed; // published before the live queue existed
    const today = new Date(now).toISOString().slice(0, 10);
    const windows = doc.freshness_windows_hours || {};
    const rebuilt = new Set([...DATE_KINDS, 'vulnerability_evidence_stale', ...(live.runtime ? RUNTIME_KINDS : [])]);
    const out = deployed.filter((d) => !rebuilt.has(d.kind));
    const item = (kind, id, title, extra = {}) => ({ kind, id, title, why_yours: lq.why_yours[kind], since: null, due: null, refs: [], ...extra });

    for (const p of lq.decision_due || []) {
        if (p.due < today) out.push(item('decision_overdue', p.id, p.title, { due: p.due, refs: ['data/system/decisions.json'] }));
    }
    for (const e of doc.decision_log || []) {
        if (!e.review_by) continue;
        if (e.kind === 'policy_exception') {
            // An exception's review date is its expiry.
            const daysLeft = (Date.parse(e.review_by) - Date.parse(today)) / DAY;
            if (daysLeft <= (lq.exception_warning_days ?? 30)) {
                out.push(item('exception_expiring', e.id, `Policy exception ${e.subject}`, { due: e.review_by, refs: e.ticket ? [e.ticket] : [] }));
            }
        } else if (e.review_by <= today) {
            out.push(item('decision_review_due', e.id, `Review due: ${e.subject}`, { due: e.review_by, refs: [e.source] }));
        }
    }
    if (live.runtime) {
        const div = live.runtime.divergence || {};
        const since = live.runtime.emitted_at || null;
        for (const r of div.regressions || []) {
            out.push(item('runtime_diverged', r.ksi_id, `${r.ksi_id} did not fail at deploy but fails at runtime`, { since, refs: ['/.well-known/ksi-signal-runtime.json'] }));
        }
        const unassessed = (div.unassessed || []).map((u) => u.ksi_id);
        if (unassessed.length) {
            out.push(item('runtime_unassessed', 'runtime-unassessed', `${unassessed.length} KSI(s) not assessed at runtime: ${unassessed.join(', ')}`, { since, refs: ['/.well-known/ksi-signal-runtime.json'] }));
        }
        const age = ageHours(since, now);
        if (age === null || age > (windows.runtime || 26)) {
            out.push(item('runtime_stale', 'runtime-stale', 'The runtime signal is past its freshness window', { since }));
        }
    }
    if (live.vdrReport) {
        // The vulnerability evidence itself, not the job that refreshes it: a
        // failed nightly matters to an AO once the published evidence is stale.
        const age = ageHours(live.vdrReport.emitted_at, now);
        if (age === null || age > (windows.vulnerability_scan || 24)) {
            out.push(item('vulnerability_evidence_stale', 'vdr-stale', 'The published vulnerability evidence is past its freshness window',
                { since: live.vdrReport.emitted_at || null, refs: ['/.well-known/vdr-report.json'] }));
        }
    }
    return out;
}

function getJson(url) {
    return fetch(url, { credentials: 'same-origin', cache: 'no-cache' })
        .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))));
}

// How decisions are made here: the policy catalog, folded under "Why believe it?".
function renderPolicy(doc) {
    const c = doc.policy_catalog || {};
    const host = slot('policy');
    const card = (title, about, count, body) => el('details', { class: 'tc-policy-card' },
        el('summary', {}, el('span', { class: 'tc-policy-title' }, el('span', { class: 'tc-caret', 'aria-hidden': 'true' }), title), el('span', { class: 'tc-policy-count', text: count }), el('span', { class: 'tc-policy-about', text: about })),
        body);

    const rules = c.immutable?.rules || [];
    host.append(card('Immutable rules', c.immutable?.about, `${rules.length} rules`,
        el('ul', {}, ...rules.map((r) => el('li', {}, el('code', { text: r.id }), ` ${r.title} `, el('span', { class: 'tc-muted', text: `(${(r.severity || '').toLowerCase()}; ${(r.ksi_ids || []).join(', ')})` }))))));

    const th = c.thresholds?.items || [];
    host.append(card('Thresholds', c.thresholds?.about, `${th.length} thresholds`,
        el('dl', { class: 'tc-kv' }, ...th.map((t) => el('div', {}, el('dt', { text: t.name }), el('dd', {}, t.value, ' ', el('span', { class: 'tc-muted' }, '(', el('code', { text: t.source }), ')')))))));

    const regs = c.precedent?.registers || [];
    host.append(card('Precedent', c.precedent?.about, `${regs.reduce((n, r) => n + (r.entries || 0), 0)} register entries`,
        el('ul', {}, ...regs.map((r) => el('li', {}, `${r.name}: ${r.entries} `, el('span', { class: 'tc-muted' }, '(', el('code', { text: r.source }), ')'))))));

    const gates = c.escalation?.gates || [];
    host.append(card('Escalation points', c.escalation?.about, `${gates.length} gates`,
        el('ul', {}, ...gates.map((g) => el('li', {}, el('strong', { text: g.name }), `: stops ${g.stops}; decided by ${g.decided_by}.`)))));
}

// ---------------------------------------------------------------------------
// Pure functions the page is built from (exported so tests run them in node).

const PAIN = ['N5', 'N4', 'N3', 'N2', 'N1', 'N0'];
const RULE_STATUSES = ['Implemented', 'Partially Implemented', 'Not Demonstrated', 'Impractical', 'Not Applicable'];

// The trend series, from the trust center's status history and the VDR trend.
// Each point is [date, value] or, for the invariants, [date, held, total].
export function trendSeries(history, vdrTrend) {
    const pts = (history?.points || []).filter((p) => p && p.date);
    const num = (v) => typeof v === 'number' && Number.isFinite(v);
    return {
        ksis: pts.filter((p) => num(p.ksis?.Implemented)).map((p) => [p.date, p.ksis.Implemented]),
        rules: pts.filter((p) => num(p.rules?.Implemented)).map((p) => [p.date, p.rules.Implemented]),
        inventory: pts.filter((p) => num(p.components)).map((p) => [p.date, p.components]),
        drift: pts.filter((p) => num(p.invariants) && num(p.invariants_held)).map((p) => [p.date, p.invariants_held, p.invariants]),
        validations: pts.filter((p) => num(p.validations)).map((p) => [p.date, p.validations]),
        escalation: pts.filter((p) => num(p.escalation_rate)).map((p) => [p.date, Math.round(p.escalation_rate * 1000) / 10]),
        accepted: (vdrTrend?.points || []).filter((p) => p && num(p.risk_accepted)).map((p) => [p.date, p.risk_accepted]),
    };
}

// Whether a series moved the way its trend says is better, since a date.
export function trendVerdict(better, pts, since) {
    const last = pts[pts.length - 1];
    const base = [...pts].reverse().find((p) => p[0] <= since) || pts[0];
    if (better === 'none') return { cls: 'flat', icon: '–', text: 'No better direction', base };
    if (better === 'all') {
        return last[1] === last[2] ? { cls: 'good', icon: '✓', text: 'On target', base }
            : { cls: 'bad', icon: '✗', text: `${last[2] - last[1]} failing`, base };
    }
    const d = last[1] - base[1];
    if (!d) return { cls: 'flat', icon: '–', text: 'No change', base };
    const good = (d > 0) === (better === 'up');
    return { cls: good ? 'good' : 'bad', icon: d > 0 ? '▲' : '▼', text: good ? 'Improving' : 'Worsening', base };
}

// Status changes between consecutive days of the history.
export function statusChanges(history) {
    const pts = (history?.points || []).filter((p) => p && p.date);
    const out = [];
    for (let i = 1; i < pts.length; i++) {
        const a = pts[i - 1], b = pts[i];
        for (const key of ['rules', 'ksis']) {
            if (!a[key] || !b[key]) continue;
            // A change of vocabulary (pass/fail to the statuses) is not a status change.
            const known = (m) => Object.keys(m).every((s) => RULE_STATUSES.includes(s));
            if (!known(a[key]) || !known(b[key])) continue;
            const ch = Object.keys({ ...a[key], ...b[key] }).filter((s) => (a[key][s] || 0) !== (b[key][s] || 0))
                .map((s) => `${s} ${a[key][s] || 0} → ${b[key][s] || 0}`);
            if (ch.length) out.push({ date: b.date, what: key === 'rules' ? 'CR26 rules' : 'KSIs', change: ch.join(', ') });
        }
    }
    return out;
}

// ---------------------------------------------------------------------------
// The page.

const DAYMS = 864e5;
const isoDay = (t) => new Date(t).toISOString().slice(0, 10);
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
const fmtAge = (hrs) => (hrs < 48 ? `${hrs.toFixed(1)} h` : `${Math.round(hrs / 24)} days`);
const day = (at) => String(at || '').slice(0, 10);

function render(doc, live) {
    const NOW = Date.now();
    const F = doc.framing;
    const vdr = live.vdrReport || { findings: [], summary: {}, risk_accepted: [] };
    const bmap = live.boundaryMap || { groups: [], nodes: [] };
    const nodes = Object.fromEntries((bmap.nodes || []).map((n) => [n.id, n]));
    const groupOf = (f) => (f.component_id && nodes[f.component_id] ? nodes[f.component_id].group : null);
    const findings = vdr.findings || [];
    const unresolved = findings.filter((f) => !groupOf(f));
    const apps = doc.apps || [];
    const appName = (a) => (a.id === 'shared' ? 'Shared factory' : a.component);
    const ownerless = apps.filter((a) => !a.owner_role);
    const frr = Object.fromEntries(((live.sdr || {}).fedRampRequirements || []).map((r) => [r.frrID, r]));
    const agencies = (live.ocr?.activeAgencies || []).length;
    const assessment = live.cpo?.independent_assessment || null;
    const windows = doc.freshness_config?.windows_hours || {};
    const liveWin = doc.freshness_windows_hours || {};

    // The picture, with the three streams that change between deploys judged now.
    const picture = (doc.picture || []).map((p) => {
        const evaluate = { runtime: [live.runtime, evaluateRuntime], vulnerability_scan: [live.beacon, evaluateNightly], corroboration: [live.corroboration, evaluateCorroboration] }[p.id];
        return evaluate && evaluate[0] && liveWin[p.id] ? { ...p, ...evaluate[1](evaluate[0], NOW, liveWin[p.id]) } : p;
    });
    const winOf = (p) => liveWin[p.id] || windows[(p.source || '').replace(/^\//, '')] || null;
    const pic = Object.fromEntries(picture.map((p) => [p.id, p]));
    const hoursSince = (at) => (NOW - Date.parse(at)) / 36e5;
    const pending = liveQueue(doc, NOW, { runtime: live.runtime, vdrReport: live.vdrReport });

    const rchip = (id) => {
        const r = frr[id];
        const status = r?.statusDetail?.status;
        const text = (r?.frrImplementation || [])[0] || '';
        const reason = status === 'Impractical' ? (text.match(/^Impractical \(([^)]+)\)/) || [])[1] : null;
        return el('span', { class: `rchip ${status ? status.replace(/ /g, '-') : ''}`, title: text || null },
            `${id}: ${status ? status + (reason ? ` (${reason})` : '') : 'not a provider rule here'}`);
    };

    // Lede: facts from the OCR and CPO.
    slot('lede').textContent = `Agencies using it: ${agencies}.` + (assessment ? ` Independent assessment: ${assessment.split('. ')[0].replace(/\.$/, '')}.` : '');

    // Attention rules: each item names the seats it matters to.
    const accepted = [...findings.filter((f) => f.final_disposition === 'risk-accepted'), ...(vdr.risk_accepted || [])];
    const attention = [];
    if (vdr.summary?.kev) attention.push({ seats: ['ao', 'pr', 'as'], t: `${plural(vdr.summary.kev, 'known exploited vulnerability')} in the offering.` });
    for (const p of pending) {
        if (p.kind === 'decision_overdue') attention.push({ seats: ['ao', 'pr'], t: `${p.id} is overdue and needs a decision: ${p.title}.` });
        else if (p.kind !== 'scn_unverified') attention.push({ seats: ['ao', 'pr'], t: `${p.title}.` });
    }
    const scn = pending.filter((p) => p.kind === 'scn_unverified');
    if (scn.length) attention.push({ seats: ['pr'], t: `${plural(scn.length, 'significant change')} not yet verified: ${scn.map((x) => x.id).join(', ')}.` });
    for (const x of doc.posture?.regressions?.items || []) attention.push({ seats: ['ao', 'as', 'pr'], t: `${x.id} got worse since the last deploy: ${x.from} to ${x.to}.` });
    for (const p of picture) {
        const w = winOf(p);
        if (!w || !p.as_of) continue;
        const a = hoursSince(p.as_of);
        if (a > w) attention.push({ seats: ['as', 'pr', 'ao'], t: `${p.label} is stale: ${fmtAge(a)} old, window ${fmtAge(w)}.` });
        else if (a > 0.8 * w) attention.push({ seats: ['as', 'pr'], t: `${p.label} is ${fmtAge(a)} into a ${fmtAge(w)} window. It lapses on ${isoDay(Date.parse(p.as_of) + w * 36e5)}.` });
    }
    if (!vdr.summary?.kev && live.vdrReport) {
        const dec = accepted.filter((f) => f.decision_id).length;
        attention.push({ seats: ['ao'], t: `0 known exploited vulnerabilities. ${accepted.length} risks accepted (${(vdr.risk_accepted || []).length} of them suppressed scanner checks), ${dec === accepted.length ? 'each' : `${dec} of them`} with a decision record.${doc.decision_log_note ? ` ${doc.decision_log_note}` : ''}` });
    }
    if (unresolved.length) attention.push({ seats: ['pr'], t: `${plural(unresolved.length, 'finding')} aren’t tied to any component, so no agency can trace them.` });
    for (const a of ownerless) attention.push({ seats: ['pr', 'ao'], t: `The ${appName(a).toLowerCase()} has no owner role recorded.` });
    if (assessment) attention.push({ seats: ['as'], t: assessment });

    // ---- Q1: what's true now ----
    const R = doc.posture?.rules || {}, rb = R.by_status || {};
    const total = Object.values(rb).reduce((a, b) => a + b, 0);
    const counts = slot('counts');
    for (const s of RULE_STATUSES) {
        const d = el('div', {}, el('span', { class: 'n', text: String(rb[s] ?? 0) }), el('span', { class: 'k', text: s }), el('span', { class: 'd', text: F.statuses[s] }));
        if (s === 'Impractical' && R.impractical_reasons) {
            d.append(el('span', { class: 'why' }, ...Object.entries(R.impractical_reasons).sort((a, b) => b[1] - a[1]).map(([k, v]) => el('span', { text: `${k} ${v}` }))));
        }
        counts.append(d);
    }
    for (const p of picture) {
        const w = winOf(p);
        if (!w || !p.as_of) continue;
        const a = hoursSince(p.as_of), pct = Math.min(100, (100 * a) / w);
        const bar = el('span', { class: 'bar' }), i = el('i', { class: pct > 80 ? 'warn' : null });
        i.style.width = `${pct}%`;
        bar.append(i);
        slot('fresh').append(el('li', {}, el('span', { text: p.label }), el('span', { class: 'age', text: `${fmtAge(a)} old, window ${fmtAge(w)}${a > w ? ' · stale' : ''}` }), bar));
    }

    const TODAY = isoDay(NOW);
    let SINCE = isoDay(NOW - 30 * DAYMS);
    const cat = doc.ksi_catalog || {};
    const persistent = Object.values(cat).filter((k) => k.persistent).length;
    slot('trend-intro').textContent = `${persistent} of ${Object.keys(cat).length} KSIs say “persistently”. Each chart names the KSI it shows.`;
    const series = trendSeries(live.history, live.vdrTrend);
    const K = doc.posture?.ksis || {};
    const SUB = {
        ksis: () => `of ${K.total} (${Object.entries(K.by_status || {}).filter(([k]) => k !== 'Implemented').map(([k, v]) => `${v} ${k}`).join(', ')})`,
        rules: () => `of ${total}`,
        drift: () => `of ${series.drift[series.drift.length - 1][2]} invariants checked`,
    };
    const BETTER = { up: 'Better is higher', down: 'Better is lower', all: 'Target: every invariant holds' };

    function chart(title, pts, unit, from) {
        const W = 300, H = 90, P = 4, t0 = Date.parse(pts[0][0]), t1 = Date.parse(pts[pts.length - 1][0]) || t0 + 1;
        const vs = pts.map((p) => p[1]), lo = Math.min(0, ...vs), hi = Math.max(...vs) || 1;
        const x = (d) => P + (W - 2 * P) * ((Date.parse(d) - t0) / ((t1 - t0) || 1));
        const y = (v) => H - P - (H - 2 * P) * ((v - lo) / ((hi - lo) || 1));
        const NS = 'http://www.w3.org/2000/svg';
        const sv = (n, a) => { const e = document.createElementNS(NS, n); for (const k in a) e.setAttribute(k, a[k]); return e; };
        const svg = sv('svg', { viewBox: `0 -2 ${W} ${H + 18}`, role: 'img' });
        let d = '';
        pts.forEach((p, i) => { d += (i ? `H${x(p[0]).toFixed(1)}V` : `M${x(p[0]).toFixed(1)},`) + y(p[1]).toFixed(1); });
        const wx = Math.max(P, x(from));
        svg.append(sv('rect', { x: wx, y: 0, width: Math.max(0, W - P - wx), height: H - P, class: 'win' }));
        svg.append(sv('path', { d: `${d}V${H - P}H${x(pts[0][0])}Z`, class: 'ar' }), sv('line', { x1: P, x2: W - P, y1: H - P, y2: H - P, class: 'ax' }), sv('path', { d, class: 'ln' }));
        const last = pts[pts.length - 1];
        svg.append(sv('circle', { cx: x(last[0]), cy: y(last[1]), r: 4, class: 'end' }));
        for (const [px, anchor] of [[pts[0][0], 'start'], [last[0], 'end']]) {
            const t = sv('text', { x: x(px), y: H + 14, class: 'tk', 'text-anchor': anchor });
            t.textContent = px.slice(5);
            svg.append(t);
        }
        const hov = sv('line', { y1: 0, y2: H - P, class: 'hov', visibility: 'hidden' });
        svg.append(hov);
        const tip = el('div', { class: 'tip', text: ' ' });
        svg.addEventListener('pointermove', (e) => {
            const r = svg.getBoundingClientRect(), mx = ((e.clientX - r.left) / r.width) * W;
            let best = pts[0];
            for (const p of pts) if (Math.abs(x(p[0]) - mx) < Math.abs(x(best[0]) - mx)) best = p;
            hov.setAttribute('x1', x(best[0])); hov.setAttribute('x2', x(best[0])); hov.setAttribute('visibility', 'visible');
            tip.textContent = `${best[0]}: ${best[1]}${unit}`;
        });
        svg.addEventListener('pointerleave', () => { hov.setAttribute('visibility', 'hidden'); tip.textContent = ' '; });
        svg.setAttribute('aria-label', `${title}: ${pts.length} points from ${pts[0][0]} to ${last[0]}, from ${pts[0][1]}${unit} to ${last[1]}${unit}`);
        return [svg, tip];
    }
    function drawTrends() {
        const host = slot('trends');
        host.replaceChildren();
        slot('trend-since').textContent = SINCE;
        for (const t of F.trends) {
            const pts = series[t.id];
            if (!pts || pts.length < 2) continue;
            const last = pts[pts.length - 1], v = trendVerdict(t.better, pts, SINCE), b = v.base;
            const sub = (SUB[t.id] ? SUB[t.id]() : t.caption || '')
                + (t.better === 'all' ? '' : ` · ${b[0] > SINCE ? 'first recorded' : 'was'} ${b[1]}${t.unit} on ${b[0]}`);
            const card = el('div', { class: 'trend' },
                el('div', { class: 'thead' }, el('h4', { text: t.title }), el('span', { class: `verdict ${v.cls}`, text: `${v.icon} ${v.text}` })),
                el('span', { class: 'better', text: t.why || BETTER[t.better] }),
                el('span', { class: 'now', text: `${last[1]}${t.unit}` }),
                el('span', { class: 'delta', text: sub }),
                ...chart(t.title, pts, t.unit, SINCE));
            if (t.ksis.length) {
                const ev = el('div', { class: 'ev' });
                t.ksis.forEach((k, i) => ev.append(i ? '; ' : '', el('b', { text: k, title: cat[k]?.statement || null }), ` ${cat[k]?.name || ''}`));
                card.append(ev);
            }
            host.append(card);
        }
    }

    // ---- Q2: what changed ----
    const opts = doc.live_queue?.options || {};
    const feed = [];
    for (const d of doc.decision_log || []) {
        feed.push({ dt: d.decided_on || '', id: d.kind === 'policy_exception' ? d.id.split(':')[0] : d.id, kind: d.kind === 'significant_change' ? 'scn' : 'decision', what: d.subject || '', tag: d.decision || '',
            more: [d.reasoning, `Decided by ${d.decided_by || 'not recorded'}, on ${d.decided_on || 'not recorded'}` + (d.kind === 'significant_change' ? `; ${d.verified ? 'verified' : 'verification pending'}.` : `; review by ${d.review_by || 'not recorded'}.`)] });
    }
    for (const p of pending) {
        feed.push({ dt: p.due && p.due < TODAY ? 'overdue' : 'open', id: p.id, kind: 'waiting', what: p.title, tag: 'needs a person', attn: true,
            more: [`Why it needs a person: ${p.why_yours}`, ...((opts[p.kind] || []).length ? [`Options: ${opts[p.kind].join('; ')}.`] : [])] });
    }
    for (const c of statusChanges(live.history)) feed.push({ dt: c.date, id: c.what, kind: 'status', what: c.change, tag: 'status change' });
    const ocr = live.ocr || {};
    if (ocr.next_quarterly_review_date) {
        feed.push({ dt: ocr.next_quarterly_review_date, id: 'Quarterly review', kind: 'quarterly', what: `Next quarterly review. Last held: ${ocr.last_quarterly_review_date || 'none recorded'}.`, tag: 'scheduled' });
    }
    feed.sort((a, b) => (/^\d/.test(b.dt) ? b.dt : '9').localeCompare(/^\d/.test(a.dt) ? a.dt : '9'));
    const inWindow = (it) => !/^\d/.test(it.dt) || it.dt > TODAY || it.dt >= SINCE;
    const KINDS = [['all', 'all'], ['status', 'status changes'], ['decision', 'decisions'], ['scn', 'significant changes'], ['waiting', 'waiting on a decision'], ['quarterly', 'quarterly reviews']];
    let feedAll = false, feedF = 'all';
    const ffilt = slot('ffilt'), feedEl = slot('feed');
    function drawFeed(f) {
        feedF = f;
        feedEl.replaceChildren();
        ROOT.querySelector('.feedmore')?.remove();
        const win = feed.filter(inWindow), items = win.filter((it) => f === 'all' || f === it.kind), shown = feedAll ? items : items.slice(0, 10);
        for (const b of ffilt.querySelectorAll('button')) b.textContent = b.dataset.label + (b.dataset.f === 'all' ? '' : ` ${win.filter((x) => x.kind === b.dataset.f).length}`);
        const dated = win.filter((it) => /^\d/.test(it.dt) && it.dt <= TODAY).length;
        slot('since-note').textContent = `${plural(dated, 'change')} since ${SINCE}, plus items still open or scheduled.`;
        for (const it of shown) {
            const li = el('li', {}, el('span', { class: 'dt', text: it.dt }), el('span', { class: 'id', text: it.id }), el('span', { class: 'what', text: it.what }),
                el('span', { class: 'tag' }, it.tag ? el('span', { class: `tc-chip ${it.attn ? 'tc-attention' : 'tc-not_observed'}`, text: it.tag }) : null));
            const more = (it.more || []).filter(Boolean);
            if (more.length) li.append(el('details', {}, el('summary', { text: 'Details' }), ...more.map((m) => el('p', { text: m }))));
            feedEl.append(li);
        }
        if (items.length > shown.length) {
            const btn = el('button', { type: 'button', class: 'copy feedmore', text: `Show all ${items.length}` });
            btn.addEventListener('click', () => { feedAll = true; drawFeed(feedF); });
            feedEl.after(btn);
        }
    }
    for (const [k, label] of KINDS) {
        const b = el('button', { type: 'button', 'data-f': k, 'data-label': label, 'aria-pressed': String(k === 'all'), text: label });
        b.addEventListener('click', () => { for (const x of ffilt.querySelectorAll('button')) x.setAttribute('aria-pressed', String(x === b)); drawFeed(k); });
        ffilt.append(b);
    }

    // The one "since" date for all of Part 2. Nothing is stored.
    const sinceBtns = [...ROOT.querySelectorAll('.since button')];
    const sinceDate = ROOT.querySelector('#since-date');
    const setSince = (d, btn) => {
        SINCE = d;
        sinceDate.value = d;
        for (const b of sinceBtns) b.setAttribute('aria-pressed', String(b === btn));
        drawFeed(feedF);
        drawTrends();
    };
    for (const b of sinceBtns) b.addEventListener('click', () => setSince(isoDay(NOW - Number(b.dataset.days) * DAYMS), b));
    sinceDate.max = TODAY;
    sinceDate.value = SINCE;
    sinceDate.addEventListener('change', () => { if (sinceDate.value) setSince(sinceDate.value, null); });
    drawTrends();
    drawFeed('all');

    // ---- Q3: am I affected ----
    // An unrated finding (a false positive) ranks after every rated one.
    const rank = (f) => (f.is_kev ? 0 : 10) + (PAIN.includes(f.pain) ? PAIN.indexOf(f.pain) : PAIN.length);
    let appLabel = 'Whole offering', seatLabel = '';
    function drawApp(appId) {
        const app = apps.find((a) => a.id === appId);
        const groups = app ? app.groups : null;
        const inScope = findings.filter((f) => !groups || groups.includes(groupOf(f)));
        const kev = inScope.filter((f) => f.is_kev).length;
        const scope = app ? (app.id === 'shared' ? 'the shared factory' : app.component) : 'this offering';
        const kn = slot('kev-n');
        kn.textContent = String(kev);
        kn.className = `big${kev ? ' bad' : ''}`;
        slot('kev-h').textContent = `Known exploited vulnerabilities in ${scope}`;
        const pick = inScope.filter(groupOf).sort((a, b) => rank(a) - rank(b) || String(a.first_detected).localeCompare(String(b.first_detected)))[0];
        const owning = pick ? apps.find((a) => a.groups.includes(groupOf(pick))) : null;
        const svc = pick ? (owning?.services || []).find((s) => s.group === groupOf(pick)) : null;
        const sys = doc.system || {};
        const hops = [
            ['Agency', 'You', agencies ? `${plural(agencies, 'agency')} use it` : 'no agency uses it'],
            ['Offering', String(sys.id || '').split(':').pop(), `${sys.impact_level || 'unknown'}, Class C`],
            ['Feature', owning ? appName(owning) : '—', owning ? (owning.id === 'shared' ? 'the parts every app uses' : 'from the offering\'s service list') : ''],
            svc ? ['Services', svc.label, 'its boundary group'] : ['Services', pick ? 'not recorded' : '—', pick ? 'no boundary group' : '', !!pick],
            ['Component', pick ? nodes[pick.component_id].name : '—', pick ? `${groupOf(pick)} group` : ''],
            ['Owner', owning?.owner_role || 'not recorded', owning?.owner_role ? 'a role; one person holds them all' : 'no role recorded', !!owning && !owning.owner_role],
            ['Finding', pick ? pick.title : 'none in scope', pick ? `impact ${pick.pain || 'not rated'} of N1–N5${pick.is_kev ? ', KEV' : ''}, ${pick.final_disposition || 'undecided'}${pick.decision_id ? ` (${pick.decision_id})` : ''}` : ''],
        ];
        slot('walk').replaceChildren(...hops.map(([k, v, s, miss], i) => el('li', { class: miss ? 'miss' : null },
            el('span', { class: 'k', text: `${i + 1} · ${k}` }), el('span', { class: 'v', text: v }), el('span', { class: 's', text: s }),
            F.hops[i] ? el('span', { class: 'hop', text: F.hops[i] }) : null)));
        const nc = {}, fc = {};
        for (const n of bmap.nodes || []) nc[n.group] = (nc[n.group] || 0) + 1;
        for (const f of findings) { const g = groupOf(f); if (g) fc[g] = (fc[g] || 0) + 1; }
        slot('zones').replaceChildren(...[['system', 'Inside the boundary'], ['external', 'External services in the boundary']].map(([z, label]) => el('div', { class: 'zone' },
            el('span', { class: 'lab', text: label }),
            ...(bmap.groups || []).filter((g) => g.zone === z).map((g) => el('div', { class: `g${!groups || groups.includes(g.key) ? ' on' : ''}` }, g.label,
                el('small', { text: `${plural(nc[g.key] || 0, 'component')} · ${plural(fc[g.key] || 0, 'finding')}` }))))));
    }
    const appHost = slot('apps');
    for (const [id, label] of [[null, 'Whole offering'], ...apps.map((a) => [a.id, appName(a).replace(/ (static website|Mirror application)$/, '')])]) {
        const b = el('button', { type: 'button', 'aria-pressed': String(id === null), text: label });
        b.addEventListener('click', () => { for (const x of appHost.querySelectorAll('button')) x.setAttribute('aria-pressed', String(x === b)); appLabel = label; drawApp(id); tagScope(); });
        appHost.append(b);
    }
    drawApp(null);

    // ---- Q4: why believe it ----
    const box = (title, sub, rows) => el('div', {}, el('h3', { text: title }), el('p', { class: 'tc-muted', text: sub }),
        el('ul', {}, ...rows.map(([r, t]) => el('li', {}, el('span', { class: `r ${r[0]}`, text: r }), t))));
    const checks = slot('checks');
    const tapChecks = Object.entries(live.corroboration?.checks || {});
    checks.append(tapChecks.length
        ? box('TAP corroboration', `The outside rebuild of the boundary, ${day(live.corroboration.checked_at)}.`, tapChecks.map(([k, v]) => [v.status === 'agrees' ? 'pass' : v.status === 'not checked' || v.status === 'not_checked' ? 'n/c' : 'fail', k.replace(/_/g, ' ')]))
        : box('TAP corroboration', 'The outside rebuild of the boundary.', [['n/a', 'No published corroboration.']]));
    checks.append(box('The pipeline’s own gates', `Last deploy, ${day(doc.generated_at)}.`, ['reconciliation', 'conformance', 'trust_root', 'boundary'].filter((id) => pic[id])
        .map((id) => [pic[id].status === 'ok' ? 'pass' : 'attn', String(pic[id].detail).split('.')[0]])));
    if (pic.runtime) {
        checks.append(box('Daily re-check of the live system', 'The deployed policy rules, run again on live settings.',
            [[pic.runtime.status === 'ok' ? 'pass' : 'attn', pic.runtime.detail]]));
    }
    renderPolicy(doc);
    for (const [file, what] of ARTIFACTS) slot('artifacts').append(el('li', {}, link(`/.well-known/${file}`, file), ` — ${what}`));
    // Ask your own AI: the URL of the package's plain-text map, from this page's
    // own origin, and the seat's example questions from the framing register.
    const A = F.ask;
    const askUrl = `${location.origin}/.well-known/llms.txt`;
    const askQ = el('code', { id: 'askq' });
    const askH = el('strong');
    slot('ask').replaceChildren(el('h3', { text: A.title }), el('p', { text: A.text }),
        el('div', { class: 'cmdbar' }, el('strong', { text: 'The URL to give it' }), el('button', { type: 'button', class: 'copy', 'data-for': 'askurl', text: 'Copy' })),
        el('pre', { class: 'tc-code wrap' }, el('code', { id: 'askurl', text: askUrl })),
        el('div', { class: 'cmdbar' }, askH, el('button', { type: 'button', class: 'copy', 'data-for': 'askq', text: 'Copy' })),
        el('pre', { class: 'tc-code wrap' }, askQ),
        el('p', { class: 'tc-muted', text: A.reach }), el('p', { class: 'tc-muted', text: A.caution }));
    const drawAsk = (s) => {
        askH.textContent = `Example questions from the ${F.seats[s].label} seat`;
        askQ.textContent = A.questions[s].map((q) => A.prompt.replace('{url}', askUrl).replace('{question}', q)).join('\n\n');
    };
    for (const b of ROOT.querySelectorAll('.copy[data-for]')) {
        b.addEventListener('click', () => {
            const code = ROOT.querySelector(`#${b.dataset.for}`);
            navigator.clipboard?.writeText(code.textContent).then(() => { b.textContent = 'Copied'; setTimeout(() => { b.textContent = 'Copy'; }, 1500); }, () => {});
        });
    }

    // ---- frames and seats ----
    for (const host of ROOT.querySelectorAll('[data-frame]')) {
        const fr = F.frames[host.dataset.frame];
        host.replaceChildren(el('span', { class: 'cr26-k', text: 'What CR26 asks' }), `${fr.text} `);
        if (fr.rules.length) host.append(el('span', { class: 'rules' }, ...fr.rules.map(rchip)));
    }
    const sections = slot('sections');
    function tagScope() {
        for (const sec of sections.querySelectorAll(':scope > section')) {
            const h2 = sec.querySelector('h2');
            let t = h2.querySelector('.scope-tag');
            if (!t) { t = el('span', { class: 'scope-tag' }); h2.append(t); }
            t.textContent = `${seatLabel} · ${appLabel}`;
        }
    }
    const hdr = document.querySelector('.site-header');
    const setH = () => document.documentElement.style.setProperty('--hdr', `${hdr ? hdr.offsetHeight : 0}px`);
    setH();
    if (hdr && window.ResizeObserver) new ResizeObserver(setH).observe(hdr);
    const seatHost = slot('seats');
    function setSeat(s) {
        const S = F.seats[s];
        slot('seatq').textContent = S.question;
        slot('seatnotes').replaceChildren(...attention.filter((a) => a.seats.includes(s)).slice(0, 3).map((a) => el('li', { text: a.t })));
        S.order.forEach((id, i) => { const sec = ROOT.querySelector(`#${id}`); sec.querySelector('.tc-num').textContent = String(i + 1); sections.append(sec); });
        for (const b of seatHost.querySelectorAll('button')) b.setAttribute('aria-pressed', String(b.dataset.seat === s));
        seatLabel = S.label;
        drawAsk(s);
        tagScope();
        try { history.replaceState(null, '', `#${s}`); } catch (e) { /* a sandboxed frame may refuse */ }
    }
    for (const [k, S] of Object.entries(F.seats)) {
        const b = el('button', { type: 'button', 'data-seat': k, 'aria-pressed': 'false', text: S.label });
        b.addEventListener('click', () => setSeat(k));
        seatHost.append(b);
    }
    const hs = location.hash.slice(1);
    setSeat(F.seats[hs] ? hs : 'ao');
}


if (ROOT) {
    const status = slot('status');
    const settled = (pr) => pr.then((v) => v, () => null); // an unreadable source shows as missing, never as passing
    const W = '/.well-known/';
    getJson(ROOT.dataset.trustCenter)
        .then((doc) => {
            if (doc.schema !== 'trust-center/1') throw new Error(`unexpected schema ${doc.schema}`);
            if (!doc.framing) throw new Error('the trust center carries no framing');
            const names = { runtime: 'ksi-signal-runtime.json', beacon: 'vdr-status.json', vdrReport: 'vdr-report.json', corroboration: 'boundary-corroboration.json',
                boundaryMap: 'boundary-map.json', sdr: 'security-decision-record.json', cpo: 'certification-package-overview.json', ocr: 'ongoing-certification-report.json',
                history: 'trust-center-history.json', vdrTrend: 'vdr-trend.json' };
            const keys = Object.keys(names);
            return Promise.all(keys.map((k) => settled(getJson(W + names[k])))).then((vals) => [doc, Object.fromEntries(keys.map((k, i) => [k, vals[i]]))]);
        })
        .then(([doc, live]) => {
            render(doc, live);
            status.hidden = true;
        })
        .catch((err) => {
            status.textContent = `The trust center data could not be loaded (${err.message}). It is published at /.well-known/trust-center.json.`;
            status.classList.add('tc-error');
        });
}

// A phone brings back a tab without reloading it, and the page then shows the
// evidence as it was when the tab was opened. Reload a page that comes back
// after STALE_TAB_MS, so what it shows is judged against the files as they are now.
const STALE_TAB_MS = 10 * 60 * 1000;
if (ROOT) {
    const loaded = Date.now();
    const reloadIfOld = () => {
        if (document.visibilityState === 'visible' && Date.now() - loaded > STALE_TAB_MS) location.reload();
    };
    document.addEventListener('visibilitychange', reloadIfOld);
    window.addEventListener('pageshow', (e) => { if (e.persisted) reloadIfOld(); });
}
