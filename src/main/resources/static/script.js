// Phish-Hawk UI. Everything that comes from an analysed email is written with textContent,
// never innerHTML: the input is hostile by definition.
import { SAMPLES } from './samples.js';

const VERDICTS = {
    phishing: {
        title: 'This is very likely phishing',
        advice: ['Don’t click its links, open its files or reply.', 'Delete it, or report it with your email app’s “Report phishing” button.'],
        after: true
    },
    suspicious: {
        title: 'Be careful with this one',
        advice: ['Don’t act on it yet.', 'Contact the sender through a number or address you already had, not one from this email.'],
        after: true
    },
    safe: {
        title: 'Nothing here points to phishing',
        advice: ['It’s fine to read. If it asks for money or a password, go to the site yourself instead of using the link.'],
        after: false
    }
};
const AUTH = { spf: 'SPF', dkim: 'DKIM', dmarc: 'DMARC' };
const HISTORY_KEY = 'phishhawk.history';
const HISTORY_MAX = 10;

const $ = (id) => document.getElementById(id);
const textarea = $('email-content');
const fileInput = $('email-file');
const report = $('report');
let file = null;

/** el('p', {class: 'x', text: 'hi'}, child, ...) */
function el(tag, props = {}, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props)) {
        if (value === undefined || value === null || value === false) continue;
        if (key === 'text') node.textContent = value;
        else if (key === 'class') node.className = value;
        else if (key.startsWith('on')) node.addEventListener(key.slice(2), value);
        else node.setAttribute(key, value === true ? '' : value);
    }
    node.append(...children.filter((c) => c !== null && c !== undefined && c !== false));
    return node;
}

/** A URL that can be read and copied but not clicked or auto-linked. */
const defang = (url) => String(url).replace(/^http/i, 'hxxp').replace(/\./g, '[.]');

// ------------------------------------------------------------------ input
function setFile(next) {
    file = next;
    if (!next) fileInput.value = '';
    $('file-chip').hidden = !next;
    textarea.hidden = Boolean(next);
    $('file-name').textContent = next ? next.name : '';
    showInputError('');
}

function showInputError(message) {
    $('input-error').textContent = message;
    textarea.toggleAttribute('aria-invalid', Boolean(message));
}

fileInput.addEventListener('change', () => fileInput.files[0] && setFile(fileInput.files[0]));
$('file-clear').addEventListener('click', () => { setFile(null); textarea.focus(); });
document.querySelectorAll('[data-sample]').forEach((button) => button.addEventListener('click', () => {
    setFile(null);
    textarea.value = SAMPLES[button.dataset.sample];
    check();
}));
textarea.addEventListener('input', () => showInputError(''));
textarea.addEventListener('keydown', (e) => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) check(); });
$('check-form').addEventListener('submit', (e) => { e.preventDefault(); check(); });

// The whole page accepts a dropped file.
let dragDepth = 0;
const carriesFile = (e) => e.dataTransfer && [...e.dataTransfer.types].includes('Files');
const veil = (show) => { $('drop-veil').hidden = !show; };
addEventListener('dragenter', (e) => { if (carriesFile(e)) { dragDepth += 1; veil(true); } });
addEventListener('dragleave', (e) => { if (carriesFile(e) && --dragDepth <= 0) { dragDepth = 0; veil(false); } });
addEventListener('dragover', (e) => { if (carriesFile(e)) e.preventDefault(); });
addEventListener('drop', (e) => {
    if (!carriesFile(e)) return;
    e.preventDefault();
    dragDepth = 0;
    veil(false);
    if (e.dataTransfer.files[0]) { setFile(e.dataTransfer.files[0]); check(); }
});

// ------------------------------------------------------------------ request
let running = null;

async function check() {
    if (!file && !textarea.value.trim()) {
        showInputError('Paste an email or choose a file first.');
        textarea.focus();
        return;
    }
    if (file && file.size > 10 * 1024 * 1024) {
        showInputError('That file is larger than 10 MB. Save the email without its attachments and try again.');
        return;
    }
    if (running) running.abort();
    const mine = running = new AbortController();
    const online = $('online-checks').checked;
    const submit = $('submit');
    submit.disabled = true;
    submit.textContent = online ? 'Checking, up to 10 seconds' : 'Checking';
    report.setAttribute('aria-busy', 'true');
    try {
        const response = file
            ? await fetch(`/api/v1/analyze/email?online=${online}`, { method: 'POST', body: formWith(file), signal: mine.signal })
            : await fetch(`/api/v1/analyze/email-content?online=${online}`,
                { method: 'POST', headers: { 'Content-Type': 'text/plain;charset=UTF-8' }, body: textarea.value, signal: mine.signal });
        const payload = await response.json().catch(() => null);
        if (!response.ok) throw new Error((payload && payload.error) || `The server answered with an error (${response.status}). Try again.`);
        remember(payload);
        show(payload);
    } catch (error) {
        if (error.name === 'AbortError') return;
        showInputError(error instanceof TypeError ? 'The Phish-Hawk server can’t be reached. Check that it is still running.' : error.message);
        refreshStatus();
    } finally {
        if (running === mine) {
            running = null;
            submit.disabled = false;
            submit.textContent = 'Check this email';
            report.removeAttribute('aria-busy');
        }
    }
}

function formWith(upload) {
    const data = new FormData();
    data.append('emailFile', upload);
    return data;
}

// ------------------------------------------------------------------ report
function show(payload) {
    const a = payload.analysis;
    const findings = (a.signals || []).map((s, i) => ({ ...s, key: `f${i}` }));
    report.replaceChildren(
        verdictBand(a),
        el('div', { class: 'evidence' },
            el('div', { class: 'evidence-main' }, letterView(payload, findings), linksView(a.links || []), lookupsView(a.online_checks)),
            findingsView(findings)),
        el('div', { class: 'report-actions' },
            el('button', { type: 'button', class: 'primary', text: 'Check another email', onclick: startOver }),
            el('button', { type: 'button', class: 'quiet', text: 'Copy report', onclick: (e) => copyReport(e.currentTarget, payload) })));
    report.hidden = false;
    linkMarksAndFindings();
    report.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start' });
}

function startOver() {
    setFile(null);
    textarea.value = '';
    report.hidden = true;
    scrollTo({ top: 0 });
    textarea.focus();
}

function verdictBand(a) {
    const info = VERDICTS[a.verdict] || VERDICTS.suspicious;
    const marker = el('span', { class: 'marker' });
    marker.style.left = `${a.score}%`;
    return el('div', { class: `verdict ${a.verdict}` },
        el('div', { class: 'verdict-text' },
            el('h2', { text: info.title }),
            el('p', { class: 'summary', text: a.summary }),
            el('ul', { class: 'advice' }, ...info.advice.map((text) => el('li', { text }))),
            info.after && el('details', {},
                el('summary', { text: 'I already clicked or replied' }),
                el('ul', {},
                    el('li', { text: 'Typed a password? Change it now on the real site, and anywhere else you use it. Turn on two-step sign-in.' }),
                    el('li', { text: 'Gave card or bank details, or sent money? Call your bank on the number printed on your card.' }),
                    el('li', { text: 'Opened a file? Disconnect from the internet and run a virus scan.' }),
                    el('li', { text: 'On a work account? Tell your IT team today. Early reports limit the damage.' })))),
        el('div', { class: 'scale', role: 'img', 'aria-label': `Risk score ${a.score} out of 100. Below 30 is low risk, 72 and above is phishing.` },
            el('p', { class: 'score' }, el('b', { text: a.score }), ' out of 100 risk'),
            el('div', { class: 'track' }, marker),
            el('div', { class: 'ticks' }, el('span', { text: 'Low' }), el('span', { text: 'Careful' }), el('span', { text: 'Phishing' }))));
}

function letterView(payload, findings) {
    const email = payload.analysis.email || {};
    const facts = el('dl', { class: 'envelope' });
    const row = (label, ...value) => facts.append(el('dt', { text: label }), el('dd', {}, ...value));
    const code = (text) => el('span', { class: 'address', text });
    if (email.has_headers) {
        if (email.from_address || email.from_name) row('From', email.from_name ? `${email.from_name} ` : '', code(email.from_address || 'no address'));
        if (email.reply_to && email.reply_to !== email.from_address) row('Replies go to', code(email.reply_to));
    }
    if (email.subject) row('Subject', email.subject);
    if (email.attachments && email.attachments.length) row('Files', email.attachments.join(', '));
    const auth = Object.entries(email.authentication || {});
    if (auth.length) {
        row('Sender checks', el('span', { class: 'auth' }, ...auth.map(([mech, result]) =>
            el('span', { class: result === 'pass' ? 'good' : /fail|error/.test(result) ? 'bad' : '', text: `${AUTH[mech] || mech} ${result}` }))));
    } else {
        row('Sender checks', el('span', { class: 'muted', text: 'Not possible. Paste the full source to verify who sent it.' }));
    }
    return el('article', { class: 'letter-view', 'aria-label': 'The email, with suspicious parts highlighted' },
        facts,
        email.body ? markedBody(email, findings) : el('p', { class: 'muted body', text: 'This email has no readable text.' }),
        email.body_truncated && el('p', { class: 'muted', text: 'Only the beginning is shown here. The whole message was checked.' }));
}

/** The message text with each piece of evidence wrapped in a <mark> tied to its finding. */
function markedBody(email, findings) {
    const body = el('div', { class: 'body', tabindex: '0', role: 'region', 'aria-label': 'Message text' });
    // The engine counts characters as Python does (whole code points), so split the same way.
    const chars = Array.from(email.body);
    let at = 0;
    for (const span of email.highlights || []) {
        const finding = findings.find((f) => f.id === span.signal);
        body.append(chars.slice(at, span.start).join(''));
        body.append(el('mark', { class: finding && finding.weight < 0 ? 'good' : 'bad', 'data-finding': finding && finding.key,
            title: finding && finding.title, text: chars.slice(span.start, span.end).join('') }));
        at = span.end;
    }
    body.append(chars.slice(at).join(''));
    return body;
}

function strength(weight) {
    const w = Math.abs(weight);
    return w >= 2.2 ? 'Strong sign' : w >= 1 ? 'Clear sign' : 'Weak sign';
}

function findingsView(findings) {
    const list = (items, tone) => el('ol', { class: `findings ${tone}` }, ...items.map((f) =>
        el('li', { id: f.key, class: Math.abs(f.weight) >= 2.2 ? 'strong' : '' },
            el('h4', { text: f.title }),
            f.detail && el('p', { text: f.detail }),
            el('span', { class: 'strength', text: strength(f.weight) }))));
    const risks = findings.filter((f) => f.weight > 0);
    const trust = findings.filter((f) => f.weight < 0);
    // Lead with what matters; fold the small things away once there are enough big ones.
    const minor = risks.filter((f) => f.weight < 1);
    const weak = risks.length > 5 && minor.length > 1 ? minor : [];
    const main = risks.filter((f) => !weak.includes(f));
    return el('aside', { class: 'findings-pane', 'aria-label': 'Findings' },
        el('h3', { text: risks.length ? `${risks.length} warning ${risks.length === 1 ? 'sign' : 'signs'}` : 'No warning signs' }),
        risks.length ? list(main, 'bad') : el('p', { class: 'muted', text: 'The sender, links and wording were checked and none stood out.' }),
        weak.length > 0 && el('details', { class: 'weaker' },
            el('summary', { text: `${weak.length} weaker ${weak.length === 1 ? 'sign' : 'signs'}` }), list(weak, 'bad')),
        trust.length > 0 && el('h3', { text: 'In its favour' }),
        trust.length > 0 && list(trust, 'good'));
}

/** Point at a highlight to light up its finding, and the other way round. */
function linkMarksAndFindings() {
    report.querySelectorAll('mark[data-finding]').forEach((mark) => {
        const finding = $(mark.dataset.finding);
        if (!finding) return;
        const reveal = () => { const folded = finding.closest('details'); if (folded) folded.open = true; };
        const toggle = (on) => { mark.classList.toggle('lit', on); finding.classList.toggle('lit', on); };
        for (const node of [mark, finding]) {
            node.addEventListener('pointerenter', () => toggle(true));
            node.addEventListener('pointerleave', () => toggle(false));
        }
        mark.addEventListener('click', () => { reveal(); finding.scrollIntoView({ block: 'nearest', behavior: 'smooth' }); });
        const jump = el('button', { type: 'button', class: 'jump', text: 'Show in email', onclick: () => {
            mark.scrollIntoView({ block: 'center', behavior: 'smooth' });
            toggle(true);
            setTimeout(() => toggle(false), 1600);
        } });
        finding.append(jump);
    });
}

function linksView(links) {
    if (!links.length) return null;
    const where = { qr: 'Found in a QR code', attachment: 'Found in an attachment' };
    return el('section', { class: 'links' },
        el('h3', { text: links.length === 1 ? 'Where the link goes' : `Where the ${links.length} links go` }),
        el('ul', {}, ...links.map((link) => {
            const risky = link.is_ip || link.imitates || (link.url_model || 0) >= 0.9;
            const notes = [link.imitates && `Imitates ${link.imitates}`, link.text && `Shown as “${link.text}”`, link.via && `Hidden behind ${link.via}`, where[link.origin],
                link.established ? 'Well-known site' : link.is_ip ? 'A bare IP address, not a named site' : link.shared_platform ? 'Shared service where anyone can publish' : 'Not a well-known site',
                (link.url_model || 0) >= 0.9 && 'Address looks like known phishing links'].filter(Boolean);
            return el('li', { class: link.established ? 'good' : risky ? 'bad' : '' },
                el('strong', { class: 'address', text: link.domain }),
                el('span', { class: 'address url', text: defang(link.url) }),
                el('span', { class: 'muted', text: notes.join('. ') + '.' }));
        })));
}

function lookupsView(checks) {
    if (!checks || !checks.enabled || !checks.providers.length) return null;
    const words = { ok: 'Checked', unavailable: 'No answer', 'not configured': 'Not set up' };
    return el('details', { class: 'lookups' },
        el('summary', { text: 'Online lookups' }),
        el('dl', {}, ...checks.providers.flatMap((p) => [el('dt', { text: p.provider }),
            el('dd', { text: [words[p.status] || p.status, p.status === 'not configured' ? '' : p.detail].filter(Boolean).join(': ') })])));
}

async function copyReport(button, payload) {
    const a = payload.analysis;
    const lines = [`Phish-Hawk: ${(VERDICTS[a.verdict] || VERDICTS.suspicious).title} (risk ${a.score}/100)`,
        a.email.subject && `Subject: ${a.email.subject}`, a.email.from_address && `From: ${a.email.from_name} <${defang(a.email.from_address)}>`, '',
        ...a.signals.map((s) => `${s.weight > 0 ? '[warning]' : '[in favour]'} ${s.title}. ${s.detail}`),
        a.links.length ? '\nLinks:' : null, ...a.links.map((l) => `- ${defang(l.url)}`)];
    let done = true;
    try { await navigator.clipboard.writeText(lines.filter((l) => l !== null && l !== undefined && l !== false).join('\n')); } catch { done = false; }
    button.textContent = done ? 'Report copied' : 'Copying was blocked by the browser';
    setTimeout(() => { button.textContent = 'Copy report'; }, 2000);
}

// ------------------------------------------------------------------ history (this tab only)
function history() {
    try { return JSON.parse(sessionStorage.getItem(HISTORY_KEY)) || []; } catch { return []; }
}

function remember(payload) {
    const items = [{ at: Date.now(), payload }, ...history()].slice(0, HISTORY_MAX);
    while (items.length) {
        try { sessionStorage.setItem(HISTORY_KEY, JSON.stringify(items)); break; } catch { items.pop(); }   // storage full: drop the oldest
    }
    drawHistory();
}

function drawHistory() {
    const items = history();
    $('history').hidden = !items.length;
    $('history-list').replaceChildren(...items.map(({ at, payload }) => {
        const a = payload.analysis;
        return el('li', {}, el('button', { type: 'button', onclick: () => show(payload) },
            el('span', { class: `dot ${a.verdict}` }),
            el('span', { class: 'history-subject', text: a.email.subject || (payload.source === 'pasted text' ? 'No subject' : payload.source) }),
            el('span', { class: 'muted', text: `${{ phishing: 'Phishing', suspicious: 'Careful', safe: 'Low risk' }[a.verdict]}, ${new Date(at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}` })));
    }));
}
$('history-clear').addEventListener('click', () => { sessionStorage.removeItem(HISTORY_KEY); drawHistory(); });

// ------------------------------------------------------------------ engine status
async function refreshStatus() {
    const line = $('engine-status');
    let state = 'down', text = 'Server not reachable';
    try {
        const status = await (await fetch('/api/v1/status')).json();
        if (!status.engineOnline) text = 'Analysis engine is off. Start it with run.ps1';
        else if (!status.engine.text_model) { state = 'partial'; text = 'Running without the AI model'; }
        else { state = 'up'; text = 'Ready'; }
    } catch { /* keep the default message */ }
    line.className = `engine ${state}`;
    line.textContent = text;
}

drawHistory();
refreshStatus();
setInterval(() => { if (!document.hidden) refreshStatus(); }, 30000);
