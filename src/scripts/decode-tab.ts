/**
 * Pestaña Decodificar: estado, cuenta atrás, comprobaciones, JSON y claims.
 */
import { dateClaim, describeClaim, formatCountdown, formatDate, relativeDate, sensitiveKind } from '../lib/claims';
import type { DecodedPart } from '../lib/decode';
import { SEVERITY_LABEL, VERIFY_LABEL } from '../lib/report';
import { DEFAULT_LEEWAY, isAlgNone, timeStatus, validateToken, type Severity, type TimeStatus } from '../lib/validate';
import type { VerifyStatus } from '../lib/verify';
import { bindCopy, byId, debounce, onClearAll } from './dom';
import { h, replace, statusTag, type StatusTone } from './render';
import { RESULT_EVENT, TOKEN_EVENT, emit, nowSeconds, state } from './state';
import { paintJson } from './token-view';

const TIME_TAG: Record<TimeStatus, [string, StatusTone] | null> = {
	valid: ['Vigente', 'pass'],
	expiring: ['Caduca pronto', 'warn'],
	expired: ['Caducado', 'fail'],
	'not-yet': ['Aún no es válido', 'fail'],
	'no-exp': ['Sin caducidad', 'warn'],
	unknown: null,
};
export const VERIFY_TONE: Record<VerifyStatus, StatusTone> = { valid: 'pass', invalid: 'fail', unverified: 'warn', danger: 'fail', unverifiable: 'muted' };
const SEVERITY_TONE: Record<Severity, StatusTone> = { danger: 'fail', error: 'fail', warn: 'warn', info: 'muted', ok: 'pass' };

const issInput = byId<HTMLInputElement>('expected-iss');
const audInput = byId<HTMLInputElement>('expected-aud');
const leewayInput = byId<HTMLInputElement>('leeway');

/* ---------- Estado y cuenta atrás ---------- */

const payload = () => state.token?.payload?.json ?? null;
const currentTime = () => timeStatus(payload(), nowSeconds(), state.leeway);

/** Dentro del margen de reloj sigue siendo «expiring», pero ya ha pasado exp: se dice. */
function timeTag(): [string, StatusTone] | null {
	const status = currentTime();
	const exp = payload()?.exp;
	if (status === 'expiring' && typeof exp === 'number' && exp <= nowSeconds()) return ['Caducado, en el margen', 'warn'];
	return TIME_TAG[status];
}

function paintStatus(): void {
	const { token, verify, entra } = state;
	const tags: Node[] = [];
	const add = (label: string, tone: StatusTone) => tags.push(statusTag(label, tone));
	if (token) {
		if (token.kind === 'invalid') add('Formato no válido', 'fail');
		if (token.kind === 'jwe') add('Cifrado · JWE', 'info');
		if (isAlgNone(token.header.json)) add('Alg none', 'fail');
		const time = timeTag();
		if (time) add(...time);
		if (token.kind === 'jws') add(verify ? VERIFY_LABEL[verify.status] : 'Sin verificar', verify ? VERIFY_TONE[verify.status] : 'warn');
		if (entra) add('Entra ID', 'info');
	}
	replace(byId('status-tags'), ...tags);

	const note = byId('status-signature');
	if (note) {
		let text = '';
		if (token?.kind === 'jws') {
			if (verify?.status === 'valid') text = 'La firma es válida. Eso solo demuestra que el token lo emitió quien tiene la clave: tu aplicación también debe comprobar exp, iss y aud.';
			else if (verify && verify.status !== 'unverified') text = `${verify.title}. Tienes los detalles en la pestaña Verificar.`;
			else text = 'Todavía no hemos verificado la firma: cualquiera podría haber escrito este contenido. Compruébala en la pestaña Verificar.';
		} else if (token?.kind === 'jwe') text = 'El contenido está cifrado para su destinatario. Sin su clave privada no se puede leer, ni aquí ni en ningún otro sitio.';
		note.textContent = text;
	}
}

let lastStatus: TimeStatus | '' = '';
/** Textos relativos de la tabla, para actualizarlos sin volver a pintarla. */
let relatives: { el: HTMLElement; name: string; seconds: number }[] = [];

function paintCountdown(): void {
	const wrap = byId('countdown-wrap');
	const el = byId('countdown');
	const exp = payload()?.exp;
	const show = typeof exp === 'number' && Number.isFinite(exp) && Math.abs(exp) < 1e11;
	if (wrap) wrap.hidden = !show;
	if (!show || !el) return;
	const now = nowSeconds();
	el.textContent = formatCountdown(exp, now);
	el.className = exp > now ? 'text-cyan-300' : 'text-red-400';
}

/** Texto fijo para lectores de pantalla: cambia con el token, no cada segundo. */
function paintCountdownText(): void {
	const el = byId('countdown-text');
	const exp = payload()?.exp;
	if (el) el.textContent = typeof exp === 'number' ? `El token ${relativeDate('exp', exp, nowSeconds())}.` : '';
}

/* ---------- Comprobaciones ---------- */

function paintChecks(): void {
	replace(
		byId('checks-list'),
		...state.findings.map((f) =>
			h(
				'li',
				'flex flex-col items-start gap-x-4 gap-y-1 sm:flex-row',
				h('span', 'shrink-0 sm:w-28', statusTag(SEVERITY_LABEL[f.severity], SEVERITY_TONE[f.severity])),
				h('div', 'min-w-0', h('p', 'font-medium text-white', f.title), h('p', 'text-sm text-white/80 [overflow-wrap:anywhere]', f.detail)),
			),
		),
	);
}

function validate(): void {
	state.findings = state.token ? validateToken(state.token, { now: nowSeconds(), leeway: state.leeway, expectedIss: issInput?.value, expectedAud: audInput?.value }) : [];
	lastStatus = currentTime();
	paintChecks();
	paintStatus();
	emit(RESULT_EVENT);
}

/* ---------- JSON ---------- */

const PARTS = ['header', 'payload'] as const;
const showRaw = { header: false, payload: false };
const partOf = (name: (typeof PARTS)[number]): DecodedPart | null => state.token?.[name] ?? null;
const partText = (name: (typeof PARTS)[number]): string => {
	const part = partOf(name);
	if (!part) return '';
	return part.json && !showRaw[name] ? JSON.stringify(part.json, null, 2) : (part.text ?? '');
};

function paintPart(name: (typeof PARTS)[number]): void {
	const part = partOf(name);
	const pre = byId(`${name}-json`);
	const error = byId(`${name}-error`);
	const text = partText(name);
	if (pre) {
		pre.hidden = !text;
		if (part?.json && !showRaw[name]) paintJson(pre, text);
		else pre.textContent = text;
	}
	if (error) {
		const message = part ? part.error : state.token?.kind === 'jwe' ? 'El contenido de un JWE está cifrado: no se puede leer sin la clave del destinatario.' : state.token ? 'El token no tiene esta parte.' : null;
		error.hidden = !message;
		error.textContent = message ?? '';
	}
	const raw = byId<HTMLButtonElement>(`${name}-raw`);
	if (raw) {
		raw.disabled = !part?.json;
		raw.setAttribute('aria-pressed', String(showRaw[name]));
		raw.textContent = showRaw[name] ? 'Ver formateado' : 'Ver en bruto';
	}
	const copy = byId<HTMLButtonElement>(`${name}-copy`);
	if (copy) copy.disabled = !text;
}

for (const name of PARTS) {
	byId(`${name}-raw`)?.addEventListener('click', () => {
		showRaw[name] = !showRaw[name];
		paintPart(name);
	});
	bindCopy(byId<HTMLButtonElement>(`${name}-copy`), () => partText(name));
}

/* ---------- Claims ---------- */

const MAX_ROWS = 300;
const MAX_VALUE = 600;

function claimRow(name: string, value: unknown, isEntra: boolean): HTMLLIElement {
	const full = typeof value === 'string' ? value : JSON.stringify(value);
	const text = full.length > MAX_VALUE ? `${full.slice(0, MAX_VALUE)}…` : full;
	const kind = sensitiveKind(name, value);
	const seconds = dateClaim(name, value);
	const cell = h('div', 'min-w-0 text-sm', h('p', 'break-all font-mono text-white', text));
	if (seconds !== null) {
		const date = formatDate(name, seconds, nowSeconds());
		const relative = h('p', 'text-cyan-300', date.relative);
		relatives.push({ el: relative, name, seconds });
		cell.append(h('p', 'mt-1 text-white/80', date.local), h('p', 'text-white/60', date.utc), relative);
	}
	return h(
		'li',
		'grid gap-x-6 gap-y-1 py-3 md:grid-cols-[11rem_minmax(0,1fr)_minmax(0,1fr)]',
		h('div', 'flex flex-wrap items-center gap-2 self-start', h('span', 'js-key break-all font-mono text-sm', name), kind && statusTag(kind, 'warn')),
		cell,
		h('p', 'text-sm text-white/60', describeClaim(name, isEntra) ?? 'Claim propio de la aplicación que emitió el token.'),
	);
}

function paintClaims(): void {
	relatives = [];
	const json = payload();
	const entries = Object.entries(json ?? {});
	const rows = entries.slice(0, MAX_ROWS).map(([name, value]) => claimRow(name, value, state.entra !== null));
	if (entries.length > MAX_ROWS) rows.push(h('li', 'py-3 text-sm text-white/60', `Y ${entries.length - MAX_ROWS} claims más: míralos en el JSON.`));
	if (json && !entries.length) rows.push(h('li', 'py-3 text-sm text-white/60', 'El contenido está vacío.'));
	if (!json) rows.push(h('li', 'py-3 text-sm text-white/60', 'No hay claims que se puedan leer.'));
	replace(byId('claims-list'), ...rows);

	const sensitive = entries.filter(([name, value]) => sensitiveKind(name, value)).length;
	const notice = byId('claims-sensitive');
	if (notice) {
		notice.hidden = !sensitive;
		notice.textContent = sensitive ? `Este token lleva datos personales en ${sensitive === 1 ? '1 claim' : `${sensitive} claims`}. El contenido no está cifrado: los puede leer cualquiera que lo vea.` : '';
	}
}

/* ---------- Eventos ---------- */

document.addEventListener(TOKEN_EVENT, () => {
	const { token } = state;
	document.querySelectorAll<HTMLElement>('[data-empty]').forEach((el) => (el.hidden = token !== null));
	document.querySelectorAll<HTMLElement>('[data-results]').forEach((el) => (el.hidden = token === null));
	const signal = byId('results-signal');
	const label = !token ? 'ESPERANDO UN TOKEN' : token.kind === 'invalid' ? 'TOKEN · NO VÁLIDO' : token.kind === 'jwe' ? 'TOKEN · CIFRADO' : token.header.json && token.payload?.json ? 'TOKEN · DECODIFICADO' : 'TOKEN · CON ERRORES';
	// Solo si cambia, para no repetirlo al lector de pantalla con cada tecla.
	if (signal && signal.textContent !== label) signal.textContent = label;
	PARTS.forEach(paintPart);
	paintClaims();
	paintCountdown();
	paintCountdownText();
	validate();
});

document.addEventListener(RESULT_EVENT, paintStatus);

const validateSoon = debounce(validate, 200);
issInput?.addEventListener('input', validateSoon);
audInput?.addEventListener('input', validateSoon);
leewayInput?.addEventListener('input', () => {
	const minutes = Number(leewayInput.value);
	const valid = leewayInput.value !== '' && Number.isFinite(minutes) && minutes >= 0 && minutes <= 60;
	leewayInput.setAttribute('aria-invalid', String(!valid));
	if (!valid) return;
	state.leeway = Math.round(minutes * 60);
	validateSoon();
});

onClearAll(() => {
	if (issInput) issInput.value = '';
	if (audInput) audInput.value = '';
	if (leewayInput) {
		leewayInput.value = String(DEFAULT_LEEWAY / 60);
		leewayInput.setAttribute('aria-invalid', 'false');
	}
	state.leeway = DEFAULT_LEEWAY;
	showRaw.header = false;
	showRaw.payload = false;
});

let ticks = 0;
window.setInterval(() => {
	if (!state.token) return;
	paintCountdown();
	ticks++;
	// Al cambiar de estado (por ejemplo, justo al caducar) y cada 30 s se repasan las fechas.
	if (currentTime() !== lastStatus || ticks % 30 === 0) {
		validate();
		for (const r of relatives) r.el.textContent = relativeDate(r.name, r.seconds, nowSeconds());
	}
}, 1000);
