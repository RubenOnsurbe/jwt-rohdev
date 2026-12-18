/**
 * Pestaña Crear. El par de claves vive en esta variable, como CryptoKey, hasta «Borrar todo» o cerrar la pestaña.
 */
import { parseJsonObject } from '../lib/decode';
import { PRIVATE_MESSAGE, looksPrivate } from '../lib/keys';
import { SIGN_ALGORITHMS, generateKeyPair, generateSecret, isHmac, setJsonField, signToken, type GeneratedKeyPair, type SignAlg } from '../lib/sign';
import { hasSubtle, secretBytes, secretWarnings } from '../lib/verify';
import { bindCopy, byId, onClearAll, setFieldError } from './dom';
import { revealAround } from './hygiene';
import { bindSecretField } from './secret-field';
import { loadToken, nowSeconds } from './state';
import { activateTab } from './tabs';
import { paintToken } from './token-view';

const header = byId<HTMLTextAreaElement>('create-header') as HTMLTextAreaElement;
const payload = byId<HTMLTextAreaElement>('create-payload') as HTMLTextAreaElement;
const algSelect = byId<HTMLSelectElement>('create-alg') as HTMLSelectElement;
const signButton = byId<HTMLButtonElement>('create-sign') as HTMLButtonElement;
const pairButton = byId<HTMLButtonElement>('create-generate-pair') as HTMLButtonElement;
const secretButton = byId<HTMLButtonElement>('create-generate-secret') as HTMLButtonElement;
const resultBox = byId('create-result') as HTMLElement;
const tokenView = byId('create-token');

let pair: GeneratedKeyPair | null = null;
let created = '';
/** Para descartar claves o firmas que terminan después de cambiar algo. */
let version = 0;

const alg = (): SignAlg => SIGN_ALGORITHMS.find((a) => a === algSelect.value) ?? 'HS256';

const setStatus = (text: string, isError = false) => {
	const el = byId('create-status');
	if (!el) return;
	el.textContent = text;
	el.classList.toggle('text-accent', isError);
	el.classList.toggle('text-white/60', !isError);
};

/** Cualquier cambio deja sin valor el token creado antes. */
function discard(): void {
	version++;
	created = '';
	resultBox.hidden = true;
	tokenView?.replaceChildren();
	setStatus('');
}

const secret = bindSecretField('create', () => {
	discard();
	if (looksPrivate(secret.value)) {
		secret.clear();
		secret.warn([PRIVATE_MESSAGE]);
		return;
	}
	secret.warn(secret.value ? secretWarnings(secret.value, secret.encoding, alg()) : []);
});

function checkEditor(editor: HTMLTextAreaElement): ReturnType<typeof parseJsonObject> {
	const parsed = editor.value.length > 48 * 1024 ? { json: null, error: 'Es demasiado largo: el máximo es 48 KB.' } : parseJsonObject(editor.value);
	setFieldError(editor, byId(`${editor.id}-error`), parsed.error);
	return parsed;
}

function setField(editor: HTMLTextAreaElement, name: string, value: unknown): void {
	const next = setJsonField(editor.value, name, value);
	if (next !== null) editor.value = next;
	checkEditor(editor);
}

function dropPair(): void {
	pair = null;
	const box = byId('create-public');
	if (box) box.hidden = true;
	byId('create-public-pem')?.replaceChildren();
	pairButton.textContent = 'Generar par de claves';
}

function onAlgChange(): void {
	discard();
	dropPair();
	const hmac = isHmac(alg());
	const hmacBox = byId('create-hmac');
	const pairBox = byId('create-pair');
	if (hmacBox) hmacBox.hidden = !hmac;
	if (pairBox) pairBox.hidden = hmac;
	const { json } = parseJsonObject(header.value);
	if (json) {
		// El kid era de un par de claves que ya no existe.
		const { kid: _kid, ...rest } = json;
		header.value = JSON.stringify({ ...rest, alg: alg() }, null, 2);
	}
	checkEditor(header);
	secret.warn(hmac && secret.value ? secretWarnings(secret.value, secret.encoding, alg()) : []);
}

function reset(): void {
	const now = Math.floor(nowSeconds());
	secret.clear();
	algSelect.value = 'HS256';
	header.value = JSON.stringify({ alg: 'HS256', typ: 'JWT' }, null, 2);
	payload.value = JSON.stringify({ iss: 'https://auth.example.com/', sub: 'usuario-de-prueba', aud: 'https://api.example.com', iat: now, exp: now + 3600 }, null, 2);
	checkEditor(payload);
	onAlgChange();
}

async function makePair(): Promise<void> {
	discard();
	const current = version;
	pairButton.disabled = true;
	setStatus('Generando las claves…');
	try {
		const next = await generateKeyPair(alg());
		if (current !== version) return;
		pair = next;
		setField(header, 'kid', next.kid);
		const pem = byId('create-public-pem');
		if (pem) pem.textContent = next.publicPem;
		const box = byId('create-public');
		if (box) box.hidden = false;
		pairButton.textContent = 'Generar otro par';
		setStatus('Par de claves generado.');
	} catch {
		setStatus('Tu navegador no ha podido generar las claves.', true);
	} finally {
		pairButton.disabled = false;
	}
}

async function sign(): Promise<void> {
	discard();
	const selected = alg();
	// La cabecera siempre dice el algoritmo con el que se firma de verdad.
	const typed = parseJsonObject(header.value).json;
	const corrected = typed !== null && typed.alg !== selected;
	if (corrected) setField(header, 'alg', selected);

	const h = checkEditor(header);
	const p = checkEditor(payload);
	if (!h.json || !p.json) return setStatus('Corrige el JSON antes de crear el token.', true);

	let key: Uint8Array | CryptoKey;
	if (isHmac(selected)) {
		if (!secret.value) return setStatus('Escribe un secreto o genera uno.', true);
		try {
			key = secretBytes(secret.value, secret.encoding);
		} catch {
			return setStatus('El secreto no es Base64 válido. Si es un texto normal, elige «Texto».', true);
		}
	} else {
		if (!pair || pair.alg !== selected) await makePair();
		if (!pair || pair.alg !== selected) return;
		key = pair.privateKey;
		h.json = parseJsonObject(header.value).json ?? h.json;
	}

	const current = version;
	try {
		const token = await signToken(h.json, p.json, selected, key);
		if (current !== version) return;
		created = token;
		resultBox.hidden = false;
		revealAround(resultBox);
		paintToken(tokenView, token.split('.'), 'jws');
		setStatus(corrected ? `Token creado. Hemos puesto alg: ${selected} en la cabecera.` : 'Token creado.');
	} catch {
		setStatus('No se pudo firmar el token en este navegador.', true);
	}
}

/** exp se cuenta desde ahora. */
function addClaim(kind: string): void {
	discard();
	const now = Math.floor(nowSeconds());
	if (kind === 'iat') setField(payload, 'iat', now);
	else if (kind === 'jti') setField(payload, 'jti', crypto.randomUUID());
	else setField(payload, 'exp', now + Number(kind));
}

for (const editor of [header, payload]) {
	editor.addEventListener('input', () => {
		discard();
		checkEditor(editor);
	});
}
algSelect.addEventListener('change', onAlgChange);
document.querySelectorAll<HTMLButtonElement>('[data-add-claim]').forEach((b) => b.addEventListener('click', () => addClaim(b.dataset.addClaim ?? '')));
secretButton.addEventListener('click', () => {
	discard();
	secret.set(generateSecret(alg()), 'base64');
	secret.warn([]);
	setStatus('Secreto generado, en Base64.');
});
pairButton.addEventListener('click', () => void makePair());
signButton.addEventListener('click', () => void sign());
bindCopy(byId<HTMLButtonElement>('create-copy-pem'), () => pair?.publicPem ?? '');
bindCopy(byId<HTMLButtonElement>('create-copy-jwk'), () => pair?.publicJwk ?? '');
bindCopy(byId<HTMLButtonElement>('create-copy'), () => created);

byId('create-verify')?.addEventListener('click', () => {
	if (!created) return;
	if (isHmac(alg())) loadToken({ token: created, key: { mode: 'secret', secret: secret.value, encoding: secret.encoding } });
	else if (pair) loadToken({ token: created, key: { mode: 'public', text: pair.publicPem } });
	activateTab('verificar', true);
	byId('herramienta-tabs')?.scrollIntoView({ block: 'start' });
});

onClearAll(reset);

export function initCreate(): void {
	reset();
	if (hasSubtle()) return;
	const notice = byId('create-unsupported');
	if (notice) notice.hidden = false;
	for (const b of [signButton, pairButton, secretButton]) b.disabled = true;
	document.querySelectorAll<HTMLButtonElement>('[data-add-claim="jti"]').forEach((b) => (b.disabled = true));
}
