/**
 * Pestaña Verificar. La verificación se repite al cambiar el token o la clave.
 */
import { VERIFY_LABEL } from '../lib/report';
import { algInfo, isAlg, secretWarnings, verifyToken, type KeyInput } from '../lib/verify';
import { VERIFY_TONE } from './decode-tab';
import { bindCopy, byId, debounce, onClearAll, setFieldError } from './dom';
import { revealAround } from './hygiene';
import { h, replace, statusTag } from './render';
import { bindSecretField } from './secret-field';
import { RESULT_EVENT, TOKEN_EVENT, emit, onLoad, state } from './state';

type Mode = KeyInput['mode'];

const modeButtons = Array.from(document.querySelectorAll<HTMLButtonElement>('[data-key-mode]'));
const keyInput = byId<HTMLTextAreaElement>('verify-key');
const keyError = byId('verify-key-error');
let mode: Mode = 'secret';
/** Descarta resultados de una verificación que ya no es la última. */
let sequence = 0;

const verifySoon = debounce(() => void run(), 200);
const secret = bindSecretField('verify', verifySoon);

function setMode(next: Mode): void {
	mode = next;
	modeButtons.forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.keyMode === next)));
	const secretBox = byId('key-secret');
	const publicBox = byId('key-public');
	if (secretBox) secretBox.hidden = next !== 'secret';
	if (publicBox) publicBox.hidden = next !== 'public';
}

const setText = (id: string, text: string) => {
	const el = byId(id);
	if (el && el.textContent !== text) el.textContent = text;
};

async function run(): Promise<void> {
	const current = ++sequence;
	const { token } = state;
	const alg = token?.header.json?.alg;
	const input: KeyInput = mode === 'secret' ? { mode, secret: secret.value, encoding: secret.encoding } : { mode, text: keyInput?.value ?? '' };
	const value = mode === 'secret' ? secret.value : (keyInput?.value ?? '');

	secret.warn(isAlg(alg) && algInfo(alg).family === 'HMAC' && secret.value ? secretWarnings(secret.value, secret.encoding, alg) : []);

	const result = token ? await verifyToken(token, input, { graph: state.entra?.isGraph }) : null;
	if (current !== sequence) return;

	if (result?.privateKey) {
		// Una clave privada no se queda en la página ni un momento más.
		if (mode === 'secret') secret.clear();
		else if (keyInput) keyInput.value = '';
	}
	const problem = result?.status === 'unverified' && mode === 'public' && value.trim() !== '' && token?.kind === 'jws';
	if (keyInput) setFieldError(keyInput, keyError, problem && result ? result.title : null);

	state.verify = result;
	if (result) {
		replace(byId('verify-tag'), statusTag(VERIFY_LABEL[result.status], VERIFY_TONE[result.status]));
		setText('verify-headline', result.title);
		setText('verify-detail', result.detail);
		setText('verify-used', result.keyUsed ? `Clave usada: ${result.keyUsed}` : '');
		// Los del secreto ya se ven junto a su campo.
		replace(byId('verify-warnings'), ...(mode === 'public' ? result.warnings : []).map((w) => h('li', null, w)));
	} else {
		for (const id of ['verify-headline', 'verify-detail', 'verify-used', 'verify-warnings']) byId(id)?.replaceChildren();
	}
	emit(RESULT_EVENT);
}

modeButtons.forEach((b) =>
	b.addEventListener('click', () => {
		setMode(b.dataset.keyMode === 'public' ? 'public' : 'secret');
		void run();
	}),
);
keyInput?.addEventListener('input', verifySoon);

const jwksUrl = () => state.entra?.jwksUrl ?? '';
bindCopy(byId<HTMLButtonElement>('verify-jwks-copy'), jwksUrl);

let lastFamily = '';
document.addEventListener(TOKEN_EVENT, () => {
	const alg = state.token?.header.json?.alg;
	const family = isAlg(alg) ? algInfo(alg).family : '';
	setText('verify-alg', isAlg(alg) ? `El token usa ${alg}` : '');
	// Se elige el tipo de clave al cambiar de algoritmo; después manda lo que elija el usuario.
	if (family && family !== lastFamily) setMode(family === 'HMAC' ? 'secret' : 'public');
	lastFamily = family;
	const jwks = byId('verify-jwks');
	if (jwks) jwks.hidden = !state.entra || state.entra.isGraph;
	setText('verify-jwks-url', jwksUrl());
	void run();
});

onLoad(({ key }) => {
	if (!key) return;
	if (key.mode === 'secret') {
		secret.set(key.secret, key.encoding);
		if (keyInput) keyInput.value = '';
	} else if (keyInput) {
		keyInput.value = key.text;
		secret.clear();
		revealAround(keyInput);
	}
	setMode(key.mode);
	void run();
});

onClearAll(() => {
	secret.clear();
	if (keyInput) keyInput.value = '';
	lastFamily = '';
	setMode('secret');
	void run();
});
