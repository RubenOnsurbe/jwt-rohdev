/**
 * Campo del token: limpia, decodifica mientras se escribe y avisa al resto de paneles.
 */
import { EXAMPLE_SECRET, basicExample, entraExample } from '../data/examples';
import { cleanToken } from '../lib/clean';
import { decodeToken } from '../lib/decode';
import { analyzeEntra } from '../lib/entra';
import { generateKeyPair, signToken } from '../lib/sign';
import { hasSubtle, secretBytes } from '../lib/verify';
import { byId, debounce, onClearAll, setFieldError } from './dom';
import { revealAround } from './hygiene';
import { TOKEN_EVENT, emit, loadToken, nowSeconds, onLoad, state } from './state';
import { activateTab } from './tabs';
import { paintToken } from './token-view';

const input = byId<HTMLTextAreaElement>('token-input');
const view = byId('token-view');
const notes = byId('token-notes');
const errorEl = byId('token-error');

const joinNotes = (list: string[]) => (list.length < 2 ? list.join('') : `${list.slice(0, -1).join(', ')} y ${list[list.length - 1]}`);

function update(): void {
	if (!input) return;
	const { token, notes: removed, tooLong } = cleanToken(input.value);
	if (notes) {
		notes.hidden = !removed.length || !token;
		notes.textContent = notes.hidden ? '' : `Hemos quitado ${joinNotes(removed)}.`;
	}
	if (!token) {
		setFieldError(input, errorEl, tooLong ? 'Es demasiado largo: el máximo es 64 KB. Un token normal no llega a 10 KB.' : null);
		view?.replaceChildren();
		state.token = null;
		state.entra = null;
	} else {
		const decoded = decodeToken(token);
		setFieldError(input, errorEl, decoded.error ?? (decoded.header.error ? `Cabecera: ${decoded.header.error}` : decoded.payload?.error ? `Contenido: ${decoded.payload.error}` : null));
		paintToken(view, decoded.parts, decoded.kind);
		state.token = decoded;
		state.entra = analyzeEntra(decoded);
	}
	state.findings = [];
	state.verify = null;
	emit(TOKEN_EVENT);
}

const updateSoon = debounce(update, 120);

input?.addEventListener('input', updateSoon);

onLoad(({ token }) => {
	if (!input) return;
	input.value = token;
	revealAround(input);
	update();
});

onClearAll(() => {
	if (!input) return;
	input.value = '';
	update();
});

// Ejemplos: se firman aquí mismo con una clave de usar y tirar.
const exampleButtons = [byId<HTMLButtonElement>('example-basic'), byId<HTMLButtonElement>('example-entra')];

async function loadExample(kind: 'basic' | 'entra'): Promise<void> {
	const now = Math.floor(nowSeconds());
	if (kind === 'basic') {
		const token = await signToken({ alg: 'HS256', typ: 'JWT' }, basicExample(now), 'HS256', secretBytes(EXAMPLE_SECRET, 'text'));
		loadToken({ token, key: { mode: 'secret', secret: EXAMPLE_SECRET, encoding: 'text' } });
		activateTab('decodificar');
	} else {
		const pair = await generateKeyPair('RS256');
		const token = await signToken({ typ: 'JWT', alg: 'RS256', kid: pair.kid }, entraExample(now), 'RS256', pair.privateKey);
		loadToken({ token, key: { mode: 'public', text: pair.publicJwk } });
		activateTab('entra');
	}
}

exampleButtons.forEach((button, i) => {
	if (!button) return;
	if (!hasSubtle()) {
		button.disabled = true;
		return;
	}
	button.addEventListener('click', () => {
		button.disabled = true;
		loadExample(i === 0 ? 'basic' : 'entra')
			.catch(() => setFieldError(input as HTMLElement, errorEl, 'No se pudo crear el ejemplo en este navegador.'))
			.finally(() => (button.disabled = false));
	});
});

/** Primera lectura, cuando todos los paneles ya escuchan. El navegador puede restaurar el campo al volver atrás. */
export const initToken = update;
