/**
 * Controla un SecretField.astro: mostrar u ocultar, codificación y avisos.
 */
import type { SecretEncoding } from '../lib/verify';
import { byId } from './dom';
import { onHide } from './hygiene';
import { h } from './render';

export interface SecretField {
	readonly value: string;
	readonly encoding: SecretEncoding;
	set(value: string, encoding: SecretEncoding): void;
	clear(): void;
	warn(messages: string[]): void;
}

export function bindSecretField(prefix: string, onChange: () => void): SecretField {
	const input = byId<HTMLInputElement>(`${prefix}-secret`) as HTMLInputElement;
	const toggle = byId<HTMLButtonElement>(`${prefix}-secret-toggle`) as HTMLButtonElement;
	const warnings = byId(`${prefix}-secret-warnings`);
	const buttons = Array.from(document.querySelectorAll<HTMLButtonElement>(`[data-encoding][data-for="${prefix}"]`));
	let encoding: SecretEncoding = 'text';

	const setEncoding = (next: SecretEncoding) => {
		encoding = next;
		buttons.forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.encoding === next)));
	};
	const setShown = (shown: boolean) => {
		input.type = shown ? 'text' : 'password';
		toggle.textContent = shown ? 'Ocultar' : 'Mostrar';
		toggle.setAttribute('aria-pressed', String(shown));
		toggle.setAttribute('aria-label', shown ? 'Ocultar el secreto' : 'Mostrar el secreto');
	};
	const warn = (messages: string[]) => {
		// Solo si cambian, para que el lector de pantalla no los repita con cada tecla.
		const next = messages.join('\n');
		if (warnings && warnings.dataset.shown !== next) {
			warnings.dataset.shown = next;
			warnings.replaceChildren(...messages.map((m) => h('li', null, m)));
		}
	};

	setShown(false);
	toggle.addEventListener('click', () => setShown(input.type === 'password'));
	input.addEventListener('input', onChange);
	buttons.forEach((b) =>
		b.addEventListener('click', () => {
			setEncoding(b.dataset.encoding === 'base64' ? 'base64' : 'text');
			onChange();
		}),
	);
	onHide(() => setShown(false));

	return {
		get value() {
			return input.value;
		},
		get encoding() {
			return encoding;
		},
		set(value, next) {
			input.value = value;
			setEncoding(next);
		},
		clear() {
			input.value = '';
			setEncoding('text');
			setShown(false);
			warn([]);
		},
		warn,
	};
}
