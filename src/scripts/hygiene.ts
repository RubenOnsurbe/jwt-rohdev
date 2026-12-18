/**
 * Higiene de la página: ocultación automática y «Borrar todo».
 */
import { startAutoHide } from '../lib/autohide';
import { byId, clearAll } from './dom';

const HIDE_EVENT = 'jwt:hide';
export const onHide = (handler: () => void) => document.addEventListener(HIDE_EVENT, handler);

const blocks = Array.from(document.querySelectorAll<HTMLElement>('[data-conceal]'));

/** Un bloque vacío no se oculta: no hay nada que proteger y estorbaría al volver con el token copiado. */
const isFilled = (block: HTMLElement) =>
	Array.from(block.querySelectorAll<HTMLTextAreaElement>('textarea')).some((t) => t.value !== '') ||
	Array.from(block.querySelectorAll<HTMLElement>('[data-output]')).some((o) => o.textContent !== '');

const reveal = (block: HTMLElement) => block.classList.remove('concealed');

export function initHygiene(): void {
	startAutoHide(() => {
		for (const block of blocks) block.classList.toggle('concealed', isFilled(block));
		document.dispatchEvent(new Event(HIDE_EVENT));
	});

	for (const block of blocks) {
		block.querySelector('[data-reveal]')?.addEventListener('click', () => {
			reveal(block);
			// El botón desaparece: el foco pasa a lo que se acaba de mostrar.
			block.querySelector<HTMLElement>('[data-sensitive] textarea, [data-sensitive] [tabindex]')?.focus({ preventScroll: true });
		});
	}

	byId('clear-all')?.addEventListener('click', () => {
		clearAll();
		blocks.forEach(reveal);
		const status = byId('clear-all-status');
		if (status) {
			status.textContent = '';
			status.textContent = 'Todo borrado: token, secretos, claves y resultados.';
		}
		byId('token-input')?.focus({ preventScroll: true });
	});
}

/** Muestra el bloque que contiene un elemento. */
export function revealAround(element: HTMLElement | null): void {
	const block = element?.closest<HTMLElement>('[data-conceal]');
	if (block) reveal(block);
}
