/**
 * Utilidades de interfaz. Copiadas de dns-rohdev y adaptadas.
 * Todo se pinta con textContent: nunca innerHTML.
 * Nada se envía, se guarda ni se registra en la consola.
 */

export const byId = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T | null;

/** Copia texto al portapapeles y da respuesta en el botón. */
export async function copyWithFeedback(button: HTMLButtonElement, text: string): Promise<void> {
	const original = button.dataset.label ?? button.textContent ?? 'Copiar';
	button.dataset.label = original;
	const live = byId('copy-live');
	try {
		await navigator.clipboard.writeText(text);
		button.textContent = 'Copiado';
		button.classList.add('success');
		if (live) {
			live.textContent = '';
			live.textContent = 'Copiado al portapapeles.';
		}
	} catch {
		button.textContent = 'No se pudo copiar';
		if (live) live.textContent = 'No se pudo copiar. Selecciona el texto y cópialo a mano.';
	}
	window.setTimeout(() => {
		button.textContent = original;
		button.classList.remove('success');
	}, 2000);
}

/**
 * Botón de copiar con el texto leído en el momento del clic.
 * El valor nunca se guarda en un atributo del HTML: podría ser un token o un secreto.
 */
export function bindCopy(button: HTMLButtonElement | null, getText: () => string): void {
	button?.addEventListener('click', () => {
		const text = getText();
		if (text) void copyWithFeedback(button, text);
	});
}

/** Muestra u oculta el error de un campo, con aria-invalid. */
export function setFieldError(input: HTMLElement, errorEl: HTMLElement | null, message: string | null): void {
	input.setAttribute('aria-invalid', message ? 'true' : 'false');
	if (errorEl) errorEl.textContent = message ?? '';
}

/** Retrasa una función: para no mostrar errores a medio escribir. */
export function debounce<A extends unknown[]>(fn: (...args: A) => void, ms: number): (...args: A) => void {
	let timer: number | undefined;
	return (...args: A) => {
		window.clearTimeout(timer);
		timer = window.setTimeout(() => fn(...args), ms);
	};
}

/** «Borrar todo»: cada panel escucha este evento y se vacía. */
export const CLEAR_EVENT = 'jwt:clear';
export const onClearAll = (handler: () => void) => document.addEventListener(CLEAR_EVENT, handler);
export const clearAll = () => document.dispatchEvent(new Event(CLEAR_EVENT));
