/**
 * Ocultación automática, adaptada de pass.rohdev.es (registry.ts y QuickPresets.astro).
 * El token, los secretos y las claves se ocultan tras un rato sin actividad o al pasar
 * la pestaña a segundo plano. Ocultar no borra: se puede volver a mostrar.
 */
export const INACTIVITY_MS = 5 * 60 * 1000;

export function startAutoHide(hide: () => void): void {
	document.addEventListener('visibilitychange', () => {
		if (document.visibilityState === 'hidden') hide();
	});
	let timer = window.setTimeout(hide, INACTIVITY_MS);
	const activity = () => {
		window.clearTimeout(timer);
		timer = window.setTimeout(hide, INACTIVITY_MS);
	};
	for (const type of ['pointerdown', 'keydown', 'scroll', 'input']) {
		document.addEventListener(type, activity, { passive: true, capture: true });
	}
}
