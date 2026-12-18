/**
 * Pestañas accesibles (patrón WAI-ARIA): flechas, Inicio y Fin.
 * Los enlaces de la cabecera (#verificar, #crear…) abren su pestaña.
 */
const tabs = Array.from(document.querySelectorAll<HTMLButtonElement>('[role="tab"][data-panel]'));

export function activateTab(panelId: string, focus = false): boolean {
	const tab = tabs.find((t) => t.dataset.panel === panelId);
	if (!tab) return false;
	// La pestaña Entra ID está oculta hasta que aplica; si se pide desde la cabecera, se enseña.
	tab.hidden = false;
	for (const t of tabs) {
		const selected = t === tab;
		t.setAttribute('aria-selected', String(selected));
		t.tabIndex = selected ? 0 : -1;
		const panel = document.getElementById(t.dataset.panel ?? '');
		if (panel) panel.hidden = !selected;
	}
	if (focus) tab.focus();
	return true;
}

tabs.forEach((tab) => {
	tab.addEventListener('click', () => activateTab(tab.dataset.panel ?? ''));
	tab.addEventListener('keydown', (event) => {
		const visible = tabs.filter((t) => !t.hidden);
		const index = visible.indexOf(tab);
		let next = -1;
		if (event.key === 'ArrowRight') next = (index + 1) % visible.length;
		else if (event.key === 'ArrowLeft') next = (index - 1 + visible.length) % visible.length;
		else if (event.key === 'Home') next = 0;
		else if (event.key === 'End') next = visible.length - 1;
		if (next >= 0) {
			event.preventDefault();
			activateTab(visible[next].dataset.panel ?? '', true);
		}
	});
});

// Navegación por la cabecera: #verificar abre la pestaña Verificar y lleva a las pestañas.
const openFromHash = () => {
	const id = window.location.hash.slice(1);
	if (activateTab(id)) document.getElementById('herramienta-tabs')?.scrollIntoView({ block: 'start' });
};
window.addEventListener('hashchange', openFromHash);
// Si el fragmento ya era ese, no hay hashchange: se atiende el clic directamente.
document.addEventListener('click', (event) => {
	const link = event.target instanceof Element ? event.target.closest('a[href*="#"]') : null;
	if (!(link instanceof HTMLAnchorElement) || link.pathname !== window.location.pathname) return;
	const id = link.hash.slice(1);
	if (id === window.location.hash.slice(1) && activateTab(id)) {
		event.preventDefault();
		document.getElementById('herramienta-tabs')?.scrollIntoView({ block: 'start' });
	}
});
if (tabs.some((t) => t.dataset.panel === window.location.hash.slice(1))) openFromHash();
