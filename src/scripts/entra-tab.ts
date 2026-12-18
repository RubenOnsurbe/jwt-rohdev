/**
 * Pestaña Entra ID. Solo aparece si el token parece de Microsoft Entra ID.
 */
import type { EntraInfo } from '../lib/entra';
import { byId } from './dom';
import { h, kv, replace, statusTag } from './render';
import { TOKEN_EVENT, state } from './state';

const tab = byId<HTMLButtonElement>('tab-entra');

const chips = (values: string[], empty: string) => (values.length ? values.slice(0, 200).map((v) => h('li', 'chip !whitespace-normal !normal-case break-all', v)) : [h('li', 'text-sm text-white/60', empty)]);

function headline(info: EntraInfo): string {
	const type = info.tokenType === 'id' ? 'ID token' : 'Access token';
	if (info.tokenType === 'id') return `${type}: dice quién ha iniciado sesión`;
	return `${type} para ${info.audienceName ?? 'una API propia'}${info.appOnly ? ', de una aplicación sin usuario' : ''}`;
}

function paint(info: EntraInfo): void {
	const payload = state.token?.payload?.json ?? {};
	const title = byId('entra-headline');
	if (title) title.textContent = headline(info);

	replace(
		byId('entra-tags'),
		h('span', 'chip', info.tokenType === 'id' ? 'ID token' : 'Access token'),
		info.version && h('span', 'chip', `v${info.version}`),
		info.tokenType === 'access' && h('span', 'chip', info.appOnly ? 'Aplicación' : 'Delegado'),
		info.isConsumer && h('span', 'chip', 'Cuenta personal'),
		info.isGraph && statusTag('Firma no verificable, es normal', 'muted'),
	);

	const notes = byId('entra-notes');
	if (notes) notes.hidden = !info.notes.length;
	replace(notes, ...info.notes.map((n) => h('li', null, n)));

	const data = byId('entra-data');
	data?.replaceChildren();
	if (data) {
		const show = (label: string, value: unknown, extra = '') => {
			if (typeof value === 'string' && value) kv(data, label, `${value}${extra}`);
		};
		show('Tenant', payload.tid, info.isConsumer ? ' (cuentas personales de Microsoft)' : '');
		show('Objeto (oid)', payload.oid);
		show('Usuario', payload.upn ?? payload.preferred_username ?? payload.unique_name);
		show('Cliente', payload.appid ?? payload.azp, info.clientAuth ? ` · ${info.clientAuth}` : '');
		show('App', payload.app_displayname);
		show('Audiencia', Array.isArray(payload.aud) ? payload.aud.join(', ') : payload.aud, info.audienceName ? ` · ${info.audienceName}` : '');
		if (info.amr.length) kv(data, 'Métodos (amr)', info.amr.map((a) => (a.meaning ? `${a.value}: ${a.meaning}` : a.value)).join(' · '));
		show('IP', payload.ipaddr);
		if (Array.isArray(payload.groups)) kv(data, 'Grupos', `${payload.groups.length}, solo con su identificador`);
		if (!info.isGraph) kv(data, 'Claves', info.jwksUrl);
	}

	replace(byId('entra-scp'), ...chips(info.delegated, info.tokenType === 'id' ? 'Un ID token no lleva permisos.' : 'No tiene permisos delegados.'));
	const help = byId('entra-roles-help');
	if (help) help.textContent = info.appOnly ? 'Permisos que la aplicación tiene por sí misma, sin usuario. Los concede un administrador.' : 'Roles de la aplicación que se han asignado al usuario.';
	replace(byId('entra-roles'), ...chips(info.application, 'No tiene.'));

	replace(
		byId('entra-wids'),
		...(info.directoryRoles.length
			? info.directoryRoles.slice(0, 200).map((r) =>
					h(
						'li',
						'flex flex-col gap-1 py-3 sm:flex-row sm:items-center sm:justify-between sm:gap-4',
						h('span', null, h('span', 'font-medium text-white', r.name ?? 'Rol que no está en nuestra lista'), r.en && h('span', 'text-sm text-white/60', ` · ${r.en}`), r.privileged && ' ', r.privileged && statusTag('Con privilegios', 'warn')),
						h('span', 'break-all font-mono text-xs text-white/60', r.id),
					),
				)
			: [h('li', 'text-sm text-white/60', 'El token no trae roles de directorio.')]),
	);
}

document.addEventListener(TOKEN_EVENT, () => {
	const { entra } = state;
	const empty = byId('entra-empty');
	const results = byId('entra-results');
	if (empty) empty.hidden = entra !== null;
	if (results) results.hidden = entra === null;
	// Si la pestaña está abierta no se quita de debajo: se enseña el aviso.
	if (tab) tab.hidden = entra === null && tab.getAttribute('aria-selected') !== 'true';
	if (entra) paint(entra);
	// Aunque el panel quede oculto, no puede conservar los datos del token anterior.
	else for (const id of ['entra-headline', 'entra-tags', 'entra-notes', 'entra-data', 'entra-scp', 'entra-roles', 'entra-wids']) byId(id)?.replaceChildren();
});
