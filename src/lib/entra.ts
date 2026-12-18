/**
 * Tokens de Microsoft Entra ID: detección, tipo, versión, destino, permisos y roles.
 * Todo son indicios sacados del contenido: hasta verificar la firma, nadie garantiza que lo emitiera Microsoft.
 */
import { AMR_VALUES, CLIENT_AUTH_VALUES } from '../data/entra-claims';
import { ENTRA_ROLES } from '../data/entra-roles';
import type { DecodedToken, JsonObject } from './decode';

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Emisores de la nube pública y de las nacionales. El host tiene que coincidir entero. */
const ISSUER_HOSTS = new Set(['login.microsoftonline.com', 'sts.windows.net', 'login.microsoftonline.us', 'login.partner.microsoftonline.cn', 'sts.chinacloudapi.cn']);

const GRAPH_APP_ID = '00000003-0000-0000-c000-000000000000';
const GRAPH_HOSTS = new Set(['graph.microsoft.com', 'graph.microsoft.us', 'dod-graph.microsoft.us', 'microsoftgraph.chinacloudapi.cn']);

/** Otras API de Microsoft que aparecen a menudo en aud. */
const KNOWN_AUDIENCES: ReadonlyMap<string, string> = new Map([
	['00000002-0000-0000-c000-000000000000', 'Azure AD Graph (retirada)'],
	['graph.windows.net', 'Azure AD Graph (retirada)'],
	['797f4846-ba00-4fd7-ba43-dac1f8f63013', 'Azure Resource Manager'],
	['management.azure.com', 'Azure Resource Manager'],
	['management.core.windows.net', 'Azure Resource Manager'],
	['vault.azure.net', 'Azure Key Vault'],
	['storage.azure.com', 'Azure Storage'],
	['database.windows.net', 'Azure SQL Database'],
	['00000002-0000-0ff1-ce00-000000000000', 'Exchange Online'],
	['outlook.office365.com', 'Exchange Online'],
	['outlook.office.com', 'Exchange Online'],
	['00000003-0000-0ff1-ce00-000000000000', 'SharePoint Online'],
]);

/** Tenant de las cuentas personales de Microsoft. */
const CONSUMER_TENANT = '9188040d-6c67-4c5b-b112-36a304b66dad';

/**
 * Aparece en wids de cualquier usuario miembro (no invitado). No es un rol de administrador y no está en la tabla de roles.
 * Fuente: https://learn.microsoft.com/en-us/answers/questions/678108/
 */
const MEMBER_WID = 'b79fbf4d-3ef9-4689-8143-76b194e85509';

export interface EntraRoleMatch {
	id: string;
	name: string | null;
	en: string | null;
	privileged: boolean;
}

export interface EntraInfo {
	tokenType: 'id' | 'access';
	version: '1.0' | '2.0' | null;
	/** Aplicación sin usuario (client credentials). */
	appOnly: boolean;
	/** Nombre de la API de destino, si es conocida. */
	audienceName: string | null;
	isGraph: boolean;
	tenantId: string | null;
	isConsumer: boolean;
	/** Página de la que copiar las claves. Se muestra como texto: no se descarga ni se enlaza. */
	jwksUrl: string;
	delegated: string[];
	application: string[];
	directoryRoles: EntraRoleMatch[];
	amr: { value: string; meaning: string | null }[];
	clientAuth: string | null;
	notes: string[];
}

const text = (value: unknown): string | null => (typeof value === 'string' && value ? value : null);
const strings = (value: unknown): string[] => (Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : []);

/** Host de una URL, o null. «https://login.microsoftonline.com.evil.com» no cuela: se compara entero. */
function hostOf(value: string | null): string | null {
	if (!value || !/^https:\/\//i.test(value)) return null;
	try {
		return new URL(value).hostname;
	} catch {
		return null;
	}
}

function isEntraIssuer(iss: string | null): boolean {
	const host = hostOf(iss);
	return host !== null && (ISSUER_HOSTS.has(host) || host.endsWith('.ciamlogin.com'));
}

/** ¿Parece de Entra ID? Por el emisor o por la pareja tid + oid. */
export function isEntraToken(payload: JsonObject | null): boolean {
	if (!payload) return false;
	if (isEntraIssuer(text(payload.iss))) return true;
	return GUID.test(text(payload.tid) ?? '') && GUID.test(text(payload.oid) ?? '');
}

const audiences = (payload: JsonObject) => (Array.isArray(payload.aud) ? strings(payload.aud) : strings([payload.aud]));

const isGraphAudience = (aud: string) => aud.toLowerCase() === GRAPH_APP_ID || GRAPH_HOSTS.has(hostOf(aud) ?? '');

function audienceName(aud: string): string | null {
	if (isGraphAudience(aud)) return 'Microsoft Graph';
	return KNOWN_AUDIENCES.get(aud.toLowerCase()) ?? KNOWN_AUDIENCES.get(hostOf(aud) ?? '') ?? null;
}

/** Traduce un GUID de wids. name es null si no está en la tabla. */
export function directoryRole(id: string): EntraRoleMatch {
	if (id.toLowerCase() === MEMBER_WID) return { id, name: 'Usuario normal (no es un rol de administrador)', en: null, privileged: false };
	const role = ENTRA_ROLES.get(id.toLowerCase());
	return { id, name: role?.name ?? null, en: role?.en ?? null, privileged: role?.privileged ?? false };
}

/** Análisis del token, o null si no parece de Entra ID. */
export function analyzeEntra(token: DecodedToken): EntraInfo | null {
	const payload = token.payload?.json;
	if (!payload || !isEntraToken(payload)) return null;

	const iss = text(payload.iss);
	const auds = audiences(payload);
	const names = auds.map(audienceName).filter((n): n is string => n !== null);
	const isGraph = auds.some(isGraphAudience);
	const delegated = [...new Set((text(payload.scp) ?? '').split(/\s+/).filter(Boolean))];
	const roles = [...new Set(strings(payload.roles))];

	// Un ID token va dirigido a la propia app (aud = su id. de cliente): no lleva permisos ni cliente aparte.
	const accessHints = ['scp', 'appid', 'azp', 'appidacr', 'azpacr', 'idtyp'].some((name) => payload[name] !== undefined);
	const tokenType = accessHints || names.length > 0 || auds.some((a) => a.includes('://')) ? 'access' : 'id';
	const appOnly = tokenType === 'access' && (payload.idtyp === 'app' || (payload.idtyp === undefined && payload.scp === undefined && payload.oid !== undefined && payload.oid === payload.sub));

	let version: EntraInfo['version'] = payload.ver === '1.0' || payload.ver === '2.0' ? payload.ver : null;
	if (!version && iss) version = hostOf(iss)?.startsWith('sts.') ? '1.0' : /\/v2\.0\/?$/.test(iss) ? '2.0' : null;

	const tid = text(payload.tid);
	const tenantId = tid && GUID.test(tid) ? tid.toLowerCase() : null;
	const host = hostOf(iss);
	const keysHost = host && isEntraIssuer(iss) && !host.startsWith('sts.') ? host : 'login.microsoftonline.com';

	const notes: string[] = [];
	const issTenant = iss ? /\/([0-9a-f-]{36})(?:\/|$)/i.exec(iss)?.[1]?.toLowerCase() : undefined;
	if (!isEntraIssuer(iss)) notes.push('El emisor (iss) no es de Microsoft. Tiene tid y oid, pero puede haberlo creado otro sistema.');
	else if (tenantId && issTenant && GUID.test(issTenant) && issTenant !== tenantId) notes.push('El tenant de iss y el de tid no coinciden: en un token auténtico son el mismo.');
	if (isGraph) notes.push('Es para Microsoft Graph: su firma no se puede verificar fuera de Graph, y es normal. Tu aplicación solo debe enviarlo, no validarlo.');
	else if (names.length) notes.push(`Es para una API de Microsoft (${names[0]}). Tu aplicación no debe validarlo ni depender de su contenido.`);
	if (payload.hasgroups === true || (typeof payload._claim_names === 'object' && payload._claim_names !== null && 'groups' in payload._claim_names)) {
		notes.push('El usuario está en demasiados grupos y no caben en el token. Consúltalos con Microsoft Graph.');
	}
	if (tokenType === 'access' && !appOnly && !delegated.length && !roles.length) notes.push('No tiene scp ni roles: la API debería rechazarlo si exige algún permiso.');

	const acr = payload.azpacr ?? payload.appidacr;
	return {
		tokenType,
		version,
		appOnly,
		audienceName: names[0] ?? null,
		isGraph,
		tenantId,
		isConsumer: tenantId === CONSUMER_TENANT,
		jwksUrl: `https://${keysHost}/${tenantId ?? '{tenant}'}/discovery/${version === '1.0' ? '' : 'v2.0/'}keys`,
		delegated,
		application: roles,
		directoryRoles: strings(payload.wids).map(directoryRole),
		amr: strings(payload.amr).map((value) => ({ value, meaning: AMR_VALUES.get(value) ?? null })),
		clientAuth: acr === undefined ? null : (CLIENT_AUTH_VALUES.get(String(acr)) ?? null),
		notes,
	};
}
