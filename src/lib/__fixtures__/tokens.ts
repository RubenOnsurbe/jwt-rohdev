/**
 * Tokens fabricados para los tests, sin firma real. Nombres, tenants e identificadores ficticios.
 */
import { encodeBase64Url, utf8Encode } from '../base64url';

const part = (value: unknown) => encodeBase64Url(utf8Encode(typeof value === 'string' ? value : JSON.stringify(value)));

/** Token con la cabecera y el contenido dados, y una firma de relleno. */
export const fakeToken = (payload: unknown, header: unknown = { alg: 'RS256', typ: 'JWT' }, signature = part('firma de prueba')) => `${part(header)}.${part(payload)}.${signature}`;

export const NOW = 1_800_000_000;
export const TENANT = '11111111-2222-4333-8444-555555555555';
export const USER = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
export const CLIENT = '99999999-8888-4777-8666-555555555555';
const times = { iat: NOW - 60, nbf: NOW - 60, exp: NOW + 3600 };

export const ENTRA_V1_ACCESS = {
	aud: 'api://pruebas-api',
	iss: `https://sts.windows.net/${TENANT}/`,
	...times,
	acr: '1',
	amr: ['pwd', 'mfa'],
	appid: CLIENT,
	appidacr: '1',
	family_name: 'Ficticia',
	given_name: 'Persona',
	ipaddr: '203.0.113.25',
	name: 'Persona Ficticia',
	oid: USER,
	scp: 'Files.Read User.Read',
	sub: 'sujeto-por-aplicacion-0001',
	tid: TENANT,
	unique_name: 'persona@example.com',
	upn: 'persona@example.com',
	ver: '1.0',
	wids: ['62e90394-69f5-4237-9190-012177145e10', 'fe930be7-5e62-47db-91af-98c3a49a38b1', 'b79fbf4d-3ef9-4689-8143-76b194e85509', '00000000-0000-4000-8000-000000000000'],
};

export const ENTRA_V2_ID = {
	aud: CLIENT,
	iss: `https://login.microsoftonline.com/${TENANT}/v2.0`,
	...times,
	name: 'Persona Ficticia',
	nonce: 'abc123',
	oid: USER,
	preferred_username: 'persona@example.com',
	roles: ['Gestor'],
	sub: 'sujeto-por-aplicacion-0001',
	tid: TENANT,
	ver: '2.0',
};

export const ENTRA_V2_APP = {
	aud: '77777777-6666-4555-8444-333333333333',
	iss: `https://login.microsoftonline.com/${TENANT}/v2.0`,
	...times,
	azp: CLIENT,
	azpacr: '2',
	oid: USER,
	roles: ['Pedidos.Read.All', 'Pedidos.Write.All'],
	sub: USER,
	tid: TENANT,
	ver: '2.0',
};

export const ENTRA_GRAPH = { ...ENTRA_V1_ACCESS, aud: '00000003-0000-0000-c000-000000000000', app_displayname: 'App de pruebas' };
