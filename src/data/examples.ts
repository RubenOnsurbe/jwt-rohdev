/**
 * Ejemplos para probar la herramienta. Personas, tenants e identificadores ficticios.
 * Se firman en el navegador al pulsar el botón, con una clave de usar y tirar.
 */
const TENANT = '11111111-2222-4333-8444-555555555555';

export const EXAMPLE_SECRET = 'ejemplo-de-jwt.rohdev.es-no-lo-uses-en-ningun-sitio';

export const basicExample = (now: number) => ({
	iss: 'https://auth.example.com/',
	sub: 'usuario-1024',
	aud: 'https://api.example.com',
	name: 'Lucía Ejemplo',
	email: 'lucia@example.com',
	scope: 'pedidos:leer pedidos:crear',
	iat: now,
	exp: now + 3600,
});

export const entraExample = (now: number) => ({
	aud: 'api://pedidos-api',
	iss: `https://sts.windows.net/${TENANT}/`,
	iat: now - 60,
	nbf: now - 60,
	exp: now + 4200,
	acr: '1',
	amr: ['pwd', 'mfa'],
	appid: '99999999-8888-4777-8666-555555555555',
	appidacr: '1',
	family_name: 'Ejemplo',
	given_name: 'Lucía',
	ipaddr: '203.0.113.25',
	name: 'Lucía Ejemplo',
	oid: 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee',
	roles: ['Pedidos.Gestor'],
	scp: 'Pedidos.Read Pedidos.Write User.Read',
	sub: 'Ejemplo-sub-por-aplicacion-0001',
	tid: TENANT,
	unique_name: 'lucia@example.com',
	upn: 'lucia@example.com',
	uti: 'ejemplo-uti-0001',
	ver: '1.0',
	wids: ['fe930be7-5e62-47db-91af-98c3a49a38b1', 'b79fbf4d-3ef9-4689-8143-76b194e85509'],
});
