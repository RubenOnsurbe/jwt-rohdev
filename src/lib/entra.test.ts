import { describe, expect, it } from 'vitest';
import { ENTRA_ROLES } from '../data/entra-roles';
import { redact } from './anonymize';
import { decodeToken, type JsonObject } from './decode';
import { analyzeEntra, directoryRole, isEntraToken } from './entra';
import { buildReport } from './report';
import { validateToken } from './validate';
import { CLIENT, ENTRA_GRAPH, ENTRA_V1_ACCESS, ENTRA_V2_APP, ENTRA_V2_ID, NOW, TENANT, USER, fakeToken } from './__fixtures__/tokens';

const analyze = (payload: unknown, header?: unknown) => analyzeEntra(decodeToken(fakeToken(payload, header)));

describe('entra', () => {
	it('access token v1.0 delegado', () => {
		const info = analyze(ENTRA_V1_ACCESS);
		expect(info).toMatchObject({ tokenType: 'access', version: '1.0', appOnly: false, isGraph: false, tenantId: TENANT, delegated: ['Files.Read', 'User.Read'], application: [], clientAuth: 'id. de cliente y secreto' });
		expect(info?.amr.map((a) => a.meaning)).toEqual(['contraseña o secreto de la aplicación', 'autenticación multifactor']);
		expect(info?.jwksUrl).toBe(`https://login.microsoftonline.com/${TENANT}/discovery/keys`);
	});

	it('ID token v2.0', () => {
		expect(analyze(ENTRA_V2_ID)).toMatchObject({ tokenType: 'id', version: '2.0', appOnly: false, application: ['Gestor'], jwksUrl: `https://login.microsoftonline.com/${TENANT}/discovery/v2.0/keys` });
	});

	it('access token v2.0 de aplicación', () => {
		expect(analyze(ENTRA_V2_APP)).toMatchObject({ tokenType: 'access', version: '2.0', appOnly: true, delegated: [], application: ['Pedidos.Read.All', 'Pedidos.Write.All'], clientAuth: 'certificado' });
	});

	it('la versión sale de iss si falta ver', () => {
		expect(analyze({ ...ENTRA_V1_ACCESS, ver: undefined })?.version).toBe('1.0');
		expect(analyze({ ...ENTRA_V2_ID, ver: undefined })?.version).toBe('2.0');
	});

	it.each(['00000003-0000-0000-c000-000000000000', 'https://graph.microsoft.com', 'https://graph.microsoft.com/'])('Microsoft Graph: %s', (aud) => {
		const info = analyze({ ...ENTRA_GRAPH, aud }, { alg: 'RS256', nonce: 'x' });
		expect(info).toMatchObject({ isGraph: true, audienceName: 'Microsoft Graph', tokenType: 'access' });
		expect(info?.notes.join()).toContain('es normal');
	});

	it('traduce wids y deja claro lo que no conoce', () => {
		expect(analyze(ENTRA_V1_ACCESS)?.directoryRoles.map((r) => r.name)).toEqual(['Administrador global', 'Administrador de usuarios', 'Usuario normal (no es un rol de administrador)', null]);
		expect(directoryRole('62E90394-69F5-4237-9190-012177145E10')).toMatchObject({ en: 'Global Administrator', privileged: true });
	});

	it('la tabla de roles tiene GUID válidos y en minúsculas', () => {
		expect(ENTRA_ROLES.size).toBeGreaterThan(100);
		for (const [id, role] of ENTRA_ROLES) {
			expect(id).toMatch(/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/);
			expect(role.name && role.en).toBeTruthy();
		}
	});

	it('no se deja engañar por hosts parecidos', () => {
		for (const iss of ['https://login.microsoftonline.com.malo.example/x/v2.0', 'https://malo.example/login.microsoftonline.com', 'http://login.microsoftonline.com/x', 'https://malociamlogin.com/x', 'login.microsoftonline.com']) {
			expect(isEntraToken({ iss })).toBe(false);
		}
		expect(isEntraToken({ iss: 'https://auth.example.com', sub: 'x' })).toBe(false);
		expect(analyze({ ...ENTRA_V1_ACCESS, aud: 'https://graph.microsoft.com.malo.example' })?.isGraph).toBe(false);
	});

	it('avisa si el emisor no es de Microsoft o el tenant no cuadra', () => {
		expect(analyze({ tid: TENANT, oid: USER, iss: 'https://otro.example' })?.notes.join()).toContain('no es de Microsoft');
		expect(analyze({ ...ENTRA_V2_ID, tid: CLIENT })?.notes.join()).toContain('no coinciden');
	});

	it('tipos inesperados no rompen nada', () => {
		const odd = { iss: `https://sts.windows.net/${TENANT}/`, aud: 7, scp: ['a'], roles: 'x', wids: { a: 1 }, amr: null, tid: 5, ver: 2, appidacr: {} };
		expect(analyze(odd)).toMatchObject({ delegated: [], application: [], directoryRoles: [], tenantId: null });
	});
});

describe('anonimizar e informe', () => {
	const inner = fakeToken({ a: 'interno' });
	const payload: JsonObject = {
		...ENTRA_V1_ACCESS,
		contacto: { principal: 'otra@example.com', telefonos: [{ phone: '+34 600 000 000' }] },
		redes: ['10.1.2.3', 'ok'],
		'ana@example.com': 1,
		anidado: inner,
		html: '<script>alert(1)</script>```',
	};
	const raw = fakeToken(payload, { alg: 'RS256', typ: 'JWT', kid: 'clave-1' });
	const report = (anonymize: boolean) => {
		const token = decodeToken(raw);
		return buildReport({ token, findings: validateToken(token, { now: NOW, leeway: 300, expectedAud: 'persona@example.com' }), verify: null, entra: analyzeEntra(token), anonymize, now: NOW, leeway: 300 });
	};
	const secrets = ['persona@example.com', 'otra@example.com', 'ana@example.com', 'Persona Ficticia', 'Ficticia', USER, 'sujeto-por-aplicacion', '203.0.113.25', '10.1.2.3', '600 000'];

	it('anonimizado: no queda ningún dato personal', () => {
		const text = report(true);
		for (const value of secrets) expect(text).not.toContain(value);
		expect(text).toContain('[correo oculto]');
		expect(text).toContain('Files.Read');
		expect(text).toContain('clave-1');
	});

	it('sin anonimizar: aparecen, pero nunca el token ni su firma', () => {
		expect(report(false)).toContain('persona@example.com');
		for (const text of [report(true), report(false)]) {
			for (const t of [raw, inner]) for (const part of t.split('.').slice(1)) expect(text).not.toContain(part);
			expect(text).toContain('[token oculto]');
		}
	});

	it('el original no cambia', () => {
		const copy = structuredClone(payload);
		redact(payload, true);
		expect(payload).toEqual(copy);
	});

	it('un claim no puede cerrar el bloque de código del informe', () => {
		expect(report(true).split('\n').filter((l) => l.startsWith('```'))).toHaveLength(4);
	});

	it('JWE y tokens rotos también tienen informe', () => {
		for (const t of ['a.b', 'x', `${raw.split('.')[0]}.YQ.YQ.YQ.YQ`]) {
			const token = decodeToken(t);
			expect(buildReport({ token, findings: validateToken(token, { now: NOW, leeway: 0 }), verify: null, entra: null, anonymize: true, now: NOW, leeway: 0 })).toContain('# Informe');
		}
	});
});
