import { describe, expect, it } from 'vitest';
import { dateClaim, describeClaim, formatCountdown, formatDate, formatDuration, sensitiveKind } from './claims';
import { decodeToken } from './decode';
import { DEFAULT_LEEWAY, timeStatus, validateToken, type Finding, type ValidateOptions } from './validate';
import { NOW, fakeToken } from './__fixtures__/tokens';

const check = (payload: unknown, header?: unknown, options: Partial<ValidateOptions> = {}, signature?: string): Map<string, Finding> =>
	new Map(validateToken(decodeToken(fakeToken(payload, header, signature)), { now: NOW, leeway: DEFAULT_LEEWAY, ...options }).map((f) => [f.id, f]));

const severity = (findings: Map<string, Finding>, id: string) => findings.get(id)?.severity;

describe('algoritmo y firma', () => {
	it.each(['none', 'None', 'NONE', 'nOnE', ' none '])('alg «%s» es un peligro', (alg) => {
		const f = check({ exp: NOW + 600 }, { alg }, {}, '');
		expect(severity(f, 'alg-none')).toBe('danger');
		expect([...f.keys()][0]).toBe('alg-none');
	});

	it('firma vacía con otro algoritmo también es un peligro', () => {
		expect(severity(check({}, { alg: 'RS256' }, {}, ''), 'signature-empty')).toBe('danger');
	});

	it('cabecera sin alg o con un alg que no es texto', () => {
		expect(severity(check({}, { typ: 'JWT' }), 'alg-missing')).toBe('error');
		expect(severity(check({}, { alg: 256 }), 'alg-missing')).toBe('error');
	});

	it('avisa si la cabecera trae su propia clave', () => {
		expect(check({}, { alg: 'RS256', jku: 'https://malo.example', jwk: {} }).get('embedded-key')?.title).toContain('jku, jwk');
	});

	it('JWE: informa y no revisa fechas', () => {
		const jwe = `${fakeToken({}, { alg: 'RSA-OAEP', enc: 'A256GCM' }).split('.')[0]}.YQ.YQ.YQ.YQ`;
		const findings = validateToken(decodeToken(jwe), { now: NOW, leeway: 0 });
		expect(findings.map((f) => f.id)).toEqual(['format']);
		expect(findings[0].severity).toBe('info');
	});
});

describe('fechas', () => {
	it.each([
		[NOW + 3600, 'ok', 'valid'],
		[NOW + 120, 'warn', 'expiring'],
		[NOW - 60, 'warn', 'expiring'],
		[NOW - DEFAULT_LEEWAY, 'error', 'expired'],
		[NOW - 7200, 'error', 'expired'],
	])('exp %i → %s, %s', (exp, expected, status) => {
		expect(severity(check({ exp }), 'exp')).toBe(expected);
		expect(timeStatus({ exp }, NOW, DEFAULT_LEEWAY)).toBe(status);
	});

	it('sin margen, un token caducado hace un segundo ha caducado', () => {
		expect(severity(check({ exp: NOW - 1 }, undefined, { leeway: 0 }), 'exp')).toBe('error');
		expect(severity(check({ exp: NOW }, undefined, { leeway: 0 }), 'exp')).toBe('error');
	});

	it('nbf futuro, con y sin margen', () => {
		expect(severity(check({ nbf: NOW + 3600 }), 'nbf')).toBe('error');
		expect(severity(check({ nbf: NOW + 60 }), 'nbf')).toBe('info');
		expect(severity(check({ nbf: NOW + 60 }, undefined, { leeway: 0 }), 'nbf')).toBe('error');
		expect(severity(check({ nbf: NOW - 60 }), 'nbf')).toBe('ok');
		expect(timeStatus({ exp: NOW + 9000, nbf: NOW + 3600 }, NOW, DEFAULT_LEEWAY)).toBe('not-yet');
	});

	it('iat en el futuro', () => {
		expect(severity(check({ iat: NOW + 3600 }), 'iat-future')).toBe('warn');
		expect(check({ iat: NOW + 60 }).has('iat-future')).toBe(false);
	});

	it('sin exp', () => {
		expect(severity(check({}), 'exp-missing')).toBe('warn');
		expect(timeStatus({}, NOW, 0)).toBe('no-exp');
	});

	it('vida de más de 24 h', () => {
		expect(severity(check({ iat: NOW, exp: NOW + 86_401 }), 'long-life')).toBe('warn');
		expect(check({ iat: NOW, exp: NOW + 86_400 }).has('long-life')).toBe(false);
		expect(severity(check({ nbf: NOW, exp: NOW + 30 * 86_400 }), 'long-life')).toBe('warn');
	});

	it('exp como texto, en milisegundos o anterior a iat', () => {
		expect(severity(check({ exp: String(NOW) }), 'exp-type')).toBe('error');
		expect(timeStatus({ exp: String(NOW) }, NOW, 0)).toBe('unknown');
		expect(severity(check({ exp: NOW * 1000 }), 'exp-ms')).toBe('warn');
		expect(severity(check({ iat: NOW, exp: NOW - 10 }), 'exp-order')).toBe('error');
	});
});

describe('emisor y audiencia', () => {
	const payload = { iss: 'https://auth.example.com/', aud: ['api://uno', 'api://dos'], exp: NOW + 600 };

	it('coinciden', () => {
		const f = check(payload, undefined, { expectedIss: ' https://auth.example.com/ ', expectedAud: 'api://dos' });
		expect(severity(f, 'iss')).toBe('ok');
		expect(severity(f, 'aud')).toBe('ok');
		expect(severity(check({ aud: 'api://uno' }, undefined, { expectedAud: 'api://uno' }), 'aud')).toBe('ok');
	});

	it('no coinciden', () => {
		const f = check(payload, undefined, { expectedIss: 'https://otro.example.com', expectedAud: 'api://tres' });
		expect(severity(f, 'iss')).toBe('error');
		expect(severity(f, 'aud')).toBe('error');
	});

	it('la comparación es exacta y explica la barra final', () => {
		const iss = check(payload, undefined, { expectedIss: 'https://auth.example.com' }).get('iss');
		expect(iss?.severity).toBe('error');
		expect(iss?.detail).toContain('barra final');
		expect(severity(check({ aud: 'api://uno-mas' }, undefined, { expectedAud: 'api://uno' }), 'aud')).toBe('error');
	});

	it('sin valores esperados no se comprueba; sin iss ni aud, se dice', () => {
		expect(check(payload).has('iss')).toBe(false);
		const f = check({}, undefined, { expectedIss: 'a', expectedAud: 'b' });
		expect(f.get('iss')?.detail).toContain('no tiene iss');
		expect(f.get('aud')?.detail).toContain('no tiene aud');
	});
});

describe('claims', () => {
	it('reconoce las fechas por nombre y por valor', () => {
		expect(dateClaim('exp', NOW)).toBe(NOW);
		expect(dateClaim('auth_time', 0)).toBe(0);
		expect(dateClaim('updated_at', NOW)).toBe(NOW);
		expect(dateClaim('session_exp', NOW)).toBe(NOW);
		expect(dateClaim('pwd_exp', 300)).toBeNull();
		expect(dateClaim('importe', NOW)).toBeNull();
		expect(dateClaim('exp', '1')).toBeNull();
		expect(dateClaim('exp', 1e300)).toBeNull();
	});

	it('formatea en la zona indicada, en UTC y en relativo', () => {
		const date = formatDate('exp', NOW, NOW + 7200, 'Europe/Madrid');
		expect(date.utc).toBe('15/01/2027, 08:00:00 UTC');
		expect(date.local).toContain('09:00:00');
		expect(date.relative).toBe('caducó hace 2 h');
		expect(formatDate('exp', NOW + 42 * 60, NOW).relative).toBe('caduca en 42 min');
	});

	it('duraciones y cuenta atrás', () => {
		expect([59, 60, 3660, 3 * 86_400, 90 * 86_400, 800 * 86_400].map(formatDuration)).toEqual(['59 s', '1 min', '1 h 1 min', '3 días', '2 meses', '2 años']);
		expect(formatCountdown(NOW + 2533, NOW)).toBe('CADUCA EN 00:42:13');
		expect(formatCountdown(NOW + 3 * 86_400 + 3661, NOW)).toBe('CADUCA EN 3 D 01:01:01');
		expect(formatCountdown(NOW - 600, NOW)).toBe('CADUCADO HACE 00:10:00');
	});

	it('marca los datos personales por nombre y por valor', () => {
		expect(sensitiveKind('email', 'x')).toBe('correo');
		expect(sensitiveKind('UPN', 'x')).toBe('nombre');
		expect(sensitiveKind('contacto', 'ana@example.com')).toBe('correo');
		expect(sensitiveKind('origen', '203.0.113.7')).toBe('IP');
		expect(sensitiveKind('origen', '2001:db8::1')).toBe('IP');
		expect(sensitiveKind('lista', ['a', 'ana@example.com'])).toBe('correo');
		expect(sensitiveKind('ver', '1.0')).toBeNull();
		expect(sensitiveKind('hora', '12:30:00')).toBeNull();
		expect(sensitiveKind('scope', 'openid')).toBeNull();
	});

	it('en Entra ID manda el significado de Microsoft', () => {
		expect(describeClaim('sub')).not.toBe(describeClaim('sub', true));
		expect(describeClaim('xms_loquesea', true)).toContain('Microsoft');
		expect(describeClaim('xms_loquesea')).toBeNull();
		expect(describeClaim('mi_claim', true)).toBeNull();
	});
});
