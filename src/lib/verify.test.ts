import { describe, expect, it } from 'vitest';
import { parseSpki, spkiFromCertificate, spkiFromPkcs1 } from './asn1';
import { decodeBase64, encodeBase64, utf8Encode } from './base64url';
import { decodeToken } from './decode';
import { describeKey, parsePublicKey } from './keys';
import { secretWarnings, verifyToken, type KeyInput } from './verify';
import { CERTIFICATE, CONFUSION_TOKEN, ES256_DER, HMAC_SECRET, JWK, PEM, RS256_NO_KID, RS256_WEAK, RSA_PKCS1_PEM, TOKENS, type KeyName } from './__fixtures__/keys';
import { fakeToken } from './__fixtures__/tokens';

const secret = (value: string, encoding: 'text' | 'base64' = 'text'): KeyInput => ({ mode: 'secret', secret: value, encoding });
const publicKey = (text: string): KeyInput => ({ mode: 'public', text });
const verify = (token: string, input: KeyInput, graph = false) => verifyToken(decodeToken(token), input, { graph });

/** Cambia un claim y deja la firma original. */
const tamper = (token: string) => {
	const [h, , s] = token.split('.');
	return `${h}.${fakeToken({ sub: 'admin' }).split('.')[1]}.${s}`;
};

const KEY_FOR: Record<string, KeyName> = {
	RS256: 'rsa', RS384: 'rsa', RS512: 'rsa', PS256: 'rsa', PS384: 'rsa', PS512: 'rsa',
	ES256: 'p256', ES384: 'p384', ES512: 'p521', EdDSA: 'ed',
};
const ASYMMETRIC = Object.keys(KEY_FOR);
const der = (pem: string) => decodeBase64(pem.replace(/-----[^-]+-----/g, ''));

describe('HMAC', () => {
	it.each(['HS256', 'HS384', 'HS512'])('%s: correcta, secreto erróneo y token modificado', async (alg) => {
		expect((await verify(TOKENS[alg], secret(HMAC_SECRET))).status).toBe('valid');
		expect((await verify(TOKENS[alg], secret(`${HMAC_SECRET}x`))).status).toBe('invalid');
		expect((await verify(tamper(TOKENS[alg]), secret(HMAC_SECRET))).status).toBe('invalid');
	});

	it('secreto en Base64 y Base64URL', async () => {
		const b64 = encodeBase64(utf8Encode(HMAC_SECRET));
		expect((await verify(TOKENS.HS256, secret(b64, 'base64'))).status).toBe('valid');
		expect((await verify(TOKENS.HS256, secret(b64, 'text'))).status).toBe('invalid');
		expect((await verify(TOKENS.HS256, secret('no es base64!', 'base64'))).status).toBe('unverified');
	});

	it('sin secreto, o con clave pública elegida pero vacía, no se verifica', async () => {
		expect((await verify(TOKENS.HS256, secret(''))).status).toBe('unverified');
		expect((await verify(TOKENS.HS256, publicKey(''))).status).toBe('unverified');
	});

	it('avisa de secretos cortos o comunes', () => {
		expect(secretWarnings('corto-pero-raro-9$', 'text', 'HS256')[0]).toContain('bits');
		expect(secretWarnings('contraseña', 'text', 'HS256')).toHaveLength(2);
		expect(secretWarnings('your-256-bit-secret', 'text', 'HS256')).toHaveLength(2);
		expect(secretWarnings('a'.repeat(64), 'text', 'HS256')[0]).toContain('común');
		expect(secretWarnings(HMAC_SECRET, 'text', 'HS512')).toEqual([]);
		expect(secretWarnings(encodeBase64(new Uint8Array(31)), 'base64', 'HS256')).toHaveLength(1);
	});
});

describe('clave pública', () => {
	const formats: [string, (k: KeyName) => string][] = [
		['PEM', (k) => PEM[k]],
		['X.509', (k) => CERTIFICATE[k]],
		['JWK', (k) => JSON.stringify(JWK[k])],
		['JWKS', () => JSON.stringify({ keys: Object.values(JWK) })],
	];

	for (const [format, make] of formats) {
		it.each(ASYMMETRIC)(`%s con ${format}`, async (alg) => {
			const input = publicKey(make(KEY_FOR[alg]));
			const ok = await verify(TOKENS[alg], input);
			expect(ok.status).toBe('valid');
			expect(ok.keyUsed).toContain(format);
			expect((await verify(tamper(TOKENS[alg]), input)).status).toBe('invalid');
		});
	}

	it('otra clave del mismo tipo: firma inválida', async () => {
		expect((await verify(TOKENS.RS256, publicKey(PEM.rsaOther))).status).toBe('invalid');
		expect((await verify(TOKENS.RS256, publicKey(CERTIFICATE.rsaOther))).status).toBe('invalid');
	});

	it('clave de otro tipo o curva: no se usa', async () => {
		for (const [token, pem] of [[TOKENS.RS256, PEM.p256], [TOKENS.ES256, PEM.rsa], [TOKENS.ES256, PEM.p384], [TOKENS.EdDSA, PEM.p256]]) {
			const r = await verify(token, publicKey(pem));
			expect(r.status).toBe('unverified');
			expect(r.title).toContain('no es para este algoritmo');
		}
	});

	it('una clave que declara otro alg no se usa', async () => {
		expect((await verify(TOKENS.PS256, publicKey(JSON.stringify({ ...JWK.rsa, alg: 'RS256' })))).status).toBe('unverified');
		expect((await verify(TOKENS.RS256, publicKey(JSON.stringify({ ...JWK.rsa, alg: 'RS256' })))).status).toBe('valid');
	});

	it('JWKS sin kid en el token: prueba todas y dice cuál funciona', async () => {
		const r = await verify(RS256_NO_KID, publicKey(JSON.stringify({ keys: [JWK.p256, JWK.rsaOther, JWK.rsa] })));
		expect(r.status).toBe('valid');
		expect(r.keyUsed).toContain('kid-rsa');
		expect(r.detail).toContain('no tiene kid');
		expect((await verify(RS256_NO_KID, publicKey(JSON.stringify({ keys: [JWK.rsaOther, JWK.rsaWeak] })))).status).toBe('invalid');
	});

	it('JWKS sin la clave del kid: no se verifica con otra', async () => {
		const r = await verify(TOKENS.RS256, publicKey(JSON.stringify({ keys: [JWK.rsaOther] })));
		expect(r.status).toBe('unverified');
		expect(r.title).toContain('JWKS');
	});

	it('PKCS#1, lista de claves suelta y Base64 sin cabeceras PEM', async () => {
		expect((await verify(TOKENS.RS256, publicKey(RSA_PKCS1_PEM))).status).toBe('valid');
		expect((await verify(TOKENS.RS256, publicKey(JSON.stringify([JWK.rsa])))).status).toBe('valid');
		expect((await verify(TOKENS.RS256, publicKey(PEM.rsa.replace(/-----[^-]+-----/g, '')))).status).toBe('valid');
		expect((await verify(TOKENS.RS256, publicKey(`${CERTIFICATE.rsaOther}\n${CERTIFICATE.rsa}`))).status).toBe('valid');
	});

	it('avisa de una clave RSA de 1024 bits', async () => {
		const r = await verify(RS256_WEAK, publicKey(PEM.rsaWeak));
		expect(r.warnings.join()).toContain('1024');
	});

	it('firma ECDSA en DER: inválida por longitud, con explicación', async () => {
		const r = await verify(ES256_DER, publicKey(PEM.p256));
		expect(r.status).toBe('invalid');
		expect(r.detail).toContain('DER');
	});

	it('token con firma pública y secreto elegido: pide la clave pública', async () => {
		expect((await verify(TOKENS.RS256, secret('algo'))).status).toBe('unverified');
	});

	it('Microsoft Graph: no verificable en lugar de inválida', async () => {
		expect((await verify(TOKENS.RS256, publicKey(PEM.rsaOther), true)).status).toBe('unverifiable');
	});
});

describe('ataques', () => {
	it.each([
		['PEM', publicKey(PEM.rsa)],
		['certificado', publicKey(CERTIFICATE.rsa)],
		['JWK', publicKey(JSON.stringify(JWK.rsa))],
		['JWKS', publicKey(JSON.stringify({ keys: [JWK.rsa] }))],
		['PEM como secreto', secret(PEM.rsa)],
		['PEM como secreto con salto final', secret(`${PEM.rsa}\n`)],
		['JWK como secreto', secret(JSON.stringify(JWK.rsa))],
		['certificado como secreto', secret(CERTIFICATE.rsa)],
		['DER como secreto Base64', secret(encodeBase64(der(PEM.rsa)), 'base64')],
	])('confusión HS256 + clave pública (%s) → PELIGRO', async (_, input) => {
		const r = await verify(CONFUSION_TOKEN, input);
		expect(r.status).toBe('danger');
		expect(r.title).toContain('confusión');
	});

	it('un HS256 legítimo con una clave pública también es PELIGRO', async () => {
		expect((await verify(TOKENS.HS256, publicKey(PEM.rsa))).status).toBe('danger');
	});

	it.each(['none', 'None', 'NONE'])('alg %s nunca es válido, con cualquier clave', async (alg) => {
		for (const signature of ['', 'YWJj']) {
			const token = fakeToken({ sub: 'admin' }, { alg }, signature);
			for (const input of [secret(''), secret(HMAC_SECRET), publicKey(PEM.rsa), publicKey('')]) {
				expect((await verify(token, input)).status).toBe('danger');
			}
		}
	});

	it('firma vacía → PELIGRO', async () => {
		const [h, p] = TOKENS.RS256.split('.');
		expect((await verify(`${h}.${p}.`, publicKey(PEM.rsa))).status).toBe('danger');
	});

	it.each(['hs256', 'RS1', 'constructor', '__proto__', '', 'ES256K'])('alg desconocido «%s»: no se verifica', async (alg) => {
		expect((await verify(fakeToken({}, { alg }), secret(HMAC_SECRET))).status).toBe('unverified');
	});

	it('una clave incluida en la cabecera no se usa', async () => {
		const token = fakeToken({}, { alg: 'RS256', jwk: JWK.rsa });
		expect((await verify(token, publicKey(''))).status).toBe('unverified');
	});
});

describe('lectura de claves', () => {
	it.each(['PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY', 'ENCRYPTED PRIVATE KEY', 'OPENSSH PRIVATE KEY'])('rechaza «%s» sin leerla', async (label) => {
		const text = `-----BEGIN ${label}-----\nAAAA\n-----END ${label}-----`;
		const parsed = parsePublicKey(text);
		expect(parsed.ok === false && parsed.error).toBe('private');
		expect((await verify(TOKENS.RS256, publicKey(text))).privateKey).toBe(true);
		expect((await verify(TOKENS.HS256, secret(text))).privateKey).toBe(true);
	});

	it('rechaza un JWK o JWKS privado', () => {
		for (const value of [{ ...JWK.rsa, d: 'AQAB' }, { ...JWK.p256, d: 'AQAB' }, { keys: [JWK.rsa, { ...JWK.ed, d: 'AQAB' }] }]) {
			const parsed = parsePublicKey(JSON.stringify(value));
			expect(parsed.ok === false && parsed.error).toBe('private');
		}
	});

	it('JWK simétrico: indica que va en Secreto', () => {
		const parsed = parsePublicKey('{"kty":"oct","k":"AAAA"}');
		expect(parsed.ok === false && parsed.error).toBe('symmetric');
	});

	it('en un JWKS salta las claves que no sirven', () => {
		const parsed = parsePublicKey(JSON.stringify({ keys: [{ ...JWK.rsaOther, use: 'enc' }, { kty: 'oct', k: 'AA' }, JWK.rsa, 7] }));
		expect(parsed.ok && [parsed.keys.length, parsed.skipped]).toEqual([1, 3]);
	});

	it('describe las claves', () => {
		const one = (text: string) => {
			const parsed = parsePublicKey(text);
			return parsed.ok ? describeKey(parsed.keys[0]) : parsed.message;
		};
		expect(one(PEM.rsa)).toBe('RSA de 2048 bits');
		expect(one(JSON.stringify(JWK.rsa))).toBe('RSA de 2048 bits · kid kid-rsa');
		expect(one(CERTIFICATE.p521)).toBe('EC P-521');
		expect(one(PEM.ed)).toBe('Ed25519');
	});

	it.each(['hola', '{"kty":', '{}', '{"keys":[]}', '-----BEGIN PUBLIC KEY-----', '-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----', '-----BEGIN CERTIFICATE REQUEST-----\nAAAA\n-----END CERTIFICATE REQUEST-----', '{"kty":"RSA","n":"***","e":"AQAB"}', '{"kty":"EC","crv":"secp256k1","x":"AA","y":"AA"}', 'x'.repeat(600_000)])(
		'entrada no válida (%#): error controlado',
		(text) => {
			const parsed = parsePublicKey(text);
			expect(parsed.ok).toBe(false);
			expect(parsed.ok === false && parsed.message.length).toBeGreaterThan(10);
		},
	);
});

describe('asn1', () => {
	it('saca del certificado la misma clave que el PEM', () => {
		for (const name of Object.keys(PEM) as KeyName[]) expect(spkiFromCertificate(der(CERTIFICATE[name]))).toEqual(der(PEM[name]));
	});

	it('convierte PKCS#1 en la misma SPKI', () => {
		expect(spkiFromPkcs1(der(RSA_PKCS1_PEM))).toEqual(der(PEM.rsa));
	});

	it('cualquier recorte o byte cambiado da error o un resultado, pero no se cuelga', () => {
		const cert = der(CERTIFICATE.p256);
		const start = performance.now();
		for (let i = 0; i < cert.length; i++) {
			expect(() => spkiFromCertificate(cert.slice(0, i))).toThrow();
			const changed = cert.slice();
			changed[i] ^= 0xff;
			try {
				parseSpki(spkiFromCertificate(changed));
			} catch (error) {
				expect(error).toBeInstanceOf(Error);
			}
		}
		expect(performance.now() - start).toBeLessThan(2000);
	});

	it('rechaza datos enormes y longitudes indefinidas', () => {
		expect(() => parseSpki(new Uint8Array(70_000))).toThrow(/grande/);
		expect(() => parseSpki(new Uint8Array([0x30, 0x80, 0, 0]))).toThrow(/Longitud/);
	});
});
