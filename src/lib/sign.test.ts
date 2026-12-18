import { describe, expect, it } from 'vitest';
import { decodeToken } from './decode';
import { SIGN_ALGORITHMS, generateKeyPair, generateSecret, isHmac, setJsonField, signToken } from './sign';
import { algInfo, secretBytes, secretWarnings, verifyToken } from './verify';

const payload = { sub: 'prueba', name: 'Ñandú 🚀', exp: 1_900_000_000 };

describe('crear → verificar', () => {
	it.each(SIGN_ALGORITHMS)('%s', async (alg) => {
		if (isHmac(alg)) {
			const secret = generateSecret(alg);
			const bytes = secretBytes(secret, 'base64');
			expect(bytes).toHaveLength(algInfo(alg).size);
			expect(secretWarnings(secret, 'base64', alg)).toEqual([]);
			const token = decodeToken(await signToken({ alg, typ: 'JWT' }, payload, alg, bytes));
			expect(token.payload?.json).toEqual(payload);
			expect((await verifyToken(token, { mode: 'secret', secret, encoding: 'base64' })).status).toBe('valid');
			expect((await verifyToken(token, { mode: 'secret', secret: generateSecret(alg), encoding: 'base64' })).status).toBe('invalid');
			return;
		}
		const pair = await generateKeyPair(alg);
		const other = await generateKeyPair(alg);
		const token = decodeToken(await signToken({ alg, typ: 'JWT', kid: pair.kid }, payload, alg, pair.privateKey));
		for (const text of [pair.publicPem, pair.publicJwk, `{"keys":[${other.publicJwk},${pair.publicJwk}]}`]) {
			expect((await verifyToken(token, { mode: 'public', text })).status).toBe('valid');
		}
		expect((await verifyToken(token, { mode: 'public', text: other.publicPem })).status).toBe('invalid');
	}, 60_000);

	it('la clave privada no se puede exportar ni aparece en la pública', async () => {
		const pair = await generateKeyPair('ES256');
		expect(pair.privateKey.extractable).toBe(false);
		await expect(crypto.subtle.exportKey('jwk', pair.privateKey)).rejects.toThrow();
		expect(JSON.parse(pair.publicJwk)).not.toHaveProperty('d');
	});

	it('el alg de la cabecera es siempre el que se usa para firmar', async () => {
		const token = decodeToken(await signToken({ alg: 'none', typ: 'JWT' }, payload, 'HS256', secretBytes('x'.repeat(40), 'text')));
		expect(token.header.json?.alg).toBe('HS256');
	});

	it('no mezcla secretos y pares de claves', async () => {
		const pair = await generateKeyPair('ES256');
		await expect(signToken({}, payload, 'ES256', new Uint8Array(32))).rejects.toThrow();
		await expect(signToken({}, payload, 'HS256', pair.privateKey)).rejects.toThrow();
		await expect(signToken({}, payload, 'HS256', new Uint8Array(0))).rejects.toThrow();
	});
});

describe('setJsonField', () => {
	it('añade o cambia un campo, y no toca un JSON roto', () => {
		expect(JSON.parse(setJsonField('{"a":1}', 'exp', 5) ?? '')).toEqual({ a: 1, exp: 5 });
		expect(JSON.parse(setJsonField('', 'exp', 5) ?? '')).toEqual({ exp: 5 });
		expect(setJsonField('{"a":', 'exp', 5)).toBeNull();
	});
});
