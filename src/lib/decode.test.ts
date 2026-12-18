import { describe, expect, it } from 'vitest';
import { decodeAnyBase64, decodeBase64, decodeBase64Url, encodeBase64, encodeBase64Url, utf8Decode, utf8Encode } from './base64url';
import { MAX_TOKEN_LENGTH, cleanToken } from './clean';
import { decodeToken, jsonDepth, parseJsonObject } from './decode';
import { tokenizeJson } from './json-highlight';
import { fakeToken } from './__fixtures__/tokens';
import { CLAIMS, TOKENS } from './__fixtures__/keys';

describe('clean', () => {
	const token = TOKENS.HS256;

	it('deja igual un token limpio, sin avisos', () => {
		expect(cleanToken(token)).toEqual({ token, notes: [], tooLong: false });
	});

	it.each([
		[`Bearer ${token}`, '«Bearer»'],
		[`bearer   ${token}`, '«Bearer»'],
		[`"${token}"`, 'las comillas'],
		[`'${token}',`, 'las comillas'],
		[`“${token}”`, 'las comillas'],
		[`  ${token.slice(0, 40)}\r\n${token.slice(40, 80)} \n\t${token.slice(80)}\n`, 'espacios o saltos de línea'],
		[`${token.slice(0, 30)}\u200b${token.slice(30)}`, 'espacios o saltos de línea'],
	])('limpia y avisa (%#)', (raw, note) => {
		const result = cleanToken(raw);
		expect(result.token).toBe(token);
		expect(result.notes).toContain(note);
	});

	it.each([`Authorization: Bearer ${token}`, `"Authorization": "Bearer ${token}"`, `authorization:bearer ${token}`, `'Authorization: Bearer ${token}'`])('quita la cabecera Authorization (%#)', (raw) => {
		const result = cleanToken(raw);
		expect(result.token).toBe(token);
		expect(result.notes).toContain('«Authorization:»');
		expect(result.notes).toContain('«Bearer»');
	});

	it('rechaza textos demasiado largos', () => {
		expect(cleanToken('a'.repeat(MAX_TOKEN_LENGTH + 1)).tooLong).toBe(true);
		expect(cleanToken('a'.repeat(MAX_TOKEN_LENGTH * 3)).tooLong).toBe(true);
		expect(cleanToken('a'.repeat(MAX_TOKEN_LENGTH)).tooLong).toBe(false);
	});
});

describe('base64url', () => {
	// Vectores del RFC 4648
	it.each([
		['', ''],
		['f', 'Zg'],
		['fo', 'Zm8'],
		['foo', 'Zm9v'],
		['foob', 'Zm9vYg'],
		['fooba', 'Zm9vYmE'],
		['foobar', 'Zm9vYmFy'],
	])('codifica y decodifica «%s»', (text, encoded) => {
		expect(encodeBase64Url(utf8Encode(text))).toBe(encoded);
		expect(utf8Decode(decodeBase64Url(encoded))).toBe(text);
	});

	it('el relleno es opcional, pero tiene que ser correcto', () => {
		expect(utf8Decode(decodeBase64Url('Zg=='))).toBe('f');
		expect(utf8Decode(decodeBase64Url('Zm8='))).toBe('fo');
		expect(() => decodeBase64Url('Zg=')).toThrow(/relleno/);
		expect(() => decodeBase64Url('Z=g=')).toThrow(/no válido/);
	});

	it('usa el alfabeto URL y lo distingue del normal', () => {
		const bytes = new Uint8Array([0xfb, 0xff, 0xfe]);
		expect(encodeBase64Url(bytes)).toBe('-__-');
		expect(encodeBase64(bytes)).toBe('+//+');
		expect(() => decodeBase64Url('+//+')).toThrow(/Base64 normal/);
		expect(decodeBase64('+//+')).toEqual(bytes);
		expect(decodeAnyBase64('-__-')).toEqual(bytes);
		expect(decodeAnyBase64('+//+')).toEqual(bytes);
	});

	it('indica el carácter y la posición del error', () => {
		expect(() => decodeBase64Url('Zm9$')).toThrow(/«\$» en la posición 4/);
		expect(() => decodeBase64Url('Zmñv')).toThrow(/«ñ» en la posición 3/);
	});

	it('rechaza longitudes imposibles y bits sobrantes', () => {
		expect(() => decodeBase64Url('Zm9vY')).toThrow(/longitud/);
		expect(() => decodeBase64Url('Zh')).toThrow(/último carácter/);
	});

	it('UTF-8 con tildes y emojis, y error si no es UTF-8', () => {
		const text = '¡Añoranza! 你好 👩‍💻🚀';
		expect(utf8Decode(decodeBase64Url(encodeBase64Url(utf8Encode(text))))).toBe(text);
		expect(() => utf8Decode(new Uint8Array([0xff, 0xfe, 0x41]))).toThrow(/UTF-8/);
	});

	it('ida y vuelta con todos los bytes', () => {
		const bytes = Uint8Array.from({ length: 256 }, (_, i) => i);
		expect(decodeBase64Url(encodeBase64Url(bytes))).toEqual(bytes);
		expect(decodeBase64(encodeBase64(bytes))).toEqual(bytes);
	});
});

describe('decode', () => {
	it('decodifica las tres partes, con UTF-8', () => {
		const result = decodeToken(TOKENS.HS256);
		expect(result.kind).toBe('jws');
		expect(result.header.json).toEqual({ alg: 'HS256', typ: 'JWT' });
		expect(result.payload?.json).toEqual(CLAIMS);
		expect(result.payload?.json?.name).toBe('Zoë Muñoz 🚀');
		expect(result.signature?.bytes).toHaveLength(32);
	});

	it.each([
		['una', 1, /opaco/],
		['a.b', 2, /Falta la firma/],
		['a.b.c.d', 4, /4 partes/],
		['.'.repeat(60_000), 12, /12 o más/],
	])('rechaza «%.10s» (%i partes)', (token, count, message) => {
		const result = decodeToken(token);
		expect(result.kind).toBe('invalid');
		expect(result.parts).toHaveLength(count);
		expect(result.error).toMatch(message);
	});

	it('con 2 partes enseña lo que se puede leer', () => {
		const [h, p] = TOKENS.HS256.split('.');
		const result = decodeToken(`${h}.${p}`);
		expect(result.kind).toBe('invalid');
		expect(result.payload?.json).toEqual(CLAIMS);
	});

	it('detecta un JWE de 5 partes y no intenta leer el contenido', () => {
		const header = encodeBase64Url(utf8Encode('{"alg":"RSA-OAEP-256","enc":"A256GCM"}'));
		const result = decodeToken(`${header}.Y2xhdmU.aXY.Y2lmcmFkbw.dGFn`);
		expect(result.kind).toBe('jwe');
		expect(result.header.json?.enc).toBe('A256GCM');
		expect(result.payload).toBeNull();
		expect(result.signature).toBeNull();
	});

	it('JSON no válido: error con la posición y sin el contenido', () => {
		const result = decodeToken(fakeToken('{"a":1,\n"secreto": x}'));
		expect(result.payload?.json).toBeNull();
		expect(result.payload?.error).toMatch(/línea 2, columna 12/);
		expect(result.payload?.error).not.toContain('secreto');
	});

	it.each([
		['{"a":1', /termina antes de tiempo \(línea 1, columna 7\)/],
		['{"a":1,}', /nombre entre comillas dobles \(línea 1, columna 8\)/],
		["{'a':1}", /nombre entre comillas dobles \(línea 1, columna 2\)/],
		['{"a" 1}', /«:»/],
		['{"a":[1 2]}', /«,» o «\]»/],
		['{"a":"x\ny"}', /cadena sin cerrar/],
		['{"a":01}', /«,» o «}» \(línea 1, columna 7\)/],
		['{} x', /sobra texto/],
		['{"a":"\\q"}', /cadena sin cerrar/],
	])('localiza el error de %s', (text, message) => {
		expect(parseJsonObject(text).error).toMatch(message);
	});

	it.each(['[1,2]', '"texto"', '42', 'null'])('exige un objeto: %s', (text) => {
		expect(parseJsonObject(text).error).toMatch(/no un objeto/);
	});

	it('un JSON muy anidado se rechaza sin bloquear', () => {
		const start = performance.now();
		const result = decodeToken(fakeToken(`{"a":${'['.repeat(20_000)}${']'.repeat(20_000)}}`));
		expect(result.payload?.error).toMatch(/niveles/);
		expect(performance.now() - start).toBeLessThan(500);
	});

	it('las llaves dentro de una cadena no cuentan como niveles', () => {
		expect(jsonDepth(JSON.stringify({ a: '[[[[{{{{"\\[[[' }))).toBe(1);
	});

	it('un token de 64 KB se decodifica y colorea rápido', () => {
		const start = performance.now();
		const claims = Object.fromEntries(Array.from({ length: 1500 }, (_, i) => [`claim_${i}`, `valor "${i}"`]));
		const token = fakeToken(claims).slice(0, MAX_TOKEN_LENGTH);
		expect(token.length).toBeGreaterThan(50_000);
		const result = decodeToken(cleanToken(token).token);
		expect(result.payload?.json).toEqual(claims);
		tokenizeJson(JSON.stringify(result.payload?.json, null, 2));
		expect(performance.now() - start).toBeLessThan(1000);
	});

	it('«__proto__» en el token no altera ningún objeto', () => {
		const result = decodeToken(fakeToken('{"__proto__":{"admin":true}}'));
		expect(({} as Record<string, unknown>).admin).toBeUndefined();
		expect(Object.keys(result.payload?.json ?? {})).toEqual(['__proto__']);
	});
});

describe('json-highlight', () => {
	it('clasifica claves, cadenas, números y literales sin perder texto', () => {
		const text = JSON.stringify({ a: 'b:"c"', n: -1.5e10, t: true, z: null, l: [1, 'x'] }, null, 2);
		const tokens = tokenizeJson(text) ?? [];
		expect(tokens.map((t) => t.text).join('')).toBe(text);
		const of = (type: string) => tokens.filter((t) => t.type === type).map((t) => t.text);
		expect(of('key')).toEqual(['"a"', '"n"', '"t"', '"z"', '"l"']);
		expect(of('string')).toEqual(['"b:\\"c\\""', '"x"']);
		expect(of('number')).toEqual(['-15000000000', '1']);
		expect(of('literal')).toEqual(['true', 'null']);
	});

	it('el HTML sigue siendo texto', () => {
		const text = JSON.stringify({ x: '<script>alert(1)</script>' });
		expect((tokenizeJson(text) ?? []).find((t) => t.type === 'string')?.text).toBe('"<script>alert(1)</script>"');
	});

	it('con demasiados fragmentos no colorea, y una cadena enorme no lo bloquea', () => {
		expect(tokenizeJson(JSON.stringify(Array.from({ length: 20_000 }, () => 1)))).toBeNull();
		const start = performance.now();
		expect(tokenizeJson(`"${'\\"a'.repeat(20_000)}"`)).toHaveLength(1);
		tokenizeJson(`"${'a'.repeat(60_000)}`);
		expect(performance.now() - start).toBeLessThan(500);
	});
});
