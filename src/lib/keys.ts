/**
 * Lectura de claves públicas pegadas: PEM (SPKI y PKCS#1), certificado X.509 en PEM, JWK y JWKS.
 * Las claves privadas se rechazan siempre, sin analizarlas.
 */
import { DerError, bitLength, parseSpki, spkiFromCertificate, spkiFromPkcs1, type Curve } from './asn1';
import { decodeBase64, decodeBase64Url } from './base64url';
import { isObject, parseJsonObject, type JsonObject } from './decode';

export const MAX_KEY_LENGTH = 512 * 1024;
const MAX_KEYS = 100;

export type KeyFormat = 'PEM' | 'X.509' | 'JWK' | 'JWKS';

export interface PublicKeyMaterial {
	type: 'RSA' | 'EC' | 'OKP';
	curve?: Curve | 'Ed25519';
	bits?: number;
	kid?: string;
	/** Algoritmo que declara la propia clave (solo JWK). */
	alg?: string;
	format: KeyFormat;
	source: { kind: 'spki'; der: Uint8Array } | { kind: 'jwk'; jwk: JsonWebKey };
}

export type KeyError = 'empty' | 'private' | 'symmetric' | 'invalid';

export type KeyParseResult =
	| { ok: true; format: KeyFormat; keys: PublicKeyMaterial[]; /** Claves del JWKS que no se pueden usar. */ skipped: number }
	| { ok: false; error: KeyError; message: string };

const fail = (error: KeyError, message: string): KeyParseResult => ({ ok: false, error, message });

export const PRIVATE_MESSAGE =
	'Esto es una clave privada. No la uses aquí ni en ninguna web: para verificar basta la pública. La hemos quitado del campo; si era real, valora cambiarla.';

/** Indicios de clave privada en un texto, aunque esté mal formada. */
export function looksPrivate(text: string): boolean {
	if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY/i.test(text)) return true;
	// «d» solo existe en las claves privadas RSA, EC y OKP.
	return /"kty"\s*:/.test(text) && /"(?:d|dp|dq|qi)"\s*:\s*"/.test(text);
}

const B64U = /^[A-Za-z0-9_-]+$/;
const str = (jwk: JsonObject, name: string): string | undefined => {
	const value = jwk[name];
	return typeof value === 'string' && value.length < 4096 ? value : undefined;
};
const b64 = (jwk: JsonObject, name: string): string | undefined => {
	const value = str(jwk, name)?.replace(/=+$/, '');
	return value && B64U.test(value) ? value : undefined;
};

const EC_CURVES: readonly string[] = ['P-256', 'P-384', 'P-521'];

/** Convierte un JWK en clave pública. Solo copia los campos públicos que hacen falta. */
function fromJwk(jwk: JsonObject, format: 'JWK' | 'JWKS'): PublicKeyMaterial | string {
	if (jwk.use !== undefined && jwk.use !== 'sig') return 'Esta clave es para cifrar (use: enc), no para verificar firmas.';
	const common = { kid: str(jwk, 'kid'), alg: str(jwk, 'alg'), format };
	const crv = str(jwk, 'crv');
	const x = b64(jwk, 'x');
	const y = b64(jwk, 'y');
	switch (jwk.kty) {
		case 'RSA': {
			const n = b64(jwk, 'n');
			const e = b64(jwk, 'e');
			if (!n || !e) return 'A la clave RSA le faltan n o e, o no están en Base64URL.';
			try {
				return { ...common, type: 'RSA', bits: bitLength(decodeBase64Url(n)), source: { kind: 'jwk', jwk: { kty: 'RSA', n, e } } };
			} catch {
				return 'El módulo (n) de la clave RSA no es Base64URL válido.';
			}
		}
		case 'EC':
			if (!crv || !EC_CURVES.includes(crv)) return 'La curva (crv) tiene que ser P-256, P-384 o P-521.';
			if (!x || !y) return 'A la clave EC le faltan x o y, o no están en Base64URL.';
			return { ...common, type: 'EC', curve: crv as Curve, source: { kind: 'jwk', jwk: { kty: 'EC', crv, x, y } } };
		case 'OKP':
			if (crv !== 'Ed25519') return 'De las claves OKP solo se admite Ed25519.';
			if (!x) return 'A la clave Ed25519 le falta x o no está en Base64URL.';
			return { ...common, type: 'OKP', curve: 'Ed25519', source: { kind: 'jwk', jwk: { kty: 'OKP', crv, x } } };
		default:
			return 'El tipo de clave (kty) no se admite: tiene que ser RSA, EC u OKP.';
	}
}

const isPrivateJwk = (jwk: JsonObject) => ['d', 'p', 'q', 'dp', 'dq', 'qi'].some((name) => jwk[name] !== undefined);

function parseJson(text: string): KeyParseResult {
	const { json, error } = parseJsonObject(text);
	if (!json) return fail('invalid', `Parece un JWK, pero no se puede leer. ${error}`);

	if (Array.isArray(json.keys)) {
		const list = json.keys.filter(isObject);
		if (list.some(isPrivateJwk)) return fail('private', PRIVATE_MESSAGE);
		if (!list.length) return fail('invalid', 'El JWKS no tiene ninguna clave en «keys».');
		if (list.length > MAX_KEYS) return fail('invalid', `El JWKS tiene más de ${MAX_KEYS} claves.`);
		const keys = list.map((jwk) => fromJwk(jwk, 'JWKS')).filter((k): k is PublicKeyMaterial => typeof k !== 'string');
		if (!keys.length) return fail('invalid', 'Ninguna clave del JWKS sirve para verificar firmas con clave pública.');
		return { ok: true, format: 'JWKS', keys, skipped: json.keys.length - keys.length };
	}

	if (isPrivateJwk(json)) return fail('private', PRIVATE_MESSAGE);
	if (json.kty === 'oct') return fail('symmetric', 'Es una clave simétrica (kty: oct). Elige «Secreto» y escribe ahí su valor k en Base64.');
	const key = fromJwk(json, 'JWK');
	return typeof key === 'string' ? fail('invalid', key) : { ok: true, format: 'JWK', keys: [key], skipped: 0 };
}

function parsePem(text: string): KeyParseResult {
	const blocks = [...text.matchAll(/-----BEGIN ([A-Z0-9 ]+)-----([^-]*)-----END \1-----/g)].slice(0, MAX_KEYS);
	if (!blocks.length) return fail('invalid', 'El PEM está incompleto: tiene que incluir las líneas BEGIN y END.');
	const keys: PublicKeyMaterial[] = [];
	let format: KeyFormat = 'PEM';
	for (const [, label, body] of blocks) {
		try {
			const der = decodeBase64(body);
			let spki: Uint8Array;
			let blockFormat: KeyFormat = 'PEM';
			if (label === 'PUBLIC KEY') spki = der;
			else if (label === 'RSA PUBLIC KEY') spki = spkiFromPkcs1(der);
			else if (label === 'CERTIFICATE' || label === 'X509 CERTIFICATE' || label === 'TRUSTED CERTIFICATE') {
				spki = spkiFromCertificate(der);
				blockFormat = 'X.509';
			} else return fail('invalid', `No se admite un PEM de tipo «${label}». Usa PUBLIC KEY o CERTIFICATE.`);
			if (!keys.length) format = blockFormat;
			keys.push({ ...parseSpki(spki), format: blockFormat, source: { kind: 'spki', der: spki } });
		} catch (error) {
			const reason = error instanceof DerError || error instanceof Error ? error.message : '';
			return fail('invalid', `No se puede leer el bloque «${label}». ${reason}`);
		}
	}
	return { ok: true, format, keys, skipped: 0 };
}

/** Lee una clave pública en cualquiera de los formatos admitidos. Nunca lanza. */
export function parsePublicKey(input: string): KeyParseResult {
	if (input.length > MAX_KEY_LENGTH) return fail('invalid', 'El texto es demasiado largo para ser una clave.');
	const text = input.replace(/^\ufeff/, '').trim();
	if (!text) return fail('empty', 'Pega una clave pública.');
	if (looksPrivate(text)) return fail('private', PRIVATE_MESSAGE);
	if (text.startsWith('{')) return parseJson(text);
	if (text.startsWith('[')) return parseJson(`{"keys":${text}}`);
	if (text.includes('-----BEGIN')) return parsePem(text);
	// Base64 sin las líneas BEGIN y END: se acepta si por dentro es una clave o un certificado.
	if (/^[A-Za-z0-9+/=\s]{80,}$/.test(text)) {
		for (const label of ['PUBLIC KEY', 'CERTIFICATE']) {
			const result = parsePem(`-----BEGIN ${label}-----\n${text}\n-----END ${label}-----`);
			if (result.ok) return result;
		}
	}
	return fail('invalid', 'No parece una clave pública. Se admite PEM, certificado X.509 en PEM, JWK o JWKS.');
}

/** Descripción corta de una clave: «RSA 2048 bits · kid abc». */
export function describeKey(key: PublicKeyMaterial): string {
	const base = key.type === 'RSA' ? `RSA de ${key.bits} bits` : key.type === 'EC' ? `EC ${key.curve}` : 'Ed25519';
	return key.kid ? `${base} · kid ${key.kid.slice(0, 80)}` : base;
}
