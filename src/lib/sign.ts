/**
 * Creación de tokens de prueba. Firma con un secreto o con un par de claves generado aquí mismo.
 * No hay ninguna función que acepte una clave privada escrita: solo CryptoKey generadas en memoria.
 */
import { encodeBase64, encodeBase64Url, utf8Encode } from './base64url';
import { parseJsonObject, type JsonObject } from './decode';
import { algInfo, asymmetricParams, type Alg } from './verify';

export const SIGN_ALGORITHMS = ['HS256', 'HS384', 'HS512', 'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512'] as const satisfies readonly Alg[];
export type SignAlg = (typeof SIGN_ALGORITHMS)[number];

export const isHmac = (alg: Alg) => algInfo(alg).family === 'HMAC';

export interface GeneratedKeyPair {
	alg: SignAlg;
	/** No exportable: solo sirve para firmar en esta pestaña. */
	privateKey: CryptoKey;
	publicPem: string;
	publicJwk: string;
	kid: string;
}

const toPem = (der: Uint8Array) => `-----BEGIN PUBLIC KEY-----\n${(encodeBase64(der).match(/.{1,64}/g) ?? []).join('\n')}\n-----END PUBLIC KEY-----`;

/** Genera un par de claves para el algoritmo. La privada no se puede exportar. */
export async function generateKeyPair(alg: SignAlg): Promise<GeneratedKeyPair> {
	const info = algInfo(alg);
	const { key } = asymmetricParams(alg);
	const params = info.family === 'RSA' ? { ...key, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) } : key;
	const pair = (await crypto.subtle.generateKey(params, false, ['sign', 'verify'])) as CryptoKeyPair;
	const spki = new Uint8Array(await crypto.subtle.exportKey('spki', pair.publicKey));
	const jwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
	const kid = encodeBase64Url(new Uint8Array(await crypto.subtle.digest('SHA-256', spki))).slice(0, 16);
	const members = jwk.kty === 'RSA' ? { n: jwk.n, e: jwk.e } : { crv: jwk.crv, x: jwk.x, y: jwk.y };
	return {
		alg,
		privateKey: pair.privateKey,
		publicPem: toPem(spki),
		publicJwk: JSON.stringify({ kty: jwk.kty, use: 'sig', alg, kid, ...members }, null, 2),
		kid,
	};
}

/** Secreto aleatorio en Base64, del tamaño del hash del algoritmo. */
export function generateSecret(alg: SignAlg): string {
	return encodeBase64(crypto.getRandomValues(new Uint8Array(algInfo(alg).size)));
}

/** Firma y devuelve el token compacto. El alg de la cabecera es siempre el que se usa para firmar. */
export async function signToken(header: JsonObject, payload: JsonObject, alg: SignAlg, key: Uint8Array | CryptoKey): Promise<string> {
	const part = (value: JsonObject) => encodeBase64Url(utf8Encode(JSON.stringify(value)));
	const input = `${part({ ...header, alg })}.${part(payload)}`;
	const data = utf8Encode(input);
	let signature: ArrayBuffer;
	if (key instanceof Uint8Array) {
		if (!isHmac(alg)) throw new Error('Este algoritmo necesita un par de claves.');
		if (!key.length) throw new Error('El secreto está vacío.');
		const imported = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: algInfo(alg).hash }, false, ['sign']);
		signature = await crypto.subtle.sign('HMAC', imported, data);
	} else {
		if (isHmac(alg)) throw new Error('Este algoritmo necesita un secreto.');
		signature = await crypto.subtle.sign(asymmetricParams(alg).operation, key, data);
	}
	return `${input}.${encodeBase64Url(new Uint8Array(signature))}`;
}

/** Pone o cambia un campo en un editor JSON y lo devuelve formateado. null si el JSON no es válido. */
export function setJsonField(text: string, name: string, value: unknown): string | null {
	const { json } = parseJsonObject(text.trim() || '{}');
	return json ? JSON.stringify({ ...json, [name]: value }, null, 2) : null;
}
