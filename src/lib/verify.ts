/**
 * Verificación de la firma con Web Crypto. La comparación la hace siempre crypto.subtle.verify.
 *
 * Contra la confusión de algoritmos: la clave manda. Cada clave solo se usa con los algoritmos
 * de su tipo, y una clave pública no se convierte nunca en un secreto HMAC.
 */
import { decodeAnyBase64, utf8Encode } from './base64url';
import { parseSpki } from './asn1';
import type { DecodedToken } from './decode';
import { PRIVATE_MESSAGE, describeKey, looksPrivate, parsePublicKey, type PublicKeyMaterial } from './keys';
import { isAlgNone } from './validate';

interface AlgInfo {
	family: 'HMAC' | 'RSA' | 'EC' | 'OKP';
	hash: 'SHA-256' | 'SHA-384' | 'SHA-512';
	/** Bytes del hash: longitud mínima recomendada del secreto y sal de PSS. */
	size: number;
	curve?: string;
	/** Longitud exacta de la firma en bytes (ECDSA y EdDSA). */
	signature?: number;
	pss?: boolean;
}

export const ALGORITHMS = {
	HS256: { family: 'HMAC', hash: 'SHA-256', size: 32 },
	HS384: { family: 'HMAC', hash: 'SHA-384', size: 48 },
	HS512: { family: 'HMAC', hash: 'SHA-512', size: 64 },
	RS256: { family: 'RSA', hash: 'SHA-256', size: 32 },
	RS384: { family: 'RSA', hash: 'SHA-384', size: 48 },
	RS512: { family: 'RSA', hash: 'SHA-512', size: 64 },
	PS256: { family: 'RSA', hash: 'SHA-256', size: 32, pss: true },
	PS384: { family: 'RSA', hash: 'SHA-384', size: 48, pss: true },
	PS512: { family: 'RSA', hash: 'SHA-512', size: 64, pss: true },
	ES256: { family: 'EC', hash: 'SHA-256', size: 32, curve: 'P-256', signature: 64 },
	ES384: { family: 'EC', hash: 'SHA-384', size: 48, curve: 'P-384', signature: 96 },
	ES512: { family: 'EC', hash: 'SHA-512', size: 64, curve: 'P-521', signature: 132 },
	EdDSA: { family: 'OKP', hash: 'SHA-512', size: 64, curve: 'Ed25519', signature: 64 },
	// Nombre nuevo de EdDSA con Ed25519 (RFC 9864).
	Ed25519: { family: 'OKP', hash: 'SHA-512', size: 64, curve: 'Ed25519', signature: 64 },
} as const satisfies Record<string, AlgInfo>;

export type Alg = keyof typeof ALGORITHMS;

export const isAlg = (value: unknown): value is Alg => typeof value === 'string' && Object.hasOwn(ALGORITHMS, value);
export const algInfo = (alg: Alg): AlgInfo => ALGORITHMS[alg];

export const hasSubtle = (): boolean => typeof crypto !== 'undefined' && typeof crypto.subtle !== 'undefined';

export type SecretEncoding = 'text' | 'base64';

export type KeyInput = { mode: 'secret'; secret: string; encoding: SecretEncoding } | { mode: 'public'; text: string };

export type VerifyStatus =
	| 'valid'
	| 'invalid'
	/** Falta la clave o no sirve para este token. */
	| 'unverified'
	/** alg: none o confusión de algoritmos. */
	| 'danger'
	/** Token de Microsoft Graph: no se puede verificar fuera de Graph. */
	| 'unverifiable';

export interface VerifyResult {
	status: VerifyStatus;
	title: string;
	detail: string;
	/** Clave que ha verificado la firma. */
	keyUsed?: string;
	warnings: string[];
	/** Se ha pegado una clave privada: la interfaz debe vaciar el campo. */
	privateKey?: boolean;
}

const result = (status: VerifyStatus, title: string, detail: string, extra: Partial<VerifyResult> = {}): VerifyResult => ({ status, title, detail, warnings: [], ...extra });

const COMMON_WORDS = /^(?:secret|secreto|password|passw0rd|contraseña|clave|changeme|admin|test|prueba|jwt|token|key|mysecret|supersecret|qwerty|example|ejemplo)/i;

/** Convierte el secreto escrito en bytes. Lanza si el Base64 no es válido. */
export const secretBytes = (secret: string, encoding: SecretEncoding): Uint8Array => (encoding === 'base64' ? decodeAnyBase64(secret) : utf8Encode(secret));

/** Avisos sobre un secreto HMAC: corto o fácil de adivinar. */
export function secretWarnings(secret: string, encoding: SecretEncoding, alg: Alg): string[] {
	const out: string[] = [];
	let length: number;
	try {
		length = secretBytes(secret, encoding).length;
	} catch {
		return out;
	}
	const { size } = algInfo(alg);
	if (length < size) out.push(`El secreto tiene ${length * 8} bits y ${alg} pide al menos ${size * 8}. Con un token en la mano, un secreto corto se puede adivinar probando.`);
	if (encoding === 'text') {
		const word = /^\p{L}+[\d!.$*_-]{0,6}$/u.test(secret) && secret.length < 24;
		if (word || COMMON_WORDS.test(secret) || /^your-\d+-bit-secret$/.test(secret) || /^\d+$/.test(secret) || new Set(secret).size <= 3) {
			out.push('El secreto parece una palabra o un patrón común. Los programas de ataque los prueban primero: genera uno aleatorio.');
		}
	}
	return out;
}

/** El «secreto» es en realidad una clave pública o un certificado. */
function isPublicKeyAsSecret(secret: string, encoding: SecretEncoding): boolean {
	const parsed = parsePublicKey(secret);
	if (parsed.ok) return true;
	if (encoding !== 'base64') return false;
	try {
		parseSpki(secretBytes(secret, encoding));
		return true;
	} catch {
		return false;
	}
}

const CONFUSION_TITLE = 'Peligro: confusión de algoritmos';
const CONFUSION_DETAIL =
	'El token dice estar firmado con un secreto (HMAC), pero has dado una clave pública. Es un ataque conocido: como la clave pública la tiene cualquiera, alguien la usa como secreto para firmar tokens falsos. No la usamos así. Tu aplicación debe fijar el algoritmo que acepta y no fiarse del alg del token.';

const FAMILY_NAME = { HMAC: 'un secreto', RSA: 'una clave pública RSA', EC: 'una clave pública EC', OKP: 'una clave pública Ed25519' } as const;

const signingInput = (token: DecodedToken) => utf8Encode(`${token.parts[0]}.${token.parts[1]}`);

async function verifyHmac(alg: Alg, key: Uint8Array, signature: Uint8Array, data: Uint8Array): Promise<boolean> {
	const imported = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: algInfo(alg).hash }, false, ['verify']);
	return crypto.subtle.verify('HMAC', imported, signature, data);
}

/** Parámetros de importación y de firma o verificación para cada algoritmo asimétrico. */
export function asymmetricParams(alg: Alg): { key: RsaHashedImportParams | EcKeyImportParams | Algorithm; operation: AlgorithmIdentifier | RsaPssParams | EcdsaParams } {
	const info = algInfo(alg);
	if (info.family === 'RSA') {
		const name = info.pss ? 'RSA-PSS' : 'RSASSA-PKCS1-v1_5';
		return { key: { name, hash: info.hash }, operation: info.pss ? { name, saltLength: info.size } : { name } };
	}
	if (info.family === 'EC') {
		// JWS y Web Crypto usan el mismo formato de firma, r||s (IEEE P1363): no hay que convertirla a DER.
		return { key: { name: 'ECDSA', namedCurve: info.curve as string }, operation: { name: 'ECDSA', hash: info.hash } };
	}
	return { key: { name: 'Ed25519' }, operation: { name: 'Ed25519' } };
}

async function verifyPublic(alg: Alg, material: PublicKeyMaterial, signature: Uint8Array, data: Uint8Array): Promise<boolean> {
	const params = asymmetricParams(alg);
	const key =
		material.source.kind === 'spki'
			? await crypto.subtle.importKey('spki', material.source.der, params.key, false, ['verify'])
			: await crypto.subtle.importKey('jwk', material.source.jwk, params.key, false, ['verify']);
	return crypto.subtle.verify(params.operation, key, signature, data);
}

/** La clave sirve para el algoritmo: mismo tipo, misma curva y, si la clave declara uno, el mismo alg. */
function keyFits(key: PublicKeyMaterial, alg: Alg): boolean {
	const info = algInfo(alg);
	if (key.type !== info.family) return false;
	if (info.curve && key.curve !== info.curve) return false;
	if (key.alg === undefined || key.alg === alg) return true;
	return info.family === 'OKP' && (key.alg === 'EdDSA' || key.alg === 'Ed25519');
}

/**
 * Verifica la firma de un JWS. Nunca lanza.
 * graph: el token es para Microsoft Graph, así que una firma que no cuadra es lo esperado.
 */
export async function verifyToken(token: DecodedToken, input: KeyInput, options: { graph?: boolean } = {}): Promise<VerifyResult> {
	const header = token.header.json;
	if (token.kind === 'jwe') return result('unverified', 'No hay firma que verificar', 'Es un token cifrado (JWE). Primero tiene que descifrarlo su destinatario.');
	if (token.kind !== 'jws' || !header) return result('unverified', 'No se puede verificar', 'El token no tiene el formato correcto.');
	if (isAlgNone(header)) return result('danger', 'Peligro: el token no está firmado', 'La cabecera dice alg: none. No hay firma que comprobar y nunca debe aceptarse, sea cual sea la clave.');

	const { alg } = header;
	if (!isAlg(alg)) return result('unverified', 'Algoritmo no admitido', 'El alg de la cabecera falta o no es uno de los que sabemos verificar.');
	const info = algInfo(alg);
	const signature = token.signature?.bytes;
	if (!token.signature || !signature) return result('invalid', 'La firma no es válida', `No se puede leer. ${token.signature?.error ?? ''}`.trim());
	if (!signature.length) return result('danger', 'Peligro: la firma está vacía', `La cabecera dice ${alg}, pero no hay firma. No debe aceptarse nunca.`);

	const text = input.mode === 'secret' ? input.secret : input.text;
	if (!text.trim()) return result('unverified', 'Falta la clave', `Este token usa ${alg}: para verificarlo hace falta ${FAMILY_NAME[info.family]}.`);

	if (looksPrivate(text)) return result('unverified', 'No pegues claves privadas', PRIVATE_MESSAGE, { privateKey: true });

	// Antes de tocar la clave: ¿es una clave pública haciéndose pasar por secreto?
	if (info.family === 'HMAC') {
		if (input.mode === 'secret' ? isPublicKeyAsSecret(input.secret, input.encoding) : parsePublicKey(input.text).ok) {
			return result('danger', CONFUSION_TITLE, CONFUSION_DETAIL);
		}
	}
	if (!hasSubtle()) return result('unverified', 'Tu navegador no puede verificar firmas', 'Hace falta Web Crypto, que solo funciona con HTTPS.');

	const data = signingInput(token);

	if (input.mode === 'secret') {
		if (info.family !== 'HMAC') return result('unverified', 'Esta firma no usa un secreto', `El token usa ${alg}. Elige «Clave pública» y pega ${FAMILY_NAME[info.family]}.`);
		let bytes: Uint8Array;
		try {
			bytes = secretBytes(input.secret, input.encoding);
		} catch (error) {
			return result('unverified', 'El secreto no es Base64 válido', `${error instanceof Error ? error.message : ''} Si es un texto normal, elige «Texto».`.trim());
		}
		if (!bytes.length) return result('unverified', 'Falta la clave', 'El secreto está vacío.');
		const warnings = secretWarnings(input.secret, input.encoding, alg);
		const ok = await verifyHmac(alg, bytes, signature, data).catch(() => false);
		if (ok) return result('valid', 'La firma es válida', `El token lo firmó alguien que tiene este secreto (${alg}) y no se ha modificado después.`, { warnings, keyUsed: 'Secreto HMAC' });
		return result('invalid', 'La firma no es válida', 'El secreto no es el correcto o el token se ha modificado. Comprueba también si tu secreto está en Base64 o es un texto normal.', { warnings });
	}

	const parsed = parsePublicKey(input.text);
	if (!parsed.ok) {
		const isPrivate = parsed.error === 'private';
		return result('unverified', isPrivate ? 'No pegues claves privadas' : 'No se puede leer la clave', parsed.message, { privateKey: isPrivate });
	}
	if (info.family === 'HMAC') return result('unverified', 'Falta el secreto', `El token usa ${alg}, que se verifica con un secreto.`);

	const warnings: string[] = [];
	let candidates = parsed.keys;
	const kid = typeof header.kid === 'string' ? header.kid : undefined;

	if (parsed.format === 'JWKS' && kid !== undefined) {
		const byKid = candidates.filter((k) => k.kid === kid);
		candidates = byKid.length ? byKid : candidates.filter((k) => k.kid === undefined);
		if (!candidates.length) {
			return result('unverified', 'El JWKS no tiene la clave de este token', 'Ninguna clave tiene el kid que pide la cabecera. Puede que el JWKS sea de otro emisor, o que las claves hayan rotado: copia la versión actual.');
		}
	} else if (parsed.format === 'JWK' && kid !== undefined && candidates[0].kid !== undefined && candidates[0].kid !== kid) {
		warnings.push('El kid de esta clave no es el que indica el token. La probamos igualmente.');
	}

	const usable = candidates.filter((k) => keyFits(k, alg));
	if (!usable.length) {
		const [first] = candidates;
		const declared = first.alg && first.type === info.family ? ` y declara alg ${first.alg.slice(0, 20)}` : '';
		const needed = `${FAMILY_NAME[info.family]}${info.family === 'EC' ? ` con curva ${info.curve}` : ''}`;
		return result('unverified', 'La clave no es para este algoritmo', `El token usa ${alg}, que necesita ${needed}. La que has pegado es ${describeKey({ ...first, kid: undefined })}${declared}.`, { warnings });
	}

	if (info.signature && signature.length !== info.signature) {
		return result('invalid', 'La firma no es válida', `Con ${alg} la firma mide ${info.signature} bytes y esta tiene ${signature.length}. ${info.family === 'EC' ? 'Puede que esté en formato DER en lugar del que pide JWT.' : ''}`.trim(), { warnings });
	}

	let failures = 0;
	for (const key of usable) {
		try {
			if (await verifyPublic(alg, key, signature, data)) {
				if (key.type === 'RSA' && (key.bits ?? 0) < 2048) warnings.push(`La clave RSA tiene ${key.bits} bits. El mínimo seguro es 2048.`);
				const tried = parsed.format === 'JWKS' && kid === undefined ? ' El token no tiene kid: hemos probado todas las claves y esta es la que funciona.' : '';
				return result('valid', 'La firma es válida', `El token lo firmó quien tiene la clave privada (${alg}) y no se ha modificado después.${tried}`, {
					warnings,
					keyUsed: `${parsed.format} · ${describeKey(key)}`,
				});
			}
		} catch {
			// La clave no se puede importar. Con Ed25519 suele ser falta de soporte del navegador.
			failures++;
		}
	}
	if (failures === usable.length) {
		if (info.family === 'OKP') return result('unverified', 'Tu navegador no admite Ed25519', 'Actualízalo o prueba con otro para verificar firmas EdDSA.', { warnings });
		return result('unverified', 'No se puede usar la clave', 'Tiene el formato correcto, pero el navegador no la acepta: puede que esté dañada.', { warnings });
	}
	if (options.graph) {
		return result(
			'unverifiable',
			'No se puede verificar, y es normal',
			'Es un token para Microsoft Graph. Microsoft lo firma con un formato propio (lleva un nonce en la cabecera), así que solo Graph puede comprobarlo. Que no cuadre no significa que sea falso.',
			{ warnings },
		);
	}
	const many = usable.length > 1 ? `Ninguna de las ${usable.length} claves cuadra con la firma.` : 'La clave no es la que firmó este token, o el token se ha modificado.';
	return result('invalid', 'La firma no es válida', many, { warnings });
}
