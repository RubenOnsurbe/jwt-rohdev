/**
 * Lector ASN.1/DER mínimo. Solo sirve para dos cosas:
 * - sacar la SubjectPublicKeyInfo de un certificado X.509;
 * - saber de qué tipo es una SubjectPublicKeyInfo.
 * No valida certificados: ni firma, ni fechas, ni cadena.
 *
 * No es recursivo: baja por un camino fijo, así que la profundidad está acotada por el propio código.
 */
export const MAX_DER_LENGTH = 64 * 1024;

export class DerError extends Error {}

interface Tlv {
	tag: number;
	/** Inicio del elemento, con su cabecera. */
	start: number;
	/** Inicio del contenido. */
	content: number;
	/** Final del elemento. */
	end: number;
}

const SEQUENCE = 0x30;
const INTEGER = 0x02;
const BIT_STRING = 0x03;
const OID = 0x06;
const CONTEXT_0 = 0xa0;

function read(der: Uint8Array, start: number, limit: number): Tlv {
	if (start + 2 > limit) throw new DerError('Los datos están cortados.');
	const tag = der[start];
	if ((tag & 0x1f) === 0x1f) throw new DerError('Etiqueta ASN.1 no admitida.');
	let length = der[start + 1];
	let content = start + 2;
	if (length & 0x80) {
		const count = length & 0x7f;
		// 0 es longitud indefinida, que DER no permite; con 3 bytes sobra para 64 KB.
		if (count === 0 || count > 3 || content + count > limit) throw new DerError('Longitud ASN.1 no válida.');
		length = 0;
		for (let i = 0; i < count; i++) length = length * 256 + der[content + i];
		content += count;
	}
	const end = content + length;
	if (end > limit) throw new DerError('Los datos están cortados.');
	return { tag, start, content, end };
}

function expect(der: Uint8Array, start: number, limit: number, tag: number): Tlv {
	const tlv = read(der, start, limit);
	if (tlv.tag !== tag) throw new DerError('La estructura no es la esperada.');
	return tlv;
}

function checkSize(der: Uint8Array): void {
	if (der.length > MAX_DER_LENGTH) throw new DerError('Es demasiado grande para ser una clave o un certificado.');
}

/** SubjectPublicKeyInfo de un certificado X.509 (RFC 5280, 4.1). */
export function spkiFromCertificate(der: Uint8Array): Uint8Array {
	checkSize(der);
	const certificate = expect(der, 0, der.length, SEQUENCE);
	const tbs = expect(der, certificate.content, certificate.end, SEQUENCE);
	let pos = tbs.content;
	const version = read(der, pos, tbs.end);
	if (version.tag === CONTEXT_0) pos = version.end;
	pos = expect(der, pos, tbs.end, INTEGER).end; // número de serie
	pos = expect(der, pos, tbs.end, SEQUENCE).end; // algoritmo de firma
	pos = expect(der, pos, tbs.end, SEQUENCE).end; // emisor
	pos = expect(der, pos, tbs.end, SEQUENCE).end; // validez
	pos = expect(der, pos, tbs.end, SEQUENCE).end; // titular
	const spki = expect(der, pos, tbs.end, SEQUENCE);
	return der.slice(spki.start, spki.end);
}

export type Curve = 'P-256' | 'P-384' | 'P-521';

export interface SpkiInfo {
	type: 'RSA' | 'EC' | 'OKP';
	curve?: Curve | 'Ed25519';
	/** Tamaño del módulo RSA. */
	bits?: number;
}

const toHex = (der: Uint8Array, tlv: Tlv) => Array.from(der.subarray(tlv.content, tlv.end), (b) => b.toString(16).padStart(2, '0')).join('');

const OID_RSA = '2a864886f70d010101';
const OID_RSA_PSS = '2a864886f70d01010a';
const OID_EC = '2a8648ce3d0201';
const OID_ED25519 = '2b6570';
const CURVES: Record<string, Curve> = {
	'2a8648ce3d030107': 'P-256',
	'2b81040022': 'P-384',
	'2b81040023': 'P-521',
};

/** Bits de un número sin signo, sin contar los ceros de la izquierda. */
export function bitLength(bytes: Uint8Array): number {
	let start = 0;
	while (start < bytes.length && bytes[start] === 0) start++;
	return start === bytes.length ? 0 : (bytes.length - start - 1) * 8 + (32 - Math.clz32(bytes[start]));
}

/** Tipo de clave de una SubjectPublicKeyInfo. */
export function parseSpki(der: Uint8Array): SpkiInfo {
	checkSize(der);
	const spki = expect(der, 0, der.length, SEQUENCE);
	if (spki.end !== der.length) throw new DerError('Sobran datos al final de la clave.');
	const algorithm = expect(der, spki.content, spki.end, SEQUENCE);
	const oid = expect(der, algorithm.content, algorithm.end, OID);
	const key = expect(der, algorithm.end, spki.end, BIT_STRING);

	switch (toHex(der, oid)) {
		case OID_RSA: {
			// El primer byte de un BIT STRING son los bits sin usar.
			const rsa = expect(der, key.content + 1, key.end, SEQUENCE);
			const modulus = expect(der, rsa.content, rsa.end, INTEGER);
			return { type: 'RSA', bits: bitLength(der.subarray(modulus.content, modulus.end)) };
		}
		case OID_RSA_PSS:
			throw new DerError('La clave está marcada solo para RSASSA-PSS y los navegadores no la admiten. Expórtala como clave RSA normal.');
		case OID_EC: {
			const curve = CURVES[toHex(der, expect(der, oid.end, algorithm.end, OID))];
			if (!curve) throw new DerError('La curva de esta clave no se usa en ES256, ES384 ni ES512.');
			return { type: 'EC', curve };
		}
		case OID_ED25519:
			return { type: 'OKP', curve: 'Ed25519' };
		default:
			throw new DerError('Este tipo de clave no se usa para firmar JWT.');
	}
}

const derLength = (n: number) => (n < 0x80 ? [n] : n < 0x100 ? [0x81, n] : [0x82, n >> 8, n & 0xff]);

/** Convierte una clave RSA en PKCS#1 («BEGIN RSA PUBLIC KEY») a SubjectPublicKeyInfo. */
export function spkiFromPkcs1(der: Uint8Array): Uint8Array {
	if (der.length > 8 * 1024) throw new DerError('Es demasiado grande para ser una clave RSA.');
	expect(der, 0, der.length, SEQUENCE);
	const algorithm = [0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00];
	const bitString = [BIT_STRING, ...derLength(der.length + 1), 0];
	const head = [SEQUENCE, ...derLength(algorithm.length + bitString.length + der.length), ...algorithm, ...bitString];
	const out = new Uint8Array(head.length + der.length);
	out.set(head);
	out.set(der, head.length);
	return out;
}
