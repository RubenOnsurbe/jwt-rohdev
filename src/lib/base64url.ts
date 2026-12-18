/**
 * Base64 y Base64URL (RFC 4648) sin librerías ni atob/btoa.
 * El relleno «=» es opcional al decodificar; todo lo demás es estricto.
 */

const URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const STD_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

const table = (alphabet: string) => {
	const t = new Int8Array(128).fill(-1);
	for (let i = 0; i < alphabet.length; i++) t[alphabet.charCodeAt(i)] = i;
	return t;
};
const URL_TABLE = table(URL_ALPHABET);
const STD_TABLE = table(STD_ALPHABET);

export class Base64Error extends Error {}

function decode(text: string, lookup: Int8Array, name: string): Uint8Array {
	let end = text.length;
	while (end > 0 && text.length - end < 2 && text[end - 1] === '=') end--;
	if (end !== text.length && text.length % 4 !== 0) throw new Base64Error(`El relleno «=» no es correcto en ${name}.`);
	if (end % 4 === 1) throw new Base64Error(`La longitud (${end} caracteres) no es posible en ${name}: falta o sobra alguno.`);

	const out = new Uint8Array(Math.floor((end * 3) / 4));
	let buffer = 0;
	let bits = 0;
	let pos = 0;
	for (let i = 0; i < end; i++) {
		const code = text.charCodeAt(i);
		const value = code < 128 ? lookup[code] : -1;
		if (value < 0) {
			const char = String.fromCodePoint(text.codePointAt(i) ?? 0);
			const hint = lookup === URL_TABLE && (char === '+' || char === '/') ? ' Es Base64 normal: en un JWT se usan «-» y «_».' : '';
			throw new Base64Error(`Carácter no válido «${char}» en la posición ${i + 1} de ${name}.${hint}`);
		}
		buffer = ((buffer << 6) | value) & 0xffff;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			out[pos++] = (buffer >> bits) & 0xff;
		}
	}
	// Bits sobrantes distintos de cero: dos textos distintos darían los mismos bytes.
	if (bits > 0 && (buffer & ((1 << bits) - 1)) !== 0) {
		throw new Base64Error(`El último carácter de ${name} no es correcto: puede que el texto esté cortado o modificado.`);
	}
	return out;
}

export const decodeBase64Url = (text: string) => decode(text, URL_TABLE, 'Base64URL');

/** Base64 normal, para PEM: ignora espacios y saltos de línea. */
export const decodeBase64 = (text: string) => decode(text.replace(/\s+/g, ''), STD_TABLE, 'Base64');

/** Acepta los dos alfabetos. Para secretos en Base64, que circulan en ambos formatos. */
export function decodeAnyBase64(text: string): Uint8Array {
	const compact = text.replace(/\s+/g, '');
	return /[-_]/.test(compact) ? decodeBase64Url(compact) : decodeBase64(compact);
}

function encode(bytes: Uint8Array, alphabet: string, pad: boolean): string {
	let out = '';
	for (let i = 0; i < bytes.length; i += 3) {
		const left = bytes.length - i;
		const n = (bytes[i] << 16) | ((bytes[i + 1] ?? 0) << 8) | (bytes[i + 2] ?? 0);
		out += alphabet[(n >> 18) & 63] + alphabet[(n >> 12) & 63];
		if (left > 1) out += alphabet[(n >> 6) & 63];
		else if (pad) out += '=';
		if (left > 2) out += alphabet[n & 63];
		else if (pad) out += '=';
	}
	return out;
}

export const encodeBase64Url = (bytes: Uint8Array) => encode(bytes, URL_ALPHABET, false);
export const encodeBase64 = (bytes: Uint8Array) => encode(bytes, STD_ALPHABET, true);

export const utf8Encode = (text: string) => new TextEncoder().encode(text);

/** UTF-8 estricto: lanza un error si los bytes no son texto válido. */
export function utf8Decode(bytes: Uint8Array): string {
	try {
		return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
	} catch {
		throw new Base64Error('Los bytes no son texto UTF-8 válido.');
	}
}
