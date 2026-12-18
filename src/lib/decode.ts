/**
 * Decodificación de un JWT en formato compacto (RFC 7519, RFC 7515 y RFC 7516).
 * Nunca lanza: cada parte lleva su propio error.
 */
import { decodeBase64Url, utf8Decode } from './base64url';

/** Profundidad máxima del JSON. Un token real no pasa de 4 o 5 niveles. */
export const MAX_JSON_DEPTH = 32;

export type JsonObject = Record<string, unknown>;

export interface DecodedPart {
	/** Texto Base64URL original. */
	raw: string;
	/** Texto JSON decodificado, tal como viene en el token. */
	text: string | null;
	json: JsonObject | null;
	error: string | null;
}

export interface DecodedSignature {
	raw: string;
	bytes: Uint8Array | null;
	error: string | null;
}

export interface DecodedToken {
	/** jws: firmado (3 partes). jwe: cifrado (5 partes). invalid: no es un JWT. */
	kind: 'jws' | 'jwe' | 'invalid';
	parts: string[];
	header: DecodedPart;
	/** null en un JWE: el contenido está cifrado. */
	payload: DecodedPart | null;
	signature: DecodedSignature | null;
	/** Error de formato del conjunto. */
	error: string | null;
}

export const isObject = (value: unknown): value is JsonObject => typeof value === 'object' && value !== null && !Array.isArray(value);

/** Profundidad de anidamiento sin analizar el JSON (ignora lo que hay dentro de las cadenas). */
export function jsonDepth(text: string): number {
	let depth = 0;
	let max = 0;
	let inString = false;
	for (let i = 0; i < text.length; i++) {
		const c = text[i];
		if (inString) {
			if (c === '\\') i++;
			else if (c === '"') inString = false;
		} else if (c === '"') inString = true;
		else if (c === '{' || c === '[') max = Math.max(max, ++depth);
		else if (c === '}' || c === ']') depth--;
	}
	return max;
}

const LITERAL = /true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/y;
const STRING = /"[^"\\\u0000-\u001f]*(?:\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4})[^"\\\u0000-\u001f]*)*"/y;

/**
 * Primer error de un JSON: posición y qué se esperaba. Los navegadores no siempre dan la posición
 * y su mensaje copia parte del contenido. Solo se llama si JSON.parse falla, con la profundidad ya limitada.
 */
function findJsonError(text: string): { index: number; reason: string } | null {
	let i = 0;
	let error: { index: number; reason: string } | null = null;
	const stop = (reason: string) => {
		error ??= { index: i, reason: i >= text.length ? 'el texto termina antes de tiempo' : reason };
		return false;
	};
	const space = () => {
		while (i < text.length && ' \t\n\r'.includes(text[i])) i++;
	};
	const match = (pattern: RegExp) => {
		pattern.lastIndex = i;
		if (!pattern.test(text)) return false;
		i = pattern.lastIndex;
		return true;
	};
	const string = (reason: string) => {
		if (match(STRING)) return true;
		return stop(text[i] === '"' ? 'cadena sin cerrar o con un carácter no permitido' : reason);
	};
	const value = (): boolean => {
		space();
		const open = text[i];
		if (open === '"') return string('');
		if (open !== '{' && open !== '[') return match(LITERAL) || stop('se esperaba un valor');
		const close = open === '{' ? '}' : ']';
		i++;
		space();
		if (text[i] === close) {
			i++;
			return true;
		}
		for (;;) {
			if (open === '{') {
				space();
				if (!string('se esperaba un nombre entre comillas dobles')) return false;
				space();
				if (text[i] !== ':') return stop('se esperaba «:»');
				i++;
			}
			if (!value()) return false;
			space();
			if (text[i] === close) {
				i++;
				return true;
			}
			if (text[i] !== ',') return stop(`se esperaba «,» o «${close}»`);
			i++;
		}
	};
	if (value()) {
		space();
		if (i < text.length) stop('sobra texto al final');
	}
	return error;
}

function describeJsonError(text: string): string {
	const error = findJsonError(text);
	if (!error) return 'El JSON no es válido.';
	const before = text.slice(0, error.index).split('\n');
	return `El JSON no es válido: ${error.reason} (línea ${before.length}, columna ${before[before.length - 1].length + 1}).`;
}

/** Analiza un objeto JSON con límite de profundidad. También lo usa el editor de «Crear». */
export function parseJsonObject(text: string): { json: JsonObject; error: null } | { json: null; error: string } {
	if (!text.trim()) return { json: null, error: 'Está vacío: se espera un objeto JSON.' };
	if (jsonDepth(text) > MAX_JSON_DEPTH) return { json: null, error: `El JSON tiene más de ${MAX_JSON_DEPTH} niveles. No se analiza para no bloquear el navegador.` };
	try {
		const value: unknown = JSON.parse(text);
		if (!isObject(value)) return { json: null, error: 'Es JSON, pero no un objeto { … }.' };
		return { json: value, error: null };
	} catch {
		return { json: null, error: describeJsonError(text) };
	}
}

function decodePart(raw: string): DecodedPart {
	if (!raw) return { raw, text: null, json: null, error: 'Está vacía.' };
	let text: string;
	try {
		text = utf8Decode(decodeBase64Url(raw));
	} catch (error) {
		return { raw, text: null, json: null, error: error instanceof Error ? error.message : 'No se puede decodificar.' };
	}
	return { raw, text, ...parseJsonObject(text) };
}

function decodeSignature(raw: string): DecodedSignature {
	try {
		return { raw, bytes: decodeBase64Url(raw), error: null };
	} catch (error) {
		return { raw, bytes: null, error: error instanceof Error ? error.message : 'No se puede decodificar.' };
	}
}

/** Decodifica un token ya limpio (ver clean.ts). */
export function decodeToken(token: string): DecodedToken {
	// Con límite: un texto lleno de puntos no crea miles de partes.
	const parts = token.split('.', 12);
	const header = decodePart(parts[0]);

	if (parts.length === 5) {
		return {
			kind: header.json ? 'jwe' : 'invalid',
			parts,
			header,
			payload: null,
			signature: null,
			error: header.json ? null : 'Tiene 5 partes, como un JWE, pero la cabecera no se puede leer.',
		};
	}
	if (parts.length === 3) {
		return { kind: 'jws', parts, header, payload: decodePart(parts[1]), signature: decodeSignature(parts[2]), error: null };
	}

	const count = parts.length >= 12 ? '12 o más' : String(parts.length);
	let error = `Tiene ${count} ${parts.length === 1 ? 'parte' : 'partes'} y un JWT firmado tiene 3, separadas por puntos.`;
	if (parts.length === 2) error += ' Falta la firma: puede que el token esté cortado.';
	if (parts.length === 1) error += ' Puede que sea un token opaco, que solo entiende quien lo emitió.';
	return {
		kind: 'invalid',
		parts,
		header,
		// Con 2 o 4 partes se enseña lo que se pueda leer.
		payload: parts.length > 1 ? decodePart(parts[1]) : null,
		signature: null,
		error,
	};
}
