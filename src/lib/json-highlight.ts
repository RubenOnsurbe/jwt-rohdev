/**
 * Resaltado de JSON propio. Divide el texto en fragmentos con su tipo;
 * la interfaz los pinta con textContent, nunca con innerHTML.
 */
export type JsonTokenType = 'key' | 'string' | 'number' | 'literal' | 'punct' | 'space';

export interface JsonToken {
	type: JsonTokenType;
	text: string;
}

/** Por encima de esto no se colorea: serían demasiados nodos para el navegador. */
export const MAX_HIGHLIGHT_TOKENS = 12_000;

const PATTERN = /("[^"\\]*(?:\\.[^"\\]*)*")(\s*:)?|(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|(true|false|null)|(\s+)|([^\s"])/gy;

/** Devuelve null si no se puede o no conviene colorear: entonces se pinta como texto plano. */
export function tokenizeJson(text: string): JsonToken[] | null {
	const tokens: JsonToken[] = [];
	PATTERN.lastIndex = 0;
	while (PATTERN.lastIndex < text.length) {
		const m = PATTERN.exec(text);
		if (!m || tokens.length > MAX_HIGHLIGHT_TOKENS) return null;
		if (m[1] !== undefined) {
			tokens.push({ type: m[2] === undefined ? 'string' : 'key', text: m[1] });
			if (m[2] !== undefined) tokens.push({ type: 'punct', text: m[2] });
		} else if (m[3] !== undefined) tokens.push({ type: 'number', text: m[3] });
		else if (m[4] !== undefined) tokens.push({ type: 'literal', text: m[4] });
		else if (m[5] !== undefined) tokens.push({ type: 'space', text: m[5] });
		else tokens.push({ type: 'punct', text: m[6] });
	}
	return tokens;
}
