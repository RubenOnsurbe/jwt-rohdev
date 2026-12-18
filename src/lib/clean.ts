/**
 * Limpieza de lo que pega el usuario: cabecera Authorization, Bearer, comillas, espacios y saltos de línea.
 * Devuelve avisos con lo que se ha quitado, para que no haya cambios silenciosos.
 */

/** Tamaño máximo del token: 64 KB. */
export const MAX_TOKEN_LENGTH = 64 * 1024;

export interface CleanResult {
	token: string;
	/** Qué se ha quitado, en español. */
	notes: string[];
	/** El texto supera el límite: no se sigue. */
	tooLong: boolean;
}

const QUOTES = /^["'`“”‘’«]+|["'`“”‘’»]+[,;]?$/g;
// Espacios, saltos de línea, espacios de ancho cero y BOM: aparecen al copiar de terminales y correos.
const SPACES = /[\s\u200b-\u200d\u2060\ufeff]+/g;

export function cleanToken(raw: string): CleanResult {
	// Margen para el prefijo y los saltos de línea, sin procesar textos enormes.
	if (raw.length > MAX_TOKEN_LENGTH * 2) return { token: '', notes: [], tooLong: true };

	const notes: string[] = [];
	let text = raw.trim();

	const stripQuotes = () => {
		const next = text.replace(QUOTES, '').trim();
		if (next !== text) {
			text = next;
			if (!notes.includes('las comillas')) notes.push('las comillas');
		}
	};

	stripQuotes();
	const noAuth = text.replace(/^authorization["']?\s*[:=]\s*/i, '');
	if (noAuth !== text) {
		text = noAuth;
		notes.push('«Authorization:»');
		stripQuotes();
	}
	const noBearer = text.replace(/^bearer(?:\s+|\s*:\s*)/i, '');
	if (noBearer !== text) {
		text = noBearer;
		notes.push('«Bearer»');
		stripQuotes();
	}
	const noSpaces = text.replace(SPACES, '');
	if (noSpaces !== text) {
		text = noSpaces;
		notes.push('espacios o saltos de línea');
	}

	if (text.length > MAX_TOKEN_LENGTH) return { token: '', notes, tooLong: true };
	return { token: text, notes, tooLong: false };
}
