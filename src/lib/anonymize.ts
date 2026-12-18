/**
 * Anonimización para el informe: oculta los claims con datos personales, a cualquier profundidad.
 * Los tokens que pueda haber dentro de un claim se ocultan siempre, se anonimice o no.
 */
import { sensitiveKind, sensitiveValue } from './claims';
import { isObject } from './decode';

const JWT_LIKE = /[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g;
const looksLikeJwt = (text: string) => /eyJ[A-Za-z0-9_-]{5,}/.test(text);

const hidden = (kind: string) => `[${kind} oculto]`;
const HIDDEN_TOKEN = '[token oculto]';

/** Quita cualquier token que haya dentro de un texto. */
export const stripTokens = (text: string) => (looksLikeJwt(text) ? text.replace(JWT_LIKE, (match) => (looksLikeJwt(match) ? HIDDEN_TOKEN : match)) : text);

function walk(name: string, value: unknown, anonymize: boolean): unknown {
	if (anonymize && value !== null && typeof value !== 'boolean') {
		const kind = sensitiveKind(name, Array.isArray(value) ? undefined : value);
		if (kind) return hidden(kind);
	}
	if (typeof value === 'string') return stripTokens(value);
	if (Array.isArray(value)) return value.map((item) => walk('', item, anonymize));
	if (isObject(value)) {
		// defineProperty y no asignación: «__proto__» en el token es un nombre como otro cualquiera.
		const out: Record<string, unknown> = {};
		for (const [key, item] of Object.entries(value)) {
			const kind = anonymize ? sensitiveValue(key) : null;
			Object.defineProperty(out, kind ? hidden(kind) : stripTokens(key), { value: walk(key, item, anonymize), enumerable: true, configurable: true, writable: true });
		}
		return out;
	}
	return value;
}

/** Copia de un JSON lista para compartir. El original no se toca. */
export const redact = (json: Record<string, unknown>, anonymize: boolean) => walk('', json, anonymize) as Record<string, unknown>;
