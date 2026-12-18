/**
 * Comprobaciones que no necesitan clave: formato, algoritmo, fechas, emisor y audiencia.
 */
import { MILLISECONDS_FROM, formatDuration } from './claims';
import type { DecodedToken, JsonObject } from './decode';

export type Severity = 'danger' | 'error' | 'warn' | 'info' | 'ok';

export interface Finding {
	id: string;
	severity: Severity;
	title: string;
	detail: string;
}

export type TimeStatus = 'valid' | 'expiring' | 'expired' | 'not-yet' | 'no-exp' | 'unknown';

export interface ValidateOptions {
	/** Ahora, en segundos desde 1970. */
	now: number;
	/** Margen de reloj en segundos. */
	leeway: number;
	expectedIss?: string;
	expectedAud?: string;
}

export const DEFAULT_LEEWAY = 5 * 60;
/** A partir de aquí se avisa de una vida muy larga. */
const LONG_LIFE = 24 * 3600;
/** Si queda menos de esto: CADUCA PRONTO. */
export const EXPIRING_SOON = 5 * 60;

const SEVERITY_ORDER: Severity[] = ['danger', 'error', 'warn', 'info', 'ok'];

/** alg: none, en cualquier combinación de mayúsculas (NONE, nOnE…), que es como se intenta colar. */
export const isAlgNone = (header: JsonObject | null): boolean => typeof header?.alg === 'string' && header.alg.trim().toLowerCase() === 'none';

const numeric = (value: unknown): number | null => (typeof value === 'number' && Number.isFinite(value) ? value : null);

/** Estado del token según sus fechas, con el margen de reloj. */
export function timeStatus(payload: JsonObject | null, now: number, leeway: number): TimeStatus {
	if (!payload) return 'unknown';
	const exp = numeric(payload.exp);
	const nbf = numeric(payload.nbf);
	if (payload.exp !== undefined && exp === null) return 'unknown';
	if (exp !== null && now >= exp + leeway) return 'expired';
	if (nbf !== null && now < nbf - leeway) return 'not-yet';
	if (exp === null) return 'no-exp';
	return exp - now <= EXPIRING_SOON ? 'expiring' : 'valid';
}

function checkDates(payload: JsonObject, { now, leeway }: ValidateOptions): Finding[] {
	const out: Finding[] = [];
	const add = (id: string, severity: Severity, title: string, detail: string) => out.push({ id, severity, title, detail });

	for (const name of ['exp', 'nbf', 'iat']) {
		const value = payload[name];
		if (value === undefined) continue;
		const n = numeric(value);
		if (n === null) add(`${name}-type`, 'error', `${name} no es un número`, 'Tiene que ser una fecha en segundos desde 1970. Muchas librerías rechazan el token.');
		else if (n >= MILLISECONDS_FROM) add(`${name}-ms`, 'warn', `${name} parece estar en milisegundos`, 'El estándar pide segundos. Tal como está, la fecha queda miles de años en el futuro.');
	}

	const exp = numeric(payload.exp);
	const nbf = numeric(payload.nbf);
	const iat = numeric(payload.iat);
	const margin = formatDuration(leeway);

	if (payload.exp === undefined) {
		add('exp-missing', 'warn', 'No tiene fecha de caducidad', 'Sin exp, quien consiga el token puede usarlo siempre, salvo que se cambie la clave.');
	} else if (exp !== null) {
		const span = formatDuration(exp - now);
		if (now >= exp + leeway) add('exp', 'error', 'El token ha caducado', `Caducó hace ${span}. Una API debe rechazarlo.`);
		else if (now >= exp) add('exp', 'warn', 'Ha caducado, pero está dentro del margen de reloj', `Caducó hace ${span} y el margen es de ${margin}. Algunas API aún lo aceptarán.`);
		else if (exp - now <= EXPIRING_SOON) add('exp', 'warn', 'Caduca pronto', `Le quedan ${span}.`);
		else add('exp', 'ok', 'No ha caducado', `Le quedan ${span}.`);

		const start = iat ?? nbf;
		if (start !== null && exp < start) {
			add('exp-order', 'error', 'Caduca antes de emitirse', 'exp es anterior a iat o nbf: el token no es válido en ningún momento.');
		} else if (start !== null && exp - start > LONG_LIFE && exp < MILLISECONDS_FROM) {
			add('long-life', 'warn', 'Dura mucho tiempo', `Es válido durante ${formatDuration(exp - start)}. Si alguien lo copia, podrá usarlo todo ese tiempo. Lo habitual es entre minutos y unas horas.`);
		}
	}

	if (nbf !== null) {
		const span = formatDuration(nbf - now);
		if (now < nbf - leeway) add('nbf', 'error', 'Todavía no es válido', `Empieza a valer dentro de ${span} (nbf).`);
		else if (now < nbf) add('nbf', 'info', 'Empieza a valer enseguida', `nbf es dentro de ${span}, dentro del margen de reloj (${margin}).`);
		else add('nbf', 'ok', 'Ya se puede usar', 'La fecha de nbf ha pasado.');
	}
	if (iat !== null && iat > now + leeway && iat < MILLISECONDS_FROM) {
		add('iat-future', 'warn', 'Emitido en el futuro', `iat es dentro de ${formatDuration(iat - now)}. Puede que el reloj del emisor o el de tu equipo vaya mal.`);
	}
	return out;
}

function checkExpected(payload: JsonObject, { expectedIss, expectedAud }: ValidateOptions): Finding[] {
	const out: Finding[] = [];
	const iss = expectedIss?.trim();
	if (iss) {
		const actual = payload.iss;
		const loose = (s: string) => s.replace(/\/$/, '').toLowerCase();
		if (actual === iss) out.push({ id: 'iss', severity: 'ok', title: 'El emisor coincide', detail: 'iss es exactamente el esperado.' });
		else {
			let detail = 'iss no es el que esperas: lo ha emitido otro.';
			if (actual === undefined) detail = 'El token no tiene iss.';
			else if (typeof actual === 'string' && loose(actual) === loose(iss)) detail = 'Solo cambia la barra final o alguna mayúscula, pero la comparación tiene que ser exacta.';
			out.push({ id: 'iss', severity: 'error', title: 'El emisor no coincide', detail });
		}
	}
	const aud = expectedAud?.trim();
	if (aud) {
		const list: unknown[] = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
		if (list.includes(aud)) {
			out.push({ id: 'aud', severity: 'ok', title: 'La audiencia coincide', detail: list.length > 1 ? `Está en la lista de aud, que tiene ${list.length} valores.` : 'aud es exactamente la esperada.' });
		} else {
			out.push({ id: 'aud', severity: 'error', title: 'La audiencia no coincide', detail: payload.aud === undefined ? 'El token no tiene aud.' : 'Este token es para otra aplicación: la tuya debe rechazarlo.' });
		}
	}
	return out;
}

/** Todas las comprobaciones, de más a menos grave. */
export function validateToken(token: DecodedToken, options: ValidateOptions): Finding[] {
	const out: Finding[] = [];
	const add = (id: string, severity: Severity, title: string, detail: string) => out.push({ id, severity, title, detail });
	const { header, payload, signature } = token;

	if (token.error) add('format', 'error', 'No tiene el formato de un JWT', token.error);
	else if (token.kind === 'jwe') add('format', 'info', 'Es un token cifrado (JWE)', 'Tiene 5 partes. Solo se puede leer la cabecera: para ver el contenido hace falta la clave privada del destinatario.');
	else add('format', 'ok', 'Tiene 3 partes', 'Cabecera, contenido y firma, separados por puntos.');

	if (header.error) add('header', 'error', 'La cabecera no se puede leer', header.error);
	if (payload?.error) add('payload', 'error', 'El contenido no se puede leer', payload.error);
	if (signature?.error) add('signature', 'error', 'La firma no está bien codificada', signature.error);

	if (header.json) {
		const { alg } = header.json;
		if (isAlgNone(header.json)) {
			add('alg-none', 'danger', 'Peligro: el token no está firmado (alg: none)', 'Cualquiera puede escribir un token así con los datos que quiera. Una aplicación no debe aceptarlo nunca.');
		} else if (typeof alg !== 'string' || !alg) {
			add('alg-missing', 'error', 'La cabecera no indica el algoritmo', 'Falta alg o no es un texto. Es obligatorio.');
		} else if (token.kind === 'jws' && signature?.raw === '') {
			add('signature-empty', 'danger', 'Peligro: la firma está vacía', 'La cabecera indica un algoritmo, pero no hay firma. Una aplicación no debe aceptarlo nunca.');
		}
		const embedded = ['jku', 'x5u', 'jwk', 'x5c'].filter((name) => header.json?.[name] !== undefined);
		if (embedded.length) {
			add('embedded-key', 'warn', `La cabecera trae su propia clave (${embedded.join(', ')})`, 'Quien falsifica un token también puede poner ahí su clave. Tu aplicación debe usar solo claves de un emisor de confianza.');
		}
		if (header.json.crit !== undefined) {
			add('crit', 'info', 'Tiene extensiones obligatorias (crit)', 'Si tu aplicación no entiende todas las que aparecen en crit, debe rechazar el token.');
		}
	}

	if (payload?.json) out.push(...checkDates(payload.json, options), ...checkExpected(payload.json, options));

	return out.sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
}
