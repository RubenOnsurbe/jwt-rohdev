/**
 * Qué significa cada claim, cuáles son fechas y cuáles llevan datos personales.
 */
import { CLAIMS, SENSITIVE_CLAIMS } from '../data/claims-reference';
import { ENTRA_CLAIMS, XMS_GENERIC } from '../data/entra-claims';

/** Explicación de un claim, o null si es propio de la aplicación. En Entra ID manda su significado. */
export function describeClaim(name: string, isEntra = false): string | null {
	if (isEntra) {
		const entra = ENTRA_CLAIMS.get(name);
		if (entra) return entra;
		if (name.startsWith('xms_')) return XMS_GENERIC;
	}
	return CLAIMS.get(name) ?? ENTRA_CLAIMS.get(name) ?? null;
}

const EMAIL = /[^\s@"'<>]{1,64}@[^\s@"'<>]{1,255}\.[a-z]{2,}/i;
const IPV4 = /(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])/;
// Con «::» o con sus 8 grupos: «12:30:00» no es una IP.
const IPV6 = /^(?:(?=.*::)[0-9a-f:]{3,39}(?:\.\d+){0,3}|(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4})$/i;

/** Tipo de dato personal de un texto, por su contenido. */
export function sensitiveValue(value: string): string | null {
	if (value.includes('@') && EMAIL.test(value)) return 'correo';
	if (IPV4.test(value) || (value.length < 64 && IPV6.test(value.trim()))) return 'IP';
	return null;
}

/** Tipo de dato personal de un claim, por su nombre o por su valor. null si no lo es. */
export function sensitiveKind(name: string, value: unknown): string | null {
	const byName = SENSITIVE_CLAIMS.get(name.toLowerCase());
	if (byName) return byName;
	if (typeof value === 'string') return sensitiveValue(value);
	if (Array.isArray(value)) {
		for (const item of value) {
			const kind = typeof item === 'string' ? sensitiveValue(item) : null;
			if (kind) return kind;
		}
	}
	return null;
}

/** Último segundo que admite Date. */
const MAX_SECONDS = 8.64e12;
/** 01/01/1980 en segundos: por debajo, un número no es una fecha de un token. */
const MIN_PLAUSIBLE = 315_532_800;
/** Por encima, el valor está en milisegundos (en segundos sería el año 5138). */
export const MILLISECONDS_FROM = 1e11;

const DATE_NAME = /(?:^|_)(?:exp|nbf|iat|time|at|date|expires?|expiry|expiration)$/i;
const CORE_DATES = new Set(['exp', 'nbf', 'iat', 'auth_time']);

/** Segundos desde 1970 si el claim es una fecha, o null. */
export function dateClaim(name: string, value: unknown): number | null {
	if (typeof value !== 'number' || !Number.isFinite(value) || Math.abs(value) > MAX_SECONDS) return null;
	if (CORE_DATES.has(name)) return value;
	return DATE_NAME.test(name) && value >= MIN_PLAUSIBLE ? value : null;
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/** Duración aproximada: «42 min», «2 h 5 min», «3 días». */
export function formatDuration(seconds: number): string {
	const s = Math.round(Math.abs(seconds));
	if (s < 60) return `${s} s`;
	const min = Math.floor(s / 60);
	if (min < 60) return `${min} min`;
	const hours = Math.floor(min / 60);
	if (hours < 48) return min % 60 ? `${hours} h ${min % 60} min` : `${hours} h`;
	const days = Math.floor(hours / 24);
	if (days < 60) return plural(days, 'día', 'días');
	if (days < 730) return plural(Math.floor(days / 30.44), 'mes', 'meses');
	return plural(Math.floor(days / 365.25), 'año', 'años');
}

/** Frase relativa según el claim: «caducó hace 2 h», «caduca en 42 min». */
export function relativeDate(name: string, seconds: number, now: number): string {
	const diff = seconds - now;
	const past = diff <= 0;
	const span = formatDuration(diff);
	if (name === 'exp') return past ? `caducó hace ${span}` : `caduca en ${span}`;
	if (name === 'nbf') return past ? `válido desde hace ${span}` : `válido dentro de ${span}`;
	if (name === 'iat') return past ? `emitido hace ${span}` : `emitido dentro de ${span}`;
	return past ? `hace ${span}` : `dentro de ${span}`;
}

export interface FormattedDate {
	local: string;
	utc: string;
	relative: string;
}

/** Fecha en la zona del usuario, en UTC y en relativo. timeZone solo se indica en los tests. */
export function formatDate(name: string, seconds: number, now: number, timeZone?: string): FormattedDate {
	const date = new Date(seconds * 1000);
	const options: Intl.DateTimeFormatOptions = { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' };
	const local = new Intl.DateTimeFormat('es-ES', { ...options, timeZone, timeZoneName: 'short' }).format(date);
	const utc = new Intl.DateTimeFormat('es-ES', { ...options, timeZone: 'UTC' }).format(date);
	return { local, utc: `${utc} UTC`, relative: relativeDate(name, seconds, now) };
}

/** Cuenta atrás: «CADUCA EN 00:42:13», «CADUCA EN 3 D 04:12:13», «CADUCADO HACE 00:10:00». */
export function formatCountdown(exp: number, now: number): string {
	const diff = Math.floor(exp - now);
	const s = Math.abs(diff);
	const pad = (n: number) => String(n).padStart(2, '0');
	const days = Math.floor(s / 86_400);
	const clock = `${pad(Math.floor((s % 86_400) / 3600))}:${pad(Math.floor((s % 3600) / 60))}:${pad(s % 60)}`;
	return `${diff > 0 ? 'CADUCA EN' : 'CADUCADO HACE'} ${days ? `${days} D ` : ''}${clock}`;
}
