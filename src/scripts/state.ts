/**
 * Estado compartido entre paneles. Solo en memoria: nunca se guarda, se registra ni se pone en la URL.
 */
import type { DecodedToken } from '../lib/decode';
import type { EntraInfo } from '../lib/entra';
import { DEFAULT_LEEWAY, type Finding } from '../lib/validate';
import type { SecretEncoding, VerifyResult } from '../lib/verify';

export interface AppState {
	token: DecodedToken | null;
	entra: EntraInfo | null;
	findings: Finding[];
	verify: VerifyResult | null;
	/** Margen de reloj en segundos. */
	leeway: number;
}

export const state: AppState = { token: null, entra: null, findings: [], verify: null, leeway: DEFAULT_LEEWAY };

/** Ahora, en segundos desde 1970. */
export const nowSeconds = () => Date.now() / 1000;

/** El token ha cambiado (o se ha vaciado). */
export const TOKEN_EVENT = 'jwt:token';
/** Han cambiado las comprobaciones o el resultado de la firma. */
export const RESULT_EVENT = 'jwt:result';
/** Otro panel pide decodificar un token y, si trae clave, verificarlo con ella. */
export const LOAD_EVENT = 'jwt:load';

export type LoadedKey = { mode: 'secret'; secret: string; encoding: SecretEncoding } | { mode: 'public'; text: string };

export interface LoadDetail {
	token: string;
	key?: LoadedKey;
}

export const emit = (name: string) => document.dispatchEvent(new Event(name));
export const loadToken = (detail: LoadDetail) => document.dispatchEvent(new CustomEvent<LoadDetail>(LOAD_EVENT, { detail }));
export const onLoad = (handler: (detail: LoadDetail) => void) => document.addEventListener(LOAD_EVENT, (event) => handler((event as CustomEvent<LoadDetail>).detail));
