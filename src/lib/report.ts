/**
 * Informe en Markdown. Nunca incluye el token, su firma, secretos ni claves.
 */
import { redact } from './anonymize';
import { dateClaim, formatDate } from './claims';
import type { DecodedToken } from './decode';
import type { EntraInfo } from './entra';
import type { Finding, Severity } from './validate';
import type { VerifyResult, VerifyStatus } from './verify';

export interface ReportInput {
	token: DecodedToken;
	findings: Finding[];
	verify: VerifyResult | null;
	entra: EntraInfo | null;
	anonymize: boolean;
	/** Ahora, en segundos desde 1970. */
	now: number;
	/** Margen de reloj en segundos. */
	leeway: number;
}

export const SEVERITY_LABEL: Record<Severity, string> = { danger: 'PELIGRO', error: 'ERROR', warn: 'AVISO', info: 'INFO', ok: 'OK' };

export const VERIFY_LABEL: Record<VerifyStatus, string> = {
	valid: 'FIRMA VÁLIDA',
	invalid: 'FIRMA INVÁLIDA',
	unverified: 'SIN VERIFICAR',
	danger: 'PELIGRO',
	unverifiable: 'NO VERIFICABLE',
};

export const VERIFY_REMINDER = 'Una firma válida solo demuestra que el token lo emitió quien tiene la clave. Tu aplicación también debe comprobar `exp`, `iss` y `aud`.';

const code = (json: Record<string, unknown>) => ['```json', JSON.stringify(json, null, 2), '```'];

export function buildReport({ token, findings, verify, entra, anonymize, now, leeway }: ReportInput): string {
	const lines: string[] = ['# Informe de un JWT', ''];
	const header = token.header.json;
	const payload = token.payload?.json ?? null;

	lines.push(`- Generado: ${formatDate('', now, now, 'UTC').utc}`);
	lines.push(`- Tipo: ${token.kind === 'jws' ? 'JWS (firmado)' : token.kind === 'jwe' ? 'JWE (cifrado)' : 'formato no válido'}`);
	lines.push(`- Firma: ${verify ? `${VERIFY_LABEL[verify.status]}. ${verify.title}` : 'SIN VERIFICAR'}`);
	lines.push(`- Margen de reloj: ${Math.round(leeway / 60)} min`);
	lines.push(`- Datos personales: ${anonymize ? 'ocultos' : 'incluidos. Cuidado al compartirlo'}`);

	lines.push('', '## Comprobaciones', '');
	for (const f of findings) lines.push(`- **${SEVERITY_LABEL[f.severity]}** ${f.title}. ${f.detail}`);

	if (entra) {
		lines.push('', '## Microsoft Entra ID', '');
		lines.push(`- Tipo: ${entra.tokenType === 'id' ? 'ID token' : 'access token'}${entra.version ? ` v${entra.version}` : ''}${entra.appOnly ? ', de aplicación (sin usuario)' : ''}`);
		if (entra.audienceName) lines.push(`- Para: ${entra.audienceName}`);
		if (entra.directoryRoles.length) lines.push(`- Roles de directorio: ${entra.directoryRoles.map((r) => r.name ?? 'desconocido').join(', ')}`);
		for (const note of entra.notes) lines.push(`- ${note}`);
	}

	if (header) lines.push('', '## Cabecera', '', ...code(redact(header, anonymize)));
	if (payload) {
		lines.push('', '## Contenido', '', ...code(redact(payload, anonymize)));
		const dates = Object.entries(payload).flatMap(([name, value]) => {
			const seconds = dateClaim(name, value);
			// Solo nombres normales: un nombre de claim también puede traer un correo o Markdown.
			if (seconds === null || !/^[\w:-]{1,64}$/.test(name)) return [];
			const date = formatDate(name, seconds, now);
			return [`- \`${name}\`: ${date.utc} (${date.relative})`];
		});
		if (dates.length) lines.push('', '## Fechas', '', ...dates);
	}

	lines.push('', '---', '', 'La firma y el token completo no se incluyen. Hecho con jwt.rohdev.es, en el navegador.', '');
	return lines.join('\n');
}
