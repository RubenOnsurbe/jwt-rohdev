/**
 * Exportación: informe en Markdown y JSON decodificado. Nunca el token ni su firma.
 */
import { stripTokens } from '../lib/anonymize';
import { buildReport } from '../lib/report';
import { bindCopy, byId, onClearAll } from './dom';
import { RESULT_EVENT, nowSeconds, state } from './state';

const anonymize = byId<HTMLInputElement>('export-anonymize');

const report = () =>
	state.token
		? buildReport({ token: state.token, findings: state.findings, verify: state.verify, entra: state.entra, anonymize: anonymize?.checked ?? true, now: nowSeconds(), leeway: state.leeway })
		: '';

function update(): void {
	const preview = byId('export-preview');
	if (preview) preview.textContent = report();
}

document.addEventListener(RESULT_EVENT, update);
anonymize?.addEventListener('change', update);
onClearAll(() => {
	if (anonymize) anonymize.checked = true;
});

bindCopy(byId<HTMLButtonElement>('export-report'), report);
bindCopy(byId<HTMLButtonElement>('export-json'), () => {
	const { token } = state;
	if (!token?.header.json) return '';
	return stripTokens(JSON.stringify({ header: token.header.json, ...(token.payload?.json ? { payload: token.payload.json } : {}) }, null, 2));
});
