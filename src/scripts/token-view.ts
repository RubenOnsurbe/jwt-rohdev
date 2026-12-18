/**
 * Pinta el token por partes y el JSON con resaltado. Siempre con textContent.
 */
import { tokenizeJson, type JsonTokenType } from '../lib/json-highlight';
import { h } from './render';

const PART_CLASS = ['jwt-header', 'jwt-payload', 'jwt-signature'];

/** Token coloreado: cabecera, contenido y firma. En un JWE solo se colorea la cabecera. */
export function paintToken(container: HTMLElement | null, parts: string[], kind: 'jws' | 'jwe' | 'invalid'): void {
	if (!container) return;
	const nodes: Node[] = [];
	parts.forEach((part, i) => {
		if (i > 0) nodes.push(h('span', 'jwt-dot', '.'));
		const colored = kind === 'jwe' ? i === 0 : i < 3;
		nodes.push(h('span', colored ? PART_CLASS[i] : 'jwt-dot', part));
	});
	container.replaceChildren(...nodes);
}

const JSON_CLASS: Record<JsonTokenType, string | null> = {
	key: 'js-key',
	string: null,
	number: 'js-number',
	literal: 'js-literal',
	punct: 'js-punct',
	space: null,
};

/** JSON formateado y coloreado. Si es enorme, se pinta sin color. */
export function paintJson(container: HTMLElement | null, text: string): void {
	if (!container) return;
	const tokens = tokenizeJson(text);
	if (!tokens) {
		container.textContent = text;
		return;
	}
	const fragment = document.createDocumentFragment();
	for (const t of tokens) {
		const cls = JSON_CLASS[t.type];
		fragment.append(cls ? h('span', cls, t.text) : document.createTextNode(t.text));
	}
	container.replaceChildren(fragment);
}
