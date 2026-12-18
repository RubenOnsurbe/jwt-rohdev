/**
 * Datos estructurados WebApplication (schema.org).
 *
 * Se insertan con JavaScript externo porque la CSP no admite scripts en línea.
 * Google ejecuta JavaScript al indexar, así que los lee igualmente.
 */
export function injectJsonLd(): void {
	const data = {
		'@context': 'https://schema.org',
		'@type': 'WebApplication',
		name: 'Decodificador y verificador de JWT',
		url: 'https://jwt.rohdev.es/',
		description:
			'Decodifica tokens JWT, comprueba fechas, emisor y audiencia, verifica la firma y explica los claims de Microsoft Entra ID. Todo ocurre en tu navegador.',
		applicationCategory: 'DeveloperApplication',
		operatingSystem: 'Cualquier navegador moderno',
		inLanguage: 'es',
		isAccessibleForFree: true,
		offers: {
			'@type': 'Offer',
			price: '0',
			priceCurrency: 'EUR',
		},
		author: {
			'@type': 'Person',
			name: 'Ruben Onsurbe',
			url: 'https://rohdev.es',
		},
	};

	const script = document.createElement('script');
	script.type = 'application/ld+json';
	script.textContent = JSON.stringify(data);
	document.head.append(script);
}
