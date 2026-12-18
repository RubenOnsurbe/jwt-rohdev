/**
 * Claims de Microsoft Entra ID, resumidos de la documentación oficial. Revisado el 18/12/2026:
 * - https://learn.microsoft.com/entra/identity-platform/access-token-claims-reference
 * - https://learn.microsoft.com/entra/identity-platform/id-token-claims-reference
 * - https://learn.microsoft.com/entra/identity-platform/optional-claims-reference
 * Los xms_* sin documentación pública usan XMS_GENERIC: no se adivina qué significan.
 */
export const ENTRA_CLAIMS: ReadonlyMap<string, string> = new Map([
	['tid', 'Tenant (organización) en el que se inicia sesión. Compruébalo si tu app solo admite algunos.'],
	['oid', 'Identificador fijo del usuario o de la aplicación en el tenant. Es el mismo en todas las apps.'],
	['sub', 'Identificador del usuario para esta aplicación. En otra aplicación será distinto.'],
	['upn', 'Nombre principal del usuario. Solo para mostrar: puede cambiar.'],
	['unique_name', 'Nombre legible del usuario. Solo en v1.0 y solo para mostrar.'],
	['preferred_username', 'Nombre de usuario: un correo, un teléfono u otro texto. Puede cambiar: no lo uses para autorizar.'],
	['ver', 'Versión del token: 1.0 o 2.0.'],
	['appid', 'Aplicación cliente que pidió el token (v1.0).'],
	['azp', 'Aplicación cliente que pidió el token (v2.0).'],
	['app_displayname', 'Nombre de la aplicación cliente.'],
	['appidacr', 'Cómo se autenticó la aplicación cliente (v1.0).'],
	['azpacr', 'Cómo se autenticó la aplicación cliente (v2.0).'],
	['scp', 'Permisos delegados: lo que la aplicación puede hacer en nombre del usuario.'],
	['roles', 'Permisos de aplicación (sin usuario) o roles de la app asignados al usuario.'],
	['wids', 'Roles de directorio que tiene el usuario en todo el tenant.'],
	['groups', 'Identificadores de los grupos del usuario.'],
	['hasgroups', 'El usuario está en algún grupo, pero la lista no cabe aquí: consúltala en Microsoft Graph.'],
	['_claim_names', 'Claims que no caben en el token, como groups, y dónde consultarlos.'],
	['_claim_sources', 'Dirección en la que consultar los claims que no caben en el token.'],
	['amr', 'Métodos con los que se autenticó el usuario.'],
	['acr', 'Nivel de autenticación (v1.0): 0 indica que no cumple ISO/IEC 29115.'],
	['acrs', 'Contextos de autenticación que cumple, usados en acceso condicional.'],
	['idp', 'Proveedor que autenticó al usuario. Es distinto de iss si es un invitado.'],
	['idtyp', 'Tipo de identidad: app si es una aplicación sin usuario.'],
	['ipaddr', 'IP desde la que se autenticó el usuario.'],
	['fwd', 'IP original del cliente cuando pasa por una red virtual.'],
	['vnet', 'Datos de la red virtual.'],
	['in_corp', 'La conexión viene de la red de la empresa.'],
	['onprem_sid', 'SID del usuario en el Active Directory local.'],
	['pwd_exp', 'Cuándo caduca la contraseña del usuario. Solo aparece si falta poco.'],
	['pwd_url', 'Página en la que cambiar la contraseña.'],
	['aio', 'Claim interno de Microsoft. Tu aplicación debe ignorarlo.'],
	['rh', 'Claim interno de Microsoft. Tu aplicación debe ignorarlo.'],
	['uti', 'Identificador único del token, como jti. Útil para buscarlo en los registros de inicio de sesión.'],
	['sid', 'Identificador de la sesión.'],
	['acct', 'Tipo de cuenta en el tenant: 0 si es miembro y 1 si es invitado.'],
	['ctry', 'País del usuario.'],
	['tenant_region_scope', 'Región del tenant.'],
	['tenant_ctry', 'País del tenant.'],
	['verified_primary_email', 'Correos principales verificados del usuario.'],
	['verified_secondary_email', 'Correos secundarios verificados del usuario.'],
	['login_hint', 'Pista opaca para iniciar sesión sin volver a escribir el usuario.'],
	['xms_cc', 'La aplicación cliente entiende desafíos de claims (evaluación continua de acceso).'],
	['xms_pdl', 'Región preferida para los datos del usuario.'],
	['xms_pl', 'Idioma preferido del usuario.'],
	['xms_tpl', 'Idioma preferido del tenant.'],
	['xms_edov', 'Si está verificado que el dominio del correo es de su propietario.'],
]);

/** Texto para los xms_* que no están en la tabla. */
export const XMS_GENERIC = 'Claim propio de Microsoft, sin documentación pública. No dependas de él.';

/** Valores de amr. */
export const AMR_VALUES: ReadonlyMap<string, string> = new Map([
	['pwd', 'contraseña o secreto de la aplicación'],
	['mfa', 'autenticación multifactor'],
	['ngcmfa', 'multifactor para credenciales avanzadas'],
	['rsa', 'clave RSA, como Microsoft Authenticator o un certificado'],
	['otp', 'código de un solo uso por correo o SMS'],
	['totp', 'código de una aplicación de autenticación'],
	['hotp', 'código de un token físico'],
	['sms', 'código por SMS'],
	['tel', 'llamada de teléfono'],
	['fed', 'inicio de sesión federado'],
	['wia', 'autenticación integrada de Windows'],
	['wiaormfa', 'Windows o multifactor'],
	['fido', 'llave de seguridad FIDO2 o passkey'],
	['hwk', 'clave protegida por hardware'],
	['swk', 'clave protegida por software'],
	['none', 'sin autenticación completada'],
]);

/** Valores de appidacr y azpacr. */
export const CLIENT_AUTH_VALUES: ReadonlyMap<string, string> = new Map([
	['0', 'cliente público, sin autenticar'],
	['1', 'id. de cliente y secreto'],
	['2', 'certificado'],
]);
