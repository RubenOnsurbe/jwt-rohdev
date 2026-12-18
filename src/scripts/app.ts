/**
 * Punto de entrada. Los paneles se registran al importarse; al final se hace la primera lectura.
 */
import './tabs';
import './decode-tab';
import './verify-tab';
import './entra-tab';
import './export';
import { initCreate } from './create-tab';
import { initHygiene } from './hygiene';
import { initToken } from './token-input';

initHygiene();
initCreate();
initToken();
