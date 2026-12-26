# Ideas fuera de la fase actual

Cada idea necesita una decisión antes de entrar en una fase.

| Idea | Motivo |
|---|---|
| Olm versión 2 | Autentica con el HMAC completo; hoy es experimental en `vodozemac` |
| Intercambio de claves resistente a computación cuántica | Olm no protege contra tráfico grabado hoy y descifrado en el futuro |
| Servicio cebolla (`.onion`) para el servidor | Evitaría el último nodo de Tor y el proxy del alojamiento, pero obliga a correr Tor junto al servidor |
| Tráfico de relleno, o demoras al azar en cada mensaje | Dificultaría relacionar buzones por los horarios, a cambio de más tráfico y más espera |
| Puentes de Tor | Permitirían usar Shsh en redes que bloquean Tor |
| Tope de espacio para todo el servidor | Hoy cada buzón y cada grupo tienen su límite, pero crear muchos y llenarlos puede agotar el disco |
| Registro por invitación | Reduciría las cuentas falsas en servidores privados |
| Registro público y verificable de claves | Ayudaría a detectar un servidor que entrega claves falsas |
| Conservar una copia propia antes de un borrado ajeno | Ayudaría en casos de acoso, pero contradice el borrado para ambos |
| Llave física, como YubiKey, para abrir la aplicación | Sería más fuerte que una contraseña, como opción adicional |
| Quitar de la lista un contacto que eliminó su cuenta | Hoy queda en la lista, vacío, porque la especificación no incluye un comando para quitar contactos |
