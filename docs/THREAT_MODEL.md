# Modelo de amenazas de Shsh

Estado: aprobado el 25 de diciembre de 2026. Alcance: versión 2 del protocolo.

Shsh protege el contenido de los mensajes entre dos personas que compararon su código de verificación, aunque el servidor sea malicioso. Oculta la IP detrás de Tor, y usa buzones anónimos para que el servidor no reciba quién habla con quién. No protege un equipo infectado.

El servidor todavía puede **deducir** quién habla con quién por los horarios, sobre todo si tiene pocos usuarios. Con dos cuentas es obvio.

No tuvo una auditoría de seguridad externa. No es apto para comunicaciones de alto riesgo.

## Qué se protege

| Activo | Dónde está |
|---|---|
| Contenido de los mensajes | Ambos clientes; cifrado en tránsito y en los buzones del servidor |
| Claves privadas de identidad y estado de las sesiones | Solo en el equipo de cada usuario, cifrados |
| Contraseña | Solo en la memoria del cliente mientras se usa |
| Lista de contactos y marcas de verificación | Solo en el equipo de cada usuario, cifradas |
| Identidad de cada usuario frente a sus contactos | Claves públicas fijadas en cada cliente |
| Quién habla con quién | Ambos clientes. El servidor no lo recibe, pero lo puede deducir |
| Dirección IP | La red de cada usuario y su nodo de entrada a Tor |

## En quién se confía

- **El equipo propio y su sistema operativo:** confianza total. Si fallan, falla todo lo demás.
- **El contacto:** se confía en que no divulgue la conversación. Se lo trata como hostil en todo lo que envía al programa.
- **El servidor:** se confía en que entregue los mensajes. No se le confía el contenido, la IP ni, después de verificar el código, la identidad de los contactos.
- **El proveedor de alojamiento:** lo mismo que el servidor. En Fly.io, además, su proxy abre TLS y ve todo lo que ve el servidor: qué cuentas entran, y qué buzones se usan y cuándo.
- **La red:** ninguna confianza.
- **Las dependencias:** se confía en `vodozemac`, `arti-client` (Tor), `hpke`, RustCrypto, `rustls` y SQLite, con versiones fijadas en `Cargo.lock`.

## De quién se protege

### A1. Observador o atacante de la red

Puede leer, modificar, cortar y repetir el tráfico.

- TLS obligatorio con verificación de certificados, sin opción para desactivarla.
- Dentro de TLS, el contenido ya viaja cifrado de extremo a extremo.
- Todo pasa por Tor, así que la red del usuario no ve a qué servidor se conecta, y el último nodo de Tor solo ve una conexión TLS.
- **Queda expuesto:** que se usa Tor, los horarios y el volumen aproximado del tráfico. Quien observa a la vez la red del usuario y la del servidor puede relacionarlas.

### A2. Servidor malicioso o comprometido

Es el atacante principal del diseño. Puede ver todo lo pendiente y alterar cualquier respuesta.

- No puede leer ni modificar mensajes, porque no tiene las claves.
- No recibe la IP de nadie: solo ve la salida de Tor.
- No recibe el remitente de ningún mensaje ni solicitud. Va adentro del sobre sellado.
- Ninguna conexión sirve para dos cosas, así que nada le dice directamente que dos buzones, o un buzón y una cuenta, son de la misma persona.
- No puede hacer pasar mensajes propios como si fueran de un contacto cuya clave auténtica ya está fijada.
- No puede cambiar la clave de un contacto en silencio: el cliente bloquea el envío y avisa.
- No puede reutilizar una firma de acceso en otro servidor: lo firmado incluye el nombre del servidor.
- **Sí puede suplantar a alguien en el primer contacto**, porque entrega las claves públicas. Solo comparar el código de verificación por otro medio lo detecta.
- **Sí puede relacionar cuentas y buzones por los horarios.** Las primeras conexiones se reparten al azar, pero eso lo dificulta y no lo impide. Se nota sobre todo cuando:
  - hay pocas personas conectadas;
  - una cuenta se crea o entra, y al rato se abren buzones;
  - alguien pide la identidad de una cuenta justo después de que otra recibió una solicitud;
  - la confirmación de entrega sale apenas se lee un mensaje, lo que une los dos buzones de una conversación;
  - se corta la red, y todas las conexiones de una persona vuelven casi a la vez;
  - alguien elimina su cuenta, y sus buzones se borran juntos.
- **Sí puede** demorar, descartar o reordenar mensajes, y negar el servicio.
- **Sí puede** entregar siempre la clave de respaldo en lugar de una de un solo uso. Eso debilita el secreto hacia adelante del primer mensaje de una sesión.

### A3. Contacto malicioso o con un cliente modificado

- Todo texto recibido se limpia de secuencias ANSI y OSC, caracteres de control y controles bidireccionales.
- Los tamaños se validan antes de procesar. Los errores de datos externos no provocan un panic.
- Una orden de borrado solo afecta la conversación con quien la envió.
- **Puede mentir sobre la hora** de sus mensajes: la pantalla muestra la que declara quien escribe.
- **No se puede impedir** que guarde, copie o fotografíe la conversación, ni que ignore una orden de borrado.
- **Puede borrar mensajes ajenos de tu equipo**, porque `/borrar` y `/vaciar` actúan para ambos. Eso incluye mensajes que servirían como prueba de acoso.

### A4. Desconocido con cuenta en el servidor

- Solo se le acepta una solicitud de contacto, sin texto libre. El cliente descarta todo lo demás.
- No puede escribir en un buzón ajeno: hace falta un permiso que solo tiene el contacto.
- El servidor limita solicitudes, altas y pedidos de claves, por cuenta consultada y en total. Las IP no sirven para eso, porque muchas personas comparten una salida de Tor.
- **Puede averiguar si un nombre de usuario existe.**
- **Puede llenar la bandeja de solicitudes** de otra persona. Mientras dure, nadie más la puede agregar. Los chats que ya existen no se ven afectados.
- **Puede gastar los topes de todo el servidor**, y así impedir por un rato las altas, los buzones nuevos o las conexiones.
- **Puede agotar las claves de un solo uso** de otra persona pidiéndolas, hasta el límite por cuenta. Desde ahí se usa la clave de respaldo.

### A5. Persona con acceso al equipo apagado, o a una copia de los archivos

- La base está cifrada con una clave aleatoria, protegida por la contraseña mediante Argon2id.
- La resistencia depende de la contraseña: una débil se puede adivinar probando sin conexión.
- **Queda expuesto:** la existencia de Shsh, que se usa Tor, el tamaño de los archivos, la cantidad de registros y las fechas de modificación.

### A6. Persona frente al equipo encendido

- El bloqueo manual o automático oculta la conversación y elimina las claves de la memoria.
- **Con la aplicación desbloqueada, puede leer y escribir todo.**

### A7. Robo de la base de datos del servidor

- El contenido está cifrado, y las contraseñas nunca llegan al servidor.
- Los nombres eliminados se guardan con HMAC y una clave que vive fuera de la base.
- La base no relaciona cuentas con buzones. De cada permiso de escritura guarda solo un hash, así que con una copia no se puede escribir en ningún buzón.
- **Queda expuesto:** qué cuentas existen, sus claves públicas, cuáles tienen solicitudes pendientes, qué buzones existen, qué día se abrió cada uno por última vez y cuántos mensajes tiene esperando.

## Qué puede ver el servidor

| Dato | ¿Lo ve? | ¿Lo guarda? |
|---|---|---|
| Dirección IP | No: ve la de una salida de Tor | No |
| Usuario y claves públicas | Sí | Sí |
| Qué cuenta escribe a cuál | No lo recibe; lo puede deducir por los horarios | No |
| Que una cuenta recibió una solicitud | Sí, pero no de quién | Mientras está pendiente |
| Actividad de cada buzón | Sí, sin nombre | Los pendientes y el último día que se abrió |
| Horarios de conexión y envío | Sí | Solo la fecha de cada pendiente |
| Tamaño del mensaje | Solo el escalón de relleno | Mientras está pendiente |
| Si un mensaje es una orden de borrado | Sí, por la marca «persistente» | Mientras está pendiente |
| Contenido, contactos aceptados y verificaciones | No | No |

Que el servidor oficial no guarde algo no impide que uno modificado lo haga.

## Propiedades criptográficas

- **Confidencialidad e integridad:** Olm versión 1, mediante `vodozemac`. Usa X25519, AES-256-CBC y HMAC-SHA-256.
- **Sobre exterior:** HPKE (RFC 9180) en modo base, mediante el crate `hpke`, que no tiene auditoría formal. Oculta al servidor el remitente de una solicitud y el tipo de mensaje Olm. No prueba quién escribe: de eso se ocupa Olm.
- **Diseño propio:** los buzones usan piezas estándar, pero su combinación es de este proyecto y no tuvo una revisión externa.
- **Código de autenticación de 8 bytes:** Olm versión 1 recorta el HMAC de cada mensaje. Se eligió porque es la única versión especificada. El proyecto Matrix no considera explotable ese recorte.
- **Secreto hacia adelante:** robar las claves actuales no permite descifrar mensajes anteriores cuyas claves ya se usaron. No protege los mensajes que siguen guardados en el equipo.
- **Recuperación tras un robo de claves:** la sesión vuelve a ser segura cuando ambas partes intercambian mensajes nuevos, si el atacante ya no tiene acceso y no intervino la conversación.
- **Computación cuántica:** sin protección. Quien grabe el tráfico cifrado hoy podría descifrarlo en el futuro.

## Límites conocidos

### Borrado

- El borrado remoto es un pedido, no una garantía.
- `secure_delete` y el truncado del WAL limpian la base, pero no los bloques que conserva un SSD, los backups, las instantáneas ni las copias.
- Quien tenga una copia vieja de los archivos y la contraseña puede leer lo que había en ella.

### Memoria

- Las claves propias se limpian con `zeroize`. No hay garantía sobre copias internas de otras librerías, la memoria de intercambio, la hibernación ni los búferes de la terminal.

### Archivos en Windows

- En Linux y macOS los archivos se crean con permisos exclusivos del usuario.
- En Windows se usa la carpeta privada del perfil y se heredan sus permisos. Un administrador puede leer los archivos, igual que en los otros sistemas.

### Copias restauradas

- Usar la misma copia en dos equipos hace que el servidor entregue cada mensaje a uno solo.
- Restaurar una base vieja retrocede el estado de las sesiones. Puede reutilizar claves de mensajes ya usadas y volver ilegibles mensajes nuevos. No se admite como método de respaldo.

### Contraseña olvidada

- No hay recuperación. El nombre queda ocupado, porque nadie puede firmar la eliminación de la cuenta.

## Fuera de alcance

- Software malicioso, registradores de teclas o un sistema operativo comprometido
- Un servidor que analiza los horarios para deducir quién habla con quién
- Quien observa a la vez la red de una persona y la del servidor
- Redes que bloquean Tor
- Negación plausible y ocultar que se usa Shsh
- Ataques físicos avanzados contra la memoria
- Coacción para revelar la contraseña
- Disponibilidad frente a un servidor que decide no funcionar

## Verificación por fase

| Medida | Fase | Cómo se comprueba |
|---|---|---|
| Rechazo de mensajes alterados | 1 | Test que modifica un mensaje y sigue usando la sesión |
| Cifrado de la base local | 1 | Test que busca textos conocidos en los archivos |
| Desafío de un solo uso | 2 | Test con un desafío reutilizado y con otra clave |
| Aislamiento entre buzones | 2 | Test de lectura y confirmación de un buzón ajeno |
| Limpieza del texto recibido | 3 y 6 | Test con secuencias ANSI y fuzzing del filtro |
| Bloqueo ante un cambio de clave | 3 | Test con un servidor que entrega otra clave |
| Limpieza al bloquear | 4 | Test de estado y revisión del código |
| Borrado local y remoto | 5 | Tests con el contacto conectado y desconectado |
| Sin conexión directa si falta Tor | Privacidad | Test que ofrece un servidor sin Tor disponible y no recibe ninguna conexión |
| Una conexión, un solo uso | Privacidad | Tests del cliente, que nunca las mezcla, y del servidor, que corta la que lo intenta |
| Base del servidor sin relaciones | Privacidad | Test que busca nombres y claves de cuentas en los buzones, los mensajes y las solicitudes |
| Permisos y firmas de otro buzón | Privacidad | Test que los rechaza |
| Límites de tamaño y análisis de tramas | 2 y 6 | Tests de límites y fuzzing del protocolo |
