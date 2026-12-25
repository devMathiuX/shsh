# Modelo de amenazas de Shsh

Estado: aprobado el 25 de diciembre de 2026. Alcance: versión 1.

Shsh protege el contenido de los mensajes entre dos personas que compararon su código de verificación, aunque el servidor sea malicioso. No oculta quién habla con quién, y no protege un equipo infectado.

Es un proyecto educativo sin auditoría externa. No es apto para comunicaciones de alto riesgo.

## Qué se protege

| Activo | Dónde está |
|---|---|
| Contenido de los mensajes | Ambos clientes; cifrado en tránsito y en la cola del servidor |
| Claves privadas de identidad y estado de las sesiones | Solo en el equipo de cada usuario, cifrados |
| Contraseña | Solo en la memoria del cliente mientras se usa |
| Lista de contactos y marcas de verificación | Solo en el equipo de cada usuario, cifradas |
| Identidad de cada usuario frente a sus contactos | Claves públicas fijadas en cada cliente |

## En quién se confía

- **El equipo propio y su sistema operativo:** confianza total. Si fallan, falla todo lo demás.
- **El contacto:** se confía en que no divulgue la conversación. Se lo trata como hostil en todo lo que envía al programa.
- **El servidor:** se confía en que entregue los mensajes. No se le confía el contenido ni, después de verificar el código, la identidad de los contactos.
- **La red:** ninguna confianza.
- **Las dependencias:** se confía en `vodozemac`, `arti-client` (Tor), RustCrypto, `rustls` y SQLite, con versiones fijadas en `Cargo.lock`.

## De quién se protege

### A1. Observador o atacante de la red

Puede leer, modificar, cortar y repetir el tráfico.

- TLS obligatorio con verificación de certificados, sin opción para desactivarla.
- Dentro de TLS, el contenido ya viaja cifrado de extremo a extremo.
- Todo pasa por Tor, así que la red del usuario no ve a qué servidor se conecta, y el último nodo de Tor solo ve una conexión TLS.
- **Queda expuesto:** que se usa Tor, los horarios y el volumen aproximado del tráfico. Quien observa a la vez la red del usuario y la del servidor puede relacionarlas.

### A2. Servidor malicioso o comprometido

Es el atacante principal del diseño. Puede ver toda la cola y alterar cualquier respuesta.

- No puede leer ni modificar mensajes, porque no tiene las claves.
- No puede hacer pasar mensajes propios como si fueran de un contacto cuya clave auténtica ya está fijada.
- No puede cambiar la clave de un contacto en silencio: el cliente bloquea el envío y avisa.
- No puede reutilizar una firma de acceso en otro servidor: lo firmado incluye el nombre del servidor.
- **Sí puede suplantar a alguien en el primer contacto**, porque entrega las claves públicas. Solo comparar el código de verificación por otro medio lo detecta.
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
- El servidor limita solicitudes, registros y pedidos de claves.
- **Puede averiguar si un nombre de usuario existe.**
- **Puede ocupar parte de la cola** de otra persona hasta el límite por remitente. Con muchas cuentas podría llenarla.
- **Puede agotar las claves de un solo uso** de otra persona pidiéndolas, hasta el límite por cuenta y por destinatario. Desde ahí se usa la clave de respaldo.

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
- **Queda expuesto:** usuarios, claves públicas y quién tiene mensajes pendientes de quién.

## Qué puede ver el servidor

| Dato | ¿Lo ve? | ¿Lo guarda? |
|---|---|---|
| Dirección IP | No: ve la de una salida de Tor | Solo en memoria, para limitar solicitudes |
| Usuario y claves públicas | Sí | Sí |
| Remitente y destinatario | Sí | Mientras el mensaje está pendiente |
| Horarios de conexión y envío | Sí | Solo la fecha de cada pendiente |
| Tamaño del mensaje | Solo el escalón de relleno | Mientras está pendiente |
| Si un mensaje es una orden de borrado | Sí, por la marca «persistente» | Mientras está pendiente |
| Contenido, contactos aceptados y verificaciones | No | No |

Que el servidor oficial no guarde algo no impide que uno modificado lo haga.

## Propiedades criptográficas

- **Confidencialidad e integridad:** Olm versión 1, mediante `vodozemac`. Usa X25519, AES-256-CBC y HMAC-SHA-256.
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

- Restaurar una base vieja retrocede el estado de las sesiones. Puede reutilizar claves de mensajes ya usadas y volver ilegibles mensajes nuevos. No se admite como método de respaldo.

### Contraseña olvidada

- No hay recuperación. El nombre queda ocupado, porque nadie puede firmar la eliminación de la cuenta.

## Fuera de alcance

- Software malicioso, registradores de teclas o un sistema operativo comprometido
- Ocultar al servidor quién habla con quién (en preparación, ver [`PRIVACY_DESIGN.md`](PRIVACY_DESIGN.md))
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
| Aislamiento entre colas | 2 | Test de lectura y confirmación de una cola ajena |
| Limpieza del texto recibido | 3 y 6 | Test con secuencias ANSI y fuzzing del filtro |
| Bloqueo ante un cambio de clave | 3 | Test con un servidor que entrega otra clave |
| Limpieza al bloquear | 4 | Test de estado y revisión del código |
| Borrado local y remoto | 5 | Tests con el contacto conectado y desconectado |
| Límites de tamaño y análisis de tramas | 2 y 6 | Tests de límites y fuzzing del protocolo |
