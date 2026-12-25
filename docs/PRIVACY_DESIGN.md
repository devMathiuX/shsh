# Ocultar la IP y quién habla con quién

Estado: aprobado el 25 de diciembre de 2026, **sin implementar**. Hasta que exista el código valen los documentos actuales. Los cambios pasan a [`THREAT_MODEL.md`](THREAT_MODEL.md) y [`PROTOCOL.md`](PROTOCOL.md) junto con él, y este archivo se elimina.

## En pocas líneas

- Shsh se conecta siempre por Tor. Tor va dentro del programa: nadie instala ni abre nada aparte.
- Cada conversación usa dos **buzones anónimos**, uno por persona. El servidor ve que llegó algo a un buzón, pero no qué cuenta lo escribió ni qué cuenta lo lee.
- El nombre de usuario queda solo para encontrarse la primera vez.
- Todo tarda más, sobre todo al abrir.
- Con pocos usuarios, el servidor todavía puede adivinar por los horarios. Ver [Qué no resuelve](#qué-no-resuelve).

## Qué pasa hoy

Revisado en el código de la versión 0.1.0.

| Dato | Hoy |
|---|---|
| IP | El programa del servidor no la escribe en disco ni en registros. La usa en memoria mientras dura la conexión y para los límites: unos 2 minutos los de conexión y hasta una hora los de registro. |
| IP, en el proveedor de alojamiento | La ve igual. No depende de Shsh. |
| Remitente y destinatario | Se guardan juntos mientras el mensaje está pendiente, hasta 7 días. Las órdenes de borrado no vencen. |
| Remitente, aunque no se guardara | El servidor lo sabe, porque cada envío va por una conexión con la sesión iniciada. |
| Remitente, dentro del cifrado | El primer mensaje de cada sesión Olm lleva a la vista la clave pública de quien lo envía. |

Por las dos últimas filas no alcanza con borrar la columna del remitente ni con mover el nombre adentro del mensaje.

## Tor dentro del programa

Se usa [`arti-client`](https://docs.rs/arti-client), la versión de Tor en Rust que hace el propio Tor Project.

- Tor es obligatorio. No hay una opción para apagarlo, y si falla el programa avisa y espera: **nunca se conecta directo**. La única excepción es `localhost` en compilaciones de desarrollo.
- El nombre del servidor se resuelve dentro de Tor, para no revelarlo al proveedor de internet.
- Se mantiene TLS con verificación de certificados. El último nodo de Tor solo ve una conexión cifrada hacia el servidor.
- Cada buzón y cada conversación usa un circuito distinto. Si compartieran uno, el servidor podría unirlos.
- Al bloquear, se cierran todos los circuitos. `/eliminar-cuenta` también borra los archivos de Tor.

### Qué se probó y qué falta

| Punto | Resultado |
|---|---|
| Compila dentro de Shsh en Linux | Sí, con `arti-client` 0.49.0 |
| Tamaño del programa en Linux | Pasa de 10,9 a 23,5 MB |
| Dependencias en `Cargo.lock` | Pasan de 386 a 671 |
| Tiempo de arranque y demora por mensaje | **Sin medir:** el entorno de prueba no permite conexiones a Tor |
| macOS y Windows | **Sin probar** |

Lo primero de la implementación es medir y probar esas dos últimas filas. Si algo no resulta usable, se frena y se vuelve a decidir.

### Costos de sumar Arti

- **SQLite:** Arti pide `rusqlite` anterior a 0.43 y Shsh usa 0.44. Solo puede haber una, así que hay que bajar a 0.42.
- **Un aviso de seguridad sin resolver:** Arti depende de `rsa` 0.9, con [un aviso](https://rustsec.org/advisories/RUSTSEC-2023-0071) sobre filtración de claves *privadas* por tiempos. Un cliente de Tor usa RSA para verificar firmas con claves públicas, así que no debería afectarlo. Hay que confirmarlo y anotar una excepción explicada en `deny.toml`.
- **Dos dependencias sin mantenimiento:** `paste` y `humantime`. También necesitan una excepción.
- **Licencias nuevas:** BSD-2-Clause y CC0-1.0, compatibles con MIT.
- **Hay que publicar actualizaciones:** la documentación de Arti avisa que las versiones viejas pueden dejar de funcionar. En ese caso cierra el programa por su cuenta, y Shsh tiene que dejar bien la terminal igual.

## Buzones anónimos

```mermaid
flowchart LR
    A[Ana] -- "Tor, circuito 1: escribe" --> MB[(Buzón 7f3a)]
    MB -- "Tor, circuito 2: lee" --> B[Beto]
    B -- "Tor, circuito 3: escribe" --> MA[(Buzón c91e)]
    MA -- "Tor, circuito 4: lee" --> A
```

El servidor ve los buzones `7f3a` y `c91e`. No recibe los nombres de Ana ni de Beto.

### Datos de un buzón

| Dato | Quién lo tiene | Para qué |
|---|---|---|
| Identificador, 128 bits al azar | Los dos y el servidor | Nombrar el buzón |
| Clave Ed25519 de lectura | Privada: el dueño. Pública: el servidor | Leer, confirmar y eliminar, firmando un desafío |
| Permiso de escritura, 32 bytes al azar | Los dos. El servidor guarda su SHA-256 | Que solo el contacto pueda escribir |
| Clave X25519 de sellado | Privada: el dueño. Pública: el contacto | Cerrar el sobre exterior |

Cada buzón tiene claves propias, sin relación con las de la cuenta. El cliente las guarda cifradas en su base.

### Primer contacto

1. Ana escribe `/agregar beto`. Su cliente pide la identidad y una clave de Beto por un circuito sin sesión.
2. Crea un buzón para esta conversación.
3. Envía la solicitud a la **bandeja de solicitudes** de la cuenta de Beto, también sin sesión. Va sellada y lleva adentro el nombre de Ana y los datos de su buzón.
4. Beto la abre, busca la identidad de Ana por un circuito sin sesión y decide.
5. Si acepta, crea su buzón y manda la aceptación al de Ana, con los datos del suyo.

El servidor sabe que Beto recibió una solicitud, pero no de quién. Puede sospechar si justo después alguien pide la identidad de Ana.

### Sobre exterior

Todo se sella con [HPKE](https://www.rfc-editor.org/rfc/rfc9180), un estándar, mediante el crate `hpke`. Adentro van el mensaje Olm, su tipo y, solo en las solicitudes, el remitente.

- Combinación: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 y ChaCha20Poly1305, en modo base.
- El contexto incluye el dominio `shsh/v2/seal`, el servidor y el destino. El `delivery_id` va como dato autenticado.
- El interior se rellena a 512, 1280, 4352 u 8448 bytes, para que no se distinga el tipo de mensaje Olm.
- El sobre no prueba quién escribe. Eso lo sigue haciendo Olm.
- `hpke` no tiene auditoría formal. Su documentación menciona una revisión interna de Cloudflare sobre la versión 0.8. Hoy no tiene avisos de seguridad.

La bandeja de solicitudes usa una clave de sellado de la cuenta, firmada con su identidad bajo `shsh/v2/sealing-key` y renovada cada 7 días. El código de verificación no cambia.

### Límites contra abusos

Tor también cambia esto: las IP dejan de servir, porque muchas personas comparten la misma salida y un abusador puede cambiarla.

| Límite (*inicial*) | Valor | Reemplaza a |
|---|---|---|
| Pendientes por buzón | 2000 | El límite por remitente y destinatario |
| Órdenes de borrado por buzón | 100 | El cupo por remitente |
| Escrituras por buzón | 10 por segundo, con ráfagas de 60 | Mensajes por cuenta |
| Solicitudes pendientes por cuenta | 100 | — |
| Solicitudes recibidas por cuenta | 20 por hora | — |
| Buzones y cuentas nuevas en todo el servidor | Un tope por hora, configurable | Registros por IP |

- **Lo que mejora:** un contacto abusivo solo puede llenar su propio buzón.
- **Lo que empeora:** alguien puede llenar la bandeja de solicitudes de otra persona, o gastar el tope del servidor e impedir altas por un rato. No afecta a los chats que ya existen.

### Vida de un buzón

- Los mensajes siguen venciendo a los 7 días, y las órdenes de borrado no vencen.
- **Un buzón que nadie abre durante un año se elimina**, con las órdenes que tenga. Es la única excepción a «no vencen». Sin ella, los buzones abandonados se acumulan para siempre, porque el servidor no sabe de quién son.
- `/eliminar-cuenta` avisa a cada contacto, elimina cada buzón propio y después la cuenta. El servidor no puede hacerlo solo.

### Horarios

- Al desbloquear, los buzones se abren a lo largo de 30 segundos y en orden al azar.
- La cuenta inicia sesión aparte, en un momento al azar de los primeros 2 minutos, para reponer claves y ver solicitudes. Por eso una solicitud puede tardar más en aparecer.

## Qué vería el servidor

| Dato | Hoy | Con este diseño |
|---|---|---|
| IP de cada persona | Sí | No, ve la salida de Tor |
| Qué cuentas existen y cuándo inician sesión | Sí | Sí |
| Qué cuenta escribe a cuál | Sí | No directamente |
| Que una cuenta recibió una solicitud | Sí, y de quién | Sí, pero no de quién |
| Actividad de cada buzón | — | Sí, sin nombre |
| Si un mensaje es una orden de borrado | Sí | Sí |

El proveedor de internet pasa a ver que usás Tor, y deja de ver a qué servidor te conectás.

## Qué no resuelve

- **Pocos usuarios.** Si en el servidor hay solo dos cuentas, es obvio quién habla con quién. Esto protege más cuanta más gente lo usa.
- **Los horarios.** Un servidor malicioso puede comparar cuándo se conecta una cuenta y cuándo se abren ciertos buzones. Las demoras al azar lo dificultan, no lo impiden.
- **Alguien que observa las dos puntas de la red.** Tor no protege contra eso.
- **Redes que bloquean Tor.** Ahí Shsh no funcionaría. Los puentes de Tor quedan como idea.
- **El contacto y tu equipo.** Quien habla con vos sabe quién sos.

## Alternativas

| Opción | Por qué no se recomienda |
|---|---|
| Solo Tor | Oculta la IP, pero el servidor sigue viendo qué cuenta escribe a cuál |
| Remitente sellado, como Signal | Es menos trabajo, pero el servidor sigue viendo qué cuenta recibe. [Un estudio de 2021](https://www.ndss-symposium.org/ndss-paper/improving-signals-sealed-sender) mostró que alcanzan unos 5 mensajes de ida y vuelta para unir a dos personas, aun usando Tor |
| Servicio cebolla (`.onion`) | Evita el último nodo de Tor, pero obliga a correr Tor junto al servidor y a definir cómo se combina con TLS. Se puede sumar después |

La idea de una dirección distinta por conversación ya la usa [SimpleX](https://github.com/simplex-chat/simplexmq/blob/stable/protocol/overview-tjr.md). Este diseño es propio y no tuvo una revisión externa.

## Compatibilidad con la 0.1.0

Rompe la compatibilidad: el protocolo pasa a la versión 2 y cambian la base del cliente y la del servidor. Una persona con la 0.1.0 no podría hablar con una de la versión nueva.

Si la 0.1.0 se publica antes, hay dos salidas: que esa gente cree cuentas nuevas, o escribir una migración. La migración tendría que pasar los datos de los buzones por el camino viejo, que muestra quién habla con quién.

## Cambios en los documentos aprobados

**`THREAT_MODEL.md`**

- La introducción deja de decir que no se oculta quién habla con quién, y explica hasta dónde se oculta.
- A1, A2, A4 y A7 cambian según las tablas de arriba. A5 suma que los archivos muestran que se usa Tor.
- `arti-client` y `hpke` entran en las dependencias de confianza.
- «Anonimato frente al servidor o a la red» deja de estar fuera de alcance por completo. Queda afuera el análisis de horarios.

**`PROTOCOL.md`**

- Transporte: Tor obligatorio, un circuito por buzón y ruta `/v2/ws`.
- Datos firmados: se suman la clave de sellado y los desafíos para leer y eliminar un buzón.
- Mensajes: se suman crear, abrir, escribir y eliminar un buzón, y enviar una solicitud. `Deliver` pierde el remitente. `Send` con sesión desaparece.
- `GetIdentity` y `ClaimKey` funcionan sin sesión, con límites por cuenta consultada.
- `ContactRequest` y `ContactAccept` llevan los datos del buzón.
- Repetir un envío se detecta por buzón y `delivery_id`.
- Los límites y la eliminación de la cuenta quedan como se describen acá.

## Cómo se comprobaría

- Una prueba sin Tor disponible no abre ninguna conexión directa.
- Una prueba revisa la base del servidor durante una conversación y no encuentra juntos a los dos participantes, ni sus claves.
- Una prueba comprueba que ninguna conexión toca dos buzones, ni un buzón y una cuenta.
- Un permiso o una firma de otro buzón se rechazan.
- Vuelven a pasar los criterios de las fases 3 a 5, y el fuzzing cubre las tramas nuevas.
- Dos personas chatean por Tor contra un servidor real en Linux, macOS y Windows.
