# Protocolo de Shsh

Estado: aprobado el 25 de diciembre de 2026. Versión del protocolo: 1.

El protocolo tiene dos capas. La **capa de transporte** une a cada cliente con el servidor y es visible para ambos. La **capa de contenido** une a los dos clientes y viaja cifrada con Olm; el servidor solo ve bytes.

```mermaid
flowchart LR
    A[Cliente de Ana] -- "tramas por TLS" --> S[Servidor]
    S -- "tramas por TLS" --> B[Cliente de Beto]
    A -. "contenido cifrado con Olm" .-> B
```

Los valores marcados como *inicial* son configurables o se pueden ajustar sin cambiar el formato.

## 1. Transporte

- WebSocket sobre TLS, en la ruta `/v1/ws`. Solo se admiten tramas binarias.
- El cliente se conecta siempre a través de Tor, con un cliente de Tor incluido en el programa. Si Tor no está disponible, no se conecta: nunca lo hace de forma directa. El nombre del servidor se resuelve dentro de Tor.
- Cada conexión usa un circuito de Tor propio, que no comparte con ninguna otra.
- `ws://`, sin Tor, se acepta solo hacia localhost y en compilaciones de desarrollo.
- Cada trama es un byte de versión, con valor `1`, seguido de un valor serializado con `postcard`.
- El cliente acepta los certificados que acepta el sistema operativo. No hay una opción para ignorar un certificado inválido.
- Tamaño máximo de trama: 16 KiB. Se comprueba antes de analizarla.
- Una trama con bytes sobrantes, texto que no es UTF-8 o una variante desconocida se rechaza con `malformed`.
- El servidor envía un ping cada 30 segundos y cierra la conexión tras 90 segundos sin actividad (*inicial*).
- Cada cuenta tiene una sola conexión activa. Una nueva reemplaza a la anterior, que recibe `session_replaced`.

### Reconexión

El cliente espera un tiempo al azar entre 0 y un tope. El tope empieza en 1 segundo, se duplica en cada fallo y llega como máximo a 60 segundos. Vuelve a 1 segundo después de una autenticación correcta. No reconecta solo después de `session_replaced`, `unsupported_version`, `auth_failed` ni `invalid_key`. Si el servidor sugiere una espera, el cliente espera al menos ese tiempo.

## 2. Datos firmados

Todas las firmas usan la clave Ed25519 de identidad. Los bytes firmados se construyen siempre así:

```
dominio || 0x00 || campo_1 || campo_2 || ...
```

Cada campo lleva delante su longitud, en 2 bytes big-endian. Los enteros van en big-endian con tamaño fijo. El dominio impide que una firma sirva para otro propósito.

| Dominio | Campos |
|---|---|
| `shsh/v1/register` | servidor, usuario, desafío, clave Ed25519, clave Curve25519 |
| `shsh/v1/login` | servidor, usuario, desafío |
| `shsh/v1/delete-account` | servidor, usuario, desafío |
| `shsh/v1/identity` | servidor, usuario, clave Ed25519, clave Curve25519 |
| `shsh/v1/one-time-key` | servidor, usuario, clave Curve25519 |
| `shsh/v1/fallback-key` | servidor, usuario, clave Curve25519 |

**Servidor** es el nombre de host en minúsculas, con el puerto si no es 443. El cliente firma el nombre al que se conectó y el servidor lo compara con el de su configuración.

## 3. Conexión y autenticación

```mermaid
sequenceDiagram
    participant C as Cliente
    participant S as Servidor
    C->>S: ClientHello (versiones admitidas)
    S->>C: ServerHello (versión elegida, desafío)
    C->>S: Login (usuario, firma)
    S->>C: Authenticated (hora, claves de un solo uso restantes)
    S->>C: Deliver (mensajes pendientes, en orden)
```

- El desafío tiene 32 bytes aleatorios, vale para una sola conexión y un solo intento, y vence a los 30 segundos. Para reintentar en la misma conexión, por ejemplo con otro nombre, el cliente pide uno nuevo con `RequestChallenge`.
- `Register` reemplaza a `Login` en el primer uso. Lleva las claves públicas, la firma de identidad y la firma del desafío.
- Repetir `Register` con el mismo usuario y las mismas claves devuelve éxito. Así se puede reintentar si se cortó la respuesta.
- Un nombre en uso y uno eliminado devuelven el mismo error, `username_unavailable`.
- Las claves de identidad de una cuenta no se pueden cambiar.
- `DeleteAccount` también necesita un desafío nuevo.
- Cualquier fallo de acceso devuelve `auth_failed`, sin decir el motivo.

### Nombres de usuario

De 3 a 20 caracteres, solo `a-z`, `0-9` y `_`. El cliente y el servidor validan el nombre. No se convierten mayúsculas: se rechazan. El cliente avisa antes de enviar; para el servidor, una trama con un nombre inválido es `malformed`.

## 4. Mensajes de transporte

Cada pedido del cliente lleva un `request_id` de 32 bits, y la respuesta lo repite.

### Del cliente al servidor

| Mensaje | Campos | Respuesta |
|---|---|---|
| `ClientHello` | versión mínima, versión máxima | `ServerHello` |
| `Register` | usuario, claves, firma de identidad, firma del desafío | `Authenticated` |
| `Login` | usuario, firma del desafío | `Authenticated` |
| `PublishKeys` | hasta 50 claves de un solo uso firmadas, clave de respaldo firmada opcional | `KeysPublished` con el total |
| `GetIdentity` | usuario | `Identity` |
| `ClaimKey` | usuario | `ClaimedKey` |
| `Send` | `delivery_id`, destinatario, persistente, tipo Olm, texto cifrado | `Accepted` |
| `Ack` | lista de hasta 32 `queue_id` | `Acked` |
| `RequestChallenge` | — | `Challenge` |
| `DeleteAccount` | firma del desafío | `AccountRemoved` |

### Del servidor al cliente, sin pedido previo

| Mensaje | Campos |
|---|---|
| `Deliver` | `queue_id`, `delivery_id`, remitente, tipo Olm, texto cifrado |
| `KeysLow` | claves de un solo uso restantes |
| `Error` | `request_id` opcional, código, espera sugerida opcional |

- `delivery_id` tiene 128 bits aleatorios y lo elige el remitente. Es distinto del ID interno del mensaje.
- El servidor completa el remitente con la cuenta autenticada. El cliente no puede elegirlo.
- `Ack` solo actúa sobre la cola de la cuenta autenticada. Un `queue_id` ajeno o inexistente se ignora, y la respuesta no lo distingue.

## 5. Claves

- El cliente mantiene hasta 50 claves de un solo uso en el servidor y repone cuando quedan menos de 25. El servidor avisa con `KeysLow`.
- El servidor guarda hasta 100 claves de un solo uso por cuenta. Una publicación que supera ese total se rechaza entera con `rate_limited`.
- El cliente marca las claves de un solo uso como publicadas antes de enviarlas y nunca las vuelve a enviar. Si se pierde la respuesta, genera otras: repetirlas podría entregar la misma a dos personas. La clave de respaldo sí se repite hasta recibir `KeysPublished`.
- `ClaimKey` entrega la identidad y una clave de un solo uso, que se borra en la misma transacción. Dos clientes nunca reciben la misma.
- Si no quedan, entrega la clave de respaldo, que se puede repetir. Una cuenta que todavía no publicó claves devuelve `unknown_user`.
- El cliente verifica la firma de identidad y la de la clave antes de crear una sesión.
- El cliente cambia la clave de respaldo cada 7 días. Antes de cambiarla, procesa toda la cola pendiente, porque `vodozemac` conserva solo la clave actual y la anterior. Considera que la cola está vacía cuando pasa 30 segundos conectado sin recibir nada.

### Primera vez y claves fijadas

La primera identidad válida de un contacto queda fijada. Si después aparece otra, el contacto pasa al estado `KeyChanged` (sección 8).

### Código de verificación

1. Ordenar a los dos participantes por los bytes de su nombre de usuario.
2. Calcular SHA-512 sobre el dominio `shsh/v1/verification-code` y los campos usuario, clave Ed25519 y clave Curve25519 de cada uno, con el formato de la sección 2.
3. Tomar los primeros 60 bytes en 12 bloques de 5. Leer cada bloque como entero big-endian, calcular el resto de dividir por 100000 y mostrarlo con 5 dígitos.

El resultado son 60 dígitos, iguales en ambos equipos. La marca «verificado» se guarda solo cuando la persona confirma que los comparó.

## 6. Contenido cifrado

### Relleno

```
longitud (2 bytes, big-endian) || contenido || ceros
```

El total se lleva al menor de estos tamaños: 256, 1024, 4096 u 8192 bytes. El receptor rechaza un tamaño distinto, una longitud imposible o un relleno con bytes que no sean cero. El texto de un mensaje admite hasta 4096 bytes en UTF-8.

### Sobre interno

| Campo | Uso |
|---|---|
| versión del contenido | Vale `1` |
| remitente y destinatario | Deben coincidir con el contacto y la cuenta local |
| clave Ed25519 del remitente y del destinatario | Deben coincidir con las fijadas; atan el mensaje a ambas identidades |
| `message_id` | 128 bits aleatorios |
| `seq` | Entero de 64 bits por remitente y conversación; empieza en 1 |
| `sent_at` | Hora del remitente, en milisegundos UTC |
| cuerpo | Una de las variantes siguientes |

### Cuerpos

| Cuerpo | Campos | Persistente |
|---|---|---|
| `ContactRequest` | — | No |
| `ContactAccept` | — | No |
| `Text` | texto, vencimiento opcional en segundos, temporal | No |
| `Receipt` | hasta 32 `message_id` recibidos | No |
| `SetExpiry` | duración opcional, revisión | No |
| `SetTemporary` | activado, revisión | No |
| `DeleteMessage` | `message_id` a borrar | Sí |
| `ClearChat` | último `seq` a borrar de cada participante | Sí |
| `AccountDeleted` | último `seq` a borrar de cada participante | Sí |
| `DeletionApplied` | hasta 32 `message_id` de órdenes cumplidas | No |
| `SessionReset` | — | No |

Un cuerpo desconocido no se muestra. El cliente guarda el estado de la sesión, confirma la entrega y avisa que hace falta actualizar.

## 7. Envío y recepción

### Envío

1. Cifrar el contenido.
2. Guardar en una misma transacción el estado nuevo de la sesión, el mensaje y el texto cifrado con su `delivery_id`.
3. Enviar.
4. Al recibir `Accepted`, borrar el texto cifrado y marcar el mensaje como enviado.

Después de un corte se reenvían los mismos bytes con el mismo `delivery_id`. Nunca se vuelve a cifrar un mensaje pendiente.

Los mensajes se envían de a uno y en orden. Con `rate_limited` se pausan todos los envíos. Con otro rechazo temporal, solo los de ese destinatario. La pausa es la que indica el servidor o, si no indica ninguna, 60 segundos. Con `unknown_user` se descarta el mensaje y se avisa.

### Recepción

1. Si el `delivery_id` ya se procesó, confirmar la entrega y terminar.
2. Descifrar sobre una copia de la sesión.
3. Validar el relleno, el sobre interno y el cuerpo.
4. Si el `message_id` ya existe, sea de un mensaje recibido o de uno propio, descartar el contenido.
5. Guardar en una misma transacción el estado nuevo, el resultado y el `delivery_id`.
6. Reemplazar la sesión en memoria y enviar `Ack`.

Si algo falla antes del paso 5, la sesión original queda intacta. Un mensaje que nunca se podrá descifrar se registra como «mensaje ilegible» y se confirma, para que no trabe la cola. Un error local, como un disco lleno, no se confirma.

El servidor entrega en orden y mantiene hasta 32 mensajes sin confirmar por conexión.

### Estados de un mensaje enviado

```mermaid
stateDiagram-v2
    [*] --> Pendiente: guardado
    Pendiente --> Enviado: Accepted
    Enviado --> Entregado: Receipt del contacto
    Enviado --> SinConfirmar: pasan 7 días
    SinConfirmar --> Entregado: Receipt tardío
    Pendiente --> NoEntregado: unknown_user
```

«Entregado» depende de una respuesta cifrada del otro cliente, no de la palabra del servidor. No significa «leído». Los `Receipt` no generan otro `Receipt`.

El cliente anota cada `Receipt` pendiente en la misma transacción que guarda el mensaje, así que un cierre no lo pierde. Los envía cuando no queda otro mensaje por enviar, agrupados de a 32 como máximo. Un `Receipt` puede llegar antes que el `Accepted` del servidor; en ese caso el mensaje queda como entregado. También se aceptan los de un contacto bloqueado, porque se refieren a mensajes anteriores.

### Sesiones

- Para enviar se usa la sesión que descifró un mensaje más recientemente. Si ninguna lo hizo, se usa la última creada. Esto resuelve el caso en que ambos inician una sesión a la vez.
- Se conservan hasta 4 sesiones por contacto.
- Un mensaje inicial cuyo identificador de sesión ya existe se descifra con esa sesión, sin crear otra.
- Una sesión nueva se guarda solo si su primer contenido es válido y no está duplicado.
- Tras un mensaje ilegible de un contacto aceptado, el cliente crea una sesión nueva con las claves ya fijadas y envía `SessionReset`, como máximo una vez por hora. Desde ese momento envía con la sesión nueva y conserva las anteriores para leer lo que esté en camino. Si no consigue la clave, lo intenta de nuevo en la próxima conexión.
- `vodozemac` rechaza saltos de más de 2000 mensajes y conserva hasta 40 claves salteadas por cadena. Por eso se admiten hasta 1000 mensajes de texto, y 1900 en total, sin recibir nada del contacto.

## 8. Contactos

```mermaid
stateDiagram-v2
    [*] --> SolicitudEnviada: agregar
    [*] --> SolicitudRecibida: ContactRequest
    SolicitudEnviada --> Aceptado: ContactAccept o ContactRequest
    SolicitudRecibida --> Aceptado: aceptar
    SolicitudRecibida --> Rechazado: rechazar
    Aceptado --> Bloqueado: bloquear
    Bloqueado --> Aceptado: desbloquear
    Aceptado --> ClaveCambiada: identidad distinta
    ClaveCambiada --> Aceptado: comparar el código nuevo
    Aceptado --> CuentaEliminada: AccountDeleted
```

- De un desconocido solo se procesa `ContactRequest`. El resto se descarta y se confirma.
- Se guardan hasta 100 solicitudes sin responder. Las siguientes se descartan.
- Rechazar o bloquear no avisa a la otra persona. Una solicitud rechazada se puede aceptar después con `/agregar`; mientras tanto, si se repite, se descarta.
- Al recibir algo de un desconocido, el cliente pide su identidad con `GetIdentity` antes de descifrar. Si el servidor no la da, por ejemplo por el límite de pedidos, el mensaje se descarta y se confirma, para no frenar los de los demás contactos. Mientras espera esa respuesta guarda hasta 32 mensajes, el mismo máximo que el servidor envía sin confirmar; con más, corta la conexión. La otra persona puede repetir la solicitud.
- Si dos personas se envían solicitudes a la vez, ambas quedan aceptadas.
- Si una solicitud se repite y el contacto ya está aceptado, se responde `ContactAccept`. Eso recupera una aceptación que venció en la cola.
- Un `Text` válido de alguien a quien se le envió una solicitud también cuenta como aceptación.
- De un contacto bloqueado se descartan los textos sin enviar `Receipt`, pero se cumplen sus órdenes de borrado.

### Cambio de clave

En la versión 1 un cambio de clave no ocurre en el uso normal, así que indica un error o un ataque. En `KeyChanged` (estado `ClaveCambiada`):

- Se bloquea el envío, se quita la marca de verificado y se muestra una advertencia.
- Los mensajes cifrados con la clave nueva se descartan, se cuentan y se confirman.
- Si el servidor vuelve a dar la clave anterior, la advertencia sigue hasta comparar el código. Bloquear y desbloquear al contacto tampoco la quita.
- La única salida es abrir `/verificar`, comparar el código nuevo por otro medio y confirmarlo. Entonces se fija la clave nueva y se eliminan las sesiones anteriores.

## 9. Borrado

### Reglas comunes

- Las órdenes son mensajes cifrados comunes, con la marca persistente en el transporte.
- Son idempotentes: repetir una no cambia el resultado, y se vuelve a responder `DeletionApplied`.
- Una orden solo actúa sobre la conversación con quien la envió.
- La interfaz muestra «borrado solicitado» al enviarla y «borrado confirmado» al recibir `DeletionApplied`. Si esa respuesta vence en la cola, queda «solicitado».
- Una orden se envía al contacto aceptado, también si está bloqueado. A un contacto con la clave cambiada, eliminado o sin aceptar no se le puede pedir: el borrado es solo local y la interfaz lo dice.
- Las órdenes de un contacto bloqueado o con la clave cambiada se cumplen si llegan por una sesión con la clave fijada. Al bloqueado se le confirma recién al desbloquearlo.
- Quien borra también descarta sus textos sin enviar. Si uno ya estaba en camino, la orden llega después.
- Cada contacto admite 98 órdenes `DeleteMessage` sin confirmar. Después hay que usar `/vaciar`, cuya confirmación vale por todas las anteriores. Los otros dos lugares del cupo del servidor quedan para vaciar y para eliminar la cuenta.

### Cada orden

- **`DeleteMessage`:** elimina el mensaje. Si todavía no llegó, guarda su ID para descartarlo cuando llegue.
- **`ClearChat`:** elimina los textos de cada participante hasta el `seq` indicado y descarta los que lleguen después con un `seq` menor o igual. Crea una clave de chat nueva, vuelve a cifrar con ella los mensajes posteriores al corte y destruye la anterior, todo en una transacción. El contacto, la sesión y la configuración se conservan.
- **`AccountDeleted`:** hace lo mismo que `ClearChat` y marca el contacto como eliminado.

### Autoborrado y chat temporal

- `SetExpiry` y `SetTemporary` llevan una revisión que aumenta en 1 con cada cambio, y gana la mayor. En un empate gana la opción más privada: el plazo más corto o el chat temporal activado.
- Cada `Text` lleva sus propias marcas, así que un cambio solo afecta a los mensajes nuevos.
- El vencimiento cuenta desde la hora más temprana entre `sent_at` y la recepción local.
- Los mensajes vencidos se eliminan al abrir la aplicación, antes de mostrar nada. Uno que llega vencido se confirma sin guardarlo ni mostrarlo.
- De un mensaje temporal se guardan solo el estado de la sesión, los ID y el `seq`. Mientras espera en el emisor o el servidor existe su texto cifrado. Se pierde al cerrar o bloquear la aplicación, y la interfaz lo avisa al activar el modo.

### Eliminar la cuenta

1. Enviar `AccountDeleted` a cada contacto y esperar cada `Accepted`.
2. Pedir un desafío y enviar `DeleteAccount`.
3. El servidor borra las claves, la cola recibida y los envíos comunes pendientes. Conserva las órdenes persistentes enviadas y guarda el hash del nombre.
4. Al recibir `AccountRemoved`, destruir las claves y los archivos locales.

El primer paso vacía además todos los chats locales. Desde ahí no hay vuelta atrás: si la aplicación se cierra, sigue al volver a abrirla y desbloquearla.

Sin conexión, el cliente avisa y no continúa sin permiso explícito. Con ese permiso elimina solo los datos locales: la cuenta queda en el servidor, sin nadie que tenga sus claves, y los contactos no reciben el pedido.

El hash es HMAC-SHA-256 sobre `shsh/v1/deleted-username`, un byte cero y el nombre. La clave es un secreto del servidor guardado fuera de la base. Si la base tiene nombres eliminados y falta esa clave, el servidor no arranca.

## 10. Datos y límites del servidor

El servidor guarda cuentas con sus claves públicas y firmas, claves de un solo uso y de respaldo, mensajes pendientes y hashes de nombres eliminados. De cada pendiente guarda `queue_id`, `delivery_id`, remitente, destinatario, fecha, marca persistente, tipo Olm y texto cifrado.

- Un pendiente se borra al confirmarse o a los 7 días. Los persistentes no vencen. Lo borrado puede quedar hasta un minuto en el registro de escritura de SQLite, que se vacía una vez por minuto.
- Repetir un `Send` con el mismo remitente y `delivery_id` mientras sigue pendiente devuelve `Accepted` sin duplicarlo.
- Los envíos a una cuenta eliminada o inexistente devuelven `unknown_user`.

| Límite (*inicial*) | Valor |
|---|---|
| Conexiones nuevas por IP | 20 por minuto |
| Tramas por conexión | 50 por segundo, con ráfagas de 200 |
| Claves de un solo uso guardadas por cuenta | 100 |
| Registros por IP | 5 por hora |
| Mensajes por cuenta | 10 por segundo, con ráfagas de 60 |
| `ClaimKey` y `GetIdentity` por cuenta | 60 por hora cada uno |
| `ClaimKey` sobre una misma cuenta | 60 por hora; después entrega la clave de respaldo |
| Pendientes por destinatario | 5000 |
| Pendientes por par de remitente y destinatario | 2000 |
| Órdenes persistentes por par | 100 |
| Órdenes persistentes por remitente | 1000 |

Las direcciones IPv6 se agrupan por prefijo `/64`. Los contadores por IP viven solo en memoria. La IP de un proxy inverso se acepta solo si el proxy está en la configuración.

El cliente deja de enviar `DeleteMessage` a las 98 órdenes pendientes por contacto. Reserva las últimas dos para `ClearChat` y `AccountDeleted`.

## 11. Errores

| Código | Significado | Qué hace el cliente |
|---|---|---|
| `malformed` | Trama inválida o demasiado grande | Se cierra la conexión; reconectar |
| `unsupported_version` | No hay una versión en común | Pedir que se actualice |
| `auth_failed` | No se pudo autenticar | Avisar; no reintentar solo |
| `challenge_expired` | El desafío venció o ya se usó | Pedir otro o reconectar |
| `username_unavailable` | El nombre no se puede registrar | Elegir otro |
| `invalid_key` | Una firma o clave publicada no es válida | Avisar; no reintentar |
| `unknown_user` | La cuenta no existe o fue eliminada | Avisar |
| `rate_limited` | Demasiados pedidos | Esperar el tiempo sugerido |
| `queue_full` | La cola del destinatario está llena | Conservar y reintentar más tarde |
| `persistent_quota` | Se agotó el cupo de órdenes de borrado | Conservar y reintentar más tarde |
| `session_replaced` | Se abrió otra conexión con la cuenta | Avisar; no reconectar solo |
| `internal` | Fallo del servidor | Reintentar con espera |

Los errores no incluyen texto libre, claves, usuarios ni contenido. `malformed`, `unsupported_version`, `auth_failed`, `session_replaced` y `challenge_expired` durante el acceso cierran la conexión.

## 12. Versiones

- La versión del transporte se negocia en `ClientHello` y `ServerHello`. El servidor elige la mayor en común.
- Las firmas incluyen la versión en su dominio, así que no sirven en otra.
- La versión del contenido es independiente, porque la interpreta el otro cliente.
- `postcard` identifica las variantes por su posición. Solo se agregan al final; nunca se reordenan ni se reutilizan.
- Cambiar un campo existente exige una versión nueva.

## 13. Bloqueo de la aplicación

La aplicación se bloquea con `/bloquear` o tras 5 minutos sin usar el teclado. `/autobloqueo` cambia ese tiempo, entre 1 y 60 minutos, y no se puede desactivar. El tiempo se mide con dos relojes y vale el que más avanzó, para que suspender el equipo también cuente.

Al bloquear, el cliente cierra la conexión y elimina de la memoria las claves y los mensajes. No recibe ni confirma nada mientras está bloqueado, y el servidor conserva los pendientes hasta su vencimiento. Al desbloquear, vuelve a conectarse y procesa la cola.
