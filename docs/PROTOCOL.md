# Protocolo de Shsh

Estado: aprobado el 25 de diciembre de 2026. Versión del protocolo: 2.

El protocolo tiene dos capas. La **capa de transporte** une a cada cliente con el servidor y es visible para ambos. La **capa de contenido** une a los dos clientes y viaja cifrada con Olm, dentro de un sobre sellado; el servidor solo ve bytes.

Los mensajes no van de una cuenta a otra. Cada conversación usa dos **buzones anónimos**, uno por persona: cada una lee el suyo y escribe en el del contacto. La cuenta sirve solo para encontrarse la primera vez.

```mermaid
flowchart LR
    A[Ana] -- "circuito 1: escribe" --> MB[(Buzón 7f3a)]
    MB -- "circuito 2: lee" --> B[Beto]
    B -- "circuito 3: escribe" --> MA[(Buzón c91e)]
    MA -- "circuito 4: lee" --> A
```

Los valores marcados como *inicial* son configurables o se pueden ajustar sin cambiar el formato.

## 1. Transporte

- WebSocket sobre TLS, en la ruta `/v2/ws`. Solo se admiten tramas binarias.
- El cliente se conecta siempre a través de Tor, con un cliente de Tor incluido en el programa. Si Tor no está disponible, no se conecta: nunca lo hace de forma directa. El nombre del servidor se resuelve dentro de Tor.
- Cada conexión usa un circuito de Tor propio, que no comparte con ninguna otra.
- `ws://`, sin Tor, se acepta solo hacia localhost y en compilaciones de desarrollo.
- Cada trama es un byte de versión, con valor `2`, seguido de un valor serializado con `postcard`.
- El cliente acepta los certificados que acepta el sistema operativo. No hay una opción para ignorar un certificado inválido.
- Tamaño máximo de trama: 16 KiB. Se comprueba antes de analizarla.
- Una trama con bytes sobrantes, texto que no es UTF-8 o una variante desconocida se rechaza con `malformed`.
- El servidor envía un ping cada 30 segundos y cierra la conexión tras 90 segundos sin actividad (*inicial*).
- Cada cuenta y cada buzón tienen una sola conexión que los lee. Una nueva reemplaza a la anterior, que recibe `session_replaced`.

### Una conexión, un solo uso

El primer mensaje después del saludo decide para qué es la conexión. Usarla para otra cosa devuelve `malformed` y la cierra. Una conexión que a los 30 segundos no dijo para qué es también se cierra.

| Uso | Mensajes |
|---|---|
| Una cuenta | `Register`, `Login`, `PublishKeys`, `Ack`, `DeleteAccount` |
| Leer un buzón | `CreateMailbox`, `OpenMailbox`, `Ack`, `DeleteMailbox` |
| Escribir en un buzón | `Write` |
| Consultar una cuenta, sin decir quién consulta | `GetIdentity`, `ClaimKey`, `SendRequest` |
| Leer el buzón de un grupo | `OpenGroup`, `Ack`, `LeaveGroup` |
| Escribir en el buzón de un grupo | `WriteGroup`, `AddReader` |
| Gestionar el buzón de un grupo | `CreateGroup`, `UpdateGroup`, `DeleteGroup` |

`RequestChallenge` sirve en todas.

### Cuándo se abre cada una

- Al desbloquear, los buzones se abren repartidos al azar en 30 segundos, y la cuenta en 2 minutos (*inicial*). La primera conexión no espera: a todos los tiempos se les resta el menor, así que la distancia entre ellas es la misma. El servidor solo ve esa distancia, porque no sabe cuándo se abrió la aplicación. Si no hay ningún buzón, la cuenta entra enseguida. Con un servidor local, en una compilación de desarrollo, todo se abre a la vez.
- Un mensaje que la persona escribe no espera ese reparto.
- Tor empieza a conectarse mientras se escribe la contraseña o el nombre del servidor, sin esperar a que haya un servidor al que ir.
- Las conexiones para escribir y para consultar no firman nada, así que mandan su primer pedido junto con `ClientHello`, sin esperar la respuesta.
- La conexión para escribir a un contacto queda abierta hasta 5 minutos después del último envío (*inicial*).

### Reconexión

El cliente espera un tiempo al azar entre 0 y un tope. El tope empieza en 1 segundo, se duplica en cada fallo y llega como máximo a 60 segundos. Cada conexión lleva su propia cuenta, que vuelve a 1 segundo cuando el servidor la acepta. Después de `session_replaced` o `unsupported_version`, o si el servidor rechaza la cuenta con `auth_failed` o `invalid_key`, se cierran todas y no se reconecta. Si el servidor sugiere una espera, el cliente espera al menos ese tiempo.

## 2. Datos firmados

Las firmas de una cuenta usan su clave Ed25519 de identidad, y las de un buzón, la clave Ed25519 de ese buzón. Los bytes firmados se construyen siempre así:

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
| `shsh/v2/sealing-key` | servidor, usuario, clave X25519 de sellado |
| `shsh/v2/create-mailbox` | servidor, buzón, desafío, clave de lectura, hash del permiso |
| `shsh/v2/open-mailbox` | servidor, buzón, desafío |
| `shsh/v2/delete-mailbox` | servidor, buzón, desafío |
| `shsh/v2/create-group` | servidor, grupo, desafío, clave de gestión, primer lector, hash del permiso |
| `shsh/v2/open-group`, `shsh/v2/leave-group` | servidor, grupo, desafío, clave del lector |
| `shsh/v2/update-group` | servidor, grupo, desafío, clave de gestión actual, lectores seguidos, hash del permiso, clave de gestión nueva |
| `shsh/v2/delete-group` | servidor, grupo, desafío, clave de gestión |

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
    S->>C: Deliver (solicitudes pendientes, en orden)
```

Un buzón se abre igual, con `CreateMailbox` u `OpenMailbox` en lugar de `Login`, y el servidor responde `MailboxOpened`.

- El desafío tiene 32 bytes aleatorios, vale para una sola conexión y un solo intento, y vence a los 30 segundos. Para reintentar en la misma conexión, por ejemplo con otro nombre, el cliente pide uno nuevo con `RequestChallenge`.
- `Register` reemplaza a `Login` en el primer uso. Lleva las claves públicas, la firma de identidad y la firma del desafío.
- Repetir `Register` con el mismo usuario y las mismas claves devuelve éxito. Así se puede reintentar si se cortó la respuesta.
- Un nombre en uso y uno eliminado devuelven el mismo error, `username_unavailable`.
- Las claves de identidad de una cuenta no se pueden cambiar.
- `DeleteAccount` también necesita un desafío nuevo.
- Cualquier fallo de acceso devuelve `auth_failed`, sin decir el motivo. Abrir o eliminar un buzón que no existe devuelve `unknown_mailbox`.
- Repetir `CreateMailbox` con los mismos datos devuelve éxito.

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
| `PublishKeys` | hasta 50 claves de un solo uso firmadas, claves de respaldo y de sellado firmadas opcionales | `KeysPublished` con el total |
| `GetIdentity` | usuario | `Identity`, con la clave de sellado |
| `ClaimKey` | usuario | `ClaimedKey`, con la clave de sellado |
| `SendRequest` | usuario, `delivery_id`, sobre sellado | `Accepted` |
| `CreateMailbox` | buzón, clave de lectura, SHA-256 del permiso, firma del desafío | `MailboxOpened` |
| `OpenMailbox` | buzón, firma del desafío | `MailboxOpened` |
| `DeleteMailbox` | buzón, firma del desafío | `MailboxRemoved` |
| `Write` | buzón, permiso, `delivery_id`, persistente, sobre sellado | `Accepted` |
| `Ack` | lista de hasta 32 `queue_id` | `Acked` |
| `RequestChallenge` | — | `Challenge` |
| `DeleteAccount` | firma del desafío | `AccountRemoved` |
| `CreateGroup` | grupo, clave de gestión, primer lector, SHA-256 del permiso, firma del desafío | `GroupChanged` |
| `OpenGroup` | grupo, lector, firma del desafío | `GroupOpened`, que dice si se perdió algo |
| `LeaveGroup` | grupo, lector, firma del desafío | `GroupRemoved` |
| `AddReader` | grupo, permiso, lector | `GroupChanged` |
| `UpdateGroup` | grupo, lectores que quedan, SHA-256 del permiso, clave de gestión nueva, firma del desafío | `GroupChanged` |
| `DeleteGroup` | grupo, firma del desafío | `GroupRemoved` |
| `WriteGroup` | grupo, permiso, `delivery_id`, persistente, único lector opcional, sobre sellado | `Accepted` |

### Del servidor al cliente, sin pedido previo

| Mensaje | Campos |
|---|---|
| `Deliver` | `queue_id`, `delivery_id`, sobre sellado |
| `KeysLow` | claves de un solo uso restantes |
| `Error` | `request_id` opcional, código, espera sugerida opcional |

- `delivery_id` tiene 128 bits aleatorios y lo elige el remitente. Es distinto del ID interno del mensaje.
- El servidor nunca recibe el remitente.
- `Ack` solo actúa sobre las solicitudes de la cuenta, o los mensajes del buzón, que lee esa conexión. Un `queue_id` ajeno o inexistente se ignora, y la respuesta no lo distingue.

## 5. Claves

- El cliente mantiene hasta 50 claves de un solo uso en el servidor y repone cuando quedan menos de 25. El servidor avisa con `KeysLow`.
- El servidor guarda hasta 100 claves de un solo uso por cuenta. Una publicación que supera ese total se rechaza entera con `rate_limited`.
- El cliente marca las claves de un solo uso como publicadas antes de enviarlas y nunca las vuelve a enviar. Si se pierde la respuesta, genera otras: repetirlas podría entregar la misma a dos personas. La clave de respaldo sí se repite hasta recibir `KeysPublished`.
- `ClaimKey` entrega la identidad y una clave de un solo uso, que se borra en la misma transacción. Dos clientes nunca reciben la misma.
- Si no quedan, entrega la clave de respaldo, que se puede repetir. Una cuenta que todavía no publicó claves devuelve `unknown_user`, también con `GetIdentity`.
- La clave de sellado de la cuenta es X25519 y sirve solo para las solicitudes. Se crea, se publica y se cambia junto con la de respaldo, y el cliente también conserva la anterior.
- El cliente verifica la firma de identidad y la de la clave antes de crear una sesión.
- El cliente cambia la clave de respaldo cada 7 días. Antes de cambiarla, procesa todo lo pendiente, porque `vodozemac` conserva solo la clave actual y la anterior. Considera que no queda nada cuando pasa 30 segundos con todos los buzones abiertos y sin recibir nada.

### Primera vez y claves fijadas

La primera identidad válida de un contacto queda fijada. Si después aparece otra, el contacto pasa al estado `KeyChanged` (sección 9).

### Código de verificación

1. Ordenar a los dos participantes por los bytes de su nombre de usuario.
2. Calcular SHA-512 sobre el dominio `shsh/v1/verification-code` y los campos usuario, clave Ed25519 y clave Curve25519 de cada uno, con el formato de la sección 2.
3. Tomar los primeros 60 bytes en 12 bloques de 5. Leer cada bloque como entero big-endian, calcular el resto de dividir por 100000 y mostrarlo con 5 dígitos.

El resultado son 60 dígitos, iguales en ambos equipos. La marca «verificado» se guarda solo cuando la persona confirma que los comparó.

## 6. Buzones

| Dato | Quién lo tiene | Para qué |
|---|---|---|
| Identificador, 128 bits al azar | Los dos y el servidor | Nombrar el buzón |
| Clave Ed25519 de lectura | Privada: el dueño. Pública: el servidor | Crear, leer y eliminar, firmando un desafío |
| Permiso de escritura, 32 bytes al azar | Los dos. El servidor guarda su SHA-256 | Que solo el contacto pueda escribir |
| Clave X25519 de sellado | Privada: el dueño. Pública: el contacto | Cerrar el sobre |

Cada buzón tiene claves propias, sin relación con las de la cuenta. El cliente las guarda cifradas en su base.

- El cliente crea el buzón antes de mandar su dirección, para que el contacto pueda responder.
- Si el servidor ya no tiene un buzón que el cliente todavía usa, el cliente lo vuelve a crear con los mismos datos.
- Un buzón que nadie abre durante un año se elimina con todo lo que tenga. El servidor guarda el día de la última apertura, sin la hora.
- El cliente elimina su buzón cuando el contacto elimina su cuenta, cuando se confirma una clave nueva y al eliminar la cuenta propia. Lo hace con una conexión nueva.

### Buzones de grupo

Lo que viaja adentro está en la sección 15.

- Cada mensaje se guarda una vez. De cada lector se guarda hasta dónde confirmó, y un mensaje se borra cuando lo confirmaron todos aquellos para quienes es.
- Un lector nuevo recibe solo lo que llega después de sumarse.
- `UpdateGroup` quita de una vez a los lectores que no están en la lista. No suma a nadie. La conexión de quien se quita termina con `unknown_mailbox`.
- Si algo se borró antes de que un lector lo recibiera, `GroupOpened` lo dice hasta que confirme algo. Una lista vacía de `Ack` también vale.
- El servidor devuelve también a quien escribe su propio mensaje, porque no sabe qué lector es.
- Un lector que no abre el buzón en 90 días se elimina, y también un grupo sin lectores.

### Sobre sellado

Todo lo que pasa por el servidor va en un sobre [HPKE](https://www.rfc-editor.org/rfc/rfc9180): DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 y ChaCha20Poly1305, en modo base.

- El contexto (`info`) tiene el formato de la sección 2, con el dominio `shsh/v2/seal` y los campos servidor, `mailbox` o `requests`, y el identificador del buzón o el usuario.
- El `delivery_id` va como dato autenticado.
- Adentro van el tipo de mensaje Olm, el texto cifrado y, solo en las solicitudes, el remitente. Se rellena a 512, 1280, 4352 u 8448 bytes.
- El sobre ocupa 48 bytes más. El servidor rechaza cualquier otro tamaño con `malformed`.
- El sobre no prueba quién escribe. Un mensaje en un buzón se atribuye al contacto de esa conversación, y Olm lo comprueba. Una solicitud que no se puede abrir se descarta y se confirma.

## 7. Contenido cifrado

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
| `ContactRequest` | dirección del buzón: identificador, permiso y clave de sellado | No |
| `ContactAccept` | dirección del buzón | Sí |
| `Text` | texto, vencimiento opcional en segundos, temporal | No |
| `Receipt` | hasta 32 `message_id` recibidos | No |
| `SetExpiry` | duración opcional, revisión | No |
| `SetTemporary` | activado, revisión | No |
| `DeleteMessage` | `message_id` a borrar | Sí |
| `ClearChat` | último `seq` a borrar de cada participante | Sí |
| `AccountDeleted` | último `seq` a borrar de cada participante | Sí |
| `DeletionApplied` | hasta 32 `message_id` de órdenes cumplidas | No |
| `SessionReset` | — | No |
| `GroupInvite` | grupo, nombre, miembros, permisos | No |
| `GroupDecline` | grupo | No |
| `GroupKeys` | grupo, hasta 64 claves de un solo uso | Sí |
| `GroupAccept` | grupo, clave de lectura | Sí |
| `GroupWelcome` | grupo, una parte de los datos para entrar | Sí |

`ContactAccept` es persistente porque, si venciera, no quedaría forma de responder. Las tres de grupo lo son porque, sin ellas, quien aceptó sería un miembro que nunca puede entrar.

Un cuerpo desconocido no se muestra. El cliente guarda el estado de la sesión, confirma la entrega y avisa que hace falta actualizar.

## 8. Envío y recepción

### Envío

1. Cifrar el contenido.
2. Guardar en una misma transacción el estado nuevo de la sesión, el mensaje y el texto cifrado con su `delivery_id`.
3. Sellar y enviar: las solicitudes con `SendRequest`, y el resto con `Write`, en el buzón del contacto.
4. Al recibir `Accepted`, borrar el texto cifrado y marcar el mensaje como enviado.

Después de un corte se reenvía el mismo mensaje Olm con el mismo `delivery_id`, en un sobre nuevo. Nunca se vuelve a cifrar un mensaje pendiente.

A cada contacto se le envía de a un mensaje y en orden. Con un rechazo temporal se pausan los envíos a ese contacto, durante el tiempo que indica el servidor o, si no indica ninguno, 60 segundos. Con `unknown_user`, `unknown_mailbox` o un permiso rechazado se descarta el mensaje y se avisa. Nada se envía mientras el servidor no haya creado el buzón propio.

### Recepción

1. Si el `delivery_id` ya se procesó, confirmar la entrega y terminar.
2. Descifrar sobre una copia de la sesión.
3. Validar el relleno, el sobre interno y el cuerpo.
4. Si el `message_id` ya existe, sea de un mensaje recibido o de uno propio, descartar el contenido.
5. Guardar en una misma transacción el estado nuevo, el resultado y el `delivery_id`.
6. Reemplazar la sesión en memoria y enviar `Ack`.

Si algo falla antes del paso 5, la sesión original queda intacta. Un mensaje que nunca se podrá descifrar se registra como «mensaje ilegible» y se confirma, para que no trabe a los demás. Un error local, como un disco lleno, no se confirma.

El servidor entrega en orden y mantiene hasta 32 mensajes sin confirmar por conexión.

### Estados de un mensaje enviado

```mermaid
stateDiagram-v2
    [*] --> Pendiente: guardado
    Pendiente --> Enviado: Accepted
    Enviado --> Entregado: Receipt del contacto
    Enviado --> SinConfirmar: pasan 7 días
    SinConfirmar --> Entregado: Receipt tardío
    Pendiente --> NoEntregado: no existe el destino
```

«Entregado» depende de una respuesta cifrada del otro cliente, no de la palabra del servidor. No significa «leído». Los `Receipt` no generan otro `Receipt`.

El cliente anota cada `Receipt` pendiente en la misma transacción que guarda el mensaje, así que un cierre no lo pierde. Los envía cuando no queda otro mensaje por enviar a ese contacto, agrupados de a 32 como máximo. Un `Receipt` puede llegar antes que el `Accepted` del servidor; en ese caso el mensaje queda como entregado. También se aceptan los de un contacto bloqueado, porque se refieren a mensajes anteriores.

### Sesiones

- Para enviar se usa la sesión que descifró un mensaje más recientemente. Si ninguna lo hizo, se usa la última creada. Esto resuelve el caso en que ambos inician una sesión a la vez.
- Se conservan hasta 4 sesiones por contacto.
- Un mensaje inicial cuyo identificador de sesión ya existe se descifra con esa sesión, sin crear otra.
- Una sesión nueva se guarda solo si su primer contenido es válido y no está duplicado.
- Tras un mensaje ilegible de un contacto aceptado, el cliente crea una sesión nueva con las claves ya fijadas y envía `SessionReset`, como máximo una vez por hora. Desde ese momento envía con la sesión nueva y conserva las anteriores para leer lo que esté en camino. Si no consigue la clave, lo intenta de nuevo la próxima vez que se abra la aplicación.
- `vodozemac` rechaza saltos de más de 2000 mensajes y conserva hasta 40 claves salteadas por cadena. Por eso se admiten hasta 1000 mensajes de texto, y 1900 en total, sin recibir nada del contacto.

## 9. Contactos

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
    ClaveCambiada --> SolicitudEnviada: comparar el código nuevo
    Aceptado --> CuentaEliminada: AccountDeleted
```

El primer contacto entre Ana y Beto:

1. Ana agrega a Beto. Su cliente pide la identidad y una clave de Beto en una conexión que no dice quién consulta.
2. Crea un buzón para esta conversación.
3. Envía `ContactRequest` a la bandeja de solicitudes de Beto, con la dirección de su buzón.
4. Beto la abre, busca la identidad de Ana de la misma forma, y decide.
5. Si acepta, crea su buzón y escribe `ContactAccept` en el de Ana, con la dirección del suyo.

- De un desconocido solo se procesa `ContactRequest`. El resto se descarta y se confirma.
- Se guardan hasta 100 solicitudes sin responder. Las siguientes se descartan.
- Rechazar o bloquear no avisa a la otra persona. Una solicitud rechazada se puede aceptar después con `/agregar`; mientras tanto, si se repite, se descarta.
- Al recibir una solicitud, el cliente pide su identidad con `GetIdentity` antes de descifrar. Si el servidor no la da, por ejemplo por el límite de pedidos, el mensaje se descarta y se confirma, para no frenar los de los demás contactos. Mientras espera esa respuesta guarda hasta 32 mensajes, el mismo máximo que el servidor envía sin confirmar; con más, corta la conexión. La otra persona puede repetir la solicitud.
- Si dos personas se envían solicitudes a la vez, ambas quedan aceptadas.
- Si una solicitud se repite y el contacto ya está aceptado, se guarda la dirección nueva y se responde `ContactAccept`.
- Un `Text` válido de alguien a quien se le envió una solicitud también cuenta como aceptación.
- De un contacto bloqueado se descartan los textos sin enviar `Receipt`, pero se cumplen sus órdenes de borrado.

### Cambio de clave

En la versión 1 un cambio de clave no ocurre en el uso normal, así que indica un error o un ataque. En `KeyChanged` (estado `ClaveCambiada`):

- Se bloquea el envío, se quita la marca de verificado y se muestra una advertencia.
- Los mensajes cifrados con la clave nueva se descartan, se cuentan y se confirman.
- Si el servidor vuelve a dar la clave anterior, la advertencia sigue hasta comparar el código. Bloquear y desbloquear al contacto tampoco la quita.
- La única salida es abrir `/verificar`, comparar el código nuevo por otro medio y confirmarlo. Entonces se fija la clave nueva, se eliminan las sesiones, la dirección y los buzones anteriores, y los mensajes sin enviar quedan como no entregados. El contacto vuelve a `SolicitudEnviada` y el cliente le manda una solicitud nueva, porque la dirección vieja era de quien tenía la otra clave.

## 10. Borrado

### Reglas comunes

- Las órdenes son mensajes cifrados comunes, con la marca persistente en el transporte.
- Son idempotentes: repetir una no cambia el resultado, y se vuelve a responder `DeletionApplied`.
- Una orden solo actúa sobre la conversación con quien la envió.
- La interfaz muestra «borrado solicitado» al enviarla y «borrado confirmado» al recibir `DeletionApplied`. Si esa respuesta vence en el servidor, queda «solicitado».
- Una orden se envía al contacto aceptado, también si está bloqueado. A un contacto con la clave cambiada, eliminado o sin aceptar no se le puede pedir: el borrado es solo local y la interfaz lo dice.
- Las órdenes de un contacto bloqueado o con la clave cambiada se cumplen si llegan por una sesión con la clave fijada. Al bloqueado se le confirma recién al desbloquearlo.
- Quien borra también descarta sus textos sin enviar. Si uno ya estaba en camino, la orden llega después.
- Cada contacto admite 97 órdenes `DeleteMessage` sin confirmar. Después hay que usar `/vaciar`, cuya confirmación vale por todas las anteriores. Los otros tres lugares del cupo del servidor quedan para vaciar, para eliminar la cuenta y para `ContactAccept`.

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
2. Eliminar cada buzón propio. El servidor no puede hacerlo solo, porque no sabe de quién son.
3. Pedir un desafío y enviar `DeleteAccount`.
4. El servidor borra las claves y las solicitudes recibidas, y guarda el hash del nombre. Lo que ya estaba en los buzones de los contactos sigue ahí hasta que lo lean o venza.
5. Al recibir `AccountRemoved`, destruir las claves y los archivos locales.

La persona puede seguir sin esperar los dos primeros pasos. Un buzón que quede sin eliminar se borra al año.

El primer paso vacía además todos los chats locales. Desde ahí no hay vuelta atrás: si la aplicación se cierra, sigue al volver a abrirla y desbloquearla.

Sin conexión, el cliente avisa y no continúa sin permiso explícito. Con ese permiso elimina solo los datos locales: la cuenta queda en el servidor, sin nadie que tenga sus claves, y los contactos no reciben el pedido.

El hash es HMAC-SHA-256 sobre `shsh/v1/deleted-username`, un byte cero y el nombre. La clave es un secreto del servidor guardado fuera de la base. Si la base tiene nombres eliminados y falta esa clave, el servidor no arranca.

## 11. Datos y límites del servidor

El servidor guarda cuentas con sus claves públicas y firmas, claves de un solo uso, de respaldo y de sellado, solicitudes, buzones, mensajes pendientes y hashes de nombres eliminados. De los grupos guarda la clave de gestión, el hash del permiso, los lectores con lo que confirmaron y el último día que abrieron, y los mensajes. De cada pendiente guarda `queue_id`, `delivery_id`, la cuenta o el buzón de destino, la fecha, el sobre y, en los buzones, la marca persistente. Nada relaciona una cuenta con un buzón.

- Un pendiente se borra al confirmarse o a los 7 días. Los persistentes no vencen. Lo borrado puede quedar hasta un minuto en el registro de escritura de SQLite, que se vacía una vez por minuto.
- Repetir un envío con el mismo destino y `delivery_id` mientras sigue pendiente devuelve `Accepted` sin duplicarlo.
- Una solicitud a una cuenta eliminada o inexistente devuelve `unknown_user`. Un mensaje a un buzón que no existe devuelve `unknown_mailbox`.

| Límite (*inicial*) | Valor |
|---|---|
| Conexiones nuevas en todo el servidor | 1200 por minuto |
| Conexiones abiertas en todo el servidor | 5000, configurable |
| Cuentas nuevas en todo el servidor | 100 por hora, configurable |
| Buzones nuevos en todo el servidor | 1000 por hora, configurable |
| Tramas por conexión | 50 por segundo, con ráfagas de 200 |
| Claves de un solo uso guardadas por cuenta | 100 |
| Consultas sobre una misma cuenta | 600 por hora |
| `ClaimKey` sobre una misma cuenta | 60 por hora; después entrega la clave de respaldo |
| Solicitudes recibidas por cuenta | 20 por hora, y 100 pendientes |
| Mensajes por buzón | 10 por segundo, con ráfagas de 60 |
| Pendientes por buzón | 2000 comunes y 100 persistentes, contados aparte |
| Grupos nuevos en todo el servidor | 100 por hora |
| Lectores por grupo | 150 |
| Mensajes por grupo | 30 por segundo, con ráfagas de 300 |
| Pendientes por grupo | 5000 comunes, y después se borra el más viejo; 1000 persistentes |

No hay límites por IP, porque muchas personas comparten una salida de Tor y quien abusa puede cambiarla. Lo que gasta un límite de un buzón se cuenta después de comprobar el permiso, así que un extraño no puede gastarlo. Los contadores viven solo en memoria.

## 12. Errores

| Código | Significado | Qué hace el cliente |
|---|---|---|
| `malformed` | Trama inválida o demasiado grande | Se cierra la conexión; reconectar |
| `unsupported_version` | No hay una versión en común | Pedir que se actualice |
| `auth_failed` | No se pudo autenticar, o el permiso no es de ese buzón | Avisar; no reintentar solo |
| `challenge_expired` | El desafío venció o ya se usó | Pedir otro o reconectar |
| `username_unavailable` | El nombre no se puede registrar | Elegir otro |
| `invalid_key` | Una firma o clave publicada no es válida | Avisar; no reintentar |
| `unknown_user` | La cuenta no existe o fue eliminada | Avisar |
| `unknown_mailbox` | El buzón no existe o fue eliminado, o esa clave no es de un lector del grupo | Crear otra vez el propio; avisar si es el del contacto |
| `rate_limited` | Demasiados pedidos | Esperar el tiempo sugerido |
| `queue_full` | El buzón o la bandeja de solicitudes está lleno | Conservar y reintentar más tarde |
| `persistent_quota` | Se agotó el cupo de órdenes de borrado | Conservar y reintentar más tarde |
| `session_replaced` | Se abrió otra conexión para leer lo mismo | Avisar; no reconectar solo |
| `internal` | Fallo del servidor | Reintentar con espera |
| `unknown_reader` | El único lector de ese mensaje no está en el grupo | Descartar el mensaje |
| `group_full` | El grupo tiene 150 lectores | Avisar |

Los errores no incluyen texto libre, claves, usuarios ni contenido. `malformed`, `unsupported_version`, `auth_failed`, `session_replaced` y `challenge_expired` cierran la conexión. Al superar un límite de conexiones, el servidor responde con el estado HTTP 429 o 503 antes de abrir el WebSocket.

## 13. Versiones

- La versión 2 no es compatible con la 1. La versión del transporte se negocia en `ClientHello` y `ServerHello`. El servidor elige la mayor en común.
- Las firmas incluyen la versión en su dominio, así que no sirven en otra.
- La versión del contenido es independiente, porque la interpreta el otro cliente.
- `postcard` identifica las variantes por su posición. Solo se agregan al final; nunca se reordenan ni se reutilizan.
- Cambiar un campo existente exige una versión nueva.

## 14. Bloqueo de la aplicación

La aplicación se bloquea con `/bloquear` o tras 5 minutos sin usar el teclado. `/autobloqueo` cambia ese tiempo, entre 1 y 60 minutos, y no se puede desactivar. El tiempo se mide con dos relojes y vale el que más avanzó, para que suspender el equipo también cuente.

Al bloquear, el cliente cierra todas las conexiones y los circuitos de Tor, y elimina de la memoria las claves y los mensajes. No recibe ni confirma nada mientras está bloqueado, y el servidor conserva los pendientes hasta su vencimiento. Al desbloquear, vuelve a conectarse y procesa lo pendiente.

## 15. Grupos

El núcleo ya los usa; la interfaz todavía no los muestra. El porqué de cada decisión está en [GROUPS_DESIGN.md](GROUPS_DESIGN.md).

### Dentro del sobre

Una carta de grupo lleva el autor, cómo está cifrada (Megolm, o uno de los dos tipos de mensaje Olm) y el texto cifrado. Los rellenos son los mismos que en un chat de a dos. El dominio del sobre es el de la sección 6, con `group` y el identificador del buzón.

El contenido repite el grupo, el remitente y su clave Ed25519, y agrega `message_id`, `seq`, la hora y el SHA-256 del último cambio que conoce el autor. Si es para una sola persona, lleva también la clave Ed25519 de esa persona.

| Cuerpo | Cifrado | Para qué |
|---|---|---|
| `Text` | Megolm | Un mensaje |
| `Changes` | Megolm u Olm | Hasta 16 cambios firmados seguidos |
| `Newcomer` | Megolm | Cómo escribirle a quien acaba de entrar |
| `Key` | Olm | La clave Megolm de quien la manda, desde el próximo mensaje |
| `NeedKey` | Olm | Pedir esa clave |
| `NeedChanges` | Olm | Pedir los cambios que faltan |
| `Access` | Olm | El permiso y la clave de sobre nuevos y, para un admin, la de gestión |
| `Delete` | Megolm | Pedir que se borre un mensaje |
| `Clear` | Megolm | Pedir que se borre lo que escribió cada uno, hasta el `seq` indicado |
| `Receipt` | Olm | Hasta 32 mensajes recibidos |
| `DeletionApplied` | Olm | Hasta 32 órdenes cumplidas |

Un cuerpo que lleva claves y no dice para quién es se rechaza. Todos son persistentes, menos `Text`, `Receipt` y `DeletionApplied`.

### Claves

- Cada miembro cambia su clave Megolm a los 100 mensajes, a los 7 días y cuando alguien deja el grupo.
- Cada mensaje de una clave se lee una sola vez.
- Quien todavía no tiene sesión con alguien le debe su clave desde el momento en que entró. Así, lo que se escribe mientras tanto se puede leer después.
- Si un miembro no se conecta en 10 minutos, se le pide al servidor una clave suya para empezar la sesión.
- La identidad de quien no es contacto se consulta al servidor en un momento al azar de las 24 horas siguientes. Si no coincide con la que firmó el grupo, esa persona no recibe más claves y se avisa.

### Lo que no se puede leer todavía

Si falta la clave del autor o un cambio que él conocía, la carta se guarda cifrada y se pide lo que falta. Se guardan hasta 100 por grupo y 25 por autor. Tras una hora se juzga con lo que se sabe.

### Cambio de acceso

Cuando alguien deja el grupo, un admin prepara un permiso y una clave de sobre nuevos, y los guarda antes de pedirle nada al servidor. Si la conexión se corta, repite el mismo pedido.

- Espera hasta 60 segundos a que salga lo que tenía escrito, para que la persona afectada también reciba el aviso.
- Si quien deja el grupo o el rol era admin, cambia también la clave de gestión.
- Quien escribe con un permiso viejo recibe `auth_failed` y guarda su mensaje hasta tener el nuevo.
- Quien sale por su cuenta espera hasta 60 segundos a que los demás tengan la clave para leer su despedida, y después se quita del buzón.

### Borrado en grupos

Rigen las reglas de la sección 10, con estas diferencias:

- Cada cliente comprueba que quien pide borrar algo ajeno tenga permiso. Sin él, cumple solo la parte que escribió esa persona.
- Si `Delete` llega antes que el mensaje, se guarda quién lo pidió y si podía borrar lo ajeno. Se guardan hasta 200 por persona.
- `Clear` con permiso borra además todo lo de quienes ya no están. Quien lo pide puede no saber que existieron.
- `Clear` no puede silenciar a otra persona: solo cubre lo que ese cliente ya recibió de ella o tiene en espera.
- En grupos de hasta 20 personas, cada una confirma los mensajes y las órdenes. A alguien bloqueado no se le confirman sus mensajes.
- Quien recibe confirmaciones cambia su clave Megolm cada 100 mensajes y la manda por Olm, así que ninguna sesión se usa mucho tiempo en un solo sentido.
- El autoborrado y el modo temporal son cambios firmados del grupo. Cada mensaje lleva sus propias marcas.

### Destruir un grupo

1. El dueño borra sus mensajes y lo que tenía sin enviar, firma el cambio `Dissolve` y lo deja en el buzón.
2. Cambia el permiso de escritura y no se lo dice a nadie. Después sale del buzón.
3. Quien recibe el cambio borra los mensajes y las claves, quita el grupo de la lista y sale del buzón.
4. El servidor elimina el buzón cuando no queda ningún lector. Los que no se conectan se eliminan a los 90 días.

No hay vuelta atrás ni plazo que lo active solo. No llega a quien ya estaba fuera del grupo, que conserva lo que leyó hasta que lo borre.

### Eliminar la cuenta estando en grupos

Antes del primer paso de la sección 10, el cliente pide borrar lo que la persona escribió en cada grupo y sale. Si es la dueña, antes lo traspasa al admin más antiguo o, si no hay, al miembro más antiguo. Si está sola, lo destruye.

### Conexiones

Cada grupo usa una conexión para leer y otra para escribir. Crear el buzón, cambiar el acceso y salir usan una propia, que se cierra al terminar. Rigen los tiempos de la sección 1.
