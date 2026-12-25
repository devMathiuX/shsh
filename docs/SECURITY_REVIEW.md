# Revisión de seguridad de Shsh

Fecha: 25 de diciembre de 2026. Alcance: los cuatro crates, el despliegue del servidor y la integración continua, contra [`THREAT_MODEL.md`](THREAT_MODEL.md).

El mismo día se agregaron Tor y los buzones anónimos (versión 2 del protocolo). Los hallazgos son de la versión anterior; la revisión por atacante y el fuzzing están al día.

La hizo el mismo autor del código. **No reemplaza una auditoría externa.**

## Resultado

No quedan hallazgos altos ni críticos abiertos. Se corrigieron cinco y se aceptaron cinco de gravedad baja.

La gravedad mide el efecto sobre lo que protege el modelo de amenazas:

- **Crítica:** expone mensajes, claves o contraseñas.
- **Alta:** permite suplantar a alguien, o deja inutilizable la aplicación a distancia y de forma duradera.
- **Media:** afecta la disponibilidad o la información que se muestra, con condiciones.
- **Baja:** efecto limitado o que el usuario puede evitar.

## Hallazgos corregidos

### 1. Un contacto podía impedir que la aplicación siguiera conectada (alta)

- **Problema:** un contacto con un cliente modificado podía publicar una clave de un solo uso bien firmada pero inservible, como 32 bytes en cero. `vodozemac` la rechaza, y el cliente trataba ese rechazo como una falla local: cortaba, volvía a conectarse y pedía otra clave. Con todas sus claves así, la víctima no podía usar la aplicación mientras necesitara una sesión con ese contacto.
- **Corrección:** se avisa que las claves son inválidas y la conexión sigue.
- **Test:** `a_contact_with_a_useless_key_does_not_end_the_connection`

### 2. Un contacto podía trabar la conexión con un solo mensaje (alta)

- **Problema:** quien recibe un mensaje conoce su ID. Un contacto podía mandar otro texto con ese mismo ID. La base rechaza dos mensajes con el mismo ID, y el cliente trataba ese rechazo como una falla local: no confirmaba la entrega, cortaba, y al volver a conectarse la recibía de nuevo. Lo encontró el fuzzing.
- **Corrección:** los ID propios también se anotan como vistos, así que el mensaje se descarta como repetido y se confirma.
- **Test:** `a_contact_cannot_reuse_the_id_of_a_message_they_received`

### 3. Un servidor hostil podía llenar la memoria del cliente (media)

- **Problema:** el cliente guardaba sin límite los mensajes de desconocidos mientras esperaba la identidad de quien los envió. Un servidor que nunca la entregara podía hacer crecer esa lista.
- **Corrección:** hasta 32 mensajes en espera. Con más, corta la conexión.
- **Test:** `deliveries_that_wait_for_an_identity_do_not_use_up_the_memory`

### 4. Parte de un mensaje podía quedar fuera de la pantalla (media)

- **Problema:** algunos caracteres, como U+06DD, se unen al siguiente sin límite y cuentan como uno solo. Una cadena larga de ellos ocupaba más que la línea, y el final no se veía. Lo encontró el fuzzing.
- **Corrección:** lo que no entra en una línea se parte.
- **Test:** `characters_that_join_without_a_limit_are_not_hidden`

### 5. Un mensaje podía imitar el comienzo de otro (baja)

- **Problema:** en terminales angostas, el texto va debajo del encabezado con dos espacios. Con más de 100 mensajes, los números también empiezan con espacios. Una línea del texto podía parecer un mensaje de otra persona.
- **Corrección:** esas líneas empiezan con una barra `│`.
- **Test:** `a_line_of_a_message_cannot_pass_for_another_message`

También se limitó a 100 la lista de confirmaciones que se le deben a un contacto. Uno bloqueado podía hacerla crecer enviando órdenes.

## Hallazgos aceptados

| Hallazgo | Gravedad | Por qué se acepta |
|---|---|---|
| Un contacto puede hacer crecer la base local: cada mensaje y cada orden dejan un ID para descartar repetidos | Baja | Son decenas de bytes por mensaje, y el servidor limita el ritmo. Borrar los ID permitiría repeticiones |
| Cualquier cuenta puede marcar como persistente un mensaje que no es una orden | Baja | El servidor no puede ver el contenido. Hay un cupo de 100 por par y 1000 por remitente |
| Quien escribe declara la hora de su mensaje | Baja | Es información del contacto. Para los vencimientos se usa la hora más temprana, así que no alarga nada |
| Las imágenes base del `Dockerfile` y de Compose van por etiqueta, no por resumen criptográfico | Baja | Permite recibir correcciones al reconstruir. Quien despliega puede fijarlas |
| `zeroize` no alcanza a copias internas de otras librerías ni a la memoria de intercambio | Baja | Está en los límites conocidos del modelo |

## Revisión por atacante

| Atacante | Qué se revisó | Evidencia |
|---|---|---|
| A1, red | Nada se conecta sin Tor; TLS sin opción para desactivarlo; `ws://` solo en desarrollo y hacia el mismo equipo | `without_tor_nothing_connects`, `only_a_local_server_in_development_goes_without_tls`, `an_untrusted_certificate_ends_the_connection` |
| A2, servidor | Toda clave se verifica antes de usarse; un cambio de identidad bloquea el envío; ninguna respuesta causa una falla local; no se guarda quién habla con quién y ninguna conexión sirve para dos cosas | Objetivo `hostile_server`, `the_server_does_not_store_who_talks_to_whom`, `a_connection_is_for_one_thing_only`, `a_changed_identity_blocks_sending_until_the_new_code_is_compared` |
| A3, contacto | Texto limpio antes de mostrarse; las órdenes solo afectan su propio chat | Objetivos `hostile_contact` y `text_filter` |
| A4, desconocido | Solo se acepta una solicitud; nadie escribe en un buzón sin su permiso; límites por cuenta, por buzón y en total | `a_stranger_can_only_send_a_request`, `a_mailbox_obeys_only_its_own_keys`, `limits_apply_to_accounts_and_mailboxes`, `queues_have_a_maximum_size` |
| A5, archivos copiados | Cada registro se cifra con su tipo y sus ID como datos autenticados; permisos exclusivos del usuario | `known_texts_do_not_appear_in_the_data_files`, `only_the_owner_can_read_the_data_files` |
| A6, equipo encendido | Al bloquear se cierran la conexión y la base, y se descartan las claves | `the_automatic_lock_hides_the_chat_and_asks_for_the_password` y búsqueda en la memoria del proceso (Fase 4) |
| A7, base del servidor | Solo guarda lo que dice la tabla del modelo; al eliminar una cuenta queda el hash del nombre; el permiso de un buzón no se guarda | `deleting_an_account_leaves_only_the_hash_of_its_name`, `the_permit_is_not_stored` |

Además:

- **Registros:** el servidor escribe su dirección local, el inicio, el fin y los errores de la base. No escribe IP, usuarios ni contenido.
- **Fallas ante datos externos:** no hay `unwrap` ni `expect` en el código que no es de tests. `unsafe` está prohibido en los cuatro crates.
- **Contraseña:** no se acepta como argumento ni variable de entorno, y un argumento desconocido no se repite en el error.

## Fuzzing

Cada objetivo corrió 30 minutos sin fallos con el código corregido.

| Objetivo | Qué prueba | Ejecuciones |
|---|---|---|
| `client_frame` | Tramas que analiza el servidor | 141 millones |
| `server_frame` | Tramas que analiza el cliente | 153 millones |
| `envelope` | Relleno y contenido ya descifrado | 47 millones |
| `text_filter` | Limpieza del texto y división en líneas | 29 millones |
| `hostile_contact` | Un contacto que cifra lo que quiere, mezclado con acciones del usuario | 86 mil |
| `hostile_server` | Un servidor que responde cualquier cosa | 28 mil |

Con la versión 2 del protocolo se volvieron a correr los dos últimos, 10 minutos cada uno y sin fallos: `hostile_contact` hizo 27 mil ejecuciones y `hostile_server`, 7 mil.

Los dos últimos ejecutan muchas menos veces porque cada una usa claves y una base reales. Los cuatro primeros usan AddressSanitizer.

Para repetirlo hacen falta Rust nightly y `cargo install cargo-fuzz`:

```
cargo +nightly fuzz run text_filter -- -max_total_time=1800
cargo +nightly fuzz run -s none hostile_server -- -max_total_time=1800 -max_len=2000 -len_control=0
```

## Tests basados en propiedades

- Con cualquier orden de envíos, borrados, repeticiones, demoras y reinicios, ambas personas terminan con los mismos mensajes y ningún borrado queda sin respuesta.
- Un mensaje alterado en cualquier byte, o cortado, nunca se acepta ni daña la sesión.
- Todo sobre y toda trama se leen como se escribieron.
- Dos listas de campos distintas nunca producen los mismos bytes para firmar.
- El texto limpio no contiene caracteres de control, y el texto común no cambia.

Están en `crates/shsh-core/tests/properties.rs` y `crates/shsh-proto/tests/properties.rs`. Antes de esta revisión se corrieron 250 casos por propiedad del núcleo; la integración continua corre menos.

## Dependencias

- `cargo audit`: sin avisos en 386 dependencias
- `cargo deny check`: sin avisos, versiones retiradas ni dependencias sin mantenimiento. Todas vienen de crates.io, con licencias compatibles con MIT. Corre en cada pull request.
