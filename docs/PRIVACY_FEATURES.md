# Funciones de privacidad: propuesta de diseño

Estado: diseño para la versión 0.3.0. El 26 de diciembre de 2026 se decidió sumar estas siete funciones, después de los grupos. Faltan dos decisiones, marcadas como **pendiente**. A medida que se programe, su contenido pasa a `PROTOCOL.md` y `THREAT_MODEL.md`.

Ninguna necesita cambios en el servidor.

| Función | Español | Inglés |
|---|---|---|
| Cambiar la contraseña | `/cambiar-contraseña` | `/change-password` |
| Contraseña de emergencia | `/emergencia` | `/emergency` |
| Códigos de invitación | `/codigo`, `/agregar <código>`, `/solicitudes <si\|no>` | `/code`, `/add`, `/requests` |
| Autoborrado por defecto | `/autoborrar-nuevos <tiempo\|no>` | `/expire-new` |
| Mensajes que se ven una vez | `/una-vez <texto>`, `/ver <n>` | `/once`, `/view` |
| Puentes de Tor | `/puentes` | `/bridges` |
| Llave física | `/llave` | `/key` |

## 1. Cambiar la contraseña

Pide la contraseña actual y dos veces la nueva, con el mismo mínimo de 10 caracteres.

- **Se cambia también la clave maestra, no solo la contraseña.** Si la maestra siguiera igual, quien tenga una copia vieja de los archivos y la contraseña anterior podría abrir también los archivos nuevos.
- Se crean una sal, una clave maestra y claves de chat nuevas, y se vuelve a cifrar toda la base en una sola transacción. Un corte a la mitad deja la base como estaba, con la contraseña anterior.
- Después se trunca el WAL, igual que con los borrados.
- **Límite:** una copia hecha antes sigue abriendo con la contraseña anterior y muestra lo que había en ese momento.

## 2. Contraseña de emergencia

Se escribe en la pantalla de desbloqueo, en lugar de la normal. Destruye los datos del equipo y muestra la pantalla de bienvenida, como en una instalación nueva. **Es irreversible.**

### Cómo se guarda

- La base tiene siempre dos lugares del mismo tamaño: el de la contraseña normal y el de emergencia, cada uno con su sal. Si no se configuró una de emergencia, el segundo tiene bytes al azar.
- Al desbloquear se prueban siempre los dos, para que la demora no delate nada. Desbloquear cuesta entonces dos cálculos de Argon2id en lugar de uno.
- `/emergencia` ofrece siempre lo mismo y no dice si ya hay una configurada.
- Configurarla pide la contraseña normal. No puede ser igual a ella, y la pantalla avisa que no conviene que se parezcan.
- Funciona solo al desbloquear. En los demás lugares que piden la contraseña cuenta como incorrecta.

### Qué pasa al usarla

1. Se sobrescriben los dos lugares y las claves. Desde acá los datos ya no se pueden abrir.
2. Se cierra Tor y se eliminan los archivos, igual que al eliminar la cuenta. Si uno no se puede eliminar, se intenta de nuevo al abrir la aplicación, sin mostrar un aviso.
3. Aparece la elección de idioma y servidor.

No se conecta al servidor ni avisa a nadie, porque eso demoraría y se podría notar.

### Límites que la pantalla tiene que decir

- **La cuenta sigue en el servidor y el nombre queda ocupado para siempre**, porque se destruye la clave que permite eliminarla.
- Los contactos conservan sus chats y no se enteran. Lo que escriban se pierde a los 7 días.
- No sirve si ya copiaron los archivos, ni alcanza a los backups o a los bloques que conserva un SSD.
- Quien conozca Shsh puede sospechar al ver una instalación vacía.

## 3. Códigos de invitación

`/codigo` crea un código para pasar por otro medio. Quien lo recibe escribe `/agregar <código>`, y los dos quedan como contactos sin otra confirmación.

```
mathiux-7KQF2-M9XHA-...
```

### Qué contiene

| Parte | Para qué |
|---|---|
| Usuario | Saber a quién se agrega |
| 16 bytes de SHA-512 sobre las claves de identidad, con dominio `shsh/v3/invitation` | Detectar un servidor que entrega claves falsas |
| 16 bytes al azar | Derivar la dirección de un buzón de un solo uso |
| Suma de control | Detectar errores al copiar |

Son unos 60 caracteres, además del usuario.

### Cómo funciona

```mermaid
sequenceDiagram
    participant A as Ana
    participant I as Buzón de invitación
    participant B as Beto
    A->>I: Lo crea
    A-->>B: Código, por otro medio
    B->>B: Pide la identidad de Ana y la compara con el código
    B->>I: ContactRequest, con la dirección de su buzón
    I->>A: La entrega
    A->>B: ContactAccept, en el buzón de Beto
    A->>I: Lo elimina
```

- El identificador del buzón, su permiso de escritura y su clave de sellado se derivan de los 16 bytes al azar con HKDF-SHA256 y `DeriveKeyPair` de HPKE. La clave de lectura no: la tiene solo Ana.
- La invitación no pasa por la bandeja de solicitudes. Por eso funciona aunque esté llena, y el servidor no ve que la cuenta recibió una solicitud.
- Sirve una sola vez y vence a los 7 días. Se pueden tener hasta 10 sin usar, y cancelarlas.
- Si las claves que da el servidor no coinciden con el código, no se envía nada y se avisa.
- Quien consiga el código antes que Beto puede usarlo en su lugar. Ana ve el nombre de quien lo usó.

### Verificación (pendiente)

El código le prueba a Beto que las claves de Ana son las auténticas, y a Ana, que quien respondió tenía el código. Eso vale tanto como el medio por el que se mandó. Falta decidir si el contacto queda con una marca propia, «verificado por código», como verificado del todo o sin verificar. Se propone la marca propia, y que comparar los 60 dígitos siga dando la marca completa.

### Cerrar las solicitudes

Con `/solicitudes no`, el cliente descarta y confirma toda solicitud que no llegue por un código, sin avisar a quien la mandó. El servidor no se entera. La bandeja se puede llenar mientras la aplicación está cerrada, pero se vacía al abrirla.

## 4. Autoborrado por defecto

- `/autoborrar-nuevos 1d` guarda el plazo en la base. Al empezar, viene desactivado.
- Se aplica cuando un contacto queda aceptado, y en los grupos que uno crea. Usa el mismo `SetExpiry` de siempre, así que el otro lo ve.
- Si los dos tienen un plazo por defecto, queda el más corto.
- No cambia los chats que ya existen. Después se puede cambiar en cada chat con `/autoborrar`.

## 5. Mensajes que se ven una vez

- `/una-vez <texto>` manda un cuerpo nuevo, `OnceText`. Va al final de los que existen; las versiones anteriores avisan que hace falta actualizar.
- Quien lo recibe ve «mensaje para ver una vez». `/ver <n>` lo muestra solo, en toda la pantalla, hasta que toca `Esc` o pasa un minuto.
- **Se elimina de la base antes de mostrarlo.** Si la aplicación se cierra justo ahí, el mensaje se pierde, pero no se puede ver dos veces.
- El texto propio se elimina cuando el servidor lo acepta. Queda «mensaje para ver una vez», y pasa a «visto» cuando el otro lo abre.
- Sin abrir, vence a los 7 días. Bloquear la aplicación también lo cierra.
- En esta versión, solo en chats de a dos.
- **Protege poco:** la pantalla dice que la otra persona puede copiarlo, fotografiarlo o usar un cliente modificado.

## 6. Puentes de Tor

Un puente es una entrada a Tor que no figura en la lista pública. Sirve donde la red bloquea Tor.

- La pantalla de registro y `/puentes` aceptan las líneas que entrega [bridges.torproject.org](https://bridges.torproject.org). Se comprueban antes de guardarlas.
- Los puentes comunes usan la función `bridge-client` de `arti-client`. Los disfrazados, como obfs4, usan `pt-client` y un programa aparte, [`lyrebird`](https://support.torproject.org/tbb/lyrebird/).
- Shsh no incluye ni busca ese programa: se escribe su ruta completa. Ejecutar el primero que aparezca con ese nombre dejaría que otro programa ocupe su lugar.
- Con puentes configurados nunca se conecta a Tor sin ellos, ni siquiera si fallan.
- **Quedan sin cifrar en el equipo**, porque Tor arranca antes de que se escriba la contraseña y `arti-client` guarda por su cuenta los que usa. Quien vea los archivos sabe qué puentes se usaron.

## 7. Llave física

Es opcional y se suma a la contraseña: para abrir hacen falta las dos.

- La clave que protege a la maestra se deriva con HKDF-SHA256 de dos partes: el resultado de Argon2id y la respuesta de la llave.
- Se pueden registrar hasta dos, para tener una de repuesto. **Si se pierden todas, los datos no se recuperan.** Agregar o quitar una pide la contraseña y una llave registrada, y cambia la clave maestra como en la sección 1.
- La contraseña de emergencia funciona sin la llave.
- Que se usa una llave, y cuántas, se ve en los archivos.

### Tecnología (pendiente)

| | FIDO2, extensión `hmac-secret` | HMAC-SHA1 de YubiKey |
|---|---|---|
| Llaves | De varias marcas, si admiten la extensión | YubiKey con la función OTP. No las que son solo FIDO |
| Preparación | Ninguna fuera de Shsh | Configurar la llave antes con el programa de Yubico |
| Linux y macOS | Sí. Linux puede necesitar una regla de permisos | Sí. Linux puede necesitar una regla de permisos |
| Windows | Solo como administrador: [Windows reserva](https://github.com/Yubico/python-fido2) el acceso directo a estas llaves | Sin confirmar; hay que probarlo |
| Librería | `ctap-hid-fido2` | `challenge_response` |

Se propone FIDO2 y no ofrecer la función en Windows por ahora, en lugar de pedir que Shsh corra como administrador. Las dos librerías usan código de C para el USB. Antes de sumar una se revisan su mantenimiento y sus avisos, y hace falta probarla con una llave real.

## 8. Qué cambia en la seguridad

| Amenaza de `THREAT_MODEL.md` | Cambio |
|---|---|
| A2, servidor que suplanta en el primer contacto | Con un código, se detecta sin comparar los 60 dígitos |
| A4, desconocido que llena la bandeja | Los códigos no pasan por ella |
| A5, copia de los archivos | La llave física protege aunque la contraseña sea débil |
| Coacción, hoy fuera de alcance | La contraseña de emergencia ayuda si los archivos no se copiaron antes. Sigue sin haber negación plausible |
| Redes que bloquean Tor, hoy fuera de alcance | Los puentes las cubren en parte |

La derivación del buzón de invitación y la combinación con la llave física usan piezas estándar, pero su combinación es de este proyecto y no tuvo una revisión externa.

## 9. Plan de trabajo

Empieza cuando se cierren los grupos, porque los dos trabajos cambian la base local y las pantallas que piden la contraseña. La base pasa a la versión siguiente a la de los grupos y se actualiza sola.

| Etapa | Qué incluye | Se acepta cuando |
|---|---|---|
| 1. Contraseñas | Cambiar la contraseña, contraseña de emergencia | La maestra vieja no abre nada de la base nueva. Un corte en cualquier punto deja una base que abre. Con la de emergencia no quedan archivos ni claves. Una base con y otra sin ella tienen la misma forma, y el desbloqueo hace el mismo trabajo |
| 2. Invitaciones | Códigos, cerrar solicitudes | Un código sirve una vez y vence. Un servidor que da otra clave se detecta. Funciona con la bandeja llena y con Ana desconectada |
| 3. Mensajes | Autoborrado por defecto, ver una vez | Dos plazos distintos terminan en el más corto. Un mensaje visto no está en la base, aunque la aplicación se cierre al mostrarlo |
| 4. Puentes | Puentes comunes y disfrazados | Con un puente que falla no hay ninguna conexión directa. Se conecta por un puente real |
| 5. Llave física y cierre | Llave, fuzzing de los códigos y las líneas de puentes, documentos | Sin la llave no abre, aunque la contraseña sea correcta. Probado con una llave real. Todo se usa en 80x24 y 40x20 |
