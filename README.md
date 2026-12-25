# Shsh

**Una charla de a dos, en sobre cerrado.**

Shsh es un chat para dos personas con cifrado de extremo a extremo, que funciona por completo en la terminal. El servidor lleva los mensajes, pero no puede leerlos. La primera versión, que llega próximamente, va a conectarse por Tor para que tampoco vea tu dirección IP. Para Linux, macOS y Windows.

[Página web](https://devmathiux.github.io/shsh/) · [Instalar](#instalar) · [Primer mensaje](#enviar-el-primer-mensaje) · [Comandos](#comandos) · [Límites](#límites-de-seguridad) · [Read this in English](README.en.md)

![Ana y Beto chatean con Shsh, y Ana borra un mensaje para ambos](docs/images/demo.es.gif)

## Qué podés hacer

- **Escribirle a alguien aunque no esté conectado.** El mensaje cifrado espera en el servidor hasta 7 días.
- **Conectarte por Tor sin instalar nada aparte.** Llega con la primera versión, dentro del programa y siempre activo.
- **Borrar para los dos** un mensaje, un chat o todo, o hacer que los mensajes venzan solos.
- **Chatear sin guardar nada en el disco**, con el modo temporal.
- **Comprobar con quién hablás**, comparando un código de 60 dígitos.
- **Bloquear la aplicación** con tu contraseña. También se bloquea sola a los 5 minutos sin uso.
- **Usarla en español o en inglés.**

## Qué necesitás

- Una terminal. En Windows, usá *Terminal* o *PowerShell*.
- Una red que permita usar Tor, desde la primera versión.
- El nombre de un servidor de Shsh, por ejemplo `chat.ejemplo.com`. Te lo da quien lo administra. Las dos personas tienen que usar el mismo. Si no tienen uno, pueden [levantar el suyo](docs/DEPLOY.md).

## Instalar

**Próximamente**, lista para descargar en Linux, macOS y Windows.

Mientras tanto, se puede [compilar desde el código](#compilar-desde-el-código).

## Enviar el primer mensaje

1. Abrí Shsh. Elegí el idioma y escribí el nombre del servidor.
2. Elegí tu nombre de usuario y una contraseña. El programa sugiere una frase, que podés usar con `Tab`. Anotala antes de seguir, porque la pide de nuevo. **Guardala bien: no se puede recuperar.**
3. Escribí `/agregar` y el nombre de la otra persona, por ejemplo `/agregar felipe`.
4. La otra persona ve tu solicitud, que puede tardar un poco en aparecer. La abre con `Enter`, elige *Aceptar* y confirma con `Enter`.
5. Abrí el chat con `Enter`, escribí tu mensaje y mandalo con `Enter`.
6. Escriban los dos `/verificar` y comparen el código por otro medio, como una llamada. Si es igual, aprieten `C`. Así comprueban que el servidor no entregó claves falsas.

Junto a tus mensajes, `✓` significa que el servidor lo tiene y `✓✓` que llegó al otro equipo.

## Dudas frecuentes

**¿Cómo lo abro de nuevo?** Desde la misma carpeta, con `./shsh`, o `.\shsh.exe` en Windows. Te pide solo la contraseña.

**No se conecta.** Revisá el nombre del servidor con quien lo administra. La primera versión tampoco va a funcionar en redes que bloquean Tor. Los mensajes que escribas mientras tanto se envían cuando vuelva la conexión.

**¿Dónde quedan mis datos?** Cifrados, en una carpeta de tu usuario:

| Sistema | Carpeta |
|---|---|
| Linux | `~/.local/share/shsh` |
| macOS | `~/Library/Application Support/shsh` |
| Windows | `%LOCALAPPDATA%\shsh\data` |

**¿Cómo lo actualizo?** Cerralo y repetí los pasos de instalación en la misma carpeta. En Windows, borrá antes `shsh.exe`. Tus datos están aparte y no se tocan.

**¿Cómo lo desinstalo?** Usá `/eliminar-cuenta`, que borra la cuenta y los datos, y después borrá el programa. Tu nombre de usuario no se puede volver a usar.

## Comandos

Todos funcionan en los dos idiomas. `/` abre el menú.

| Español | Inglés | Efecto |
|---|---|---|
| `/agregar <usuario>` | `/add` | Envía una solicitud de contacto |
| `/verificar` | `/verify` | Muestra el código de verificación |
| `/borrar <n>` | `/delete` | Borra un mensaje para ambos, por su número |
| `/vaciar` | `/clear` | Borra el chat actual para ambos |
| `/autoborrar <tiempo\|no>` | `/expire` | Los mensajes nuevos vencen para ambos: `30s`, `10m`, `2h` |
| `/temporal` | `/temporary` | Activa o desactiva el chat que no se guarda |
| `/bloquear` | `/lock` | Bloquea la aplicación |
| `/autobloqueo <minutos>` | `/autolock` | Cambia cuánto espera sin uso para bloquearse |
| `/bloquear-contacto` | `/block` | Rechaza mensajes de un contacto |
| `/desbloquear-contacto` | `/unblock` | Vuelve a aceptarlos |
| `/borrar-todo` | `/delete-all` | Vacía todos los chats para ambos |
| `/eliminar-cuenta` | `/delete-account` | Elimina cuenta, claves y datos |
| `/idioma <es\|en>` | `/language` | Cambia el idioma |
| `/ayuda` | `/help` | Muestra la ayuda |
| `/salir` | `/quit` | Cierra la aplicación |

## Cómo funciona

Así va a viajar un mensaje en la primera versión:

```mermaid
flowchart LR
    A["Ana: shsh"] -- "mensaje cifrado, por Tor" --> S["shsh-server: buzón 7f3a"]
    S -- "el mismo mensaje cifrado, por Tor" --> B["Beto: shsh"]
    A --- DA[("base cifrada")]
    B --- DB[("base cifrada")]
```

- **Los mensajes** se cifran en tu equipo con Olm, el protocolo de doble trinquete, mediante [`vodozemac`](https://github.com/matrix-org/vodozemac). Las claves privadas nunca salen de ahí.
- **Los buzones** van a reemplazar a los nombres en la primera versión. Cada conversación usará dos, uno por persona, sin decirle al servidor de quién son. El nombre de usuario servirá solo para encontrarse la primera vez.
- **Tor** también llega con la primera versión, dentro del programa, mediante [`arti-client`](https://docs.rs/arti-client). Va a ocultar tu dirección IP al servidor.
- **El servidor** guarda los mensajes cifrados hasta que la otra persona los recibe, o 7 días.
- **Tu equipo** guarda los chats cifrados con XChaCha20-Poly1305. La clave se protege con tu contraseña mediante Argon2id.

| Crate | Contenido |
|---|---|
| `shsh-proto` | Mensajes del protocolo y su formato |
| `shsh-core` | Cifrado, almacenamiento y lógica, sin interfaz |
| `shsh-client` | La aplicación de terminal, `shsh` |
| `shsh-server` | El servidor, `shsh-server` |

Para saber más: [modelo de amenazas](docs/THREAT_MODEL.md), [protocolo](docs/PROTOCOL.md), [diseño de privacidad de la primera versión](docs/PRIVACY_DESIGN.md), [revisión de seguridad](docs/SECURITY_REVIEW.md) y [servidor propio](docs/DEPLOY.md).

## Límites de seguridad

Esto es lo que va a ver el servidor en la primera versión:

| Dato | ¿Lo va a ver? |
|---|---|
| Contenido de los mensajes | No |
| Tu dirección IP | No, solo la salida de Tor |
| Qué cuenta le escribe a cuál | No se le informa, pero puede tratar de adivinarlo |
| Qué cuentas existen y cuándo inician sesión | Sí |
| Que una cuenta recibió una solicitud de contacto | Sí, pero no de quién |
| Cuándo se usa cada buzón | Sí, sin nombre |
| Tamaño de los mensajes | Solo por escalones |
| Si un mensaje es una orden de borrado | Sí |

- **Tu proveedor de internet** va a ver que usás Tor, pero no a qué servidor te conectás.
- **Los horarios dan pistas.** Un servidor malicioso puede comparar cuándo se conecta una cuenta y cuándo se usan ciertos buzones. Si hay solo dos cuentas, es obvio quién habla con quién.
- **Comparar el código importa.** Sin ese paso, un servidor malicioso podría hacerse pasar por la otra persona en el primer contacto.
- **Borrar es un pedido.** En el equipo de la otra persona no está garantizado: un programa modificado puede ignorarlo, y no alcanza a capturas, copias ni backups.
- **La contraseña es la única defensa** si alguien copia tus archivos. Una débil se puede adivinar, y si la perdés no hay forma de recuperar los datos.
- **Un equipo infectado** puede leer todo.
- **Con la aplicación abierta**, quien use tu equipo puede leer y escribir. Bloqueala con `/bloquear`.
- **Es una cuenta por equipo.** No hay copias de respaldo ni varios dispositivos.

Si encontrás una falla de seguridad, seguí los pasos de [`SECURITY.md`](SECURITY.md).

## Compilar desde el código

El código de hoy todavía se conecta directo, sin Tor ni buzones: el servidor ve tu dirección IP y qué cuenta le escribe a cuál.

Hace falta [Rust](https://rustup.rs) y un compilador de C.

```sh
git clone https://github.com/devMathiuX/shsh
cd shsh
cargo build --release --locked
./target/release/shsh
```

Para probarlo sin un servidor público, compilá sin `--release`. Solo esa versión acepta una conexión sin TLS, y únicamente hacia tu propio equipo:

```sh
cargo build --locked
SHSH_SERVER_NAME=localhost:8080 ./target/debug/shsh-server
```

En otras dos terminales, usando `localhost:8080` como servidor:

```sh
./target/debug/shsh --data-dir /tmp/ana
./target/debug/shsh --data-dir /tmp/beto
```

## Licencia

[MIT](LICENSE)
