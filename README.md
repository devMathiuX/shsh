# Shsh

> [!NOTE]
> **Shsh todavía no tiene una versión publicada**, así que los enlaces de descarga de esta página aún no funcionan. Por ahora se puede [compilar desde el código](#compilar-desde-el-código).
>
> La primera versión va a conectarse por Tor y usar buzones anónimos, para que el servidor no reciba tu dirección IP ni los nombres de quienes conversan, aunque podría tratar de adivinarlos por los horarios. Eso está en desarrollo: lo que sigue describe el programa como es hoy.

**Una charla de a dos, en sobre cerrado.**

Shsh es un chat para dos personas con cifrado de extremo a extremo, que funciona por completo en la terminal. El servidor lleva los mensajes, pero no puede leerlos. Para Linux, macOS y Windows.

[Instalar](#instalar) · [Primer mensaje](#enviar-el-primer-mensaje) · [Comandos](#comandos) · [Límites](#límites-de-seguridad) · [Read this in English](README.en.md)

![Ana y Beto chatean con Shsh, y Ana borra un mensaje para ambos](docs/images/demo.es.gif)

> [!WARNING]
> **Antes de usarlo, tené en cuenta que:**
>
> - Es un proyecto educativo sin auditoría externa. **No es apto para comunicaciones de alto riesgo.**
> - El servidor no puede leer los mensajes, pero sí ver direcciones IP, usuarios, horarios y quién se comunica con quién.
> - El borrado en el equipo de la otra persona no está garantizado.
> - Un equipo infectado puede leer todo.
> - Sin la contraseña no hay forma de recuperar los datos.

## Qué podés hacer

- **Escribirle a alguien aunque no esté conectado.** El mensaje cifrado espera en el servidor hasta 7 días.
- **Borrar para los dos** un mensaje, un chat o todo, o hacer que los mensajes venzan solos.
- **Chatear sin guardar nada en el disco**, con el modo temporal.
- **Comprobar con quién hablás**, comparando un código de 60 dígitos.
- **Bloquear la aplicación** con tu contraseña. También se bloquea sola a los 5 minutos sin uso.
- **Usarla en español o en inglés.**

## Qué necesitás

- Una terminal. En Windows, usá *Terminal* o *PowerShell*.
- El nombre de un servidor de Shsh, por ejemplo `chat.ejemplo.com`. Te lo da quien lo administra. Las dos personas tienen que usar el mismo. Si no tienen uno, pueden [levantar el suyo](docs/DEPLOY.md).

## Instalar

Los programas están en la página de [versiones](https://github.com/devMathiuX/shsh/releases/latest). Abrí la terminal y copiá los comandos de tu sistema.

### Linux

Para equipos x86-64 con una distribución de 2022 o posterior.

```sh
curl -LO https://github.com/devMathiuX/shsh/releases/latest/download/shsh-linux-x86_64.tar.gz
curl -LO https://github.com/devMathiuX/shsh/releases/latest/download/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS &&
  tar -xzf shsh-linux-x86_64.tar.gz &&
  ./shsh
```

### macOS

Para equipos con chip de Apple. Si el tuyo tiene un procesador Intel, cambiá `aarch64` por `x86_64`.

```sh
curl -LO https://github.com/devMathiuX/shsh/releases/latest/download/shsh-macos-aarch64.tar.gz
curl -LO https://github.com/devMathiuX/shsh/releases/latest/download/SHA256SUMS
shasum -a 256 --check --ignore-missing SHA256SUMS &&
  tar -xzf shsh-macos-aarch64.tar.gz &&
  ./shsh
```

### Windows

En PowerShell:

```powershell
Invoke-WebRequest https://github.com/devMathiuX/shsh/releases/latest/download/shsh-windows-x86_64.zip -OutFile shsh-windows-x86_64.zip
Invoke-WebRequest https://github.com/devMathiuX/shsh/releases/latest/download/SHA256SUMS -OutFile SHA256SUMS
$sum = (Select-String ' shsh-windows' SHA256SUMS).Line.Split(' ')[0]
if ((Get-FileHash shsh-windows-x86_64.zip).Hash -eq $sum) {
  Expand-Archive shsh-windows-x86_64.zip -DestinationPath .
  .\shsh.exe
} else { 'La suma no coincide. No abras el programa y descargalo de nuevo.' }
```

### La suma SHA-256

Los comandos comparan la descarga con la suma publicada y abren el programa solo si coinciden. **Si aparece un error de la suma, no abras el programa** y volvé a descargarlo.

La suma detecta una descarga dañada. No prueba quién hizo el programa, porque está en la misma página. Los programas no están firmados: si los bajás con el navegador, macOS y Windows pueden mostrar una advertencia.

## Enviar el primer mensaje

1. Abrí Shsh. Elegí el idioma y escribí el nombre del servidor.
2. Elegí tu nombre de usuario y una contraseña. El programa sugiere una frase, que podés usar con `Tab`. Anotala antes de seguir, porque la pide de nuevo. **Guardala bien: no se puede recuperar.**
3. Escribí `/agregar` y el nombre de la otra persona, por ejemplo `/agregar felipe`.
4. La otra persona ve tu solicitud, la abre con `Enter`, elige *Aceptar* y confirma con `Enter`.
5. Abrí el chat con `Enter`, escribí tu mensaje y mandalo con `Enter`.
6. Escriban los dos `/verificar` y comparen el código por otro medio, como una llamada. Si es igual, aprieten `C`. Así comprueban que el servidor no entregó claves falsas.

Junto a tus mensajes, `✓` significa que el servidor lo tiene y `✓✓` que llegó al otro equipo.

## Dudas frecuentes

**¿Cómo lo abro de nuevo?** Desde la misma carpeta, con `./shsh`, o `.\shsh.exe` en Windows. Te pide solo la contraseña.

**No se conecta.** Revisá el nombre del servidor con quien lo administra. Los mensajes que escribas mientras tanto se envían cuando vuelva la conexión.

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

```mermaid
flowchart LR
    A["Ana: shsh"] -- "mensaje cifrado, por TLS" --> S["shsh-server"]
    S -- "el mismo mensaje cifrado" --> B["Beto: shsh"]
    A --- DA[("base cifrada")]
    B --- DB[("base cifrada")]
```

- **Los mensajes** se cifran en tu equipo con Olm, el protocolo de doble trinquete, mediante [`vodozemac`](https://github.com/matrix-org/vodozemac). Las claves privadas nunca salen de ahí.
- **El servidor** guarda los mensajes cifrados hasta que la otra persona los recibe, o 7 días.
- **Tu equipo** guarda los chats cifrados con XChaCha20-Poly1305. La clave se protege con tu contraseña mediante Argon2id.

| Crate | Contenido |
|---|---|
| `shsh-proto` | Mensajes del protocolo y su formato |
| `shsh-core` | Cifrado, almacenamiento y lógica, sin interfaz |
| `shsh-client` | La aplicación de terminal, `shsh` |
| `shsh-server` | El servidor, `shsh-server` |

Para saber más: [modelo de amenazas](docs/THREAT_MODEL.md), [protocolo](docs/PROTOCOL.md), [revisión de seguridad](docs/SECURITY_REVIEW.md) y [servidor propio](docs/DEPLOY.md).

## Límites de seguridad

- **Comparar el código importa.** Sin ese paso, un servidor malicioso podría hacerse pasar por la otra persona en el primer contacto.
- **Borrar es un pedido.** Un programa modificado puede ignorarlo, y no alcanza a capturas, copias ni backups.
- **La contraseña es la única defensa** si alguien copia tus archivos. Una débil se puede adivinar.
- **Con la aplicación abierta**, quien use tu equipo puede leer y escribir. Bloqueala con `/bloquear`.
- **Es una cuenta por equipo.** No hay copias de respaldo ni varios dispositivos.

Si encontrás una falla de seguridad, seguí los pasos de [`SECURITY.md`](SECURITY.md).

## Compilar desde el código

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
