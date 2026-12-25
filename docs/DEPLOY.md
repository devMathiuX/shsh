# Desplegar el servidor

El servidor de Shsh habla WebSocket sin cifrar y no debe quedar expuesto a internet. Delante va un proxy inverso que se ocupa de TLS. Esta guía usa [Caddy](https://caddyserver.com/docs/), que obtiene y renueva los certificados solo.

```mermaid
flowchart LR
    C[Clientes] -- "wss, puerto 443" --> P[Caddy]
    P -- "ws, red interna" --> S[shsh-server]
    S --> D[(data)]
    S --> K[(secret)]
```

## Requisitos

- Un equipo con Docker y Docker Compose.
- Un dominio que apunte a ese equipo.
- Los puertos 80 y 443 abiertos. Caddy usa el 80 para obtener el certificado.

## Instalar

1. Elegí bien el dominio. Forma parte de lo que firma cada cliente, así que **si lo cambiás, las cuentas existentes dejan de poder entrar**.
2. Creá `deploy/.env`:

   ```
   SHSH_SERVER_NAME=chat.example.com
   ```

3. Arrancá los servicios:

   ```
   cd deploy
   docker compose up -d --build
   ```

4. Comprobá que TLS funciona. Tiene que responder `404` sin errores de certificado, porque solo existe la ruta `/v1/ws`:

   ```
   curl -i https://chat.example.com/
   ```

Para probarlo en tu equipo, usá `SHSH_SERVER_NAME=localhost`. Caddy crea un certificado local que los demás programas no reconocen; es lo esperado. No desactives la verificación para evitarlo.

## Desplegar en Fly.io

> [!WARNING]
> Todavía no uses esta opción con cuentas reales. Está preparada para la versión 2 del protocolo, que llega por Tor, y no se probó en una máquina de Fly.io. En la 0.1.0 todos los clientes compartirían los límites por IP, porque llegan desde el proxy de Fly.io.

Es una alternativa a Docker Compose y Caddy que entra en el [plan gratuito](https://docs.fly.io/about/free-plan), aunque pide una tarjeta. La configuración está en [`fly.toml`](../fly.toml): una máquina de 256 MB y un disco de 1 GB, unos 2,34 USD de los 5 gratuitos por mes. **Si pasás los 5 USD, Fly.io cobra el mes entero.**

**Quién ve qué:** el proxy de Fly.io abre TLS. No puede leer los mensajes, pero sí ver lo mismo que el servidor, como qué cuentas entran.

1. Instalá [`flyctl`](https://docs.fly.io/flyctl/install) e iniciá sesión con `fly auth login`.
2. Elegí el nombre de la aplicación y cambialo en las dos líneas de `fly.toml`. Vale lo mismo que para el dominio: **si lo cambiás después, las cuentas dejan de poder entrar**.
3. Creá la aplicación con ese nombre:

   ```
   fly apps create NOMBRE
   ```

4. Creá la clave de los nombres eliminados **antes del primer despliegue**. Guardá una copia en un gestor de contraseñas, porque Fly.io no la vuelve a mostrar:

   ```
   openssl rand -base64 32
   fly secrets import --stage
   ```

   El segundo comando espera una línea `DELETED_USERNAMES_KEY=` seguida de la clave, y después Ctrl+D. Así no queda en el historial de la terminal. Si falta este paso, el servidor crea una clave que se pierde al volver a desplegar.

5. Desplegá una sola máquina. Sin `--ha=false`, Fly.io puede crear dos, y cada una tendría su propia base:

   ```
   fly deploy --ha=false
   ```

6. Comprobá que responde `404` sin errores de certificado:

   ```
   curl -i https://NOMBRE.fly.dev/
   ```

Las copias diarias del disco están desactivadas, porque conservarían mensajes ya borrados. Si el disco falla, se pierden las cuentas y los mensajes pendientes.

## Configuración

`shsh-server` se configura con variables de entorno. `compose.yaml` ya define las necesarias.

| Variable | Uso | Valor por defecto |
|---|---|---|
| `SHSH_SERVER_NAME` | Nombre público, con el puerto si no es 443 | Obligatoria |
| `SHSH_LISTEN` | Dirección y puerto donde escucha | `127.0.0.1:8080`; en la imagen, `0.0.0.0:8080` |
| `SHSH_DATA_DIR` | Carpeta de la base de datos | `data`; en la imagen, `/data` |
| `SHSH_SECRET_FILE` | Clave de los nombres eliminados | Dentro de la carpeta de datos; en la imagen, `/secret/deleted-usernames.key` |
| `SHSH_TRUSTED_PROXIES` | IP de los proxies, separadas por comas | Ninguna |

Si `SHSH_TRUSTED_PROXIES` está vacía, todos los clientes parecen venir del proxy y comparten los límites por IP. Si incluye una dirección que no es tu proxy, quien la use puede falsear la suya. Por eso `compose.yaml` le da a Caddy una IP fija.

## Qué protege esta configuración

- El servidor corre con el usuario 65532, sin privilegios, sin shell y con el sistema de archivos en solo lectura.
- Solo Caddy publica puertos.
- `shsh-server` no registra IP, usuarios ni contenido. El `Caddyfile` no activa el registro de accesos y excluye los errores de pedidos, porque incluyen la IP. Si agregás `log` a tu sitio, empezás a guardarla.

Tu proveedor de alojamiento igual puede ver qué direcciones se conectan y cuándo.

## Copias de seguridad

Hay dos volúmenes y conviene copiarlos **a lugares distintos**:

- `shsh_data`: cuentas, claves públicas y mensajes pendientes cifrados.
- `shsh_secret`: la clave que protege los hashes de los nombres eliminados. Con la base y esta clave juntas, se puede averiguar qué nombres se eliminaron probando uno por uno.

Pará el servidor antes de copiar la base, con `docker compose stop server`. Tené en cuenta que:

- Si se pierde la clave y hay nombres eliminados, el servidor no arranca. Es a propósito: sin ella, cualquiera podría registrar esos nombres.
- Una copia vieja conserva mensajes que ya se borraron y claves de un solo uso que ya se entregaron. Restaurala solo si perdiste la base, y no guardes copias más tiempo del necesario.

## Actualizar

```
git pull
cd deploy
docker compose build --pull
docker compose up -d
```

Los clientes se reconectan solos. Los mensajes pendientes se conservan.

## Límites conocidos

- Docker puede ocultar la IP de quienes se conectan por IPv6 si la red de contenedores solo tiene IPv4. En ese caso comparten los límites por IP. Se evita [activando IPv6 en Docker](https://docs.docker.com/engine/daemon/ipv6/) o publicando solo un registro DNS de tipo A.
- Una sola instancia: los límites y las conexiones activas viven en la memoria del proceso.
