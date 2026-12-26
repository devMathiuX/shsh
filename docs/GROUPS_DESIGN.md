# Grupos: propuesta de diseño

Estado: propuesta del 26 de diciembre de 2026, para la versión 0.2.0. No hay código todavía. Cuando se apruebe, su contenido pasa a `PROTOCOL.md` y `THREAT_MODEL.md`.

Un grupo es una conversación de hasta 10 personas, con roles y permisos que se pueden cambiar. Todo sigue cifrado de extremo a extremo y por Tor. El servidor no recibe el nombre del grupo, sus miembros ni sus roles, y **no hay que modificarlo**.

## 1. Cómo se ve

```
┌ shsh ─────────────────────────── ● conectado ┐
│ CHATS        │ # viaje  4 miembros            │
│ > # viaje 2  │                                │
│   felipe     │ 1  00:10 felipe   salimos 8?   │
│   eli        │ 2  00:11 vos      dale         │
│              │    entregado a 2 de 3          │
│              │ — eli sumó a beto —            │
└──────────────┴────────────────────────────────┘
```

| Español | Inglés | Efecto |
|---|---|---|
| `/grupo <nombre>` | `/group` | Crea un grupo |
| `/invitar <usuario>` | `/invite` | Invita a un contacto |
| `/miembros` | `/members` | Muestra miembros, roles y quién está verificado |
| `/rol <usuario> <miembro\|admin\|dueño>` | `/role` | Cambia un rol; con `dueño`, traspasa el grupo |
| `/sacar <usuario>` | `/remove` | Saca a alguien |
| `/nombre <nombre>` | `/rename` | Cambia el nombre |
| `/permisos` | `/permissions` | Muestra y cambia quién puede hacer cada cosa |
| `/salir-grupo` | `/leave` | Sale del grupo |
| `/disolver` | `/dissolve` | Cierra el grupo para todos |

Dentro de un grupo, `/borrar`, `/vaciar`, `/autoborrar`, `/temporal` y `/verificar <usuario>` actúan sobre el grupo. El menú muestra solo lo que el rol propio permite.

## 2. Roles y permisos

Hay tres roles: un **dueño**, los **admins** y los **miembros**. Un grupo siempre tiene un solo dueño.

Cada permiso vale `todos`, `admins` (que incluye al dueño) o `dueño`:

| Permiso | Valor inicial |
|---|---|
| Escribir | todos |
| Invitar | admins |
| Cambiar el nombre | admins |
| Borrar mensajes ajenos | admins |
| Vaciar el chat para todos | dueño |
| Cambiar autoborrado y modo temporal | admins |

- **Si no se quieren roles:** `/permisos todos` abre los seis a todo el grupo. `/permisos roles` vuelve a los valores iniciales.
- **Grupo de avisos:** con «Escribir: admins», los demás solo leen.
- **Fijo, no se configura:** solo el dueño cambia permisos y roles, y disuelve. Los admins sacan solo a miembros. Al dueño nadie lo puede sacar.
- **Siempre permitido:** borrar los mensajes propios para todos, vaciar el chat solo en el equipo propio y salir.

## 3. Cómo viajan los mensajes

Cada mensaje se cifra por separado para cada miembro, con una sesión Olm entre cada par, y se deja en su buzón.

```mermaid
flowchart LR
    A[Ana] -- "Olm con Beto" --> MB[(Buzón de Beto)] --> B[Beto]
    A -- "Olm con Eli" --> ME[(Buzón de Eli)] --> E[Eli]
    A -- "Olm con Felipe" --> MF[(Buzón de Felipe)] --> F[Felipe]
```

- Cada miembro crea **un buzón por grupo**, distinto de los de sus chats de a dos. Todos los demás miembros tienen su permiso de escritura.
- Quien escribe va dentro del sobre sellado, en el campo `sender` de `Letter`, que ya existe. Olm lo comprueba.
- Cada par usa sesiones propias del grupo, separadas de las del chat de a dos. Así, vaciar o reiniciar uno no toca al otro.
- Los envíos usan un circuito de Tor por destinatario, igual que hoy.
- El estado pasa a ser «entregado a 2 de 3».

### Alternativas

| | De a pares (propuesta) | Buzón compartido, con Megolm | MLS |
|---|---|---|---|
| Qué ve el servidor | Varios buzones que reciben a la vez | Un buzón que leen varias personas: sabe que es un grupo, y su tamaño | Lo mismo que el buzón compartido |
| Envíos por mensaje | Uno por miembro | Uno | Uno |
| Si roban las claves de un equipo | Cada sesión se recupera al intercambiar mensajes | [Se leen los mensajes siguientes](https://spec.matrix.org/v1.18/olm-megolm/megolm/) hasta cambiar la clave del grupo | Se recupera cuando esa persona actualiza sus claves |
| Servidor | Sin cambios | Hay que modificarlo | Hay que modificarlo, y además tiene que [ordenar los cambios](https://datatracker.ietf.org/doc/html/draft-xue-distributed-mls-02) |
| Dependencias | Ninguna nueva | Ninguna nueva | Una nueva |
| Tamaño razonable | Unas 10 personas | Más de 100 | Más de 100 |

[SimpleX](https://frameworks.securityalliance.org/community-management/simplex) también entrega cada mensaje por separado a cada miembro, y por eso apunta a equipos y comunidades chicas. [Signal](https://support.signal.org/hc/articles/360007319331-Group-chats) deja elegir si los admins controlan quién escribe, quién edita el grupo y quién suma gente; de ahí sale la tabla de permisos.

### Por qué 10 personas

El servidor admite 5000 conexiones abiertas. Este es el peor caso, con todos escribiendo en los últimos 5 minutos. Cada persona usa una conexión por cada otro miembro, una para su buzón y otra para su cuenta.

| Miembros | Envíos por mensaje | Conexiones | Grupos así a la vez |
|---|---|---|---|
| 5 | 4 | 30 | 166 |
| 10 | 9 | 110 | 45 |
| 20 | 19 | 420 | 11 |

Son cuentas, no mediciones. El límite es una constante del cliente: después de medir un grupo real se puede subir sin cambiar el formato.

## 4. Entrar al grupo

```mermaid
sequenceDiagram
    participant A as Ana (admin)
    participant C as Caro
    participant B as Beto (miembro)
    A->>C: Invitación: nombre, miembros y permisos
    C->>A: Acepta, con la dirección de su buzón
    A->>C: Estado del grupo y direcciones
    A->>B: Cambio firmado: entra Caro, con su dirección
    B->>C: Primer mensaje, con una sesión nueva
```

- Solo se invita a contactos aceptados, y **nadie entra sin aceptar**. Antes de aceptar se ve quiénes están.
- Caro entra cuando Ana vuelve a estar conectada después de la aceptación.
- **Caro y Beto pueden no ser contactos.** Dentro del grupo se escriben igual, pero no aparece un chat de a dos: para eso hace falta `/agregar`.
- Quien entra no recibe mensajes anteriores.
- Hasta 20 invitaciones sin responder. Las de un contacto bloqueado se descartan.

### En quién hay que confiar

Beto recibe la clave de Caro por dos lados: Ana la firma en el cambio, y el servidor la entrega con `ClaimKey`. Si no coinciden, no se le escribe a Caro y se avisa. Entonces, para suplantar a Caro hace falta que Ana y el servidor se pongan de acuerdo.

Caro aparece «sin verificar» hasta comparar el código con `/verificar caro`. Esa marca es la misma del chat de a dos.

## 5. Quién manda, sin un servidor que lo decida

El servidor no conoce los roles, así que **cada cliente los hace cumplir**: descarta lo que el autor no tenía permiso de hacer.

El estado del grupo (nombre, miembros con sus claves y roles, permisos, autoborrado y modo temporal) cambia solo mediante una cadena de **cambios firmados**. Cada uno lleva el identificador del grupo, el número de revisión, el SHA-256 del cambio anterior, el autor, la acción y el SHA-256 del estado resultante. Se firma con la clave Ed25519 de la cuenta, con el dominio `shsh/v2/group-change` y el formato de la sección 2 de `PROTOCOL.md`.

- Cada mensaje del grupo dice cuál es el último cambio que conoce su autor. Quien esté atrasado le pide los que faltan y mientras tanto guarda el mensaje cifrado, sin mostrarlo. Guarda hasta 100 por grupo.
- Un mensaje se juzga con el estado de quien lo recibe. Si llega de alguien ya sacado, se descarta.

### Dos cambios a la vez

Si dos personas hacen un cambio sobre la misma revisión, la cadena se bifurca. Todos eligen la misma rama con esta regla:

1. Gana la rama que tenga un cambio del autor de mayor rango: dueño, admin, miembro.
2. Si empatan, gana la que empieza con el cambio de menor hash.

El cliente que perdió vuelve a proponer su cambio si todavía tiene permiso. Como a un admin solo lo saca el dueño, y a un miembro solo alguien de mayor rango, **nadie puede deshacer su propia expulsión** creando una rama vieja. Dos cambios distintos del dueño sobre la misma revisión indican una copia restaurada o un cliente modificado: el grupo se congela y avisa.

### Sacar a alguien

1. Quien saca firma el cambio y lo manda a todos, incluida la persona que sale.
2. Los demás dejan de escribirle enseguida y borran las sesiones con ella.
3. Cada uno crea un buzón nuevo y manda la dirección a los que quedan, porque la persona conocía el anterior. El viejo se elimina cuando todos confirmaron la dirección, o a los 7 días.

La persona conserva lo que ya recibió. Alguien que todavía no se enteró del cambio puede escribirle hasta conectarse.

### Salir, eliminar la cuenta y disolver

- Salir es un aviso firmado que vale siempre, sin pasar por la cadena. El primer admin que lo recibe registra la salida.
- El dueño tiene que traspasar antes de salir.
- `/eliminar-cuenta` sale de cada grupo. Si la persona es dueña, el grupo pasa al admin más antiguo o, si no hay, al miembro más antiguo. Se muestra antes de confirmar.
- Si el dueño pierde su contraseña, el grupo sigue, pero nadie puede cambiar roles ni permisos. Hay que crear otro.
- Disolver vacía el chat para todos y cierra el grupo.

## 6. Borrado

Rigen las reglas de la sección 10 de `PROTOCOL.md`, con estas diferencias:

- La orden va a cada miembro, y la interfaz muestra «borrado confirmado por 2 de 3». Sigue siendo un pedido, no una garantía.
- Si una orden sobre un mensaje ajeno llega antes que el mensaje, se guarda junto con quién la mandó y si podía hacerlo.
- `/vaciar` lleva un corte por miembro. Sin permiso para vaciar, ofrece dos opciones: vaciar solo este equipo, o además pedir a todos que borren los mensajes propios.
- `/borrar-todo` hace en cada grupo lo máximo que permita el rol, y dice en cuáles no alcanzó.
- El buzón admite 100 mensajes persistentes, ahora entre todos los miembros. Por eso cada uno deja como máximo 10 órdenes sin confirmar por destinatario, y las demás esperan en su equipo.

## 7. Qué cambia en la seguridad

**El servidor puede deducir más.** No recibe nada nuevo, pero un mensaje de grupo llega a varios buzones casi a la vez y con el mismo tamaño. Con eso puede suponer que esos buzones forman un grupo y cuántos son. Con pocos usuarios es fácil.

| Quién | Qué puede hacer |
|---|---|
| Un miembro | Guardar o copiar todo; mandar textos distintos a personas distintas; llenar los buzones del grupo hasta que lo saquen |
| Un admin | Lo anterior, sacar miembros y, si se pone de acuerdo con el servidor, sumar a alguien con una clave falsa |
| El dueño | Todo lo que permite el grupo |
| Un cliente modificado | Ignorar borrados. No puede hacer que los demás acepten algo sin permiso |

- Todos los miembros ven el nombre de usuario de los demás.
- Los cambios del grupo están firmados: quien los tenga puede probar ante otros quién los hizo. Los mensajes de texto no llevan esa firma.
- La cadena de cambios usa piezas estándar, pero su combinación es de este proyecto y no tuvo una revisión externa.
- Un contacto bloqueado que comparte un grupo sigue en él. Sus mensajes no se muestran.

## 8. Compatibilidad

- **Servidor:** sin cambios. El público sigue como está.
- **Versión 0.1.0:** no puede entrar a grupos. Si recibe una invitación, avisa que hace falta actualizar. Los chats de a dos siguen funcionando entre las dos versiones.
- **Datos locales:** como la 0.1.0 ya está publicada, la base se actualiza sola al abrirla, dentro de una transacción. Nadie tiene que crear su cuenta de nuevo.
- **Cuerpos nuevos:** se agregan al final de `Body`, sin tocar los que existen.

## 9. Plan de trabajo

| Etapa | Qué incluye | Se acepta cuando |
|---|---|---|
| 1. Base | Formato, firma de cambios, migración de la base | Una base creada con la 0.1.0 abre y conserva todo. Un cambio alterado o sin permiso se rechaza |
| 2. Grupos | Crear, invitar, entrar, escribir, ponerse al día | Tres personas conversan aunque dos no sean contactos y una estuviera desconectada. Una clave que no coincide frena el envío |
| 3. Roles | Permisos, sacar, salir, traspasar, disolver, bifurcaciones | Todos terminan en el mismo estado, sin importar el orden de llegada (test basado en propiedades). Alguien sacado no lee ni escribe nada más, ni vuelve con una rama vieja |
| 4. Borrado | Borrar, vaciar, autoborrado, temporal, eliminar cuenta | Cada orden funciona con miembros conectados y desconectados, y se rechaza sin permiso |
| 5. Interfaz y cierre | Pantallas en los dos idiomas, fuzzing, prueba por Tor, documentos | Se usa en 80x24 y 40x20. Diez personas conversan por Tor, con conexiones y demoras medidas |

Fuera de esta versión: enlaces públicos de invitación, historial para quien entra, menciones y más de un dueño.
