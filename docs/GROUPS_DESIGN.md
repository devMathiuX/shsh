# Grupos: propuesta de diseño

Estado: diseño para la versión 0.2.0. El 26 de diciembre de 2026 se decidió usar un buzón compartido por grupo, y admitir en un grupo a personas que no son contactos entre sí. Las etapas 1 a 4 ya están programadas; cómo viaja cada cosa está en la sección 15 de `PROTOCOL.md`. A `THREAT_MODEL.md` pasa al terminar.

Un grupo es una conversación de hasta 150 personas, con roles y permisos que se pueden cambiar. Todo sigue cifrado de extremo a extremo y por Tor. El servidor no recibe el nombre del grupo, los usuarios que lo forman ni sus roles, pero **sabe que es un grupo y cuántas personas lo leen**.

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
| `/autodestruir <grupo\|cuenta>` | `/self-destruct <group\|account>` | Destruye el grupo para todos, o la cuenta propia. Es irreversible |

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
- **Fijo, no se configura:** solo el dueño cambia permisos y roles, y destruye el grupo. Los admins sacan solo a miembros. Al dueño nadie lo puede sacar.
- **Siempre permitido:** borrar los mensajes propios para todos, vaciar el chat solo en el equipo propio y salir.

## 3. Cómo viajan los mensajes

Cada grupo tiene **un buzón compartido**. Quien escribe cifra el mensaje una vez y lo deja ahí; el servidor lo entrega a cada lector.

```mermaid
flowchart LR
    A[Ana] -- "un solo mensaje" --> G[(Buzón del grupo)]
    G --> B[Beto]
    G --> C[Caro]
    G --> E[Eli]
```

### Cifrado

- Cada miembro cifra sus mensajes con su propia sesión **Megolm**, versión 1, de `vodozemac`. No hay dependencias nuevas.
- La clave de esa sesión se manda a cada miembro por separado, con Olm. Así el servidor no la conoce, y nadie puede hacerse pasar por otro.
- Cada quien cambia su clave cuando alguien sale o es sacado, a los 100 mensajes y a los 7 días.
- Quien entra recibe las claves desde ese momento. No puede leer lo anterior.
- El mensaje cifrado va dentro de un sobre HPKE, igual que hoy. Todos los miembros comparten la clave que lo abre. Adentro va quién escribe, para que el servidor no lo sepa.
- Cada par de miembros tiene sesiones Olm propias del grupo, separadas de las del chat de a dos.

### Por qué Megolm y no las otras opciones

| | Buzón compartido, con Megolm (elegido) | De a pares, con Olm | MLS |
|---|---|---|---|
| Qué ve el servidor | Un buzón que leen varias personas: sabe que es un grupo, y su tamaño | Varios buzones que reciben a la vez | Lo mismo que el buzón compartido |
| Envíos por mensaje | Uno | Uno por miembro | Uno |
| Si roban las claves de un equipo | [Se leen los mensajes siguientes](https://spec.matrix.org/v1.18/olm-megolm/megolm/) hasta cambiar la clave | Cada sesión se recupera al intercambiar mensajes | Se recupera cuando esa persona actualiza sus claves |
| Servidor | Hay que modificarlo | Sin cambios | Hay que modificarlo, y además tiene que [ordenar los cambios](https://datatracker.ietf.org/doc/html/draft-xue-distributed-mls-02) |
| Tamaño razonable | Más de 100 | Unas 10 personas | Más de 100 |

[Signal](https://support.signal.org/hc/articles/360007319331-Group-chats) deja elegir si los admins controlan quién escribe, quién edita el grupo y quién suma gente; de ahí sale la tabla de permisos.

### Qué se agrega al servidor

Los mensajes nuevos van al final de los que ya existen, así que la 0.1.0 sigue funcionando con el servidor nuevo.

| Dato del buzón de grupo | Quién lo tiene | Para qué |
|---|---|---|
| Identificador | Todos los miembros y el servidor | Nombrar el buzón |
| Clave de lectura, una por miembro | Privada: esa persona. Pública: el servidor | Leer y confirmar por separado |
| Permiso de escritura | Todos los miembros. El servidor guarda su SHA-256 | Escribir y sumar un lector |
| Clave de gestión | El dueño y los admins | Cambiar de una vez los lectores, el permiso y la propia clave de gestión |

- Un mensaje se guarda una sola vez y se borra cuando todos los lectores lo confirmaron, o a los 7 días. Las órdenes de borrado no vencen.
- Un mensaje puede ir dirigido a un solo lector, por ejemplo para darle una clave. Los demás no lo descargan.
- Leer y escribir usan conexiones distintas, para que el servidor no relacione un mensaje con el lector que lo escribió.
- Las claves de lectura no tienen relación con las cuentas ni con los otros buzones.
- Un lector que no se conecta en 90 días se elimina, y hay que volver a invitarlo. Así no retiene para siempre los borrados.

| Límite (*inicial*) | Valor |
|---|---|
| Lectores por grupo | 150 |
| Grupos nuevos en todo el servidor | 100 por hora |
| Mensajes por grupo | 30 por segundo, con ráfagas de 300 |
| Pendientes por grupo | 5000 comunes y 1000 órdenes de borrado |

Si se llena de mensajes comunes, se descartan los más viejos. Quien los perdió ve «faltan mensajes». Rechazar los nuevos dejaría que una sola persona ausente frene a todo el grupo.

## 4. Entrar al grupo

```mermaid
sequenceDiagram
    participant A as Ana (admin)
    participant C as Caro
    participant G as Buzón del grupo
    A->>C: Invitación: nombre, miembros y permisos
    C->>A: Acepta: clave de lectura y claves de un solo uso
    A->>G: Suma a Caro como lectora
    A->>C: Estado del grupo y datos del buzón
    A->>G: Cambio firmado: entra Caro
    G->>C: Cada miembro le manda su clave Megolm
```

- Solo se invita a contactos aceptados, y **nadie entra sin aceptar**. Antes de aceptar se ve quiénes están.
- Caro entra cuando Ana vuelve a estar conectada después de la aceptación.
- **Caro y Beto pueden no ser contactos.** Dentro del grupo se escriben igual, pero no aparece un chat de a dos: para eso hace falta `/agregar`.
- Caro manda una clave de un solo uso para cada miembro. Así pueden iniciar su sesión Olm sin pedirle nada al servidor. Solo busca en el servidor las claves de quienes no se conectaron cuando ella quiere escribir.
- Quien todavía no recibió una clave Megolm ve «esperando la clave de Beto» en lugar del mensaje, y la pide.
- Hasta 20 invitaciones sin responder. Las de un contacto bloqueado se descartan.

### En quién hay que confiar

Beto recibe la clave de Caro por dos lados: Ana la firma en el cambio, y el servidor la entrega con `GetIdentity`. Si no coinciden, no se le da a Caro la clave Megolm y se avisa. Entonces, para suplantar a Caro hace falta que Ana y el servidor se pongan de acuerdo.

Consultar al servidor tiene un costo: si 20 cuentas se consultan juntas, el servidor puede suponer que forman un grupo. Por eso cada cliente reparte esas consultas al azar en 24 horas. Hasta que termina, la única garantía es la firma de Ana.

Caro aparece «sin verificar» hasta comparar el código con `/verificar caro`. Esa marca es la misma del chat de a dos.

## 5. Quién manda, sin un servidor que lo decida

El servidor no conoce los roles, así que **cada cliente los hace cumplir**: descarta lo que el autor no tenía permiso de hacer.

El estado del grupo (nombre, miembros con sus claves y roles, permisos, autoborrado y modo temporal) cambia solo mediante una cadena de **cambios firmados**. Cada uno lleva el identificador del grupo, el número de revisión, el SHA-256 del cambio anterior, el autor, la acción y el SHA-256 del estado resultante. Se firma con la clave Ed25519 de la cuenta, con el dominio `shsh/v1/group-change` y el formato de la sección 2 de `PROTOCOL.md`.

- Cada mensaje del grupo dice cuál es el último cambio que conoce su autor. Quien esté atrasado le pide los que faltan y mientras tanto guarda el mensaje cifrado, sin mostrarlo. Guarda hasta 100 por grupo.
- Un mensaje se juzga con el estado de quien lo recibe. Si llega de alguien ya sacado, se descarta.

### Dos cambios a la vez

Si dos personas hacen un cambio sobre la misma revisión, la cadena se bifurca. Se elige la rama con esta regla:

1. Gana la rama que tenga un cambio del autor de mayor rango: dueño, admin, miembro. El rango es el que tenía al hacer el cambio.
2. Si empatan, gana la que empieza con el cambio de menor hash.
3. Si las dos tienen cambios del dueño, cada cliente conserva la que ya tenía y avisa. No pasa en el uso normal: indica una copia restaurada o un cliente modificado, y el grupo puede quedar dividido.

Cada cliente guarda los últimos 100 cambios. Una rama que empieza antes no se acepta.

El cliente que perdió vuelve a proponer su cambio si todavía tiene permiso. Como a un admin solo lo saca el dueño, y a un miembro solo alguien de mayor rango, **nadie puede deshacer su propia expulsión** creando una rama vieja.

### Sacar a alguien

1. Quien saca firma el cambio y lo deja en el buzón.
2. En un solo pedido al servidor, firmado con la clave de gestión, quita a esa persona de los lectores y cambia el permiso de escritura. Si era admin, cambia también la clave de gestión.
3. Manda a cada persona que queda, con Olm, el permiso y la clave de sobre nuevos.
4. Cada miembro crea otra clave Megolm antes de su próximo mensaje.

Desde el paso 2 esa persona no descarga ni escribe nada. Conserva lo que ya recibió. Un mensaje escrito por alguien que todavía no se enteró usa la clave Megolm anterior, pero el servidor ya no se lo entrega.

### Salir y eliminar la cuenta

- Salir es un cambio que cada persona firma sobre sí misma, sin necesitar permiso. Si esa rama pierde, un admin vuelve a registrar la salida. El primer admin conectado cambia el permiso de escritura.
- El dueño tiene que traspasar antes de salir.
- `/eliminar-cuenta` sale de cada grupo. Si la persona es dueña, el grupo pasa al admin más antiguo o, si no hay, al miembro más antiguo. Se muestra antes de confirmar.
- Si el dueño pierde su contraseña, el grupo sigue, pero nadie puede cambiar roles ni permisos. Hay que crear otro.

### Autodestrucción

`/autodestruir` la dispara siempre la persona. No hay plazo que la active sola. Antes muestra qué se pierde y dice «Es irreversible». Después pide la contraseña y escribir `ELIMINAR` o `DELETE`, igual que `/eliminar-cuenta`.

- **`/autodestruir cuenta`** hace lo mismo que `/eliminar-cuenta`, que se conserva.
- **`/autodestruir grupo`** es solo para el dueño, y no depende de `/permisos`:
  1. El dueño firma el cambio que cierra el grupo y lo deja en el buzón. Es persistente, así que también llega a quien está desconectado.
  2. Cambia el permiso de escritura, para que nadie escriba más.
  3. Cada cliente que lo recibe borra los mensajes, destruye las claves del grupo, lo quita de la lista y sale del buzón. La persona ve quién lo destruyó.
  4. El servidor elimina el buzón cuando salió el último lector, o a los 90 días de ausencia de los que falten. Borrarlo enseguida perdería el aviso para quienes están desconectados.

La pantalla aclara que no alcanza a capturas, copias, clientes modificados ni a quienes ya habían salido del grupo.

## 6. Borrado

Rigen las reglas de la sección 10 de `PROTOCOL.md`, con estas diferencias:

- La orden se deja una vez en el buzón y cada lector la recibe. Sigue siendo un pedido, no una garantía.
- En grupos de hasta 20 personas, cada una confirma la entrega y el borrado: «entregado a 2 de 3». En los más grandes se muestra solo «enviado», porque cada mensaje generaría más de 20 respuestas.
- Si una orden sobre un mensaje ajeno llega antes que el mensaje, se guarda junto con quién la mandó y si podía hacerlo.
- `/vaciar` lleva un corte por miembro. Sin permiso para vaciar, ofrece dos opciones: vaciar solo este equipo, o además pedir a todos que borren los mensajes propios.
- `/borrar-todo` hace en cada grupo lo máximo que permita el rol, y dice en cuáles no alcanzó.

## 7. Qué cambia en la seguridad

**El servidor sabe más que en un chat de a dos.** Ve que un buzón es de grupo, cuántos lectores tiene, cuándo entra y sale alguien, y cuándo hay mensajes. No recibe quién escribe, qué cuentas son ni el nombre. Con pocos usuarios puede deducir quiénes son por los horarios.

**Un robo de claves expone más.** Quien copie las claves de un equipo lee los mensajes siguientes del grupo hasta que cada autor cambie su clave Megolm, como máximo 100 mensajes o 7 días de cada uno. En los chats de a dos, la sesión se recupera al intercambiar mensajes.

| Quién | Qué puede hacer |
|---|---|
| Un miembro | Guardar o copiar todo; llenar el buzón del grupo hasta que lo saquen |
| Un admin | Lo anterior; sacar miembros; con la clave de gestión, dejar sin acceso al buzón a cualquiera; y, si se pone de acuerdo con el servidor, sumar a alguien con una clave falsa |
| El dueño | Todo lo que permite el grupo |
| Un cliente modificado | Ignorar borrados. No puede hacer que los demás acepten algo sin permiso |

- Todos los miembros ven el nombre de usuario de los demás.
- Los cambios del grupo están firmados: quien los tenga puede probar ante otros quién los hizo. Los mensajes llevan la firma de la sesión Megolm, que no es la de la cuenta.
- La cadena de cambios y el buzón compartido usan piezas estándar, pero su combinación es de este proyecto y no tuvo una revisión externa.
- Un contacto bloqueado que comparte un grupo sigue en él. Sus mensajes no se muestran.

## 8. Compatibilidad

- **Servidor:** hay que actualizar el público antes de publicar la 0.2.0. Con un servidor viejo, crear un grupo avisa que no los admite.
- **Versión 0.1.0:** no puede entrar a grupos. Si recibe una invitación, avisa que hace falta actualizar. Los chats de a dos siguen funcionando entre las dos versiones.
- **Datos locales:** como la 0.1.0 ya está publicada, la base se actualiza sola al abrirla, dentro de una transacción. Nadie tiene que crear su cuenta de nuevo. Después, la 0.1.0 ya no puede abrirla.

## 9. Plan de trabajo

| Etapa | Qué incluye | Se acepta cuando |
|---|---|---|
| 1. Base | Roles, permisos, cadena de cambios, actualización de la base | Una base creada con la 0.1.0 abre y conserva todo. Un cambio alterado o sin permiso se rechaza. Todos terminan en el mismo estado, sin importar el orden de llegada |
| 2. Servidor | Buzón con varios lectores, gestión, límites | Un lector quitado no lee ni escribe más. Un mensaje se borra cuando todos lo confirmaron. La 0.1.0 sigue funcionando |
| 3. Conversación | Invitar, entrar, Megolm, ponerse al día, sacar, salir | Tres personas conversan aunque dos no sean contactos y una estuviera desconectada. Quien entra no lee lo anterior; quien sale no lee lo siguiente. Una clave que no coincide se detecta |
| 4. Borrado | Borrar, vaciar, autoborrado, temporal, eliminar cuenta, autodestrucción | Tras la autodestrucción no queda nada del grupo en ningún equipo conectado, y en los demás desaparece al conectarse. Cada orden funciona con miembros conectados y desconectados, y se rechaza sin permiso |
| 5. Interfaz y cierre | Pantallas en los dos idiomas, fuzzing, prueba por Tor, documentos | Se usa en 80x24 y 40x20. Un grupo de 150 funciona contra un servidor de prueba, con memoria y demoras medidas |

Fuera de esta versión: enlaces públicos de invitación, historial para quien entra, menciones y más de un dueño.
