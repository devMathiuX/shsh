# Conexión
status-online = conectado
status-connecting = conectando
status-offline = sin conexión
status-reconnecting = reconectando

# Primer inicio
setup-title = Primer inicio
setup-language = Elegí un idioma / Choose a language
setup-server = ¿A qué servidor te conectás?
setup-server-hint = Por ejemplo, chat.ejemplo.com
setup-username = Elegí tu nombre de usuario
setup-username-hint = De 3 a 20 caracteres: a-z, 0-9 y _. No se puede cambiar después.
setup-password = Elegí una contraseña
setup-password-hint = Al menos 10 caracteres. Protege los datos de este equipo. Si la perdés, no se puede recuperar.
setup-suggestion = Sugerencia, al azar:
setup-suggestion-keys = Tab: usar esta frase · Ctrl+N: otra
setup-repeat = Repetí la contraseña
setup-keys = Enter: seguir · Esc: volver · Ctrl+C: salir
setup-language-keys = ↑ ↓: elegir · Enter: seguir · Ctrl+C: salir
setup-connecting = Conectando con { $server }…
setup-creating = Creando tus claves…

# Ingreso
unlock-title = Ingresar
unlock-password = Contraseña
unlock-keys = Enter: entrar · Ctrl+C: salir
unlock-opening = Abriendo tus datos…

# Chats
chats-title = CHATS
chats-empty = Todavía no tenés contactos. Escribí /agregar y un nombre.
chat-none = Elegí un chat con ↑ ↓ y Enter.
chat-empty = Todavía no hay mensajes.
chat-verified = ✓ verificado
chat-unverified = sin verificar
chat-me = vos
chat-request-sent = Solicitud enviada. Vas a poder escribir cuando { $name } la acepte.
chat-request-received = { $name } quiere hablar con vos.
chat-request-keys = ↑ ↓: elegir · Enter: confirmar · Esc: volver
chat-request-accept = Aceptar
chat-request-reject = Rechazar
chat-blocked = Bloqueaste a { $name }. Usá /desbloquear-contacto para volver a hablar.
chat-key-changed = ⚠ LA CLAVE DE { $name } CAMBIÓ. Alguien podría estar haciéndose pasar por { $name }. No se envía nada hasta que compares el código nuevo con /verificar.
chat-discarded = Mensajes descartados con la clave nueva: { $count }
input-chat = escribí un mensaje o / para comandos
input-list = / para comandos
too-small = Agrandá la terminal

# Verificación
verify-title = Verificar a { $name }
verify-explanation = Comparen este código por otro medio, como una llamada o en persona. Tiene que ser igual en los dos equipos.
verify-keys = C: los comparamos y coinciden · Esc: cerrar

# Ayuda
help-title = Ayuda
help-keys = ↑ ↓: elegir o desplazar · Enter: abrir o enviar · Esc: volver · Ctrl+C: salir
help-marks = Tus mensajes: … pendiente · ✓ enviado · ✓✓ entregado, aunque no se haya leído · ? sin confirmar tras 7 días · × no entregado
command-add = Envía una solicitud de contacto
command-verify = Muestra el código de verificación
command-lock = Bloquea la aplicación
command-auto-lock = Cambia cuántos minutos sin uso esperar para bloquear: de 1 a 60
command-block = Rechaza mensajes de un contacto
command-unblock = Vuelve a aceptar mensajes de un contacto
command-language = Cambia el idioma: es o en
command-help = Muestra la ayuda
command-quit = Cierra la aplicación
argument-user = usuario
argument-minutes = minutos

# Avisos
notice-not-connected = No hay conexión con el servidor.
notice-yourself = Ese es tu propio nombre.
notice-already-added = { $name } ya es tu contacto.
notice-contact-blocked = Tenés bloqueado a { $name }.
notice-unknown-user = No existe una cuenta con el nombre { $name }.
notice-request-sent = Solicitud enviada a { $name }.
notice-request-not-sent = Se cortó la conexión antes de enviar la solicitud a { $name }. Probá de nuevo.
notice-request-received = { $name } quiere hablar con vos.
notice-request-accepted = { $name } aceptó tu solicitud.
notice-key-changed = ⚠ La clave de { $name } cambió. Abrí su chat antes de seguir.
notice-invalid-identity = El servidor dio datos falsos o dañados de { $name }. No se usaron.
notice-not-delivered = No se entregó un mensaje: la cuenta { $name } ya no existe.
notice-unreadable = Llegó un mensaje ilegible de { $name }.
notice-unsupported = { $name } envió algo que esta versión no entiende. Actualizá Shsh.
notice-too-many-requests = Demasiados pedidos. Probá más tarde.
notice-verified = Marcaste a { $name } como verificado.
notice-blocked = Bloqueaste a { $name }.
notice-unblocked = Desbloqueaste a { $name }.
notice-language = Idioma: español.
notice-locked = Shsh está bloqueado. Escribí tu contraseña para volver a tus chats.
notice-auto-lock = Minutos sin uso para bloquear: { $minutes }.

# Errores
error-server-name = Ese nombre de servidor no es válido.
error-username = Usá de 3 a 20 caracteres: a-z, 0-9 y _.
error-password-short = La contraseña necesita al menos 10 caracteres.
error-password-different = Las contraseñas no coinciden. Probá de nuevo.
error-password-wrong = La contraseña no es correcta.
error-username-taken = Ese nombre no está disponible. Elegí otro.
error-in-use = Shsh ya está abierto en otra ventana.
error-damaged = El archivo de datos está dañado o es de otra versión.
error-local = No se pudieron guardar los datos en este equipo. La conexión se cerró para no perder mensajes.
error-unreachable = No se pudo conectar con el servidor.
error-certificate = El certificado del servidor no es de confianza. No se envió nada.
error-lost = Se cortó la conexión. Lo que escribas se envía cuando vuelva.
error-protocol = El servidor no respeta el protocolo. Se cerró la conexión.
error-update = El servidor usa otra versión del protocolo. Actualizá Shsh.
error-access = El servidor no aceptó tu cuenta.
error-replaced = Tu cuenta se abrió en otro lugar. Para volver a conectarte acá, usá /bloquear y entrá de nuevo.
error-server = El servidor tuvo un problema. Probá más tarde.
error-unknown-command = No existe ese comando. Escribí / para ver la lista.
error-need-chat = Primero abrí un chat.
error-need-username = Escribí el nombre de usuario después del comando.
error-need-language = Escribí es o en después del comando.
error-need-minutes = Escribí un número de minutos, de 1 a 60, después del comando.
error-not-accepted = Todavía no podés escribirle a { $name }.
error-too-long = El mensaje es demasiado largo.
error-window-full = Enviaste demasiados mensajes sin respuesta. Esperá a que te contesten.
error-no-session = Falta preparar el cifrado con { $name }. Probá cuando haya conexión.
