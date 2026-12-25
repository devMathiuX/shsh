# Connection
status-online = connected
status-connecting = connecting
status-offline = offline
status-reconnecting = reconnecting

# First start
setup-title = First start
setup-language = Elegí un idioma / Choose a language
setup-server = Which server do you connect to?
setup-server-hint = For example, chat.example.com
setup-username = Choose your username
setup-username-hint = 3 to 20 characters: a-z, 0-9 and _. It cannot be changed later.
setup-password = Choose a password
setup-password-hint = At least 10 characters. It protects the data on this device. If you lose it, it cannot be recovered.
setup-suggestion = Random suggestion:
setup-suggestion-keys = Tab: use this phrase · Ctrl+N: another
setup-repeat = Repeat the password
setup-keys = Enter: continue · Esc: back · Ctrl+C: quit
setup-language-keys = ↑ ↓: choose · Enter: continue · Ctrl+C: quit
setup-connecting = Connecting to { $server }…
setup-creating = Creating your keys…

# Unlock
unlock-title = Sign in
unlock-password = Password
unlock-keys = Enter: sign in · Ctrl+C: quit
unlock-opening = Opening your data…

# Chats
chats-title = CHATS
chats-empty = You have no contacts yet. Type /add and a name.
chat-none = Choose a chat with ↑ ↓ and Enter.
chat-empty = There are no messages yet.
chat-verified = ✓ verified
chat-unverified = not verified
chat-me = you
chat-request-sent = Request sent. You can write once { $name } accepts it.
chat-request-received = { $name } wants to talk to you.
chat-request-keys = ↑ ↓: choose · Enter: confirm · Esc: back
chat-request-accept = Accept
chat-request-reject = Reject
chat-blocked = You blocked { $name }. Use /unblock to talk again.
chat-key-changed = ⚠ THE KEY OF { $name } CHANGED. Someone could be pretending to be { $name }. Nothing is sent until you compare the new code with /verify.
chat-discarded = Messages discarded with the new key: { $count }
input-chat = type a message or / for commands
input-list = / for commands
too-small = Enlarge the terminal

# Verification
verify-title = Verify { $name }
verify-explanation = Compare this code some other way, such as a call or in person. It must be the same on both devices.
verify-keys = C: we compared them and they match · Esc: close

# Help
help-title = Help
help-keys = ↑ ↓: choose or scroll · Enter: open or send · Esc: back · Ctrl+C: quit
help-marks = Your messages: … pending · ✓ sent · ✓✓ delivered, even if not read · ? not confirmed after 7 days · × not delivered
command-add = Sends a contact request
command-verify = Shows the verification code
command-lock = Locks the application
command-auto-lock = Changes how many minutes without use to wait before locking: 1 to 60
command-block = Rejects messages from a contact
command-unblock = Accepts messages from a contact again
command-language = Changes the language: es or en
command-help = Shows the help
command-quit = Closes the application
argument-user = user
argument-minutes = minutes

# Notices
notice-not-connected = There is no connection to the server.
notice-yourself = That is your own name.
notice-already-added = { $name } is already your contact.
notice-contact-blocked = You have { $name } blocked.
notice-unknown-user = There is no account named { $name }.
notice-request-sent = Request sent to { $name }.
notice-request-not-sent = The connection was lost before sending the request to { $name }. Try again.
notice-request-received = { $name } wants to talk to you.
notice-request-accepted = { $name } accepted your request.
notice-key-changed = ⚠ The key of { $name } changed. Open the chat before going on.
notice-invalid-identity = The server gave false or damaged data for { $name }. It was not used.
notice-not-delivered = A message was not delivered: the account { $name } no longer exists.
notice-unreadable = An unreadable message from { $name } arrived.
notice-unsupported = { $name } sent something this version does not understand. Update Shsh.
notice-too-many-requests = Too many requests. Try again later.
notice-verified = You marked { $name } as verified.
notice-blocked = You blocked { $name }.
notice-unblocked = You unblocked { $name }.
notice-language = Language: English.
notice-locked = Shsh is locked. Type your password to go back to your chats.
notice-auto-lock = Minutes without use before locking: { $minutes }.

# Errors
error-server-name = That server name is not valid.
error-username = Use 3 to 20 characters: a-z, 0-9 and _.
error-password-short = The password needs at least 10 characters.
error-password-different = The passwords do not match. Try again.
error-password-wrong = The password is not correct.
error-username-taken = That name is not available. Choose another one.
error-in-use = Shsh is already open in another window.
error-damaged = The data file is damaged or from another version.
error-local = The data could not be saved on this device. The connection was closed so no messages are lost.
error-unreachable = Could not connect to the server.
error-certificate = The certificate of the server is not trusted. Nothing was sent.
error-lost = The connection was lost. What you write is sent when it comes back.
error-protocol = The server does not follow the protocol. The connection was closed.
error-update = The server uses another version of the protocol. Update Shsh.
error-access = The server did not accept your account.
error-replaced = Your account was opened somewhere else. To connect here again, use /lock and sign in.
error-server = The server had a problem. Try again later.
error-unknown-command = That command does not exist. Type / to see the list.
error-need-chat = Open a chat first.
error-need-username = Type the username after the command.
error-need-language = Type es or en after the command.
error-need-minutes = Type a number of minutes, from 1 to 60, after the command.
error-not-accepted = You cannot write to { $name } yet.
error-too-long = The message is too long.
error-window-full = You sent too many messages without an answer. Wait for a reply.
error-no-session = The encryption with { $name } is not ready. Try again when connected.
