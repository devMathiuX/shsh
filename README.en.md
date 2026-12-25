# Shsh

> [!IMPORTANT]
> **Shsh is in development and there is no version to download yet.** This text describes the first one, which will connect over Tor and use anonymous mailboxes.
>
> That **is not in the code yet**. If you build it today, it connects directly: the server sees your IP address and which account writes to which. Messages are already end-to-end encrypted. The plan is in the [privacy design](docs/PRIVACY_DESIGN.md) (in Spanish).

**A chat for two, in a sealed envelope.**

Shsh is a chat for two people with end-to-end encryption that runs entirely in the terminal. The server carries the messages, but it cannot read them. Everything travels over Tor, so it does not see your IP address either. For Linux, macOS and Windows.

[Website](https://devmathiux.github.io/shsh/en/) · [Install](#install) · [First message](#send-your-first-message) · [Commands](#commands) · [Limits](#security-limits) · [Leer en español](README.md)

![Ana and Ben chat with Shsh, and Ana deletes a message for both](docs/images/demo.en.gif)

> [!WARNING]
> **Before you use it, keep in mind that:**
>
> - It has not had an external security audit. **It is not suitable for high-risk communications.**
> - The server cannot read messages and is not given the names of the people talking, but it can try to guess them from the timing. With few users that is easier.
> - Your internet provider sees that you use Tor. On a network that blocks Tor, Shsh does not work.
> - Deletion on the other person's device is not guaranteed.
> - An infected device can read everything.
> - Without the password there is no way to recover your data.

## What you can do

- **Write to someone who is offline.** The encrypted message waits on the server for up to 7 days.
- **Connect over Tor without installing anything else.** It is inside the program and always on.
- **Delete for both** a message, a chat or everything, or have messages expire by themselves.
- **Chat without saving anything to disk**, with the temporary mode.
- **Check who you are talking to**, by comparing a 60-digit code.
- **Lock the application** with your password. It also locks itself after 5 minutes without use.
- **Use it in Spanish or English.**

## What you need

- A terminal. On Windows, use *Terminal* or *PowerShell*.
- A network that allows Tor.
- The name of a Shsh server, such as `chat.example.com`. The person who runs it gives it to you. Both people have to use the same one. If you do not have one, you can [run your own](docs/DEPLOY.md) (guide in Spanish).

## Install

> These commands will work once the first version is published. Until then, you can [build it from source](#build-from-source).

The programs are on the [releases](https://github.com/devMathiuX/shsh/releases/latest) page. Open the terminal and copy the commands for your system.

### Linux

For x86-64 computers with a distribution from 2022 or later.

```sh
curl -LO https://github.com/devMathiuX/shsh/releases/latest/download/shsh-linux-x86_64.tar.gz
curl -LO https://github.com/devMathiuX/shsh/releases/latest/download/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS &&
  tar -xzf shsh-linux-x86_64.tar.gz &&
  ./shsh
```

### macOS

For computers with an Apple chip. If yours has an Intel processor, change `aarch64` to `x86_64`.

```sh
curl -LO https://github.com/devMathiuX/shsh/releases/latest/download/shsh-macos-aarch64.tar.gz
curl -LO https://github.com/devMathiuX/shsh/releases/latest/download/SHA256SUMS
shasum -a 256 --check --ignore-missing SHA256SUMS &&
  tar -xzf shsh-macos-aarch64.tar.gz &&
  ./shsh
```

### Windows

In PowerShell:

```powershell
Invoke-WebRequest https://github.com/devMathiuX/shsh/releases/latest/download/shsh-windows-x86_64.zip -OutFile shsh-windows-x86_64.zip
Invoke-WebRequest https://github.com/devMathiuX/shsh/releases/latest/download/SHA256SUMS -OutFile SHA256SUMS
$sum = (Select-String ' shsh-windows' SHA256SUMS).Line.Split(' ')[0]
if ((Get-FileHash shsh-windows-x86_64.zip).Hash -eq $sum) {
  Expand-Archive shsh-windows-x86_64.zip -DestinationPath .
  .\shsh.exe
} else { 'The checksum does not match. Do not open the program and download it again.' }
```

### The SHA-256 checksum

The commands compare the download with the published checksum and open the program only if they match. **If a checksum error appears, do not open the program** and download it again.

The checksum detects a damaged download. It does not prove who made the program, because it is on the same page. The programs are not signed: if you download them with the browser, macOS and Windows may show a warning.

## Send your first message

1. Open Shsh. Choose the language and type the name of the server.
2. Choose your username and a password. The program suggests a phrase, which you can use with `Tab`. Write it down before going on, because it asks for it again. **Keep it safe: it cannot be recovered.**
3. Type `/add` and the name of the other person, for example `/add felipe`.
4. The other person sees your request, which can take a few minutes to appear. They open it with `Enter`, choose *Accept* and confirm with `Enter`.
5. Open the chat with `Enter`, type your message and send it with `Enter`.
6. Both of you type `/verify` and compare the code some other way, such as a call. If it is the same, press `C`. That is how you check that the server did not hand out false keys.

Next to your messages, `✓` means that the server has it and `✓✓` that it reached the other device.

## Common questions

**How do I open it again?** From the same folder, with `./shsh`, or `.\shsh.exe` on Windows. It only asks for the password.

**It takes a while to connect.** That is expected: messages pass through several computers of the Tor network, and opening the program is the slowest part.

**It does not connect.** Check the name of the server with the person who runs it. If it is right, your network may block Tor: try another one. Shsh never connects without Tor. Messages you write in the meantime are sent when the connection comes back.

**Where is my data?** Encrypted, in a folder of your user:

| System | Folder |
|---|---|
| Linux | `~/.local/share/shsh` |
| macOS | `~/Library/Application Support/shsh` |
| Windows | `%LOCALAPPDATA%\shsh\data` |

**How do I update it?** Close it and repeat the installation steps in the same folder. On Windows, delete `shsh.exe` first. Your data is kept elsewhere and is not touched.

**How do I uninstall it?** Use `/delete-account`, which deletes the account and the data, and then delete the program. Your username cannot be used again.

## Commands

All of them work in both languages. `/` opens the menu.

| English | Spanish | Effect |
|---|---|---|
| `/add <username>` | `/agregar` | Sends a contact request |
| `/verify` | `/verificar` | Shows the verification code |
| `/delete <n>` | `/borrar` | Deletes a message for both, by its number |
| `/clear` | `/vaciar` | Deletes the current chat for both |
| `/expire <time\|off>` | `/autoborrar` | New messages expire for both: `30s`, `10m`, `2h` |
| `/temporary` | `/temporal` | Turns the chat that is not saved on or off |
| `/lock` | `/bloquear` | Locks the application |
| `/autolock <minutes>` | `/autobloqueo` | Changes how long it waits without use before locking |
| `/block` | `/bloquear-contacto` | Rejects messages from a contact |
| `/unblock` | `/desbloquear-contacto` | Accepts them again |
| `/delete-all` | `/borrar-todo` | Clears every chat for both |
| `/delete-account` | `/eliminar-cuenta` | Deletes the account, keys and data |
| `/language <es\|en>` | `/idioma` | Changes the language |
| `/help` | `/ayuda` | Shows the help |
| `/quit` | `/salir` | Closes the application |

## How it works

```mermaid
flowchart LR
    A["Ana: shsh"] -- "encrypted message, over Tor" --> S["shsh-server: mailbox 7f3a"]
    S -- "the same encrypted message, over Tor" --> B["Beto: shsh"]
    A --- DA[("encrypted database")]
    B --- DB[("encrypted database")]
```

- **Messages** are encrypted on your device with Olm, the double ratchet protocol, through [`vodozemac`](https://github.com/matrix-org/vodozemac). The private keys never leave it.
- **Mailboxes** take the place of names. Each conversation uses two, one per person, and the server is not told whose they are. The username is only for finding each other the first time.
- **Tor** is inside the program, through [`arti-client`](https://docs.rs/arti-client), and hides your IP address from the server.
- **The server** keeps the encrypted messages until the other person receives them, or for 7 days.
- **Your device** keeps the chats encrypted with XChaCha20-Poly1305. Your password protects the key through Argon2id.

| Crate | Contents |
|---|---|
| `shsh-proto` | Protocol messages and their format |
| `shsh-core` | Encryption, storage and logic, without an interface |
| `shsh-client` | The terminal application, `shsh` |
| `shsh-server` | The server, `shsh-server` |

To know more, in Spanish: [threat model](docs/THREAT_MODEL.md), [protocol](docs/PROTOCOL.md), [security review](docs/SECURITY_REVIEW.md) and [running a server](docs/DEPLOY.md).

## Security limits

This is what the server sees:

| Data | Does it see it? |
|---|---|
| Content of the messages | No |
| Your IP address | No, it sees the Tor exit |
| Which account writes to which | It is not told, but it can try to guess |
| Which accounts exist and when they sign in | Yes |
| That an account received a contact request | Yes, but not from whom |
| When each mailbox is used | Yes, without a name |
| Size of the messages | Only in steps |
| Whether a message is a deletion order | Yes |

- **Timing gives clues.** A malicious server can compare when an account connects with when certain mailboxes are used. If there are only two accounts, it is obvious who talks to whom.
- **Comparing the code matters.** Without that step, a malicious server could pass for the other person on first contact.
- **Deleting is a request.** A modified program can ignore it, and it does not reach screenshots, copies or backups.
- **The password is the only defense** if somebody copies your files. A weak one can be guessed.
- **While the application is open**, whoever uses your device can read and write. Lock it with `/lock`.
- **It is one account per device.** There are no backups and no support for several devices.

If you find a security flaw, follow the steps in [`SECURITY.md`](SECURITY.md).

## Build from source

You need [Rust](https://rustup.rs) and a C compiler.

```sh
git clone https://github.com/devMathiuX/shsh
cd shsh
cargo build --release --locked
./target/release/shsh
```

To try it without a public server, build without `--release`. Only that version accepts a connection without TLS, and only to your own device:

```sh
cargo build --locked
SHSH_SERVER_NAME=localhost:8080 ./target/debug/shsh-server
```

In two other terminals, with `localhost:8080` as the server:

```sh
./target/debug/shsh --data-dir /tmp/ana
./target/debug/shsh --data-dir /tmp/beto
```

## License

[MIT](LICENSE)
