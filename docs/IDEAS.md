# Ideas fuera de la fase actual

Nada de esta lista está aprobado. Cada idea necesita una decisión antes de entrar en una fase.

| Idea | Motivo |
|---|---|
| Elegir otro nombre para publicar | `psst` ya está ocupado en crates.io, y hay un cliente de Spotify en Rust con el mismo nombre |
| Olm versión 2 | Autentica con el HMAC completo; hoy es experimental en `vodozemac` |
| Intercambio de claves resistente a computación cuántica | Olm no protege contra tráfico grabado hoy y descifrado en el futuro |
| Ocultar el remitente al servidor | Reduciría los metadatos, pero complica los límites contra abusos |
| Registro por invitación | Reduciría las cuentas falsas en servidores privados |
| Registro público y verificable de claves | Ayudaría a detectar un servidor que entrega claves falsas |
| Conservar una copia propia antes de un borrado ajeno | Ayudaría en casos de acoso, pero contradice el borrado para ambos |
